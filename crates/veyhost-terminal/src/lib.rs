//! Terminal emulation for Veyhost, on `alacritty_terminal` — the same
//! emulator Zed's GPUI terminal uses (see `docs/design.md` §2). Writing
//! our own VT parser/grid would be strictly worse: scrollback, alternate
//! screen, wide chars, selection and the long tail of escape sequences
//! are already correct here.
//!
//! This crate is the boundary between the emulator and the UI: it owns
//! the grid, turns PTY bytes into renderable [`Snapshot`]s with abstract
//! colors (the app maps them through its token contract — raw palette
//! values live in the app theme, never here), encodes keyboard, paste
//! and mouse input back into PTY bytes, and searches the scrollback.
//! The [`cast`] module records/replays sessions as asciinema casts and
//! [`local`] spawns the system shell in a PTY for the local terminal.
//! No GUI: fully testable headless.

pub mod cast;
mod input;
pub mod local;
pub mod osc133;
pub mod serial;
pub mod telnet;

pub use input::{KeyInput, MouseButton, encode_key, encode_mouse, encode_paste};

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor};

/// Scrollback kept per session. 10k lines matches alacritty's default;
/// session scrollback is never synced or persisted (design §4.1).
pub const SCROLLBACK_LINES: usize = 10_000;

/// Abstract cell color. The app resolves these through its theme tokens
/// (ANSI palette + terminal foreground/background/cursor), so the
/// terminal restyles with the product theme and stays dark in both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TermColor {
    Foreground,
    Background,
    Cursor,
    /// ANSI palette index 0..=15 (normal + bright).
    Ansi(u8),
    /// 256-color palette index.
    Indexed(u8),
    Rgb(u8, u8, u8),
}

/// One renderable cell. `ch` is the base char; zero-width
/// combining chars (rare) ride in `zerowidth` so the common case
/// allocates nothing per cell (issue #38: a 182x45 snapshot used
/// to allocate ~8k Strings per frame). Wide chars occupy this
/// cell plus a `spacer` cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellSnapshot {
    pub ch: char,
    pub zerowidth: Option<Box<str>>,
    pub fg: TermColor,
    pub bg: TermColor,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikeout: bool,
    pub inverse: bool,
    pub dim: bool,
    pub hidden: bool,
    pub wide: bool,
    pub spacer: bool,
    pub selected: bool,
    /// Part of a scrollback-search match (issue #5); the current
    /// match additionally carries `search_current` so the renderer
    /// can paint it stronger than the rest.
    pub search_match: bool,
    pub search_current: bool,
}

impl Default for CellSnapshot {
    fn default() -> Self {
        Self {
            ch: ' ',
            zerowidth: None,
            fg: TermColor::Foreground,
            bg: TermColor::Background,
            bold: false,
            italic: false,
            underline: false,
            strikeout: false,
            inverse: false,
            dim: false,
            hidden: false,
            wide: false,
            spacer: false,
            selected: false,
            search_match: false,
            search_current: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    Block,
    Underline,
    Beam,
    HollowBlock,
}

/// Everything the renderer needs for one frame.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub rows: Vec<Vec<CellSnapshot>>,
    /// Cursor position in viewport coordinates (col, row), if visible.
    pub cursor: Option<(usize, usize, CursorKind)>,
    /// Lines scrolled back from the bottom (0 = live tail).
    pub display_offset: usize,
    /// Total lines including scrollback, for the scrollbar thumb.
    pub total_lines: usize,
    /// Per-row change flags vs the previous contents of this
    /// buffer (#88 dirty-row tracking): `dirty_rows[i]` is true
    /// when row `i` differs from what this `Snapshot` held before
    /// the last `snapshot_into`. A fresh buffer reports every row
    /// dirty. Renderers that repaint incrementally can skip clean
    /// rows; the GPUI canvas still paints all rows because it is
    /// cleared per frame.
    pub dirty_rows: Vec<bool>,
}

/// Side effects the emulator asks the host to perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermEvent {
    /// Bytes to write back to the PTY (device-attribute replies etc.).
    PtyWrite(Vec<u8>),
    Title(String),
    ResetTitle,
    Bell,
    /// OSC 52 clipboard store requested by the remote program.
    ClipboardStore(String),
}

#[derive(Clone, Default)]
struct EventProxy {
    events: Rc<RefCell<Vec<TermEvent>>>,
}

impl EventListener for EventProxy {
    fn send_event(&self, event: Event) {
        let mapped = match event {
            Event::PtyWrite(text) => Some(TermEvent::PtyWrite(text.into_bytes())),
            Event::Title(title) => Some(TermEvent::Title(title)),
            Event::ResetTitle => Some(TermEvent::ResetTitle),
            Event::Bell => Some(TermEvent::Bell),
            Event::ClipboardStore(_, text) => Some(TermEvent::ClipboardStore(text)),
            // ClipboardLoad / ColorRequest need host data we do not
            // expose to remote programs; ignoring them is the safe reply.
            _ => None,
        };
        if let Some(event) = mapped {
            self.events.borrow_mut().push(event);
        }
    }
}

struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

/// One terminal session's emulator state.
/// One scrollback-search match, in grid coordinates: `line` is the
/// alacritty line index (negative = scrollback, 0 = first screen
/// row), `col`/`len` are cell columns. A match that wraps onto the
/// next visual line is stored as one segment per line, sharing the
/// same match index in [`Terminal::search_state`]'s count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    pub line: i32,
    pub col: usize,
    pub len: usize,
}

/// Cap on stored matches: a one-letter query in 10k lines of
/// scrollback must not turn every snapshot into a hash-join. The
/// count shown to the user is the stored count, and next/prev wrap
/// within it — documented, never silently wrong about position.
pub const MAX_SEARCH_MATCHES: usize = 10_000;

pub struct Terminal {
    term: Term<EventProxy>,
    parser: Processor,
    events: Rc<RefCell<Vec<TermEvent>>>,
    cols: usize,
    rows: usize,
    search_query: String,
    /// Match segments grouped by match: each inner vec is one
    /// logical match (one segment unless it wraps).
    search_matches: Vec<Vec<SearchMatch>>,
    search_current: Option<usize>,
    /// Output/resize changed the grid since matches were computed.
    /// Recomputing walks all 10k scrollback lines, so `feed`
    /// debounces it (see `SEARCH_REFRESH_DEBOUNCE`) instead of
    /// paying it per PTY chunk during a flood.
    search_dirty: bool,
    search_last_refresh: Option<Instant>,
}

/// Minimum interval between search recomputes driven by output.
/// A flood chunk every few ms used to re-walk 10k lines each
/// time; highlights/count may lag this long during a flood and
/// are flushed by `refresh_search_if_due` (shell ticker) or
/// immediately on search navigation.
pub const SEARCH_REFRESH_DEBOUNCE: Duration = Duration::from_millis(150);

impl Terminal {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(2);
        let rows = rows.max(1);
        let proxy = EventProxy::default();
        let events = proxy.events.clone();
        let config = Config {
            scrolling_history: SCROLLBACK_LINES,
            ..Config::default()
        };
        Self {
            term: Term::new(config, &Size { cols, rows }, proxy),
            parser: Processor::new(),
            events,
            cols,
            rows,
            search_query: String::new(),
            search_matches: Vec::new(),
            search_current: None,
            search_dirty: false,
            search_last_refresh: None,
        }
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Feed PTY output bytes; returns side-effect events (write
    /// `PtyWrite` bytes back to the PTY, update the tab title, …).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<TermEvent> {
        self.parser.advance(&mut self.term, bytes);
        self.mark_search_dirty();
        std::mem::take(&mut *self.events.borrow_mut())
    }

    fn mark_search_dirty(&mut self) {
        if self.search_query.is_empty() {
            return;
        }
        self.search_dirty = true;
        self.refresh_search_if_due();
    }

    /// Recompute debounced search matches when the debounce has
    /// elapsed. The shell ticker calls this so highlights catch
    /// up after a flood stops; returns whether it recomputed.
    pub fn refresh_search_if_due(&mut self) -> bool {
        if !self.search_dirty {
            return false;
        }
        let due = self
            .search_last_refresh
            .is_none_or(|at| at.elapsed() >= SEARCH_REFRESH_DEBOUNCE);
        if due {
            self.refresh_search();
        }
        due
    }

    fn flush_search(&mut self) {
        if self.search_dirty {
            self.refresh_search();
        }
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.max(2);
        let rows = rows.max(1);
        if cols == self.cols && rows == self.rows {
            return;
        }
        self.cols = cols;
        self.rows = rows;
        self.term.resize(Size { cols, rows });
        self.mark_search_dirty();
    }

    // ---------- modes the input layer needs ----------

    pub fn app_cursor(&self) -> bool {
        self.term.mode().contains(TermMode::APP_CURSOR)
    }

    pub fn bracketed_paste(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    /// The remote program asked for mouse reporting (vim, htop, …).
    /// While true, clicks/wheel go to the program instead of selecting.
    pub fn mouse_mode(&self) -> bool {
        self.term.mode().intersects(TermMode::MOUSE_MODE)
    }

    pub fn sgr_mouse(&self) -> bool {
        self.term.mode().contains(TermMode::SGR_MOUSE)
    }

    pub fn alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    // ---------- scrolling ----------

    pub fn display_offset(&self) -> usize {
        self.term.grid().display_offset()
    }

    /// Positive = scroll back into history.
    pub fn scroll_lines(&mut self, delta: i32) {
        self.term.scroll_display(Scroll::Delta(delta));
    }

    pub fn scroll_page(&mut self, up: bool) {
        self.term
            .scroll_display(if up { Scroll::PageUp } else { Scroll::PageDown });
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    // ---------- scrollback search (issue #5) ----------

    /// Set (or clear, with an empty query) the search query and
    /// recompute matches over scrollback + screen. Case-insensitive;
    /// matches may span wrapped lines. The current match becomes
    /// the first one at or after the visible viewport (wrapping to
    /// the first overall), and the view scrolls to it. Returns
    /// `(current, total)` with `current` 1-based, `None` when the
    /// query is empty or nothing matches.
    pub fn set_search(&mut self, query: &str) -> Option<(usize, usize)> {
        self.search_query = query.to_string();
        self.search_dirty = false;
        self.search_last_refresh = Some(Instant::now());
        self.search_matches = self.compute_matches();
        if self.search_matches.is_empty() {
            self.search_current = None;
            return None;
        }
        // First match whose line is in or below the viewport top.
        let viewport_top = -(self.display_offset() as i32);
        let index = self
            .search_matches
            .iter()
            .position(|segments| segments[0].line >= viewport_top)
            .unwrap_or(0);
        self.search_current = Some(index);
        self.scroll_to_match(index);
        self.search_state()
    }

    pub fn clear_search(&mut self) {
        self.search_query.clear();
        self.search_matches.clear();
        self.search_current = None;
        self.search_dirty = false;
    }

    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    /// `(current, total)`, current 1-based; `None` = no matches.
    pub fn search_state(&self) -> Option<(usize, usize)> {
        self.search_current
            .map(|current| (current + 1, self.search_matches.len()))
    }

    pub fn search_next(&mut self) -> Option<(usize, usize)> {
        self.step_search(1)
    }

    pub fn search_prev(&mut self) -> Option<(usize, usize)> {
        self.step_search(-1)
    }

    fn step_search(&mut self, delta: isize) -> Option<(usize, usize)> {
        // Navigation must act on current matches, not the
        // debounced snapshot from before the last flood chunk.
        self.flush_search();
        let total = self.search_matches.len();
        if total == 0 {
            return None;
        }
        let current = self.search_current.unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(total as isize) as usize;
        self.search_current = Some(next);
        self.scroll_to_match(next);
        self.search_state()
    }

    /// Recompute after output/resize, keeping the current match
    /// anchored by its line when it still exists.
    fn refresh_search(&mut self) {
        self.search_dirty = false;
        self.search_last_refresh = Some(Instant::now());
        let anchor = self
            .search_current
            .and_then(|i| self.search_matches.get(i))
            .map(|segments| segments[0].line);
        self.search_matches = self.compute_matches();
        self.search_current = if self.search_matches.is_empty() {
            None
        } else if let Some(line) = anchor {
            Some(
                self.search_matches
                    .iter()
                    .position(|segments| segments[0].line >= line)
                    .unwrap_or(self.search_matches.len() - 1),
            )
        } else {
            Some(0)
        };
    }

    fn scroll_to_match(&mut self, index: usize) {
        let Some(segments) = self.search_matches.get(index) else {
            return;
        };
        let line = segments[0].line;
        // Center the match line in the viewport when possible.
        let history = self.term.grid().history_size() as i32;
        let desired = (-(line - self.rows as i32 / 2)).clamp(0, history);
        let delta = desired - self.display_offset() as i32;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(delta));
        }
    }

    /// All matches of the current query. Lines are joined across
    /// wrap flags into logical lines first, so a match split by the
    /// terminal's wrapping still counts once, with one segment per
    /// visual line for highlighting.
    fn compute_matches(&self) -> Vec<Vec<SearchMatch>> {
        let query = self.search_query.to_lowercase();
        if query.is_empty() {
            return Vec::new();
        }
        let grid = self.term.grid();
        let history = grid.history_size() as i32;
        let screen = grid.screen_lines() as i32;
        let mut matches: Vec<Vec<SearchMatch>> = Vec::new();
        // Logical line under construction: (line, col) per char of
        // the lowercased text, so a byte hit maps back to cells.
        let mut text = String::new();
        let mut cells: Vec<(i32, usize)> = Vec::new();
        let flush = |text: &mut String,
                     cells: &mut Vec<(i32, usize)>,
                     matches: &mut Vec<Vec<SearchMatch>>| {
            if !text.is_empty() {
                let mut start = 0;
                while matches.len() < MAX_SEARCH_MATCHES {
                    let Some(found) = text[start..].find(&query) else {
                        break;
                    };
                    let byte = start + found;
                    let char_index = text[..byte].chars().count();
                    let char_len = query.chars().count();
                    // Segment the match per visual line.
                    let mut segments: Vec<SearchMatch> = Vec::new();
                    for &(line, col) in cells
                        .get(char_index..char_index.saturating_add(char_len))
                        .unwrap_or(&[])
                    {
                        match segments.last_mut() {
                            Some(segment)
                                if segment.line == line && segment.col + segment.len == col =>
                            {
                                segment.len += 1;
                            }
                            _ => segments.push(SearchMatch { line, col, len: 1 }),
                        }
                    }
                    matches.push(segments);
                    start = byte + query.len().max(1);
                }
            }
            text.clear();
            cells.clear();
        };
        for line in -history..screen {
            let row = &grid[Line(line)];
            let mut wrapped = false;
            for col in 0..self.cols {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                // Lowercasing can expand a char (İ → i̇); every
                // produced char maps to the same cell.
                for ch in cell.c.to_lowercase() {
                    text.push(ch);
                    cells.push((line, col));
                }
                if let Some(zerowidth) = cell.zerowidth() {
                    for &ch in zerowidth {
                        for lowered in ch.to_lowercase() {
                            text.push(lowered);
                            cells.push((line, col));
                        }
                    }
                }
                if cell.flags.contains(Flags::WRAPLINE) {
                    wrapped = true;
                }
            }
            if !wrapped {
                flush(&mut text, &mut cells, &mut matches);
                if matches.len() >= MAX_SEARCH_MATCHES {
                    break;
                }
            }
        }
        flush(&mut text, &mut cells, &mut matches);
        matches
    }

    // ---------- selection (viewport coordinates) ----------

    fn point_at(&self, col: usize, row: usize) -> Point {
        let line = row as i32 - self.display_offset() as i32;
        Point::new(Line(line), Column(col.min(self.cols.saturating_sub(1))))
    }

    pub fn selection_start(&mut self, col: usize, row: usize) {
        let point = self.point_at(col, row);
        self.term.selection = Some(Selection::new(SelectionType::Simple, point, Side::Left));
    }

    pub fn selection_update(&mut self, col: usize, row: usize) {
        let point = self.point_at(col, row);
        if let Some(selection) = &mut self.term.selection {
            selection.update(point, Side::Right);
        }
    }

    pub fn selection_clear(&mut self) {
        self.term.selection = None;
    }

    pub fn selection_text(&self) -> Option<String> {
        self.term.selection_to_string()
    }

    // ---------- rendering snapshot ----------

    pub fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot::default();
        self.snapshot_into(&mut snapshot);
        snapshot
    }

    /// Fill `out`, reusing its row/cell allocations when the
    /// geometry is unchanged (issue #38: per-frame snapshots at
    /// focus geometry otherwise allocate ~400 KiB each).
    pub fn snapshot_into(&self, out: &mut Snapshot) {
        let content = self.term.renderable_content();
        let display_offset = content.display_offset;
        // #88: keep the previous frame's rows to diff against.
        // Only taken when geometry matches; otherwise every row
        // is dirty by definition.
        let previous: Vec<Vec<CellSnapshot>> =
            if out.rows.len() == self.rows && out.rows.iter().all(|r| r.len() == self.cols) {
                std::mem::take(&mut out.rows)
            } else {
                Vec::new()
            };
        out.rows.resize_with(self.rows, Vec::new);
        for row in &mut out.rows {
            row.clear();
            row.resize_with(self.cols, CellSnapshot::default);
        }
        // Visible search segments only, found by binary search:
        // matches are in line order, so a snapshot never scans
        // (or hash-joins) all 10k stored matches to paint ~45
        // rows. Applied directly to the filled rows below.
        let search_top = -(display_offset as i32);
        let search_bottom = search_top + self.rows as i32;
        let first_visible = self
            .search_matches
            .partition_point(|segments| segments.last().is_some_and(|s| s.line < search_top));
        let rows = &mut out.rows;
        for indexed in content.display_iter {
            let row = indexed.point.line.0 + display_offset as i32;
            let col = indexed.point.column.0;
            if row < 0 || row as usize >= self.rows || col >= self.cols {
                continue;
            }
            let cell = indexed.cell;
            let flags = cell.flags;
            let (fg, fg_dim) = map_color(cell.fg);
            let (bg, _) = map_color(cell.bg);
            let zerowidth = cell
                .zerowidth()
                .filter(|z| !z.is_empty())
                .map(|z| z.iter().collect::<String>().into_boxed_str());
            rows[row as usize][col] = CellSnapshot {
                ch: cell.c,
                zerowidth,
                fg,
                bg,
                bold: flags.contains(Flags::BOLD),
                italic: flags.contains(Flags::ITALIC),
                underline: flags.intersects(Flags::ALL_UNDERLINES),
                strikeout: flags.contains(Flags::STRIKEOUT),
                inverse: flags.contains(Flags::INVERSE),
                dim: fg_dim || flags.contains(Flags::DIM),
                hidden: flags.contains(Flags::HIDDEN),
                wide: flags.contains(Flags::WIDE_CHAR),
                spacer: flags.contains(Flags::WIDE_CHAR_SPACER)
                    || flags.contains(Flags::LEADING_WIDE_CHAR_SPACER),
                selected: content
                    .selection
                    .is_some_and(|range| range.contains(indexed.point)),
                search_match: false,
                search_current: false,
            };
        }
        for (index, segments) in self
            .search_matches
            .iter()
            .enumerate()
            .skip(first_visible)
            .take_while(|(_, segments)| segments.first().is_some_and(|s| s.line < search_bottom))
        {
            for segment in segments {
                if segment.line < search_top || segment.line >= search_bottom {
                    continue;
                }
                let row = (segment.line - search_top) as usize;
                for col in segment.col..segment.col + segment.len {
                    if let Some(cell) = rows.get_mut(row).and_then(|r| r.get_mut(col)) {
                        cell.search_match = true;
                        cell.search_current = Some(index) == self.search_current;
                    }
                }
            }
        }
        let cursor = match content.cursor.shape {
            CursorShape::Hidden => None,
            shape => {
                let row = content.cursor.point.line.0 + display_offset as i32;
                let col = content.cursor.point.column.0;
                if row < 0 || row as usize >= self.rows || col >= self.cols {
                    None
                } else {
                    let kind = match shape {
                        CursorShape::Block => CursorKind::Block,
                        CursorShape::Underline => CursorKind::Underline,
                        CursorShape::Beam => CursorKind::Beam,
                        CursorShape::HollowBlock => CursorKind::HollowBlock,
                        CursorShape::Hidden => CursorKind::Block,
                    };
                    Some((col, row as usize, kind))
                }
            }
        };
        out.cursor = cursor;
        out.display_offset = display_offset;
        out.total_lines = self.term.grid().total_lines();
        out.dirty_rows = if previous.len() == out.rows.len() {
            out.rows
                .iter()
                .zip(&previous)
                .map(|(new, old)| new != old)
                .collect()
        } else {
            vec![true; out.rows.len()]
        };
    }
}

fn map_color(color: Color) -> (TermColor, bool) {
    match color {
        Color::Spec(rgb) => (TermColor::Rgb(rgb.r, rgb.g, rgb.b), false),
        Color::Indexed(index) => (TermColor::Indexed(index), false),
        Color::Named(named) => match named {
            NamedColor::Foreground | NamedColor::BrightForeground => (TermColor::Foreground, false),
            NamedColor::DimForeground => (TermColor::Foreground, true),
            NamedColor::Background => (TermColor::Background, false),
            NamedColor::Cursor => (TermColor::Cursor, false),
            NamedColor::DimBlack => (TermColor::Ansi(0), true),
            NamedColor::DimRed => (TermColor::Ansi(1), true),
            NamedColor::DimGreen => (TermColor::Ansi(2), true),
            NamedColor::DimYellow => (TermColor::Ansi(3), true),
            NamedColor::DimBlue => (TermColor::Ansi(4), true),
            NamedColor::DimMagenta => (TermColor::Ansi(5), true),
            NamedColor::DimCyan => (TermColor::Ansi(6), true),
            NamedColor::DimWhite => (TermColor::Ansi(7), true),
            other => (TermColor::Ansi(other as u8), false),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_text(term: &Terminal, row: usize) -> String {
        term.snapshot().rows[row]
            .iter()
            .flat_map(|c| {
                std::iter::once(c.ch).chain(
                    c.zerowidth
                        .as_deref()
                        .unwrap_or("")
                        .chars()
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[test]
    fn plain_text_and_cursor() {
        let mut term = Terminal::new(20, 4);
        term.feed(b"hello\r\nworld");
        assert_eq!(row_text(&term, 0), "hello");
        assert_eq!(row_text(&term, 1), "world");
        let snap = term.snapshot();
        assert_eq!(snap.cursor.map(|(c, r, _)| (c, r)), Some((5, 1)));
    }

    #[test]
    fn dirty_rows_track_changes() {
        let mut term = Terminal::new(20, 4);
        term.feed(b"hello\r\nworld");
        let mut snap = Snapshot::default();
        term.snapshot_into(&mut snap);
        assert_eq!(snap.dirty_rows, vec![true; 4], "fresh buffer: all dirty");
        term.snapshot_into(&mut snap);
        assert_eq!(snap.dirty_rows, vec![false; 4], "unchanged frame");
        term.feed(b"\x1b[2;1HX");
        term.snapshot_into(&mut snap);
        assert_eq!(snap.dirty_rows, vec![false, true, false, false]);
    }

    #[test]
    fn sgr_colors_and_attributes() {
        let mut term = Terminal::new(20, 2);
        // Bold red on blue, then 256-color, then truecolor, then reset.
        term.feed(b"\x1b[1;31;44mA\x1b[38;5;208mB\x1b[38;2;10;20;30mC\x1b[0mD");
        let row = &term.snapshot().rows[0];
        assert_eq!(row[0].fg, TermColor::Ansi(1));
        assert_eq!(row[0].bg, TermColor::Ansi(4));
        assert!(row[0].bold);
        assert_eq!(row[1].fg, TermColor::Indexed(208));
        assert_eq!(row[2].fg, TermColor::Rgb(10, 20, 30));
        assert_eq!(row[3].fg, TermColor::Foreground);
        assert!(!row[3].bold);
    }

    #[test]
    fn scrollback_and_display_offset() {
        let mut term = Terminal::new(10, 3);
        for i in 0..10 {
            term.feed(format!("line{i}\r\n").as_bytes());
        }
        assert_eq!(term.display_offset(), 0);
        assert_eq!(row_text(&term, 2), "");
        term.scroll_lines(5);
        assert_eq!(term.display_offset(), 5);
        assert_eq!(row_text(&term, 0), "line3");
        term.scroll_to_bottom();
        assert_eq!(term.display_offset(), 0);
        term.scroll_page(true);
        assert!(term.display_offset() > 0);
    }

    #[test]
    fn alternate_screen_restores_main() {
        let mut term = Terminal::new(20, 3);
        term.feed(b"main screen");
        term.feed(b"\x1b[?1049h\x1b[Halt screen");
        assert!(term.alt_screen());
        assert_eq!(row_text(&term, 0), "alt screen");
        term.feed(b"\x1b[?1049l");
        assert!(!term.alt_screen());
        assert_eq!(row_text(&term, 0), "main screen");
    }

    #[test]
    fn selection_text_across_rows() {
        let mut term = Terminal::new(20, 3);
        term.feed(b"alpha beta\r\ngamma delta");
        term.selection_start(6, 0);
        term.selection_update(4, 1);
        assert_eq!(term.selection_text().as_deref(), Some("beta\ngamma"));
        let snap = term.snapshot();
        assert!(snap.rows[0][6].selected);
        assert!(!snap.rows[0][0].selected);
        term.selection_clear();
        assert_eq!(term.selection_text(), None);
    }

    #[test]
    fn resize_reflows_and_modes() {
        let mut term = Terminal::new(10, 3);
        term.feed(b"0123456789ABCDE");
        term.resize(20, 5);
        assert_eq!(term.cols(), 20);
        assert_eq!(row_text(&term, 0), "0123456789ABCDE");
        // Application cursor + bracketed paste modes.
        assert!(!term.app_cursor());
        term.feed(b"\x1b[?1h\x1b[?2004h");
        assert!(term.app_cursor());
        assert!(term.bracketed_paste());
    }

    #[test]
    fn title_and_pty_write_events() {
        let mut term = Terminal::new(20, 2);
        let events = term.feed(b"\x1b]0;my title\x07");
        assert!(events.contains(&TermEvent::Title("my title".into())));
        // Primary device attributes query gets a reply to write back.
        let events = term.feed(b"\x1b[c");
        assert!(
            events
                .iter()
                .any(|e| matches!(e, TermEvent::PtyWrite(bytes) if !bytes.is_empty())),
            "expected PtyWrite reply, got {events:?}"
        );
    }

    #[test]
    fn search_finds_scrollback_matches_and_steps() {
        let mut term = Terminal::new(20, 3);
        for i in 0..10 {
            term.feed(format!("line{i} needle\r\n").as_bytes());
        }
        term.feed(b"tail");
        // Case-insensitive, across scrollback and screen.
        assert_eq!(term.set_search("NEEDLE"), Some((9, 10)));
        // Current match is scrolled into the viewport and painted.
        let snap = term.snapshot();
        assert!(
            snap.rows
                .iter()
                .flatten()
                .any(|c| c.search_match && c.search_current),
            "current match highlighted"
        );
        assert_eq!(term.search_next(), Some((10, 10)));
        assert_eq!(term.search_prev(), Some((9, 10)));
        // Stepping wraps around both ends.
        for _ in 0..8 {
            term.search_prev();
        }
        assert_eq!(term.search_state(), Some((1, 10)));
        assert_eq!(term.search_prev(), Some((10, 10)));
        assert_eq!(term.search_next(), Some((1, 10)));
        // No match / cleared query report honestly.
        assert_eq!(term.set_search("absent"), None);
        assert_eq!(term.search_state(), None);
        term.set_search("needle");
        term.clear_search();
        assert_eq!(term.search_state(), None);
        assert!(
            term.snapshot()
                .rows
                .iter()
                .flatten()
                .all(|c| !c.search_match)
        );
    }

    #[test]
    fn search_match_spanning_a_wrap_counts_once() {
        let mut term = Terminal::new(10, 3);
        term.feed(b"0123456789ABCDE needle");
        // "89ABC" straddles the wrap at column 10.
        assert_eq!(term.set_search("89abc"), Some((1, 1)));
        assert_eq!(term.set_search("needle"), Some((1, 1)));
    }

    #[test]
    fn search_refresh_is_debounced_during_output() {
        let mut term = Terminal::new(20, 3);
        term.feed(b"needle one\r\n");
        assert_eq!(term.set_search("needle"), Some((1, 1)));
        // A burst of chunks inside the debounce window must not
        // recompute matches per chunk (10k-line walk each).
        for _ in 0..20 {
            term.feed(b"needle again\r\n");
        }
        assert_eq!(term.search_state(), Some((1, 1)), "still debounced");
        assert!(!term.refresh_search_if_due());
        // Once due, one recompute catches up with every chunk.
        term.search_last_refresh =
            Some(Instant::now() - SEARCH_REFRESH_DEBOUNCE - Duration::from_millis(1));
        assert!(term.refresh_search_if_due());
        assert_eq!(term.search_state().map(|(_, total)| total), Some(21));
        // Navigation flushes immediately regardless of debounce.
        term.feed(b"needle last\r\n");
        assert_eq!(term.search_next().map(|(_, total)| total), Some(22));
    }

    #[test]
    fn wide_chars_occupy_two_cells() {
        let mut term = Terminal::new(10, 2);
        term.feed("a世b".as_bytes());
        let row = &term.snapshot().rows[0];
        assert_eq!(row[0].ch, 'a');
        assert!(row[1].wide);
        assert!(row[2].spacer);
        assert_eq!(row[3].ch, 'b');
    }
}
