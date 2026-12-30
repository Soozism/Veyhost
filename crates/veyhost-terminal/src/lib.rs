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
mod scan;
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
    /// Bumped whenever anything a snapshot shows may have
    /// changed (output, resize, scroll, selection, search).
    /// Renderers compare it against the generation they last
    /// painted and skip the snapshot entirely when it matches —
    /// an unrelated repaint must not re-walk the grid.
    generation: u64,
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
            generation: 0,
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
    /// Snapshot generation: changes whenever the painted grid
    /// may have changed. See the field docs.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn bump_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<TermEvent> {
        if !bytes.is_empty() {
            self.bump_generation();
        }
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
        self.bump_generation();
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
        self.scroll_display(Scroll::Delta(delta));
    }

    pub fn scroll_page(&mut self, up: bool) {
        self.scroll_display(if up { Scroll::PageUp } else { Scroll::PageDown });
    }

    pub fn scroll_to_bottom(&mut self) {
        self.scroll_display(Scroll::Bottom);
    }

    fn scroll_display(&mut self, scroll: Scroll) {
        let before = self.display_offset();
        self.term.scroll_display(scroll);
        if self.display_offset() != before {
            self.bump_generation();
        }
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
        self.bump_generation();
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
        if !self.search_query.is_empty() {
            self.bump_generation();
        }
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
        self.bump_generation();
        self.search_current = Some(next);
        self.scroll_to_match(next);
        self.search_state()
    }

    /// Recompute after output/resize, keeping the current match
    /// anchored by its line when it still exists.
    fn refresh_search(&mut self) {
        self.bump_generation();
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
            self.scroll_display(Scroll::Delta(delta));
        }
    }

    /// All matches of the current query. Lines are joined across
    /// wrap flags into logical lines first, so a match split by the
    /// terminal's wrapping still counts once, with one segment per
    /// visual line for highlighting.
    fn compute_matches(&self) -> Vec<Vec<SearchMatch>> {
        let query = if self.search_query.is_ascii() {
            self.search_query.to_ascii_lowercase()
        } else {
            self.search_query.to_lowercase()
        };
        if query.is_empty() {
            return Vec::new();
        }
        let query_chars = query.chars().count();
        let query_has_space = query.contains(' ');
        let grid = self.term.grid();
        let history = grid.history_size() as i32;
        let screen = grid.screen_lines() as i32;
        let mut matches: Vec<Vec<SearchMatch>> = Vec::new();
        // Logical line under construction: the lowercased text
        // plus, per char, its cell packed as (line, col) in one
        // u64, so a byte hit maps back to cells.
        let mut text = String::with_capacity(self.cols);
        let mut cells: Vec<u64> = Vec::with_capacity(self.cols);
        let flush = |text: &mut String,
                     cells: &mut Vec<u64>,
                     matches: &mut Vec<Vec<SearchMatch>>| {
            if !text.is_empty() {
                let mut start = 0;
                // Char index of `start`, advanced incrementally:
                // recounting chars from the line start per match
                // made dense matches quadratic in line length.
                let mut start_chars = 0;
                while matches.len() < MAX_SEARCH_MATCHES {
                    let Some(found) = text[start..].find(&query) else {
                        break;
                    };
                    let byte = start + found;
                    let char_index = start_chars + text[start..byte].chars().count();
                    // Segment the match per visual line.
                    let mut segments: Vec<SearchMatch> = Vec::with_capacity(1);
                    for &packed in cells
                        .get(char_index..char_index.saturating_add(query_chars))
                        .unwrap_or(&[])
                    {
                        let (line, col) = ((packed >> 32) as u32 as i32, packed as u32 as usize);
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
                    start_chars = char_index + query_chars;
                }
            }
            text.clear();
            cells.clear();
        };
        for line in -history..screen {
            if matches.len() >= MAX_SEARCH_MATCHES {
                break;
            }
            let row = &grid[Line(line)];
            // A wrapped row is full by definition. Otherwise the
            // trailing blank cells cannot be part of a match
            // (unless the query itself contains a space), so the
            // walk stops at the last non-blank cell instead of
            // lowercasing the whole 120+ column width per line.
            // WRAPLINE sits on the last cell, or the second-last
            // when a wide char's spacer fills the last column
            // (resize reflow sets it there).
            let wrapped = row[Column(self.cols - 1)].flags.contains(Flags::WRAPLINE)
                || (self.cols >= 2 && row[Column(self.cols - 2)].flags.contains(Flags::WRAPLINE));
            let row_end = if wrapped || query_has_space {
                self.cols
            } else {
                (0..self.cols)
                    .rev()
                    .find(|&col| {
                        let cell = &row[Column(col)];
                        cell.c != ' ' || cell.zerowidth().is_some_and(|z| !z.is_empty())
                    })
                    .map_or(0, |col| col + 1)
            };
            for col in 0..row_end {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                let packed = ((line as u32 as u64) << 32) | col as u64;
                // Lowercasing can expand a char (İ → i̇); every
                // produced char maps to the same cell. ASCII —
                // nearly all terminal text — takes the fast path.
                if cell.c.is_ascii() {
                    text.push(cell.c.to_ascii_lowercase());
                    cells.push(packed);
                } else {
                    for ch in cell.c.to_lowercase() {
                        text.push(ch);
                        cells.push(packed);
                    }
                }
                if let Some(zerowidth) = cell.zerowidth() {
                    for &ch in zerowidth {
                        if ch.is_ascii() {
                            text.push(ch.to_ascii_lowercase());
                            cells.push(packed);
                        } else {
                            for lowered in ch.to_lowercase() {
                                text.push(lowered);
                                cells.push(packed);
                            }
                        }
                    }
                }
            }
            if !wrapped {
                flush(&mut text, &mut cells, &mut matches);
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
        self.bump_generation();
        let point = self.point_at(col, row);
        self.term.selection = Some(Selection::new(SelectionType::Simple, point, Side::Left));
    }

    pub fn selection_update(&mut self, col: usize, row: usize) {
        self.bump_generation();
        let point = self.point_at(col, row);
        if let Some(selection) = &mut self.term.selection {
            selection.update(point, Side::Right);
        }
    }

    pub fn selection_clear(&mut self) {
        if self.term.selection.is_some() {
            self.bump_generation();
        }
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
    ///
    /// Cells are compared against the buffer's previous contents
    /// as they are written, so `dirty_rows` costs no second pass
    /// and a reused buffer allocates nothing: the previous
    /// implementation took the old rows out for diffing and
    /// allocated a fresh grid (47 allocations, ~329 KiB at
    /// 182x45) on every single frame.
    pub fn snapshot_into(&self, out: &mut Snapshot) {
        let content = self.term.renderable_content();
        let display_offset = content.display_offset;
        // #88 dirty tracking is only meaningful against a buffer
        // of the same geometry; anything else is all-dirty.
        let same_geometry =
            out.rows.len() == self.rows && out.rows.iter().all(|r| r.len() == self.cols);
        out.rows.resize_with(self.rows, Vec::new);
        for row in &mut out.rows {
            row.resize(self.cols, CellSnapshot::default());
        }
        out.dirty_rows.clear();
        out.dirty_rows.resize(self.rows, !same_geometry);
        // Visible search segments only, found by binary search:
        // matches are in line order, so a snapshot never scans
        // (or hash-joins) all 10k stored matches to paint ~45
        // rows. Applied directly to the filled rows below.
        let search_top = -(display_offset as i32);
        let search_bottom = search_top + self.rows as i32;
        let first_visible = self
            .search_matches
            .partition_point(|segments| segments.last().is_some_and(|s| s.line < search_top));
        let Snapshot {
            rows, dirty_rows, ..
        } = out;
        // Cursor over the visible search segments, advanced in
        // step with the row-major cell walk so each cell knows
        // its highlight flags during the compare-while-writing
        // pass (a second marking pass would make every
        // highlighted row look dirty every frame).
        // (row, col_start, col_end, is_current_match)
        let mut segment: Option<(usize, usize, usize, bool)> = None;
        let mut match_index = first_visible;
        let mut segment_index = 0usize;
        let mut segments_done = self.search_matches.is_empty();
        // display_iter yields every visible cell in row-major
        // order, so writing in place covers the whole grid.
        for indexed in content.display_iter {
            let row = indexed.point.line.0 + display_offset as i32;
            let col = indexed.point.column.0;
            if row < 0 || row as usize >= self.rows || col >= self.cols {
                continue;
            }
            let row = row as usize;
            let cell = indexed.cell;
            let flags = cell.flags;
            let (fg, fg_dim) = map_color(cell.fg);
            let (bg, _) = map_color(cell.bg);
            let bold = flags.contains(Flags::BOLD);
            let italic = flags.contains(Flags::ITALIC);
            let underline = flags.intersects(Flags::ALL_UNDERLINES);
            let strikeout = flags.contains(Flags::STRIKEOUT);
            let inverse = flags.contains(Flags::INVERSE);
            let dim = fg_dim || flags.contains(Flags::DIM);
            let hidden = flags.contains(Flags::HIDDEN);
            let wide = flags.contains(Flags::WIDE_CHAR);
            let spacer = flags.contains(Flags::WIDE_CHAR_SPACER)
                || flags.contains(Flags::LEADING_WIDE_CHAR_SPACER);
            let selected = content
                .selection
                .is_some_and(|range| range.contains(indexed.point));
            while !segments_done
                && segment.is_none_or(|(seg_row, _, seg_end, _)| {
                    row > seg_row || (row == seg_row && col >= seg_end)
                })
            {
                segment = None;
                let Some(segments) = self.search_matches.get(match_index) else {
                    segments_done = true;
                    break;
                };
                if segments.first().is_none_or(|s| s.line >= search_bottom) {
                    segments_done = true;
                    break;
                }
                let Some(seg) = segments.get(segment_index) else {
                    match_index += 1;
                    segment_index = 0;
                    continue;
                };
                segment_index += 1;
                if seg.line < search_top || seg.line >= search_bottom {
                    continue;
                }
                segment = Some((
                    (seg.line - search_top) as usize,
                    seg.col,
                    seg.col + seg.len,
                    Some(match_index) == self.search_current,
                ));
            }
            let (search_match, search_current) = match segment {
                Some((seg_row, seg_start, seg_end, is_current))
                    if seg_row == row && col >= seg_start && col < seg_end =>
                {
                    (true, is_current)
                }
                _ => (false, false),
            };
            let zerowidth = cell.zerowidth().filter(|z| !z.is_empty());
            let slot = &mut rows[row][col];
            let zerowidth_same = match (zerowidth, slot.zerowidth.as_deref()) {
                (None, None) => true,
                (Some(z), Some(old)) => old.chars().eq(z.iter().copied()),
                _ => false,
            };
            let unchanged = zerowidth_same
                && slot.ch == cell.c
                && slot.fg == fg
                && slot.bg == bg
                && slot.bold == bold
                && slot.italic == italic
                && slot.underline == underline
                && slot.strikeout == strikeout
                && slot.inverse == inverse
                && slot.dim == dim
                && slot.hidden == hidden
                && slot.wide == wide
                && slot.spacer == spacer
                && slot.selected == selected
                && slot.search_match == search_match
                && slot.search_current == search_current;
            if unchanged {
                continue;
            }
            dirty_rows[row] = true;
            // Keep the existing combining-char allocation when
            // only some other attribute changed.
            let zerowidth = if zerowidth_same {
                slot.zerowidth.take()
            } else {
                zerowidth.map(|z| z.iter().collect::<String>().into_boxed_str())
            };
            *slot = CellSnapshot {
                ch: cell.c,
                zerowidth,
                fg,
                bg,
                bold,
                italic,
                underline,
                strikeout,
                inverse,
                dim,
                hidden,
                wide,
                spacer,
                selected,
                search_match,
                search_current,
            };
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
    fn generation_tracks_snapshot_changes() {
        let mut term = Terminal::new(20, 4);
        let start = term.generation();
        term.feed(b"");
        assert_eq!(term.generation(), start, "empty feed is not a change");
        term.feed(b"hello");
        assert_ne!(term.generation(), start);
        let after_feed = term.generation();
        term.resize(20, 4);
        assert_eq!(term.generation(), after_feed, "same-size resize");
        term.scroll_to_bottom();
        assert_eq!(term.generation(), after_feed, "already at bottom");
        term.selection_start(0, 0);
        assert_ne!(term.generation(), after_feed);
        let after_selection = term.generation();
        term.clear_search();
        assert_eq!(term.generation(), after_selection, "no search to clear");
        term.set_search("hello");
        assert_ne!(term.generation(), after_selection);
    }

    #[test]
    fn dirty_rows_stable_with_search_highlights() {
        let mut term = Terminal::new(20, 3);
        term.feed(b"needle here\r\nplain");
        term.set_search("needle");
        let mut snap = Snapshot::default();
        term.snapshot_into(&mut snap);
        assert!(snap.rows[0][0].search_match);
        // Second identical frame: highlights must not make the
        // row perpetually dirty.
        term.snapshot_into(&mut snap);
        assert_eq!(snap.dirty_rows, vec![false; 3]);
        term.clear_search();
        term.snapshot_into(&mut snap);
        assert_eq!(snap.dirty_rows, vec![true, false, false]);
        assert!(!snap.rows[0][0].search_match);
    }

    #[test]
    fn search_with_space_matches_trailing_blanks() {
        let mut term = Terminal::new(20, 3);
        term.feed(b"needle \r\nother");
        // Query containing a space must still see trailing cells.
        assert_eq!(term.set_search("needle "), Some((1, 1)));
        assert_eq!(term.set_search("e o"), None);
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
