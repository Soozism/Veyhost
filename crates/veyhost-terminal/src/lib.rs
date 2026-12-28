//! Terminal emulation for Veyhost, on `alacritty_terminal` — the same
//! emulator Zed's GPUI terminal uses (see `docs/design.md` §2). Writing
//! our own VT parser/grid would be strictly worse: scrollback, alternate
//! screen, wide chars, selection and the long tail of escape sequences
//! are already correct here.
//!
//! This crate is the boundary between the emulator and the UI: it owns
//! the grid, turns PTY bytes into renderable [`Snapshot`]s with abstract
//! colors (the app maps them through its token contract — raw palette
//! values live in the app theme, never here), and encodes keyboard,
//! paste and mouse input back into PTY bytes. No I/O, no GUI: fully
//! testable headless.

mod input;

pub use input::{KeyInput, MouseButton, encode_key, encode_mouse, encode_paste};

use std::cell::RefCell;
use std::rc::Rc;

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
pub struct Terminal {
    term: Term<EventProxy>,
    parser: Processor,
    events: Rc<RefCell<Vec<TermEvent>>>,
    cols: usize,
    rows: usize,
}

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
        std::mem::take(&mut *self.events.borrow_mut())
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
        out.rows.resize_with(self.rows, Vec::new);
        for row in &mut out.rows {
            row.clear();
            row.resize_with(self.cols, CellSnapshot::default);
        }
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
