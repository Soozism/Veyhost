//! Real terminal rendering: alacritty grid snapshot painted on a GPUI
//! canvas, colors resolved through the theme token contract.
//!
//! Stage 4 (issue #5): every visible pane paints through here with
//! its own geometry/snapshot cache and focus handle (pool index =
//! leaf order — sharing one handle across panes is the issue #33
//! crash). Search highlights, the broadcast border and the replay
//! canvas also live here; layout/toolbar/state are in
//! `terminal_workspace.rs`.
//!
//! The terminal surface stays dark in both themes (terminal
//! convention); the ANSI palette, cursor and selection are tokens in
//! `theme.rs`. Painting groups cells into same-style runs, draws
//! background/selection/cursor rects first, then shaped text runs —
//! the same approach Zed's terminal takes, at our scale.

use std::cell::RefCell;
use std::rc::Rc;

use gpui::{
    Bounds, Context, Div, Font, FontStyle, FontWeight, Hsla, MouseButton, Pixels, Role,
    SharedString, Stateful, StrikethroughStyle, TextAlign, TextRun, UnderlineStyle, Window, canvas,
    div, fill, point, prelude::*, px, rgb, rgba, size,
};
use gpui_kit_assets::IconName;
use veyhost_terminal::{CellSnapshot, CursorKind, Snapshot, TermColor};

use crate::components::*;
use crate::session::{SessionState, TermSession};
use crate::shell::Shell;
use crate::theme::*;

/// Default terminal font size; the live value comes from
/// Settings (issue #77, `theme::terminal_font_size`).
pub(crate) const TERM_FONT_SIZE: f32 = 13.0;
pub(crate) const TERM_LINE_HEIGHT: f32 = 18.0;

/// Line height for a font size: 18px at the 13px default,
/// scaling proportionally.
pub(crate) fn term_line_height(font_size: f32) -> f32 {
    (font_size * TERM_LINE_HEIGHT / TERM_FONT_SIZE)
        .round()
        .max(12.0)
}
/// Padding inside the terminal surface.
const TERM_PADDING: f32 = 10.0;

/// Last painted terminal geometry, shared with mouse handlers and the
/// resize watcher in the shell ticker.
#[derive(Clone, Copy)]
pub(crate) struct TermGeometry {
    pub origin_x: f32,
    pub origin_y: f32,
    pub width: f32,
    pub height: f32,
    pub cell_w: f32,
    pub cell_h: f32,
    pub cols: usize,
    pub rows: usize,
}

impl TermGeometry {
    /// Cell under a window position, clamped to the grid.
    pub fn cell_at(&self, x: f32, y: f32) -> (usize, usize) {
        let col = ((x - self.origin_x - TERM_PADDING) / self.cell_w).floor();
        let row = ((y - self.origin_y - TERM_PADDING) / self.cell_h).floor();
        (
            col.clamp(0.0, self.cols.saturating_sub(1) as f32) as usize,
            row.clamp(0.0, self.rows.saturating_sub(1) as f32) as usize,
        )
    }
}

/// Per-pane snapshot buffer plus the generation it was filled
/// at and the paint-time color scratch. Held in an
/// `Rc<RefCell<..>>` shared between the shell cache and the
/// canvas closure: the previous `Rc<Snapshot>` cache could
/// almost never reuse its buffer, because the previous frame's
/// canvas still held a clone when the next render tried
/// `Rc::get_mut`, so every frame allocated a fresh grid. Now
/// the buffer is refilled in place, and only when the
/// terminal's generation actually changed.
#[derive(Default)]
pub(crate) struct PaneSnapshot {
    pub buffer: Snapshot,
    pub generation: Option<u64>,
    pub colors: Vec<(u32, u32)>,
}

impl PaneSnapshot {
    /// Refill from `term` if its generation moved since the
    /// last fill; an unrelated repaint costs one comparison.
    pub fn refresh(&mut self, term: &veyhost_terminal::Terminal) {
        if self.generation != Some(term.generation()) {
            term.snapshot_into(&mut self.buffer);
            self.generation = Some(term.generation());
        }
    }
}

/// Grid size for a terminal surface of `width`×`height` px with
/// the given mono cell advance. This is the size the PTY is told
/// (via the shell's geometry watcher) whenever the surface changes
/// — window resize, entering focus mode, leaving it — so it is a
/// pure function with tests pinning that a focus-mode surface
/// yields strictly more columns and rows than the normal one.
pub(crate) fn terminal_grid(width: f32, height: f32, cell_w: f32, cell_h: f32) -> (usize, usize) {
    let avail_w = width - TERM_PADDING * 2.0;
    let avail_h = height - TERM_PADDING * 2.0;
    let cols = ((avail_w / cell_w.max(1.0)).floor() as usize).clamp(2, 1000);
    let rows = ((avail_h / cell_h.max(1.0)).floor() as usize).clamp(1, 500);
    (cols, rows)
}

fn resolve(color: TermColor, palette: &TerminalPalette) -> u32 {
    match color {
        TermColor::Foreground => palette.text,
        TermColor::Background => palette.background,
        TermColor::Cursor => palette.cursor,
        TermColor::Ansi(index) => palette.ansi[(index % 16) as usize],
        TermColor::Indexed(index) => indexed_color(index, palette),
        TermColor::Rgb(r, g, b) => ((r as u32) << 16) | ((g as u32) << 8) | b as u32,
    }
}

/// xterm 256-color palette beyond the first 16: 6×6×6 cube + grays.
/// Computed, not a raw palette table.
fn indexed_color(index: u8, palette: &TerminalPalette) -> u32 {
    match index {
        0..=15 => palette.ansi[index as usize],
        16..=231 => {
            let n = index - 16;
            let level = |v: u8| -> u32 { if v == 0 { 0 } else { 55 + 40 * v as u32 } };
            (level(n / 36) << 16) | (level((n / 6) % 6) << 8) | level(n % 6)
        }
        _ => {
            let gray = 8 + 10 * (index - 232) as u32;
            (gray << 16) | (gray << 8) | gray
        }
    }
}

/// Blend a color toward the terminal background (dim attribute).
fn dimmed(color: u32, bg: u32) -> u32 {
    let mix = |shift: u32| {
        let c = (color >> shift) & 0xff;
        let b = (bg >> shift) & 0xff;
        (c * 55 + b * 45) / 100
    };
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

/// Effective (fg, bg) for a cell after inverse/dim/hidden.
/// The palette is resolved once per frame by the caller: the
/// theme accessors go through thread-locals and must not run
/// per cell.
fn cell_colors(cell: &CellSnapshot, palette: &TerminalPalette) -> (u32, u32) {
    let mut fg = resolve(cell.fg, palette);
    let mut bg = resolve(cell.bg, palette);
    if cell.bold && matches!(cell.fg, TermColor::Ansi(0..=7)) {
        // Bold brightens normal ANSI colors, terminal convention.
        if let TermColor::Ansi(index) = cell.fg {
            fg = palette.ansi[(index + 8) as usize];
        }
    }
    if cell.dim {
        fg = dimmed(fg, palette.background);
    }
    if cell.inverse {
        std::mem::swap(&mut fg, &mut bg);
    }
    if cell.hidden {
        fg = bg;
    }
    (fg, bg)
}

fn term_font(bold: bool, italic: bool, family: &SharedString) -> Font {
    Font {
        family: family.clone(),
        weight: if bold {
            FontWeight::BOLD
        } else {
            FontWeight::NORMAL
        },
        style: if italic {
            FontStyle::Italic
        } else {
            FontStyle::Normal
        },
        ..Default::default()
    }
}

fn paint_terminal(
    bounds: Bounds<Pixels>,
    snapshot: &Snapshot,
    colors: &mut Vec<(u32, u32)>,
    focused: bool,
    geometry: &Rc<RefCell<Option<TermGeometry>>>,
    window: &mut Window,
    cx: &mut gpui::App,
) {
    // Theme tokens are resolved once per frame, never per cell.
    let palette = current_terminal();
    let font_size = terminal_font_size();
    let family = SharedString::from(terminal_font_family());
    window.paint_quad(fill(bounds, rgb(palette.background)));

    // Measure the mono advance once per frame (shaping is cached).
    let probe = window.text_system().shape_line(
        SharedString::from("MMMMMMMMMM"),
        px(font_size),
        &[TextRun {
            len: 10,
            font: term_font(false, false, &family),
            color: rgb(palette.text).into(),
            background_color: None,
            underline: None,
            strikethrough: None,
        }],
        None,
    );
    let cell_w = (probe.width.as_f32() / 10.0).max(1.0);
    let cell_h = term_line_height(font_size);
    let (cols, rows) = terminal_grid(
        bounds.size.width.as_f32(),
        bounds.size.height.as_f32(),
        cell_w,
        cell_h,
    );
    *geometry.borrow_mut() = Some(TermGeometry {
        origin_x: bounds.origin.x.as_f32(),
        origin_y: bounds.origin.y.as_f32(),
        width: bounds.size.width.as_f32(),
        height: bounds.size.height.as_f32(),
        cell_w,
        cell_h,
        cols,
        rows,
    });

    let origin_x = bounds.origin.x.as_f32() + TERM_PADDING;
    let origin_y = bounds.origin.y.as_f32() + TERM_PADDING;
    let cell_rect = |col: usize, row: usize, span: usize| {
        Bounds::new(
            point(
                px(origin_x + col as f32 * cell_w),
                px(origin_y + row as f32 * cell_h),
            ),
            size(px(span as f32 * cell_w), px(cell_h)),
        )
    };

    // Resolve every cell's colors once per frame into the
    // reused flat scratch (issue #38: the span/run grouping
    // below used to recompute them per comparison, then a
    // Vec<Vec<..>> of them was allocated per frame).
    let grid_cols = snapshot.rows.first().map_or(0, |row| row.len());
    colors.clear();
    colors.reserve(snapshot.rows.len() * grid_cols);
    for row in &snapshot.rows {
        colors.extend(row.iter().map(|cell| cell_colors(cell, palette)));
    }
    let selection_color = rgba(palette.selection);
    let search_color = rgba(palette.search_match);
    let search_current_color = rgba(palette.search_current);

    // Backgrounds + selection.
    for (row_index, row) in snapshot.rows.iter().enumerate() {
        let base = row_index * grid_cols;
        let mut col = 0;
        while col < row.len() {
            let cell = &row[col];
            let bg = colors[base + col].1;
            let mut span = 1;
            while col + span < row.len() {
                let next = &row[col + span];
                if colors[base + col + span].1 == bg
                    && next.selected == cell.selected
                    && next.search_match == cell.search_match
                    && next.search_current == cell.search_current
                {
                    span += 1;
                } else {
                    break;
                }
            }
            if bg != palette.background {
                window.paint_quad(fill(cell_rect(col, row_index, span), rgb(bg)));
            }
            if cell.selected {
                window.paint_quad(fill(cell_rect(col, row_index, span), selection_color));
            }
            // Scrollback-search highlights (issue #5): every match
            // amber, the current one stronger orange.
            if cell.search_current {
                window.paint_quad(fill(cell_rect(col, row_index, span), search_current_color));
            } else if cell.search_match {
                window.paint_quad(fill(cell_rect(col, row_index, span), search_color));
            }
            col += span;
        }
    }

    // Cursor (hollow when the terminal is not focused). A
    // Settings shape override (issue #77) wins over the remote
    // program's shape; hidden stays hidden (no snapshot cursor).
    if let Some((col, row, kind)) = snapshot.cursor {
        let kind = match terminal_cursor_pref() {
            TerminalCursor::Auto => kind,
            TerminalCursor::Block => CursorKind::Block,
            TerminalCursor::Beam => CursorKind::Beam,
            TerminalCursor::Underline => CursorKind::Underline,
            TerminalCursor::HollowBlock => CursorKind::HollowBlock,
        };
        let rect = cell_rect(col, row, 1);
        let cursor_color = rgb(palette.cursor);
        match (kind, focused) {
            (CursorKind::Block, true) => window.paint_quad(fill(rect, cursor_color)),
            (CursorKind::Beam, _) => window.paint_quad(fill(
                Bounds::new(rect.origin, size(px(2.), px(cell_h))),
                cursor_color,
            )),
            (CursorKind::Underline, _) => window.paint_quad(fill(
                Bounds::new(
                    point(rect.origin.x, px(rect.origin.y.as_f32() + cell_h - 2.)),
                    size(px(cell_w), px(2.)),
                ),
                cursor_color,
            )),
            _ => {
                // Hollow block: four 1px edges.
                let (x, y) = (rect.origin.x.as_f32(), rect.origin.y.as_f32());
                for edge in [
                    Bounds::new(point(px(x), px(y)), size(px(cell_w), px(1.))),
                    Bounds::new(point(px(x), px(y + cell_h - 1.)), size(px(cell_w), px(1.))),
                    Bounds::new(point(px(x), px(y)), size(px(1.), px(cell_h))),
                    Bounds::new(point(px(x + cell_w - 1.), px(y)), size(px(1.), px(cell_h))),
                ] {
                    window.paint_quad(fill(edge, cursor_color));
                }
            }
        }
    }

    // Text runs grouped by style. The run extent is scanned
    // first: all-blank runs (trailing space, empty rows) are
    // skipped without building a string to trim-check, and the
    // string is allocated once at its final capacity.
    for (row_index, row) in snapshot.rows.iter().enumerate() {
        let base = row_index * grid_cols;
        let mut col = 0;
        while col < row.len() {
            let cell = &row[col];
            if cell.spacer {
                col += 1;
                continue;
            }
            let style = (
                colors[base + col].0,
                cell.bold,
                cell.italic,
                cell.underline,
                cell.strikeout,
            );
            let start = col;
            let mut end = col;
            let mut last_text_end = col;
            while end < row.len() {
                let c = &row[end];
                if c.spacer {
                    end += 1;
                    continue;
                }
                let s = (
                    colors[base + end].0,
                    c.bold,
                    c.italic,
                    c.underline,
                    c.strikeout,
                );
                if s != style {
                    break;
                }
                end += 1;
                if c.ch != ' ' || c.zerowidth.is_some() {
                    last_text_end = end;
                }
            }
            col = end;
            if last_text_end == start {
                continue; // blank run: nothing to shape
            }
            // Trailing blanks need no shaping unless an
            // underline/strikeout would paint through them.
            let text_end = if style.3 || style.4 {
                end
            } else {
                last_text_end
            };
            let mut text = String::with_capacity(text_end - start);
            for c in &row[start..text_end] {
                if c.spacer {
                    continue;
                }
                text.push(c.ch);
                if let Some(zerowidth) = &c.zerowidth {
                    text.push_str(zerowidth);
                }
            }
            let (fg, bold, italic, underline, strikeout) = style;
            let run = TextRun {
                len: text.len(),
                font: term_font(bold, italic, &family),
                color: Hsla::from(rgb(fg)),
                background_color: None,
                underline: underline.then_some(UnderlineStyle {
                    thickness: px(1.),
                    color: Some(Hsla::from(rgb(fg))),
                    wavy: false,
                }),
                strikethrough: strikeout.then_some(StrikethroughStyle {
                    thickness: px(1.),
                    color: Some(Hsla::from(rgb(fg))),
                }),
            };
            let line = window.text_system().shape_line(
                SharedString::from(text),
                px(font_size),
                &[run],
                None,
            );
            let _ = line.paint(
                point(
                    px(origin_x + start as f32 * cell_w),
                    px(origin_y + row_index as f32 * cell_h),
                ),
                px(cell_h),
                TextAlign::Left,
                None,
                window,
                cx,
            );
        }
    }

    // Cursor glyph in background color over the block.
    if focused
        && let Some((col, row, CursorKind::Block)) = snapshot.cursor
        && let Some(cell) = snapshot.rows.get(row).and_then(|r| r.get(col))
        && cell.ch != ' '
    {
        let glyph: String = std::iter::once(cell.ch)
            .chain(cell.zerowidth.as_deref().unwrap_or("").chars())
            .collect();
        let run = TextRun {
            len: glyph.len(),
            font: term_font(cell.bold, cell.italic, &family),
            color: Hsla::from(rgb(palette.background)),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let line =
            window
                .text_system()
                .shape_line(SharedString::from(glyph), px(font_size), &[run], None);
        let _ = line.paint(
            point(
                px(origin_x + col as f32 * cell_w),
                px(origin_y + row as f32 * cell_h),
            ),
            px(cell_h),
            TextAlign::Left,
            None,
            window,
            cx,
        );
    }

    // Scrollbar thumb when there is history.
    if snapshot.total_lines > snapshot.rows.len() {
        let track_h = bounds.size.height.as_f32() - TERM_PADDING * 2.0;
        let visible = snapshot.rows.len() as f32;
        let total = snapshot.total_lines as f32;
        let thumb_h = (track_h * visible / total).max(24.0);
        let max_offset = (snapshot.total_lines - snapshot.rows.len()) as f32;
        let frac = if max_offset > 0.0 {
            1.0 - snapshot.display_offset as f32 / max_offset
        } else {
            1.0
        };
        let thumb_y = bounds.origin.y.as_f32() + TERM_PADDING + (track_h - thumb_h) * frac;
        window.paint_quad(fill(
            Bounds::new(
                point(
                    px(bounds.origin.x.as_f32() + bounds.size.width.as_f32() - 5.),
                    px(thumb_y),
                ),
                size(px(3.), px(thumb_h)),
            ),
            rgb(palette.muted).opacity(0.55),
        ));
    }
}

impl Shell {
    /// Per-pane geometry cell, created on first paint.
    pub(crate) fn pane_geometry_cell(&self, id: u64) -> Rc<RefCell<Option<TermGeometry>>> {
        self.term_geometries
            .borrow_mut()
            .entry(id)
            .or_insert_with(|| Rc::new(RefCell::new(None)))
            .clone()
    }

    /// The terminal surface for one visible pane, with mouse wiring.
    /// `pane_index` is the leaf order (focus-handle pool index);
    /// `focused` is the active pane; the footer renders only for a
    /// single pane (its element ids/focus handles are singular, and
    /// split panes carry headers + the toolbar instead).
    pub(crate) fn terminal_pane(
        &self,
        cx: &mut Context<Self>,
        session: &TermSession,
        pane_index: usize,
        focused: bool,
        show_footer: bool,
    ) -> Stateful<Div> {
        let session_id = session.id;
        let snapshot = {
            let mut cache = self.term_snapshots.borrow_mut();
            let pane = cache
                .entry(session_id)
                .or_insert_with(|| Rc::new(RefCell::new(PaneSnapshot::default())))
                .clone();
            pane.borrow_mut().refresh(&session.term);
            pane
        };
        let geometry = self.pane_geometry_cell(session_id);
        let broadcast_target = self.broadcast_on && self.broadcast_targets.contains(&session_id);
        div()
            .id(("terminal-pane", session_id as usize))
            .role(Role::TextInput)
            .aria_label(SharedString::from(format!(
                "Terminal for {}",
                session.host_name
            )))
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .rounded(px(radius::PANEL))
            .overflow_hidden()
            .cursor_text()
            .bg(rgb(terminal()))
            .border_1()
            .border_color(if broadcast_target {
                // Broadcast recipients carry a danger border in
                // addition to the banner/badges (never color alone:
                // the pane header and tab marks say it in text).
                rgb(danger())
            } else if focused && self.term_focused {
                rgb(focus_ring_color())
            } else if focused {
                stroke_strong()
            } else {
                stroke()
            })
            // pane_index < MAX_PANES by the split cap; never clamp
            // (clamping would share one handle across panes).
            .track_focus(&self.term_pane_focus[pane_index])
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                    this.term_mouse_down(session_id, event, window, cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Middle,
                cx.listener(move |this, _, window, cx| {
                    this.show_session(session_id);
                    this.term_paste_clipboard(window, cx);
                }),
            )
            .on_mouse_move(
                cx.listener(move |this, event: &gpui::MouseMoveEvent, _, cx| {
                    this.term_mouse_move(session_id, event, cx);
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, event: &gpui::MouseUpEvent, _, cx| {
                    this.term_mouse_up(session_id, event, cx);
                }),
            )
            .on_scroll(cx.listener(move |this, event: &gpui::ScrollEvent, _, cx| {
                this.term_scroll_wheel(session_id, event, cx);
            }))
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        let mut pane = snapshot.borrow_mut();
                        let PaneSnapshot { buffer, colors, .. } = &mut *pane;
                        paint_terminal(bounds, buffer, colors, focused, &geometry, window, cx);
                    },
                )
                .flex_1()
                .min_h(px(0.)),
            )
            // Focus mode hides the footer for maximum rows; its
            // copy/paste actions live in the slim focus bar there
            // (Terminal view only — other focus views omit them).
            // Returning from another focus view repaints this
            // surface at the focus size, and the shell geometry
            // watcher resizes the PTY to the new grid.
            .when(show_footer && !self.focus_active(), |el| {
                el.child(self.terminal_footer(cx, session))
            })
    }

    /// Replay canvas: the cast player's terminal, painted exactly
    /// like a live pane (no input — replay is read-only).
    pub(crate) fn replay_canvas(&self) -> Div {
        // Reused buffer + geometry, refilled only when the
        // player's terminal generation moved (advance/seek).
        let snapshot = self.replay_snapshot.clone();
        if let Some(player) = &self.replay {
            snapshot.borrow_mut().refresh(player.term());
        }
        let geometry = self.replay_geometry.clone();
        div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .rounded(px(radius::PANEL))
            .overflow_hidden()
            .bg(rgb(terminal()))
            .border_1()
            .border_color(stroke_strong())
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        let mut pane = snapshot.borrow_mut();
                        let PaneSnapshot { buffer, colors, .. } = &mut *pane;
                        paint_terminal(bounds, buffer, colors, false, &geometry, window, cx);
                    },
                )
                .flex_1()
                .min_h(px(0.)),
            )
    }

    fn terminal_footer(&self, cx: &mut Context<Self>, session: &TermSession) -> Div {
        let offset = session.term.display_offset();
        let (dot_color, state_text) = match &session.state {
            SessionState::Connecting => (warning(), "Connecting…".to_string()),
            SessionState::Connected => (
                success(),
                format!(
                    "{} · {} · {}×{} · xterm-256color · UTF-8",
                    session.kind.label(),
                    session.address_label,
                    session.term.cols(),
                    session.term.rows()
                ),
            ),
            SessionState::Disconnected(reason) => (
                text_faint(),
                reason.clone().unwrap_or_else(|| "Disconnected".into()),
            ),
            SessionState::Failed(_) => (danger(), "Connection failed".to_string()),
        };
        div()
            .flex()
            .items_center()
            .gap_3()
            .px_4()
            .py_2()
            .bg(hover())
            .text_size(px(scaled(type_scale::CAPTION)))
            .text_color(rgb(text_muted()))
            .child(dot(dot_color, 7.))
            .child(state_text)
            .when(offset > 0, |el| {
                el.child(chip(format!("Scrolled back {offset} lines"), warning()))
                    .child(
                        tool_button(
                            "terminal-back-to-tail",
                            IconName::ArrowDown,
                            "Back to live tail",
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(session) = this.active_session_mut() {
                                session.term.scroll_to_bottom();
                            }
                            cx.notify();
                        })),
                    )
            })
            .when(session.shell_integration.prompts_seen > 0, |el| {
                let integration = &session.shell_integration;
                let label = if integration.command_running {
                    "command running".to_string()
                } else {
                    format!(
                        "{} command(s){}",
                        integration.commands_completed,
                        integration
                            .last_exit_code
                            .map(|c| format!(" · last exit {c}"))
                            .unwrap_or_default()
                    )
                };
                el.child(chip(label, info())).when(
                    integration.last_block().is_some_and(|b| !b.output.is_empty()),
                    |el| {
                        el.child(
                            tool_button(
                                "terminal-copy-last-output",
                                IconName::Copy,
                                "Copy last output",
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(output) = this
                                    .active_session()
                                    .and_then(|s| s.shell_integration.last_block())
                                    .map(|b| b.output.clone())
                                {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(output));
                                    this.status_message =
                                        Some("Last command output copied".into());
                                }
                                cx.notify();
                            })),
                        )
                    },
                )
            })
            .child(div().flex_1())
            .when(self.viewport_w >= breakpoints::COMPACT, |el| {
                el.child(
                    div()
                        .text_size(px(scaled(type_scale::CAPTION)))
                        .text_color(rgb(text_faint()))
                        .child("F11 focus · Ctrl+Shift+S search · Ctrl+Shift+→ split · Alt+←→↑↓ panes · Ctrl+Shift+B broadcast"),
                )
            })
            .child(focus_ring(
                icon_button(
                    "terminal-footer-copy",
                    IconName::Copy,
                    "Copy selection (Ctrl+Shift+C)",
                    26.,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.term_copy_selection(cx);
                    cx.notify();
                })),
                &self.term_copy_focus_terminal,
            ))
            .child(focus_ring(
                icon_button(
                    "terminal-footer-paste",
                    IconName::ClipboardPaste,
                    "Paste (Ctrl+Shift+V)",
                    26.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.term_paste_clipboard(window, cx);
                })),
                &self.term_paste_focus_terminal,
            ))
            .child(focus_ring(
                icon_button(
                    "terminal-footer-focus-mode",
                    IconName::Maximize,
                    "Focus (F11)",
                    26.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_focus_mode(window, cx);
                })),
                &self.focus_mode_focus_terminal,
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::{TERM_LINE_HEIGHT, term_line_height, terminal_grid};

    #[test]
    fn grid_follows_surface_size() {
        // Normal chrome at 1460×900: sidebar + inspector + header
        // leave roughly 800×560 for the terminal surface.
        let (cols, rows) = terminal_grid(810.0, 560.0, 7.8, TERM_LINE_HEIGHT);
        assert_eq!((cols, rows), (101, 30));
        // Focus mode at the same window: slim bar only, roughly
        // 1444×844 — strictly more columns and rows, which is
        // what the PTY resize must report.
        let (fcols, frows) = terminal_grid(1444.0, 844.0, 7.8, TERM_LINE_HEIGHT);
        assert_eq!((fcols, frows), (182, 45));
        assert!(fcols > cols && frows > rows);
        // Shrinking back restores the smaller grid exactly.
        assert_eq!(
            terminal_grid(810.0, 560.0, 7.8, TERM_LINE_HEIGHT),
            (cols, rows)
        );
    }

    #[test]
    fn line_height_scales_with_font_size() {
        assert_eq!(term_line_height(13.0), 18.0);
        assert!(term_line_height(16.0) > term_line_height(13.0));
        assert!(term_line_height(11.0) < term_line_height(13.0));
        // Bigger font = fewer rows on the same surface.
        let (_, small) = terminal_grid(810.0, 560.0, 7.8, term_line_height(11.0));
        let (_, big) = terminal_grid(810.0, 560.0, 7.8, term_line_height(16.0));
        assert!(big < small);
    }

    #[test]
    fn grid_clamps_tiny_and_huge_surfaces() {
        assert_eq!(terminal_grid(10.0, 10.0, 7.8, TERM_LINE_HEIGHT), (2, 1));
        let (cols, rows) = terminal_grid(100_000.0, 100_000.0, 7.8, TERM_LINE_HEIGHT);
        assert_eq!((cols, rows), (1000, 500));
    }
}
