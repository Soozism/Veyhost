//! Product components: buttons, icon buttons, search fields, table
//! primitives and cards. Built once with their full state set (hover,
//! focus-visible ring, pressed) so screens compose them instead of
//! re-drawing controls. One primary action per view; destructive actions
//! use the danger variant and always confirm.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use gpui::{
    AnyView, App, Bounds, Context, Div, DragMoveEvent, ElementId, FocusHandle, FontWeight,
    MouseButton, MouseDownEvent, Point, Render, Role, ScrollHandle, SharedString, Stateful, Styled,
    Window, canvas, div, point, prelude::*, px, rgb, size,
};
use gpui_kit_assets::IconName;

use crate::theme::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ButtonVariant {
    Primary,
    Secondary,
    Danger,
}

/// Visible keyboard focus ring (focus-visible: keyboard only, not clicks).
pub(crate) fn focus_ring(el: Stateful<Div>, handle: &FocusHandle) -> Stateful<Div> {
    el.track_focus(handle)
        .focus_visible(|style| style.border_2().border_color(rgb(focus_ring_color())))
}

pub(crate) fn tooltip_view(label: SharedString) -> impl Fn(&mut Window, &mut App) -> AnyView {
    move |_, cx| {
        let label = label.clone();
        cx.new(|_| TooltipView { label }).into()
    }
}

struct TooltipView {
    label: SharedString,
}

impl Render for TooltipView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        // One div per line, capped width: a multi-line label (the
        // full status-bar error) wraps instead of overflowing or
        // overlapping, and stray control characters never render.
        let mut body = div().flex().flex_col().max_w(px(480.));
        for line in self.label.lines() {
            body = body.child(div().child(line.to_string()));
        }
        if self.label.is_empty() {
            body = body.child(div().child(String::new()));
        }
        div()
            .px(px(8.))
            .py(px(4.))
            .rounded(px(radius::SMALL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(stroke_strong())
            .text_size(px(scaled(type_scale::META)))
            .text_color(rgb(text()))
            .child(body)
    }
}

/// Collapse a possibly multi-line message to one line for
/// fixed-height chrome (the status bar): every whitespace run —
/// newlines and carriage returns included — becomes one space.
/// Pair with `truncate()` so overflow ends in an ellipsis, and keep
/// the full text reachable (tooltip / the surface that owns it).
pub(crate) fn single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Text button with icon. Callers attach `on_click` and a focus handle.
///
/// `id` must be unique among every element rendered in the same frame
/// and stable across frames: GPUI derives the accessibility node id
/// from the element-id path, and most ancestors carry no id, so two
/// same-labelled buttons (sidebar + empty state + dialog "Add host")
/// collide and panic debug builds with "Duplicate a11y node id".
/// Never derive an id from the label alone — name the instance
/// (`"empty-add-host"`, `("container-remove", i)`, …).
pub(crate) fn action_button(
    id: impl Into<ElementId>,
    ic: IconName,
    label: &str,
    variant: ButtonVariant,
) -> Stateful<Div> {
    action_button_state(id, ic, label, variant, false)
}

/// Busy variant (issue #78): same button, visibly working —
/// dimmed, no pointer cursor, label announced as busy. The
/// caller keeps its click handler; the handler must no-op
/// while busy (the gate does).
pub(crate) fn action_button_busy(
    id: impl Into<ElementId>,
    ic: IconName,
    label: &str,
    variant: ButtonVariant,
    busy: bool,
) -> Stateful<Div> {
    action_button_state(id, ic, label, variant, busy)
}

fn action_button_state(
    id: impl Into<ElementId>,
    ic: IconName,
    label: &str,
    variant: ButtonVariant,
    busy: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(if busy {
            format!("{label} (busy)")
        } else {
            label.to_string()
        }))
        .flex()
        .items_center()
        .gap_2()
        .min_h(px(scaled(density::TOOLBAR)))
        .px(px(scaled(space::MD)))
        .rounded(px(radius::CONTROL))
        .when(busy, |el| el.opacity(0.6).cursor_default())
        .when(!busy, |el| el.cursor_pointer())
        .text_size(px(scaled(type_scale::BODY)))
        .font_weight(FontWeight::SEMIBOLD)
        .when(variant == ButtonVariant::Primary, |el| {
            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
        })
        .when(variant == ButtonVariant::Secondary, |el| {
            el.bg(rgb(surface()))
                .border_1()
                .border_color(stroke())
                .text_color(rgb(text_secondary()))
        })
        .when(variant == ButtonVariant::Danger, |el| {
            el.bg(tint(danger(), 0.16))
                .border_1()
                .border_color(tint(danger(), 0.45))
                .text_color(rgb(danger()))
        })
        // Hover/pressed are per-variant (issue #76): Primary
        // deepens its accent fill instead of swapping to the
        // generic raised surface under a white label.
        .when(!busy && variant == ButtonVariant::Primary, |el| {
            el.hover(|el| el.bg(rgb(accent_hover())))
                .active(|el| el.bg(rgb(accent_pressed())))
        })
        .when(!busy && variant == ButtonVariant::Secondary, |el| {
            el.hover(|el| el.bg(rgb(raised())))
                .active(|el| el.bg(pressed()))
        })
        .when(!busy && variant == ButtonVariant::Danger, |el| {
            el.hover(|el| el.bg(tint(danger(), 0.24)))
                .active(|el| el.bg(tint(danger(), 0.32)))
        })
        .child(icon(
            ic,
            scaled(icon_size::MEDIUM),
            match variant {
                ButtonVariant::Primary => on_accent(),
                ButtonVariant::Secondary => text_secondary(),
                ButtonVariant::Danger => danger(),
            },
        ))
        .child(label.to_string())
}

/// The one busy/loading chip (issue #78): every loading state
/// reads the same way instead of hand-rolled `◐ …` chips.
/// `id` follows the same uniqueness rule as [`action_button`]:
/// name the instance (`"docker-resources-loading"`,
/// `("docker-row-busy", i)`, …), never derive it from the label —
/// several chips can share one label in a frame ("Working…").
pub(crate) fn busy_chip(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    let label = label.into();
    // Role::Status is a live region: screen readers announce the
    // busy state appearing/changing without moving focus (#72).
    chip(format!("◐ {label}"), info())
        .id(id)
        .role(Role::Status)
        .aria_label(label)
}

/// Icon-only button: always carries an accessible name and a tooltip.
/// `id` follows the same uniqueness rule as [`action_button`].
pub(crate) fn icon_button(
    id: impl Into<ElementId>,
    ic: IconName,
    label: &str,
    size: f32,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.to_string()))
        .tooltip(tooltip_view(SharedString::from(label.to_string())))
        .flex()
        .items_center()
        .justify_center()
        .size(px(scaled(size)))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .hover(|el| el.bg(rgb(surface())))
        .active(|el| el.bg(pressed()))
        .child(icon(ic, icon_size::LARGE, text_secondary()))
}

/// Row action (table icon button) with label, tooltip, danger treatment.
/// `id` follows the same uniqueness rule as [`action_button`] — in a
/// list it must carry the row identity, e.g. `("container-remove", i)`.
pub(crate) fn row_action(
    id: impl Into<ElementId>,
    ic: IconName,
    label: &str,
    destructive: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.to_string()))
        .tooltip(tooltip_view(SharedString::from(label.to_string())))
        .flex()
        .items_center()
        .justify_center()
        .size(px(density::ROW_ACTION))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .when(destructive, |el| el.hover(|el| el.bg(tint(danger(), 0.16))))
        .when(!destructive, |el| el.hover(|el| el.bg(pressed())))
        .active(|el| el.bg(pressed()))
        .child(icon(
            ic,
            icon_size::MEDIUM,
            if destructive {
                danger()
            } else {
                text_secondary()
            },
        ))
}

/// Toolbar button with visible label (split, copy, …).
/// `id` follows the same uniqueness rule as [`action_button`].
pub(crate) fn tool_button(id: impl Into<ElementId>, ic: IconName, label: &str) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.to_string()))
        .flex()
        .items_center()
        .gap_2()
        .h(px(density::TOOLBAR))
        .px(px(space::MD))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .bg(rgb(surface()))
        .border_1()
        .border_color(stroke())
        .text_size(px(scaled(type_scale::META)))
        .text_color(rgb(text_secondary()))
        .hover(|el| el.bg(rgb(raised())))
        .active(|el| el.bg(pressed()))
        .child(icon(ic, icon_size::SMALL, text_secondary()))
        .child(label.to_string())
}

/// Clamp a byte-index text cursor into `text`, snapping back
/// to a char boundary. Every cursor in the app is a byte
/// index into its field's string; this is the one place that
/// keeps a stale cursor (field cleared, shorter value loaded)
/// from splitting a multi-byte character.

/// Shared single-line input selection state: mouse caret/drag in
/// `form_field`/`search_field` and keyboard selection in
/// `text_edit` must agree on one selection per field key.
#[derive(Default)]
pub(crate) struct InputState {
    pub selection: Option<(String, usize, usize)>,
    pub pending_caret: Option<(String, usize)>,
    pub pending_copy: Option<String>,
    pub drag_key: Option<String>,
    pub bounds: HashMap<String, (f32, f32)>,
    pub shift: bool,
    pub ctrl: bool,
    pub current_key: Option<String>,
}
thread_local! {
    pub(crate) static INPUT_STATE: RefCell<InputState> = RefCell::new(InputState::default());
}
pub(crate) fn set_input_modifiers(shift: bool, ctrl: bool) {
    INPUT_STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.shift = shift;
        s.ctrl = ctrl;
    });
}
pub(crate) fn set_current_input_key(key: Option<String>) {
    INPUT_STATE.with(|s| s.borrow_mut().current_key = key);
}
pub(crate) fn input_selection_for(key: &str) -> Option<(usize, usize)> {
    INPUT_STATE.with(|s| {
        s.borrow()
            .selection
            .as_ref()
            .filter(|(k, _, _)| k == key)
            .map(|(_, a, h)| (*a, *h))
    })
}
pub(crate) fn take_pending_input_caret() -> Option<(String, usize)> {
    INPUT_STATE.with(|s| s.borrow_mut().pending_caret.take())
}
pub(crate) fn take_pending_input_copy() -> Option<String> {
    INPUT_STATE.with(|s| s.borrow_mut().pending_copy.take())
}
/// Byte index in `text` closest to x-offset `dx` from text start,
/// shaped with the UI font at `font_px` (prefix widths, cached).
pub(crate) fn input_index_at_x(window: &mut Window, text: &str, dx: f32, font_px: f32) -> usize {
    if dx <= 0.0 || text.is_empty() {
        return 0;
    }
    let font = gpui::Font {
        family: SharedString::from(UI_FONT),
        weight: FontWeight::NORMAL,
        style: gpui::FontStyle::Normal,
        features: Default::default(),
        fallbacks: None,
    };
    let mut best = 0usize;
    let mut best_dist = dx.abs();
    for (i, _) in text.char_indices().chain([(text.len(), ' ')]) {
        if i == 0 {
            continue;
        }
        let line = window.text_system().shape_line(
            SharedString::from(text[..i].to_string()),
            px(font_px),
            &[gpui::TextRun {
                len: i,
                font: font.clone(),
                color: rgb(crate::theme::text()).into(),
                background_color: None,
                underline: None,
                strikethrough: None,
            }],
            None,
        );
        let d = (line.width.as_f32() - dx).abs();
        if d < best_dist {
            best_dist = d;
            best = i;
        }
    }
    best
}
/// Mouse down/move/up handling for one input field: click sets
/// caret, drag selects. `display` is what is rendered (bullets
/// for masked fields map back by character count).
pub(crate) fn input_mouse(
    key: &str,
    display: &str,
    value: &str,
    masked: bool,
    phase: u8,
    position: Point<gpui::Pixels>,
    window: &mut Window,
    font_px: f32,
) {
    let (origin_x, _) = INPUT_STATE.with(|s| {
        s.borrow()
            .bounds
            .get(key)
            .copied()
            .unwrap_or((position.x.as_f32(), 0.0))
    });
    let display_index = input_index_at_x(window, display, position.x.as_f32() - origin_x, font_px);
    // Map display byte index to value byte index.
    let index = if masked {
        let chars = display[..display_index.min(display.len())].chars().count();
        value
            .char_indices()
            .nth(chars)
            .map(|(i, _)| i)
            .unwrap_or(value.len())
    } else {
        display_index.min(value.len())
    };
    INPUT_STATE.with(|s| {
        let mut s = s.borrow_mut();
        match phase {
            0 => {
                s.drag_key = Some(key.to_string());
                s.selection = Some((key.to_string(), index, index));
            }
            1 => {
                if s.drag_key.as_deref() == Some(key) {
                    if let Some((_, anchor, head)) = &mut s.selection {
                        *head = index;
                        let _ = anchor;
                    } else {
                        s.selection = Some((key.to_string(), index, index));
                    }
                } else {
                    return;
                }
            }
            _ => {
                s.drag_key = None;
            }
        }
        s.pending_caret = Some((key.to_string(), index));
        s.current_key = Some(key.to_string());
    });
}
pub(crate) fn register_input_bounds(key: &str, x: f32, width: f32) {
    INPUT_STATE.with(|s| {
        s.borrow_mut().bounds.insert(key.to_string(), (x, width));
    });
}

pub(crate) fn clamp_cursor(text: &str, cursor: usize) -> usize {
    let mut pos = cursor.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// The caret position to render for a field whose cursor
/// belongs to `cursor_field`: the stored cursor when this
/// field owns it, otherwise the end of the text (switching
/// fields lands the caret at the end, like clicking into a
/// prefilled field). Callers pass `None` instead when the
/// field is not focused/active, so no caret renders then.
pub(crate) fn field_caret(cursor: usize, cursor_field: usize, field: usize, text: &str) -> usize {
    if cursor_field == field {
        clamp_cursor(text, cursor)
    } else {
        text.len()
    }
}

/// One text-editing key against a field buffer + byte-index
/// cursor: Left/Right/Home/End move, Backspace/Delete erase
/// at the cursor, and `insert` (typed text or a paste) lands
/// at the cursor and advances it. Returns `Some(changed)`
/// when the key was an editing key, `None` when the caller
/// should keep routing it (Enter, Escape, Tab, arrows that
/// move a selection, …). This is the single implementation
/// every input in the app routes through.
pub(crate) fn text_edit(
    buf: &mut String,
    cursor: &mut usize,
    key: &str,
    insert: Option<&str>,
) -> Option<bool> {
    *cursor = clamp_cursor(buf, *cursor);
    let (shift, ctrl, current_key) = INPUT_STATE.with(|s| {
        let s = s.borrow();
        (s.shift, s.ctrl, s.current_key.clone())
    });
    let selection = current_key.as_deref().and_then(input_selection_for);
    let sel_range = selection
        .map(|(a, h)| {
            let (lo, hi) = if a <= h { (a, h) } else { (h, a) };
            (clamp_cursor(buf, lo), clamp_cursor(buf, hi))
        })
        .filter(|(lo, hi)| lo < hi);
    let set_selection = |anchor: usize, head: usize| {
        if let Some(k) = &current_key {
            INPUT_STATE.with(|s| s.borrow_mut().selection = Some((k.clone(), anchor, head)));
        }
    };
    let clear_selection = || {
        INPUT_STATE.with(|s| {
            let mut s = s.borrow_mut();
            if s.selection
                .as_ref()
                .is_some_and(|(k, _, _)| Some(k) == current_key.as_ref())
            {
                s.selection = None;
            }
        });
    };
    if ctrl && matches!(key, "a" | "c" | "x") {
        match key {
            "a" => {
                set_selection(0, buf.len());
                *cursor = buf.len();
                return Some(false);
            }
            "c" => {
                if let Some((lo, hi)) = sel_range {
                    INPUT_STATE
                        .with(|s| s.borrow_mut().pending_copy = Some(buf[lo..hi].to_string()));
                }
                return Some(false);
            }
            _ => {
                if let Some((lo, hi)) = sel_range {
                    INPUT_STATE
                        .with(|s| s.borrow_mut().pending_copy = Some(buf[lo..hi].to_string()));
                    buf.replace_range(lo..hi, "");
                    *cursor = lo;
                    clear_selection();
                    return Some(true);
                }
                return Some(false);
            }
        }
    }
    if shift && matches!(key, "left" | "right" | "home" | "end") {
        let anchor = selection
            .map(|(a, _)| clamp_cursor(buf, a))
            .unwrap_or(*cursor);
        let head = match key {
            "left" => buf[..*cursor]
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(0),
            "right" => {
                (*cursor + buf[*cursor..].chars().next().map_or(0, |c| c.len_utf8())).min(buf.len())
            }
            "home" => 0,
            _ => buf.len(),
        };
        *cursor = head;
        set_selection(anchor, head);
        return Some(false);
    }
    // Editing with a selection replaces/deletes it first.
    if let Some((lo, hi)) = sel_range {
        match key {
            "left" => {
                *cursor = lo;
                clear_selection();
                return Some(false);
            }
            "right" => {
                *cursor = hi;
                clear_selection();
                return Some(false);
            }
            "backspace" | "delete" => {
                buf.replace_range(lo..hi, "");
                *cursor = lo;
                clear_selection();
                return Some(true);
            }
            _ => {
                if let Some(text) = insert.filter(|t| !t.is_empty()) {
                    buf.replace_range(lo..hi, text);
                    *cursor = lo + text.len();
                    clear_selection();
                    return Some(true);
                }
            }
        }
    } else if matches!(key, "left" | "right" | "home" | "end") {
        clear_selection();
    }
    match key {
        "left" => {
            if *cursor > 0 {
                *cursor = buf[..*cursor]
                    .char_indices()
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(0);
            }
            Some(false)
        }
        "right" => {
            if *cursor < buf.len() {
                *cursor += buf[*cursor..].chars().next().map_or(0, |c| c.len_utf8());
            }
            Some(false)
        }
        "home" => {
            *cursor = 0;
            Some(false)
        }
        "end" => {
            *cursor = buf.len();
            Some(false)
        }
        "backspace" => {
            if *cursor > 0 {
                let start = buf[..*cursor]
                    .char_indices()
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                buf.replace_range(start..*cursor, "");
                *cursor = start;
                Some(true)
            } else {
                Some(false)
            }
        }
        "delete" => {
            if *cursor < buf.len() {
                let end = *cursor + buf[*cursor..].chars().next().map_or(0, |c| c.len_utf8());
                buf.replace_range(*cursor..end, "");
                Some(true)
            } else {
                Some(false)
            }
        }
        _ => {
            let text = insert.filter(|text| !text.is_empty())?;
            buf.insert_str(*cursor, text);
            *cursor += text.len();
            Some(true)
        }
    }
}

/// Text with a real caret element exactly at the cursor byte
/// index: before-span, caret bar, after-span in one clipped
/// row. The before-span shrinks (clipped, no ellipsis) and
/// the after-span keeps its width, so the caret stays
/// visible at the start, middle and end of over-long text.
/// `caret: None` renders plain truncated text (unfocused).
pub(crate) fn caret_text(display: &str, caret: Option<usize>) -> Div {
    caret_text_sel(display, caret, None)
}
pub(crate) fn caret_text_sel(
    display: &str,
    caret: Option<usize>,
    selection: Option<(usize, usize)>,
) -> Div {
    let sel = selection
        .map(|(a, h)| {
            let (lo, hi) = if a <= h { (a, h) } else { (h, a) };
            (clamp_cursor(display, lo), clamp_cursor(display, hi))
        })
        .filter(|(lo, hi)| lo < hi);
    if let Some((lo, hi)) = sel {
        let caret_pos = clamp_cursor(display, caret.unwrap_or(hi));
        let mut row = div()
            .flex()
            .items_center()
            .overflow_hidden()
            .whitespace_nowrap();
        let segments = [(0, lo, false), (lo, hi, true), (hi, display.len(), false)];
        for (start, end, selected) in segments {
            if caret_pos > start && caret_pos < end {
                row = row.child(
                    div()
                        .whitespace_nowrap()
                        .child(display[start..caret_pos].to_string()),
                );
                row = row.child(
                    div()
                        .w(px(2.))
                        .h(px(15.))
                        .flex_shrink_0()
                        .rounded_full()
                        .bg(rgb(accent())),
                );
                row = row.child(
                    div()
                        .whitespace_nowrap()
                        .when(selected, |el| el.bg(tint(accent(), 0.35)))
                        .child(display[caret_pos..end].to_string()),
                );
            } else {
                if caret_pos == start {
                    row = row.child(
                        div()
                            .w(px(2.))
                            .h(px(15.))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(rgb(accent())),
                    );
                }
                if start < end {
                    row = row.child(
                        div()
                            .whitespace_nowrap()
                            .when(selected, |el| el.bg(tint(accent(), 0.35)))
                            .child(display[start..end].to_string()),
                    );
                }
                if caret_pos == end && end == display.len() {
                    row = row.child(
                        div()
                            .w(px(2.))
                            .h(px(15.))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(rgb(accent())),
                    );
                }
            }
        }
        return row;
    }
    let Some(caret) = caret else {
        return div().truncate().child(display.to_string());
    };
    let caret = clamp_cursor(display, caret);
    let (before, after) = display.split_at(caret);
    div()
        .flex()
        .items_center()
        .overflow_hidden()
        .child(
            div()
                .min_w(px(0.))
                .flex_shrink(1.)
                .overflow_hidden()
                .whitespace_nowrap()
                .child(before.to_string()),
        )
        .child(
            div()
                .w(px(2.))
                .h(px(15.))
                .flex_shrink_0()
                .rounded_full()
                .bg(rgb(accent())),
        )
        .child(
            div()
                .flex_shrink_0()
                .whitespace_nowrap()
                .child(after.to_string()),
        )
}

/// A single-line input's text: the placeholder (muted) while
/// empty — with the caret in front of it when focused — else
/// the value with its caret. Masked fields build their bullet
/// display themselves and call [`caret_text`] directly.
pub(crate) fn input_text(value: &str, placeholder_text: &str, caret: Option<usize>) -> Div {
    if value.is_empty() {
        match caret {
            Some(_) => div()
                .flex()
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .w(px(2.))
                        .h(px(15.))
                        .flex_shrink_0()
                        .rounded_full()
                        .bg(rgb(accent())),
                )
                .child(
                    div()
                        .min_w(px(0.))
                        .truncate()
                        .text_color(rgb(placeholder()))
                        .child(placeholder_text.to_string()),
                ),
            None => div()
                .truncate()
                .text_color(rgb(placeholder()))
                .child(placeholder_text.to_string()),
        }
    } else {
        caret_text(value, caret).text_color(rgb(text()))
    }
}

/// Search/filter field. Real input: focus it and type; the shell routes
/// keystrokes into the bound query and filters the list live.
/// `caret` is the cursor byte index to draw, `Some` only while
/// this field holds keyboard focus.
#[allow(clippy::too_many_arguments)]
pub(crate) fn search_field(
    id: &'static str,
    handle: &FocusHandle,
    query: &str,
    placeholder_text: &'static str,
    width: f32,
    show_shortcut: bool,
    caret: Option<usize>,
) -> Stateful<Div> {
    let key = id.to_string();
    let selection = input_selection_for(&key);
    let (kd, km, ku, kb) = (key.clone(), key.clone(), key.clone(), key.clone());
    let (qd, qm, qu) = (query.to_string(), query.to_string(), query.to_string());
    focus_ring(
        div()
            .id(id)
            .role(Role::SearchInput)
            .aria_label(placeholder_text)
            .aria_value(SharedString::from(query.to_string()))
            .aria_placeholder(placeholder_text)
            .flex()
            .items_center()
            .gap_2()
            .w(px(width))
            .h(px(density::TOOLBAR))
            .px_3()
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .text_size(px(scaled(type_scale::BODY)))
            .cursor_text()
            .relative()
            .on_mouse_down(MouseButton::Left, move |event, window, _cx| {
                input_mouse(
                    &kd,
                    &qd,
                    &qd,
                    false,
                    0,
                    event.position,
                    window,
                    scaled(type_scale::BODY),
                );
                window.refresh();
            })
            .on_mouse_move(move |event, window, _cx| {
                if event.pressed_button == Some(MouseButton::Left) {
                    input_mouse(
                        &km,
                        &qm,
                        &qm,
                        false,
                        1,
                        event.position,
                        window,
                        scaled(type_scale::BODY),
                    );
                    window.refresh();
                }
            })
            .on_mouse_up(MouseButton::Left, move |event, window, _cx| {
                input_mouse(
                    &ku,
                    &qu,
                    &qu,
                    false,
                    2,
                    event.position,
                    window,
                    scaled(type_scale::BODY),
                );
                window.refresh();
            })
            .child(icon(IconName::Search, icon_size::SMALL, text_muted()))
            .child(div().flex_1().min_w(px(0.)).child(if query.is_empty() {
                input_text(query, placeholder_text, caret)
            } else {
                caret_text_sel(query, caret, selection)
            }))
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, _, _| {
                        register_input_bounds(
                            &kb,
                            bounds.origin.x.as_f32() + 34.0,
                            bounds.size.width.as_f32(),
                        );
                    },
                )
                .absolute()
                .inset_0(),
            )
            .when(show_shortcut, |el| {
                el.child(
                    div()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded(px(radius::SMALL))
                        .bg(pressed())
                        .text_size(px(scaled(type_scale::MICRO)))
                        .text_color(rgb(text_secondary()))
                        .child("Ctrl K"),
                )
            }),
        handle,
    )
}

/// Sentence-case table header on stable column spines.
pub(crate) fn table_header(cols: &[(&str, f32)]) -> Div {
    let mut row = div()
        .flex()
        .items_center()
        .min_h(px(density::ROW))
        .px_4()
        .bg(rgb(inset()))
        .border_y_1()
        .border_color(stroke())
        .text_size(px(scaled(type_scale::CAPTION)))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(text_faint()));
    for (label, w) in cols {
        row = row.child(if *w == 0. {
            div()
                .flex_1()
                .min_w(px(0.))
                .truncate()
                .child(label.to_string())
        } else {
            div()
                .w(px(*w))
                .flex_shrink_0()
                .truncate()
                .child(label.to_string())
        });
    }
    row
}

pub(crate) fn cell(text_value: String, w: f32, color: u32) -> Div {
    div()
        .w(px(w))
        .text_color(rgb(color))
        .truncate()
        .child(text_value)
}

// ---------- scroll areas + visible scrollbar (issue #121) ----------

/// Persistent state for one scrollable region: the GPUI scroll
/// handle plus scrollbar hover/drag bookkeeping. Owned by the
/// shell in a registry keyed by the region's element id (see
/// `Shell::scroll_state`), so scroll position survives re-renders
/// and tab switches. Cheap to clone (the handle and cells are
/// reference-counted); every clone drives the same region.
///
/// One state per rendered instance, never shared between two
/// co-rendered regions — the same rule as focus handles
/// (issue #33): two viewports tracking one handle fight over its
/// bounds/offset. Regions that render twice (local/remote file
/// panes, per-result snippet output) key their state by instance.
#[derive(Clone)]
pub(crate) struct ScrollState {
    id: SharedString,
    handle: ScrollHandle,
    hovered: Rc<Cell<bool>>,
    /// Pointer grab point inside the thumb (px from its top)
    /// while a scrollbar drag is in flight.
    grab: Rc<Cell<Option<f32>>>,
}

impl ScrollState {
    /// Current vertical scroll offset (negative as content
    /// scrolls up, GPUI convention). The editor's windowed
    /// renderer reads it to pick the lines to paint.
    pub(crate) fn offset_y(&self) -> f32 {
        self.handle.offset().y.as_f32()
    }

    pub(crate) fn set_offset_y(&self, y: f32) {
        self.handle
            .set_offset(Point::new(self.handle.offset().x, px(y)));
    }

    pub(crate) fn viewport_height(&self) -> f32 {
        self.handle.bounds().size.height.as_f32()
    }

    pub(crate) fn viewport_width(&self) -> f32 {
        self.handle.bounds().size.width.as_f32()
    }

    /// Viewport origin in window coordinates (click mapping).
    pub(crate) fn viewport_origin(&self) -> (f32, f32) {
        let origin = self.handle.bounds().origin;
        (origin.x.as_f32(), origin.y.as_f32())
    }

    pub(crate) fn new(id: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            handle: ScrollHandle::new(),
            hovered: Rc::new(Cell::new(false)),
            grab: Rc::new(Cell::new(None)),
        }
    }

    /// Same overlay scrollbar, driven by an existing handle —
    /// a `uniform_list`'s base handle (issue #89), so virtualized
    /// lists keep the app scrollbar instead of GPUI's bare one.
    pub(crate) fn with_handle(id: impl Into<SharedString>, handle: ScrollHandle) -> Self {
        Self {
            id: id.into(),
            handle,
            hovered: Rc::new(Cell::new(false)),
            grab: Rc::new(Cell::new(None)),
        }
    }
}

/// Frame for a virtualized `uniform_list` (issue #89): the list
/// fills the frame and only builds visible rows; the overlay
/// scrollbar reads the list's base handle via `state`.
pub(crate) fn virtual_scroll_area(state: &ScrollState, list: gpui::UniformList) -> Div {
    div()
        .relative()
        .flex()
        .flex_col()
        .flex_1()
        .min_h(px(0.))
        .min_w(px(0.))
        .child(list.flex_1().min_h(px(0.)).w_full())
        .child(scrollbar(state))
}

/// Drag payload for a scrollbar thumb. `on_drag_move` fires on
/// every element that registered for the payload type, so the
/// payload carries the region id and each track ignores drags
/// that started on another region's scrollbar.
struct ScrollbarDrag {
    id: SharedString,
}

/// Empty drag ghost: the thumb itself is the visual, painted by
/// the track canvas from the live scroll offset.
struct ScrollbarGhost;

impl Render for ScrollbarGhost {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

/// Scrollbar track width (px). The thumb is painted inside it,
/// narrower at rest and wider on hover/drag.
const SCROLLBAR_TRACK_W: f32 = 12.0;
/// Vertical inset of the thumb travel inside the track.
const SCROLLBAR_INSET: f32 = 2.0;
/// Smallest thumb: below this it stops being grabbable, so very
/// long content gets a minimum-size thumb (position still maps
/// the full scroll range).
const SCROLLBAR_MIN_THUMB: f32 = 28.0;

/// Thumb geometry for one frame, in track coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ScrollbarGeometry {
    pub thumb_top: f32,
    pub thumb_height: f32,
}

/// Thumb size/position from the viewport height, the maximum
/// scroll offset and the current offset (GPUI offsets are
/// negative as content scrolls up; `max_offset` is the positive
/// scrollable distance). `None` when the content fits — no
/// scrollbar is painted then. The thumb height is the visible
/// fraction of the content (`viewport / (viewport + max)` of
/// the track), clamped to [`SCROLLBAR_MIN_THUMB`]; its top maps
/// the offset linearly over the remaining travel.
pub(crate) fn scrollbar_geometry(
    track_height: f32,
    viewport_height: f32,
    max_offset: f32,
    offset: f32,
) -> Option<ScrollbarGeometry> {
    if track_height <= SCROLLBAR_INSET * 2.0 || viewport_height <= 0.0 || max_offset <= 0.5 {
        return None;
    }
    let usable = track_height - SCROLLBAR_INSET * 2.0;
    let content_height = viewport_height + max_offset;
    let thumb_height =
        (usable * viewport_height / content_height).clamp(SCROLLBAR_MIN_THUMB.min(usable), usable);
    let travel = usable - thumb_height;
    let progress = (-offset).clamp(0.0, max_offset) / max_offset;
    Some(ScrollbarGeometry {
        thumb_top: SCROLLBAR_INSET + travel * progress,
        thumb_height,
    })
}

/// Inverse of [`scrollbar_geometry`]: the (negative) scroll
/// offset that puts the thumb's top at `thumb_top` in track
/// coordinates. Used by thumb drags and track clicks.
pub(crate) fn scrollbar_offset_for_thumb_top(
    track_height: f32,
    viewport_height: f32,
    max_offset: f32,
    thumb_top: f32,
) -> f32 {
    let Some(geometry) = scrollbar_geometry(track_height, viewport_height, max_offset, 0.0) else {
        return 0.0;
    };
    let usable = track_height - SCROLLBAR_INSET * 2.0;
    let travel = usable - geometry.thumb_height;
    if travel <= 0.0 {
        return 0.0;
    }
    let progress = ((thumb_top - SCROLLBAR_INSET) / travel).clamp(0.0, 1.0);
    -progress * max_offset
}

/// A vertically scrollable region with a visible scrollbar
/// (issue #121). This is the one way scrollable content is
/// built; a bare `overflow_y_scroll` div is a bug — it paints
/// no scrollbar, and a flex-column one silently stops scrolling
/// altogether when its section children (cards/tables with
/// `overflow_hidden`) shrink to fit the viewport instead of
/// overflowing it, which is exactly what broke the Network
/// page's boxes.
///
/// Layout contract:
/// - `frame` carries the region's place in its parent and its
///   chrome: sizing (`flex_1` + `min_h(0)`, `max_h`, fixed
///   width/height, margins), background, border, rounding. No
///   padding, gap or children — those belong to `content`, so
///   they scroll with it and the bottom padding is reachable.
/// - `content` carries padding/gap/alignment/text styles and
///   the actual children. It is laid out at its natural height
///   (`flex_none` + `min_h_full`): sections keep their real
///   height and overflow the viewport instead of shrinking,
///   while short content still fills the viewport so empty
///   states and `flex_1` children behave as before.
///
/// The scrollbar overlays the frame's right edge: thumb size is
/// the visible fraction, thumb position is the scroll offset,
/// both painted from the live handle in the same frame (canvas,
/// not last frame's layout). Dragging the thumb scrolls;
/// clicking the track jumps the thumb to the click. When the
/// content fits, nothing is painted.
pub(crate) fn scroll_area<E>(state: &ScrollState, frame: Div, content: E) -> Div
where
    E: Styled + IntoElement,
{
    let viewport = div()
        .id(state.id.clone())
        .flex()
        .flex_col()
        .flex_1()
        .min_h(px(0.))
        .min_w(px(0.))
        .w_full()
        .overflow_y_scroll()
        .track_scroll(&state.handle)
        .child(content.flex().flex_col().flex_none().min_h_full().w_full());

    frame
        .relative()
        .flex()
        .flex_col()
        .child(viewport)
        .child(scrollbar(state))
}

impl crate::shell::Shell {
    /// The persistent scroll state for the region with element
    /// id `id`, created on first render (issue #121). Pass the
    /// result to `scroll_area`; the id must name one rendered
    /// instance — regions rendered twice key by instance
    /// (`files-list-local`/`-remote`, `snippet-output-{n}`).
    pub(crate) fn scroll_state(&self, id: &str) -> ScrollState {
        self.scroll_states
            .borrow_mut()
            .entry(id.to_string())
            .or_insert_with(|| ScrollState::new(SharedString::from(id.to_string())))
            .clone()
    }

    /// Like `scroll_state`, but the overlay scrollbar drives a
    /// `uniform_list`'s base handle (issue #89). The registry
    /// entry persists hover/drag cells across renders; the
    /// handle is captured on first render, so each id must keep
    /// the same list handle for its lifetime.
    pub(crate) fn virtual_scroll_state(
        &self,
        id: &str,
        handle: &gpui::UniformListScrollHandle,
    ) -> ScrollState {
        self.scroll_states
            .borrow_mut()
            .entry(id.to_string())
            .or_insert_with(|| {
                ScrollState::with_handle(
                    SharedString::from(id.to_string()),
                    handle.0.borrow().base_handle.clone(),
                )
            })
            .clone()
    }
}

/// The overlay scrollbar track + thumb for [`scroll_area`].
fn scrollbar(state: &ScrollState) -> Stateful<Div> {
    let paint_handle = state.handle.clone();
    let paint_hovered = state.hovered.clone();
    let paint_grab = state.grab.clone();
    let down_state = state.clone();
    let up_state = state.clone();
    let up_out_state = state.clone();
    let drag_state = state.clone();
    let hover_state = state.clone();
    let drag_id = state.id.clone();

    div()
        .id((ElementId::from(state.id.clone()), "scrollbar"))
        .role(Role::ScrollBar)
        .aria_label("Scroll")
        .absolute()
        .top(px(0.))
        .bottom(px(0.))
        .right(px(0.))
        .w(px(SCROLLBAR_TRACK_W))
        .cursor_pointer()
        .on_hover(move |hovered, window, _| {
            hover_state.hovered.set(*hovered);
            window.refresh();
        })
        .on_mouse_down(
            MouseButton::Left,
            move |event: &MouseDownEvent, window, _| {
                let handle = &down_state.handle;
                let bounds = handle.bounds();
                let viewport = bounds.size.height.as_f32();
                let max_offset = handle.max_offset().y.as_f32();
                let Some(geometry) =
                    scrollbar_geometry(viewport, viewport, max_offset, handle.offset().y.as_f32())
                else {
                    return;
                };
                // Track coordinates: the track spans the frame,
                // which is the viewport's height.
                let y = event.position.y.as_f32() - bounds.origin.y.as_f32();
                let grab =
                    if y >= geometry.thumb_top && y <= geometry.thumb_top + geometry.thumb_height {
                        // Grabbed the thumb: keep the grab point.
                        y - geometry.thumb_top
                    } else {
                        // Clicked the track: jump so the thumb
                        // centers on the click, then drag from there.
                        let thumb_top = y - geometry.thumb_height / 2.0;
                        handle.set_offset(Point::new(
                            handle.offset().x,
                            px(scrollbar_offset_for_thumb_top(
                                viewport, viewport, max_offset, thumb_top,
                            )),
                        ));
                        geometry.thumb_height / 2.0
                    };
                down_state.grab.set(Some(grab));
                window.refresh();
            },
        )
        .on_mouse_up(MouseButton::Left, move |_, window, _| {
            up_state.grab.set(None);
            window.refresh();
        })
        .on_mouse_up_out(MouseButton::Left, move |_, window, _| {
            up_out_state.grab.set(None);
            window.refresh();
        })
        .on_drag(ScrollbarDrag { id: drag_id }, |_, _, _, cx| {
            cx.new(|_| ScrollbarGhost)
        })
        .on_drag_move(move |event: &DragMoveEvent<ScrollbarDrag>, window, cx| {
            if event.drag(cx).id != drag_state.id {
                return;
            }
            let Some(grab) = drag_state.grab.get() else {
                return;
            };
            let handle = &drag_state.handle;
            let bounds = handle.bounds();
            let viewport = bounds.size.height.as_f32();
            let max_offset = handle.max_offset().y.as_f32();
            let y = event.event.position.y.as_f32() - bounds.origin.y.as_f32();
            handle.set_offset(Point::new(
                handle.offset().x,
                px(scrollbar_offset_for_thumb_top(
                    viewport,
                    viewport,
                    max_offset,
                    y - grab,
                )),
            ));
            window.refresh();
        })
        .child(
            canvas(
                |_, _, _| (),
                move |bounds: Bounds<gpui::Pixels>, _, window, _| {
                    let viewport = paint_handle.bounds().size.height.as_f32();
                    let Some(geometry) = scrollbar_geometry(
                        bounds.size.height.as_f32(),
                        viewport,
                        paint_handle.max_offset().y.as_f32(),
                        paint_handle.offset().y.as_f32(),
                    ) else {
                        return;
                    };
                    let active = paint_hovered.get() || paint_grab.get().is_some();
                    // Track: a faint rail so the scrollable
                    // extent reads even before the thumb is found.
                    let rail_w = if active { 8.0 } else { 6.0 };
                    let rail_x = bounds.origin.x + px((bounds.size.width.as_f32() - rail_w) / 2.0);
                    window.paint_quad(gpui::quad(
                        Bounds::new(
                            point(rail_x, bounds.origin.y + px(SCROLLBAR_INSET)),
                            size(px(rail_w), bounds.size.height - px(SCROLLBAR_INSET * 2.0)),
                        ),
                        px(rail_w / 2.0),
                        tint(text_muted(), 0.14),
                        px(0.),
                        tint(text_muted(), 0.0),
                        gpui::BorderStyle::Solid,
                    ));
                    window.paint_quad(gpui::quad(
                        Bounds::new(
                            point(rail_x, bounds.origin.y + px(geometry.thumb_top)),
                            size(px(rail_w), px(geometry.thumb_height)),
                        ),
                        px(rail_w / 2.0),
                        tint(text_muted(), if active { 0.75 } else { 0.5 }),
                        px(0.),
                        tint(text_muted(), 0.0),
                        gpui::BorderStyle::Solid,
                    ));
                },
            )
            .size_full(),
        )
}

#[cfg(test)]
mod tests {
    use super::{
        clamp_cursor, field_caret, input_selection_for, scrollbar_geometry,
        scrollbar_offset_for_thumb_top, set_current_input_key, set_input_modifiers, single_line,
        take_pending_input_copy, text_edit,
    };

    #[test]
    fn single_line_collapses_newlines_and_cr() {
        assert_eq!(
            single_line(
                "Monitoring collector failed: trap: PIPE\r: bad trap\nsh: 11: Syntax error"
            ),
            "Monitoring collector failed: trap: PIPE : bad trap sh: 11: Syntax error"
        );
        assert_eq!(single_line("  one   two\tthree "), "one two three");
        assert_eq!(single_line(""), "");
    }

    #[test]
    fn text_edit_inserts_and_erases_at_cursor() {
        let mut buf = "hello world".to_string();
        let mut cursor = 5;
        assert_eq!(text_edit(&mut buf, &mut cursor, "x", Some(",")), Some(true));
        assert_eq!(buf, "hello, world");
        assert_eq!(cursor, 6);
        // Backspace erases before the cursor, Delete after it.
        assert_eq!(
            text_edit(&mut buf, &mut cursor, "backspace", None),
            Some(true)
        );
        assert_eq!(buf, "hello world");
        assert_eq!(cursor, 5);
        assert_eq!(text_edit(&mut buf, &mut cursor, "delete", None), Some(true));
        assert_eq!(buf, "helloworld");
        assert_eq!(cursor, 5);
    }

    #[test]
    fn text_edit_moves_by_char_and_clamps() {
        // Multi-byte chars: cursor steps whole characters.
        let mut buf = "aé€b".to_string();
        let mut cursor = buf.len();
        assert_eq!(text_edit(&mut buf, &mut cursor, "left", None), Some(false));
        assert_eq!(cursor, 6);
        assert_eq!(text_edit(&mut buf, &mut cursor, "left", None), Some(false));
        assert_eq!(cursor, 3);
        assert_eq!(text_edit(&mut buf, &mut cursor, "home", None), Some(false));
        assert_eq!(cursor, 0);
        // At the edges movement/erase are handled no-ops.
        assert_eq!(text_edit(&mut buf, &mut cursor, "left", None), Some(false));
        assert_eq!(
            text_edit(&mut buf, &mut cursor, "backspace", None),
            Some(false)
        );
        assert_eq!(text_edit(&mut buf, &mut cursor, "end", None), Some(false));
        assert_eq!(cursor, buf.len());
        assert_eq!(
            text_edit(&mut buf, &mut cursor, "delete", None),
            Some(false)
        );
        // Non-editing keys fall through to the caller.
        assert_eq!(text_edit(&mut buf, &mut cursor, "enter", None), None);
        assert_eq!(text_edit(&mut buf, &mut cursor, "tab", None), None);
        // A stale cursor past the end (field cleared) clamps.
        let mut buf = "ab".to_string();
        let mut cursor = 99;
        assert_eq!(
            text_edit(&mut buf, &mut cursor, "backspace", None),
            Some(true)
        );
        assert_eq!(buf, "a");
        assert_eq!(clamp_cursor("é", 1), 0);
        assert_eq!(field_caret(2, 0, 1, "hello"), 5);
        assert_eq!(field_caret(2, 1, 1, "hello"), 2);
    }

    #[test]
    fn text_selection_keyboard() {
        set_current_input_key(Some("test-field-0".into()));
        let mut buf = "hello world".to_string();
        let mut cursor = 5;
        set_input_modifiers(true, false);
        text_edit(&mut buf, &mut cursor, "right", None);
        text_edit(&mut buf, &mut cursor, "right", None);
        assert_eq!(input_selection_for("test-field-0"), Some((5, 7)));
        set_input_modifiers(false, true);
        text_edit(&mut buf, &mut cursor, "c", None);
        assert_eq!(take_pending_input_copy().as_deref(), Some(" w"));
        set_input_modifiers(false, false);
        text_edit(&mut buf, &mut cursor, "x", Some("X"));
        assert_eq!(buf, "helloXorld");
        set_input_modifiers(false, true);
        text_edit(&mut buf, &mut cursor, "a", None);
        assert_eq!(input_selection_for("test-field-0"), Some((0, buf.len())));
        set_input_modifiers(false, false);
        set_current_input_key(None);
    }

    #[test]
    fn scrollbar_hidden_when_content_fits() {
        // No scrollable distance (or no layout yet): no thumb.
        assert_eq!(scrollbar_geometry(400., 400., 0., 0.), None);
        assert_eq!(scrollbar_geometry(400., 0., 100., 0.), None);
        assert_eq!(scrollbar_geometry(0., 400., 100., 0.), None);
    }

    #[test]
    fn scrollbar_thumb_size_is_visible_fraction() {
        // Viewport 400 of 800 content: thumb is half the usable
        // track (400 - 2*2 inset), at the top when unscrolled.
        let top = scrollbar_geometry(400., 400., 400., 0.).unwrap();
        assert_eq!(top.thumb_height, 198.);
        assert_eq!(top.thumb_top, 2.);
        // Halfway (offset -200 of 400): thumb centered in travel.
        let mid = scrollbar_geometry(400., 400., 400., -200.).unwrap();
        assert_eq!(mid.thumb_top, 2. + (396. - 198.) / 2.);
        // Fully scrolled: thumb bottom flush with the inset.
        let bottom = scrollbar_geometry(400., 400., 400., -400.).unwrap();
        assert_eq!(bottom.thumb_top + bottom.thumb_height, 398.);
        // Overscroll clamps instead of leaving the track.
        let over = scrollbar_geometry(400., 400., 400., -999.).unwrap();
        assert_eq!(over, bottom);
    }

    #[test]
    fn scrollbar_thumb_has_minimum_size() {
        // 400 viewport over 40_000 content: fraction is ~4px,
        // clamped to the 28px minimum; position still spans the
        // full travel.
        let top = scrollbar_geometry(400., 400., 39_600., 0.).unwrap();
        assert_eq!(top.thumb_height, 28.);
        assert_eq!(top.thumb_top, 2.);
        let bottom = scrollbar_geometry(400., 400., 39_600., -39_600.).unwrap();
        assert_eq!(bottom.thumb_top, 398. - 28.);
    }

    #[test]
    fn scrollbar_drag_mapping_round_trips() {
        // Offset -> thumb top -> offset is the identity across
        // the range, including the minimum-thumb case.
        for (viewport, max_offset) in [(400., 400.), (400., 39_600.), (168., 900.), (600., 40.)] {
            for offset in [0., -max_offset / 3., -max_offset] {
                let geometry = scrollbar_geometry(viewport, viewport, max_offset, offset).unwrap();
                let back = scrollbar_offset_for_thumb_top(
                    viewport,
                    viewport,
                    max_offset,
                    geometry.thumb_top,
                );
                assert!(
                    (back - offset).abs() < 0.01,
                    "viewport {viewport} max {max_offset} offset {offset} -> {back}"
                );
            }
        }
        // Dragging past either end clamps to the scroll range.
        assert_eq!(scrollbar_offset_for_thumb_top(400., 400., 400., -50.), 0.);
        assert_eq!(
            scrollbar_offset_for_thumb_top(400., 400., 400., 999.),
            -400.
        );
        // Not scrollable: drags are no-ops.
        assert_eq!(scrollbar_offset_for_thumb_top(400., 400., 0., 100.), 0.);
    }
}
