//! Product components: buttons, icon buttons, search fields, table
//! primitives and cards. Built once with their full state set (hover,
//! focus-visible ring, pressed) so screens compose them instead of
//! re-drawing controls. One primary action per view; destructive actions
//! use the danger variant and always confirm.

use gpui::{
    AnyView, App, Context, Div, ElementId, FocusHandle, FontWeight, Render, Role, SharedString,
    Stateful, Window, div, prelude::*, px, rgb,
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
            .rounded(px(6.))
            .bg(rgb(popover()))
            .border_1()
            .border_color(stroke_strong())
            .text_size(px(type_scale::META))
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
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.to_string()))
        .flex()
        .items_center()
        .gap_2()
        .px(px(12.))
        .py(px(7.))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .text_size(px(12.5))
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
        .hover(|el| el.bg(rgb(raised())))
        .active(|el| el.bg(pressed()))
        .child(icon(
            ic,
            15.,
            match variant {
                ButtonVariant::Primary => on_accent(),
                ButtonVariant::Secondary => text_secondary(),
                ButtonVariant::Danger => danger(),
            },
        ))
        .child(label.to_string())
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
        .size(px(size))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .hover(|el| el.bg(rgb(surface())))
        .active(|el| el.bg(pressed()))
        .child(icon(ic, 16., text_secondary()))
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
        .size(px(28.))
        .rounded(px(7.))
        .cursor_pointer()
        .when(destructive, |el| el.hover(|el| el.bg(tint(danger(), 0.16))))
        .when(!destructive, |el| el.hover(|el| el.bg(pressed())))
        .active(|el| el.bg(pressed()))
        .child(icon(
            ic,
            15.,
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
        .px(px(10.))
        .py(px(6.))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .bg(rgb(surface()))
        .border_1()
        .border_color(stroke())
        .text_size(px(type_scale::META))
        .text_color(rgb(text_secondary()))
        .hover(|el| el.bg(rgb(raised())))
        .active(|el| el.bg(pressed()))
        .child(icon(ic, 14., text_secondary()))
        .child(label.to_string())
}

/// Clamp a byte-index text cursor into `text`, snapping back
/// to a char boundary. Every cursor in the app is a byte
/// index into its field's string; this is the one place that
/// keeps a stale cursor (field cleared, shorter value loaded)
/// from splitting a multi-byte character.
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
    focus_ring(
        div()
            .id(id)
            .role(Role::TextInput)
            .aria_label(placeholder_text)
            .flex()
            .items_center()
            .gap_2()
            .w(px(width))
            .px_3()
            .py(px(6.))
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .text_size(px(12.5))
            .cursor_text()
            .child(icon(IconName::Search, 14., text_muted()))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(input_text(query, placeholder_text, caret)),
            )
            .when(show_shortcut, |el| {
                el.child(
                    div()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded(px(5.))
                        .bg(pressed())
                        .text_size(px(10.5))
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
        .px_4()
        .py_2()
        .bg(rgb(inset()))
        .border_y_1()
        .border_color(stroke())
        .text_size(px(type_scale::CAPTION))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(text_faint()));
    for (label, w) in cols {
        row = row.child(if *w == 0. {
            div().flex_1().child(label.to_string())
        } else {
            div().w(px(*w)).child(label.to_string())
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

#[cfg(test)]
mod tests {
    use super::{clamp_cursor, field_caret, single_line, text_edit};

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
}
