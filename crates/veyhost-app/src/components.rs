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

use crate::charts;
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

/// Search/filter field. Real input: focus it and type; the shell routes
/// keystrokes into the bound query and filters the list live.
pub(crate) fn search_field(
    id: &'static str,
    handle: &FocusHandle,
    query: &str,
    placeholder_text: &'static str,
    width: f32,
    show_shortcut: bool,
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
            .cursor_pointer()
            .child(icon(IconName::Search, 14., text_muted()))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .truncate()
                    .when(query.is_empty(), |el| {
                        el.text_color(rgb(placeholder())).child(placeholder_text)
                    })
                    .when(!query.is_empty(), |el| {
                        el.text_color(rgb(text())).child(query.to_string())
                    }),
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

pub(crate) fn chart_card(title: &str, sub: &str, color: u32, series: Vec<Option<f32>>) -> Div {
    card()
        .flex()
        .flex_col()
        .flex_1()
        .min_w(px(0.))
        .overflow_hidden()
        .child(
            div()
                .flex()
                .items_baseline()
                .gap_2()
                .px_4()
                .pt_3()
                .child(
                    div()
                        .text_size(px(type_scale::BODY_STRONG))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title.to_string()),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(rgb(text_muted()))
                        .child(sub.to_string()),
                )
                .child(div().flex_1())
                .child(dot(color, 8.)),
        )
        .child(charts::flow_chart(series, color, 118.))
}

pub(crate) fn summary_card(ic: IconName, color: u32, label: &str, value: String) -> Div {
    card()
        .flex()
        .items_center()
        .gap_3()
        .flex_1()
        .min_w(px(0.))
        .px_4()
        .py_3()
        .child(
            div()
                .flex()
                .items_center()
                .justify_center()
                .size(px(36.))
                .rounded(px(radius::CARD))
                .bg(tint(color, 0.15))
                .child(icon(ic, 18., color)),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .min_w(px(0.))
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(text_muted()))
                        .child(label.to_string()),
                )
                .child(
                    div()
                        .text_size(px(type_scale::BODY_STRONG))
                        .font_weight(FontWeight::SEMIBOLD)
                        .truncate()
                        .child(value),
                ),
        )
}

pub(crate) fn usage_cell(fraction: f32, color: u32, w: f32) -> Div {
    div()
        .w(px(w))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_size(px(type_scale::META))
                .text_color(rgb(text_secondary()))
                .child(format!("{:.0}%", fraction * 100.0)),
        )
        .child(meter(fraction, color, px(w - 24.)))
}

#[cfg(test)]
mod tests {
    use super::single_line;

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
}
