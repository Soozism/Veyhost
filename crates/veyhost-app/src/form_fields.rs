//! Shared form primitives (issue #79: slice out of the
//! `forms.rs` god object): the dialog shell, labelled field,
//! secret-visibility toggle/row, inline error line and choice
//! chip every form surface composes. `forms.rs` re-exports the
//! public names, so existing `crate::forms::{form_field, …}`
//! call sites are unchanged.

use gpui::{Div, ElementId, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::theme::*;

pub(crate) fn dialog_shell(width: f32, body: Div) -> Div {
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(scrim())
        .child(
            body.w(px(width))
                .p_5()
                .rounded(px(radius::PANEL))
                .bg(rgb(popover()))
                .border_1()
                .border_color(stroke_strong()),
        )
}

/// One labelled text field. The label is always visible; the placeholder is
/// only a hint. Masked fields show bullets, never the secret.
/// `caret` is the cursor byte index into `value`, `Some` only
/// while this is the form's active field; masked fields map it
/// to the bullet after the same number of characters.
#[allow(clippy::too_many_arguments)]
pub(crate) fn form_field(
    id: (&'static str, usize),
    label: &str,
    value: &str,
    placeholder_text: &str,
    active: bool,
    masked: bool,
    caret: Option<usize>,
) -> gpui::Stateful<Div> {
    let display = if masked && !value.is_empty() {
        let bullets = "•".repeat(value.chars().count());
        let bullet_caret =
            caret.map(|pos| value[..clamp_cursor(value, pos)].chars().count() * "•".len());
        caret_text(&bullets, bullet_caret)
    } else {
        input_text(value, placeholder_text, caret)
    };
    div()
        .id(id)
        .role(Role::TextInput)
        .aria_label(SharedString::from(label.to_string()))
        .flex()
        .flex_col()
        .gap_1()
        .child(caption(label))
        .child(
            div()
                .flex()
                .items_center()
                .px_3()
                .py(px(8.))
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .border_1()
                .border_color(if active {
                    rgb(focus_ring_color())
                } else {
                    stroke()
                })
                .text_size(px(scaled(type_scale::BODY)))
                .cursor_text()
                .child(div().flex_1().min_w(px(0.)).child(display)),
        )
}

/// Show/hide eye toggle for a secret field (issue #34): one
/// pattern everywhere — host form, connect prompt, vault gate,
/// identity form. `id` is unique per rendered instance; the
/// accessible name names the secret ("Show password" /
/// "Hide passphrase" / "Show recovery key"). Callers attach the
/// click that flips their visibility flag; every flag starts
/// masked and resets on lock/close/submit/form switch.
pub(crate) fn visibility_toggle(
    id: &'static str,
    shown: bool,
    noun: &'static str,
) -> gpui::Stateful<Div> {
    icon_button(
        id,
        if shown {
            IconName::EyeOff
        } else {
            IconName::Eye
        },
        &format!("{} {noun}", if shown { "Hide" } else { "Show" }),
        34.,
    )
}

/// Lay a secret field and its eye toggle out as one row, the
/// toggle bottom-aligned with the input box.
pub(crate) fn secret_field_row(field: gpui::Stateful<Div>, toggle: gpui::Stateful<Div>) -> Div {
    div()
        .flex()
        .items_end()
        .gap_2()
        .child(div().flex_1().child(field))
        .child(toggle)
}

pub(crate) fn error_line(error: &Option<String>) -> Option<Div> {
    error.as_ref().map(|message| {
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(tint(danger(), 0.14))
            .text_size(px(scaled(type_scale::META)))
            .text_color(rgb(danger()))
            .child(icon(IconName::CircleAlert, 14., danger()))
            .child(message.clone())
    })
}

/// A selectable chip (identity choice, group suggestion, kind selector).
/// `id` must be unique per rendered instance (see `components::action_button`):
/// two identities can share a display label, so the label is never the id.
pub(crate) fn choice_chip(
    id: impl Into<ElementId>,
    label: String,
    active: bool,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.clone()))
        .px(px(10.))
        .py(px(5.))
        .rounded_full()
        .cursor_pointer()
        .border_1()
        .text_size(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .when(active, |el| {
            el.bg(rgb(accent_deep()))
                .border_color(rgb(accent_deep()))
                .text_color(rgb(on_accent()))
        })
        .when(!active, |el| {
            el.bg(rgb(surface()))
                .border_color(stroke())
                .text_color(rgb(text_secondary()))
        })
        .hover(|el| el.bg(rgb(raised())))
        .child(label)
}
