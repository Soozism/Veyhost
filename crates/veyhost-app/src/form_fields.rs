//! Shared form primitives (issue #79: slice out of the
//! `forms.rs` god object): the dialog shell, labelled field,
//! secret-visibility toggle/row, inline error line and choice
//! chip every form surface composes. `forms.rs` re-exports the
//! public names, so existing `crate::forms::{form_field, …}`
//! call sites are unchanged.

use std::time::Duration;

use gpui::{
    Animation, AnimationExt, App, Div, ElementId, FontWeight, MouseButton, MouseDownEvent, Role,
    SharedString, Window, canvas, div, ease_out_quint, prelude::*, px, rgb,
};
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

/// Right sidebar panel shell (Termius Host Details pattern):
/// a 400px full-height panel docked to the right edge over a
/// light scrim, sliding in from the right. Clicking anywhere
/// outside the panel closes it; clicks inside never reach the
/// scrim. The header (with its close button) is the caller's.
pub(crate) fn side_panel_shell(
    body: Div,
    on_close: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
) -> Div {
    div()
        .absolute()
        .inset_0()
        .bg(scrim())
        .occlude()
        .on_mouse_down(MouseButton::Left, on_close)
        .child(
            div()
                .id("host-form-side-panel")
                .absolute()
                .top_0()
                .right_0()
                .bottom_0()
                .w(px(400.))
                .flex()
                .flex_col()
                .bg(rgb(popover()))
                .border_l_1()
                .border_color(stroke_strong())
                .shadow_lg()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(body.flex_1().min_h(px(0.)))
                .with_animation(
                    "host-form-side-panel-in",
                    Animation::new(Duration::from_millis(motion::BASE))
                        .with_easing(ease_out_quint()),
                    |panel, delta| panel.right(px(-400.0 * (1.0 - delta))).opacity(delta),
                ),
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
    let key = format!("{}-{}", id.0, id.1);
    let selection = input_selection_for(&key);
    let display_text: String = if masked && !value.is_empty() {
        "•".repeat(value.chars().count())
    } else {
        value.to_string()
    };
    let display = if value.is_empty() {
        input_text(value, placeholder_text, caret)
    } else {
        let map_pos = |pos: usize| -> usize {
            if masked {
                value[..clamp_cursor(value, pos)].chars().count() * "•".len()
            } else {
                clamp_cursor(value, pos)
            }
        };
        caret_text_sel(
            &display_text,
            caret.map(map_pos),
            selection.map(|(a, h)| (map_pos(a), map_pos(h))),
        )
    };
    let font_px = scaled(type_scale::BODY);
    let (key_down, key_move, key_up, key_bounds) =
        (key.clone(), key.clone(), key.clone(), key.clone());
    let (disp_down, disp_move, disp_up) = (
        display_text.clone(),
        display_text.clone(),
        display_text.clone(),
    );
    let (val_down, val_move, val_up) = (value.to_string(), value.to_string(), value.to_string());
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
                .relative()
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
                .text_size(px(font_px))
                .cursor_text()
                .on_mouse_down(MouseButton::Left, move |event, window, _cx| {
                    input_mouse(
                        &key_down,
                        &disp_down,
                        &val_down,
                        masked,
                        0,
                        event.position,
                        window,
                        font_px,
                    );
                    window.refresh();
                })
                .on_mouse_move(move |event, window, _cx| {
                    if event.pressed_button == Some(MouseButton::Left) {
                        input_mouse(
                            &key_move,
                            &disp_move,
                            &val_move,
                            masked,
                            1,
                            event.position,
                            window,
                            font_px,
                        );
                        window.refresh();
                    }
                })
                .on_mouse_up(MouseButton::Left, move |event, window, _cx| {
                    input_mouse(
                        &key_up,
                        &disp_up,
                        &val_up,
                        masked,
                        2,
                        event.position,
                        window,
                        font_px,
                    );
                    window.refresh();
                })
                .child(div().flex_1().min_w(px(0.)).child(display))
                .child(
                    canvas(
                        |_, _, _| (),
                        move |bounds, _, _, _| {
                            register_input_bounds(
                                &key_bounds,
                                bounds.origin.x.as_f32() + 12.0,
                                bounds.size.width.as_f32(),
                            );
                        },
                    )
                    .absolute()
                    .inset_0(),
                ),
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
