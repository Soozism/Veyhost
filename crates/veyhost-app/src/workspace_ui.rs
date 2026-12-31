//! Workspace screen primitives (design/workspace audit).
//!
//! Every host-workspace section — Terminal, Files/Editor/Git,
//! Monitor, Docker, Services, Logs, Network, Ops — composes
//! these instead of re-drawing its own chrome, so hierarchy,
//! spacing, density and states stay one system:
//!
//! - one page inset (`space::PAGE`) aligning header, tab row,
//!   toolbars, tables and state pages on the same spine;
//! - one sub-view switcher language (tinted selection, never a
//!   second filled primary competing with the view's action);
//! - one banner, one table-empty row, one section header and
//!   one centered state composition for empty / loading /
//!   error / not-connected, each with the next action left to
//!   the caller as a child;
//! - tokens only: no literal size, radius or color here either.
//!
//! Scrolling is not re-invented here: sections use
//! `components::scroll_area` / `virtual_scroll_area`, the one
//! visible-scrollbar contract (issue #121).

use gpui::{Div, ElementId, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::theme::*;

/// Page column for a workspace section: fills the workspace,
/// carries the shared page inset and section rhythm. Sections
/// that scroll put this inside `scroll_area`; sections with
/// their own table scroll frame keep the inset on their
/// toolbar/table rows instead (same spine, either way).
pub(crate) fn ws_page() -> Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h(px(0.))
        .min_w(px(0.))
        .px(px(space::PAGE))
        .pb(px(space::LG))
        .gap(px(space::MD))
}

/// Toolbar row above a table/list: search and filters left,
/// status chips next, actions right (caller adds the spacer).
/// Wraps instead of squeezing controls at narrow widths.
pub(crate) fn ws_toolbar() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(space::SM))
        .flex_shrink_0()
}

/// Muted keyboard-hint / provenance line at a toolbar's end.
/// Hints are the lowest hierarchy level: caption size, faint,
/// never competing with status or actions.
pub(crate) fn ws_hint(text: impl Into<SharedString>) -> Div {
    div()
        .flex_shrink_0()
        .text_size(px(scaled(type_scale::CAPTION)))
        .text_color(rgb(text_faint()))
        .child(text.into())
}

/// Sub-view switcher row (Files SFTP/Git/Editor, Docker
/// containers/images/…, Ops filters). One row, one rhythm.
pub(crate) fn ws_subtab_bar() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(space::XS))
        .flex_shrink_0()
}

/// One sub-view tab. Selection is a tint + semibold + accent
/// icon — color is never the only signal — and the unselected
/// state stays quiet so the view's one primary action wins.
/// `id` follows the uniqueness rule of `components` buttons.
pub(crate) fn ws_subtab(
    id: impl Into<ElementId>,
    label: String,
    aria_label: String,
    ic: Option<IconName>,
    selected: bool,
) -> Stateful<Div> {
    let mut tab = div()
        .id(id)
        .role(Role::Tab)
        .aria_selected(selected)
        .aria_label(SharedString::from(aria_label))
        .flex()
        .items_center()
        .gap(px(space::SM))
        .h(px(density::TOOLBAR))
        .px(px(space::MD))
        .rounded(px(radius::CONTROL))
        .cursor_pointer()
        .flex_shrink_0()
        .text_size(px(scaled(type_scale::META)))
        .font_weight(if selected {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::NORMAL
        })
        .when(selected, |el| {
            el.bg(tint(accent(), 0.14)).text_color(rgb(text()))
        })
        .when(!selected, |el| {
            el.text_color(rgb(text_secondary()))
                .hover(|el| el.bg(hover()))
        })
        .active(|el| el.bg(pressed()));
    if let Some(ic) = ic {
        tab = tab.child(icon(
            ic,
            icon_size::SMALL,
            if selected { accent() } else { text_muted() },
        ));
    }
    tab.child(label)
}

/// Filter pill (Services state filter, log priority, …). Same
/// selection language as sub-tabs — the old filled-accent pill
/// read as a second primary button in every toolbar.
pub(crate) fn ws_filter_pill(
    id: impl Into<ElementId>,
    label: String,
    active: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.clone()))
        .aria_selected(active)
        .flex()
        .items_center()
        .h(px(density::TOOLBAR))
        .px(px(space::MD))
        .rounded_full()
        .cursor_pointer()
        .flex_shrink_0()
        .border_1()
        .text_size(px(scaled(type_scale::META)))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::NORMAL
        })
        .when(active, |el| {
            el.bg(tint(accent(), 0.14))
                .border_color(tint(accent(), 0.45))
                .text_color(rgb(text()))
        })
        .when(!active, |el| {
            el.bg(rgb(surface()))
                .border_color(stroke())
                .text_color(rgb(text_secondary()))
                .hover(|el| el.bg(rgb(raised())))
        })
        .active(|el| el.bg(pressed()))
        .child(label)
}

/// Status banner above a section's content (stale, paused,
/// disconnected, collector/daemon error, broadcast). Message
/// wraps in full — never clipped — and the caller appends its
/// recovery action as a child after the message.
pub(crate) fn ws_banner(color: u32, ic: IconName, message: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_shrink_0()
        .items_start()
        .gap(px(space::SM))
        .px(px(space::LG))
        .py(px(space::SM))
        .rounded(px(radius::CONTROL))
        .bg(tint(color, 0.12))
        .border_1()
        .border_color(tint(color, 0.4))
        .text_size(px(scaled(type_scale::BODY)))
        .text_color(rgb(text()))
        .child(
            div()
                .flex_shrink_0()
                .pt(px(1.))
                .child(icon(ic, icon_size::MEDIUM, color)),
        )
        .child(div().flex_1().min_w(px(0.)).child(message))
}

/// Centered state composition: empty, loading, error and
/// not-connected all read the same way — icon tile, subtitle,
/// one muted explanation at a reading measure — with the next
/// action appended by the caller. `color` tints the tile by
/// state (muted = nothing wrong, danger = failure, info =
/// waiting); the title text carries the meaning, not color.
pub(crate) fn ws_state(
    ic: IconName,
    color: u32,
    title: impl Into<SharedString>,
    body: impl IntoElement,
) -> Div {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(space::MD))
        .px(px(space::PAGE))
        .pb(px(space::PAGE))
        .min_h(px(0.))
        .child(
            div()
                .flex()
                .items_center()
                .justify_center()
                .size(px(density::STATE_TILE))
                .rounded(px(radius::HERO))
                .bg(tint(color, 0.14))
                .border_1()
                .border_color(tint(color, 0.3))
                .child(icon(ic, icon_size::STATE, color)),
        )
        .child(
            div()
                .text_size(px(scaled(type_scale::SUBTITLE)))
                .font_weight(FontWeight::SEMIBOLD)
                .text_center()
                .child(title.into()),
        )
        .child(
            div()
                .w_full()
                .max_w(px(density::STATE_MEASURE))
                .min_w(px(0.))
                .text_size(px(scaled(type_scale::BODY)))
                .text_color(rgb(text_muted()))
                .text_center()
                .child(body),
        )
}

/// Empty row inside a table card: one muted line at row
/// density, saying what is absent (or what the filter hid).
pub(crate) fn ws_table_empty(message: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .items_center()
        .justify_center()
        .min_h(px(density::ROW * 2.0))
        .px(px(space::LG))
        .text_size(px(scaled(type_scale::BODY)))
        .text_color(rgb(text_muted()))
        .text_center()
        .child(message.into())
}

/// Section header inside a scrolling page (Network tables,
/// Ops-center groups, Git panels): icon + section title +
/// optional count chip, one step above card content and one
/// below the workspace title.
pub(crate) fn ws_section_header(ic: IconName, title: &str, count: Option<usize>) -> Div {
    let mut header = div()
        .flex()
        .items_center()
        .gap(px(space::SM))
        .flex_shrink_0()
        .child(icon(ic, icon_size::MEDIUM, text_secondary()))
        .child(
            div()
                .text_size(px(scaled(type_scale::SECTION)))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.to_string()),
        );
    if let Some(count) = count {
        header = header.child(chip(count.to_string(), info()));
    }
    header
}

/// Data-row base for workspace tables/lists: shared inset,
/// gap and minimum height so rows align across sections.
/// Selection/hover treatment stays with the caller (it owns
/// the state), on top of this spine.
pub(crate) fn ws_row() -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(space::SM))
        .min_h(px(density::ROW))
        .px(px(space::LG))
        .py(px(space::XS))
}

/// Vertical divider between toolbar control groups.
pub(crate) fn ws_toolbar_divider() -> Div {
    div()
        .w(px(1.))
        .h(px(space::LG))
        .flex_shrink_0()
        .bg(stroke_strong())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn density_and_type_scales_are_ordered() {
        assert!(density::ROW_COMPACT < density::ROW);
        assert_eq!(density::ROW, density::TOOLBAR);
        assert!(space::XS < space::SM && space::SM < space::MD);
        assert!(space::MD < space::LG && space::LG < space::PAGE);
        assert!(space::PAGE < space::XL && space::XL < space::XXL);
        assert!(type_scale::MICRO < type_scale::CAPTION);
        assert!(type_scale::CAPTION < type_scale::META);
        assert!(type_scale::META < type_scale::BODY);
        assert!(type_scale::SECTION < type_scale::HEADING);
        assert!(type_scale::HEADING < type_scale::SUBTITLE);
        assert!(type_scale::SUBTITLE < type_scale::TITLE);
        assert!(radius::SMALL < radius::CONTROL);
        assert!(radius::CONTROL < radius::CARD && radius::CARD < radius::PANEL);
    }
}
