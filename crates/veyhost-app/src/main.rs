//! Veyhost desktop shell (GPUI).
//!
//! Layout follows the Argus / RustyFiles direction from `docs/design.md`:
//! a narrow navigation rail, a contextual host sidebar, a workspace area
//! with per-host sub-tabs, and a live status bar. This foundation renders
//! the shell with empty states only — no invented hosts or fake metrics.
//! All I/O will live on Tokio tasks outside the UI thread; the UI renders
//! snapshots.

use gpui::{
    App, Bounds, Context, Window, WindowBounds, WindowOptions, div, prelude::*, px, rgb, size,
};
use gpui_platform::application;

// Palette: dark Fluent-style surfaces. Final theming (light/dark, system
// accent, Mica on Windows) is its own issue; these constants keep the shell
// coherent until then.
const BG: u32 = 0x1b1e24;
const SURFACE: u32 = 0x23272f;
const SURFACE_RAISED: u32 = 0x2a2f38;
const BORDER: u32 = 0x343a45;
const TEXT: u32 = 0xe6e9ee;
const TEXT_MUTED: u32 = 0x9aa3b2;
const ACCENT: u32 = 0x4f8cff;

const RAIL_ITEMS: [&str; 8] = [
    "Hosts", "Files", "Monitor", "Docker", "Snippets", "Keys", "Tunnels", "Settings",
];

const WORKSPACE_TABS: [&str; 7] = [
    "Terminal", "Files", "Monitor", "Docker", "Services", "Logs", "Network",
];

struct VeyhostShell {
    active_rail: usize,
    active_tab: usize,
}

impl VeyhostShell {
    fn rail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut rail = div()
            .flex()
            .flex_col()
            .w(px(168.))
            .h_full()
            .bg(rgb(SURFACE))
            .border_r_1()
            .border_color(rgb(BORDER))
            .p_2()
            .gap_1()
            .child(
                div()
                    .px_2()
                    .py_2()
                    .text_lg()
                    .text_color(rgb(TEXT))
                    .child("Veyhost"),
            );
        for (index, item) in RAIL_ITEMS.iter().enumerate() {
            let active = index == self.active_rail;
            rail = rail.child(
                div()
                    .id(("rail", index))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .cursor_pointer()
                    .text_color(rgb(if active { TEXT } else { TEXT_MUTED }))
                    .when(active, |el| el.bg(rgb(SURFACE_RAISED)))
                    .hover(|el| el.bg(rgb(SURFACE_RAISED)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.active_rail = index;
                        cx.notify();
                    }))
                    .child(*item),
            );
        }
        rail
    }

    fn host_sidebar(&self) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .w(px(260.))
            .h_full()
            .bg(rgb(BG))
            .border_r_1()
            .border_color(rgb(BORDER))
            .p_3()
            .gap_2()
            .child(div().text_color(rgb(TEXT)).child("Hosts"))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(TEXT_MUTED))
                    .child("No hosts yet. Add a host or import from ~/.ssh/config."),
            )
    }

    fn workspace(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut tabs = div()
            .flex()
            .flex_row()
            .gap_1()
            .px_2()
            .pt_2()
            .border_b_1()
            .border_color(rgb(BORDER));
        for (index, tab) in WORKSPACE_TABS.iter().enumerate() {
            let active = index == self.active_tab;
            tabs = tabs.child(
                div()
                    .id(("tab", index))
                    .px_3()
                    .py_2()
                    .rounded_t_md()
                    .cursor_pointer()
                    .text_color(rgb(if active { TEXT } else { TEXT_MUTED }))
                    .when(active, |el| el.bg(rgb(SURFACE_RAISED)))
                    .hover(|el| el.bg(rgb(SURFACE_RAISED)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.active_tab = index;
                        cx.notify();
                    }))
                    .child(*tab),
            );
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .bg(rgb(BG))
            .child(tabs)
            .child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(rgb(TEXT_MUTED))
                    .child("Select a host to open its workspace."),
            )
    }

    fn status_bar(&self) -> impl IntoElement {
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_4()
            .px_3()
            .h(px(28.))
            .bg(rgb(SURFACE))
            .border_t_1()
            .border_color(rgb(BORDER))
            .text_sm()
            .text_color(rgb(TEXT_MUTED))
            .child(div().w(px(8.)).h(px(8.)).rounded_full().bg(rgb(ACCENT)))
            .child("Not connected")
            .child("Vault locked")
    }
}

impl Render for VeyhostShell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .child(self.rail(cx))
                    .child(self.host_sidebar())
                    .child(self.workspace(cx)),
            )
            .child(self.status_bar())
    }
}

fn main() {
    application().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |_, cx| {
                cx.new(|_| VeyhostShell {
                    active_rail: 0,
                    active_tab: 0,
                })
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
