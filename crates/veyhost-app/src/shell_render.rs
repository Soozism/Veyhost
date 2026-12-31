//! Shell render tree (issue #79 slice out of the `shell.rs`
//! god object, the slice `shell_types.rs` anticipated): the
//! session tab strip, focus bar, window controls, title bar,
//! merged sidebar (expanded and collapsed rail), placeholder
//! page and the root `Render` impl that composes them with the
//! workspace, inspector, status bar and dialogs. State and
//! behaviour stay in `shell.rs`; everything here only reads
//! state and builds elements.

use std::time::Instant;

use gpui::{
    Context, Decorations, Div, FocusHandle, FontWeight, Role, SharedString, Window, div,
    prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::session::SessionState;
use crate::settings::WindowState;
use crate::shell::{
    Confirm, FOCUS_TABS, HostInfo, MainView, NAV, Shell, Tab, TabKeyAction, host_matches_query,
    tab_key_action,
};
use crate::theme::*;
use crate::{
    FocusNext, FocusPrev, FocusSearch, FocusSearchAlt, NewTab, Quit, TabDocker, TabFiles, TabLogs,
    TabMonitor, TabNetwork, TabOps, TabServices, TabTerminal, ToggleTheme,
};

impl Shell {
    // ---------- title / tab bar ----------

    /// The ONE session tab strip (Argus/RustyFiles title-bar
    /// pattern). Rendered in the normal title bar or, in focus
    /// mode, in the slim focus bar — never both, and there is no
    /// second strip inside the workspace. The "+" opens the
    /// new-tab page (search + recent connections), which joins
    /// this same strip as a "New tab" pseudo-tab while open;
    /// Add host lives in the sidebar, the hosts page and the
    /// new-tab page itself.
    fn session_tabs(&self, cx: &mut Context<Self>, focus: bool) -> Option<gpui::Stateful<Div>> {
        let hosts = self.hosts();
        let new_tab_open = self.main_view == MainView::NewTab;
        let mut sessions = div()
            .id(if focus {
                "focus-session-tabs"
            } else {
                "title-session-tabs"
            })
            .role(Role::TabList)
            .aria_label("Sessions")
            .flex()
            .items_center()
            .gap_1()
            .ml_2()
            .overflow_x_scroll()
            .max_w(px(
                (self.viewport_w - if focus { 560. } else { 700. }).max(220.)
            ));
        // One stable strip: host tabs keep their position when a
        // session opens (the session replaces its host chip in
        // place), and hosts without a session keep their chip
        // while another host is connected. Switching between two
        // different strips made tabs vanish/reappear and jump.
        let mut ordered: Vec<(usize, Option<usize>)> = Vec::new();
        for &i in &self.sessions {
            let host_id = hosts.get(i).and_then(|h| h.id);
            let matching: Vec<usize> = self
                .term_sessions
                .iter()
                .enumerate()
                .filter(|(_, t)| Some(t.host_id) == host_id)
                .map(|(ti, _)| ti)
                .collect();
            if matching.is_empty() {
                ordered.push((i, None));
            } else {
                ordered.extend(matching.into_iter().map(|ti| (i, Some(ti))));
            }
        }
        for ti in 0..self.term_sessions.len() {
            if !ordered.iter().any(|(_, t)| *t == Some(ti)) {
                ordered.push((usize::MAX, Some(ti)));
            }
        }
        for (host_tab, term_tab) in ordered {
            if let Some(tab_index) = term_tab {
                let session = &self.term_sessions[tab_index];
                let id = session.id;
                let host_id = session.host_id;
                let active = !new_tab_open && self.active_session == Some(id);
                let dot_color = match session.state {
                    SessionState::Connected => success(),
                    SessionState::Connecting => warning(),
                    SessionState::Failed(_) => danger(),
                    SessionState::Disconnected(_) => text_faint(),
                };
                let label = session
                    .title
                    .clone()
                    .unwrap_or_else(|| session.host_name.clone());
                let tab_el = div()
                    .id(("term-session", id as usize))
                    .role(Role::Tab)
                    .aria_selected(active)
                    .aria_label(SharedString::from(format!(
                        "Session {} ({})",
                        session.host_name,
                        session.state.label()
                    )))
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .text_color(rgb(if active { text() } else { text_muted() }))
                    .when(active, |el| {
                        el.bg(rgb(raised())).border_1().border_color(stroke())
                    })
                    .hover(|el| el.bg(rgb(surface())))
                    .child(
                        div()
                            .id(("term-session-open", id as usize))
                            .flex()
                            .items_center()
                            .gap_2()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.show_session(id);
                                this.nav = 0;
                                // From the focus bar the current view
                                // stays up and follows the session's
                                // host; from the title bar a session
                                // click lands on its terminal.
                                if !focus {
                                    this.tab = Tab::Terminal;
                                }
                                this.main_view = MainView::Workspace;
                                if let Some(i) =
                                    this.hosts().iter().position(|h| h.id == Some(host_id))
                                {
                                    this.host = i;
                                }
                                if this.tab == Tab::Files
                                    && let Some(host_id) = this.files_host_id()
                                {
                                    this.ensure_files(host_id);
                                }
                                if this.tab == Tab::Docker
                                    && let Some(host_id) = this.docker_host_id()
                                {
                                    this.ensure_docker(host_id);
                                }
                                this.focus_view_keyboard(window, cx);
                                cx.notify();
                            }))
                            .child(dot(dot_color, 7.))
                            .child(div().max_w(px(180.)).truncate().child(label)),
                    )
                    // Recording indicator on the tab itself.
                    .when(self.is_recording(id), |el| el.child(dot(danger(), 7.)))
                    // Broadcast mark toggle: only while broadcast
                    // is on, so tabs stay calm otherwise. The
                    // mark is text+icon, never color alone.
                    .when(self.broadcast_on, |el| {
                        let marked = self.broadcast_targets.contains(&id);
                        el.child(
                            div()
                                .id(("term-session-broadcast", id as usize))
                                .role(Role::Button)
                                .aria_toggled(if marked {
                                    gpui::Toggled::True
                                } else {
                                    gpui::Toggled::False
                                })
                                .aria_label(SharedString::from(format!(
                                    "{} {} in broadcast input",
                                    if marked { "Exclude" } else { "Include" },
                                    session.host_name
                                )))
                                .tooltip(tooltip_view(SharedString::from(if marked {
                                    "Receiving broadcast input — click to exclude"
                                } else {
                                    "Not receiving broadcast — click to include"
                                })))
                                .flex()
                                .items_center()
                                .gap(px(3.))
                                .px(px(5.))
                                .py(px(2.))
                                .rounded(px(5.))
                                .text_size(px(10.))
                                .when(marked, |el| {
                                    el.bg(tint(danger(), 0.18)).text_color(rgb(danger()))
                                })
                                .when(!marked, |el| {
                                    el.text_color(rgb(text_faint()))
                                        .hover(|el| el.bg(pressed()))
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.toggle_broadcast_target(id, cx);
                                }))
                                .child(icon(
                                    IconName::Radio,
                                    11.,
                                    if marked { danger() } else { text_faint() },
                                ))
                                .child(if marked { "on" } else { "off" }),
                        )
                    })
                    .child(match self.session_close_focus.get(tab_index) {
                        Some(handle) => focus_ring(
                            div()
                                .id(("term-session-close", id as usize))
                                .role(Role::Button)
                                .aria_label(SharedString::from(format!(
                                    "Close session {}",
                                    session.host_name
                                )))
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(18.))
                                .rounded(px(5.))
                                .hover(|el| el.bg(pressed()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.close_session(id);
                                    cx.notify();
                                }))
                                .child(icon(IconName::X, 12., text_faint())),
                            handle,
                        ),
                        None => div()
                            .id(("term-session-close", id as usize))
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!(
                                "Close session {}",
                                session.host_name
                            )))
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(18.))
                            .rounded(px(5.))
                            .hover(|el| el.bg(pressed()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.close_session(id);
                                cx.notify();
                            }))
                            .child(icon(IconName::X, 12., text_faint())),
                    });
                sessions = sessions.child(match self.session_tab_focus.get(tab_index) {
                    Some(handle) => focus_ring(tab_el, handle),
                    None => tab_el,
                });
            } else if let Some(host) = hosts.get(host_tab) {
                let i = host_tab;
                let active = !new_tab_open && i == self.host;
                sessions = sessions.child(
                    div()
                        .id(("session", i))
                        .role(Role::Tab)
                        .aria_selected(active)
                        .aria_label(SharedString::from(format!("Session {}", host.name)))
                        .flex()
                        .flex_shrink_0()
                        .items_center()
                        .gap_2()
                        .px(px(10.))
                        .py(px(5.))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .text_color(rgb(if active { text() } else { text_muted() }))
                        .when(active, |el| {
                            el.bg(rgb(raised())).border_1().border_color(stroke())
                        })
                        .hover(|el| el.bg(rgb(surface())))
                        .child(
                            div()
                                .id(("session-open", i))
                                .flex()
                                .items_center()
                                .gap_2()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.select_host(i);
                                    cx.notify();
                                }))
                                .child(dot(if host.online { success() } else { text_faint() }, 7.))
                                .child(host.name.clone()),
                        )
                        .child(
                            div()
                                .id(("session-close", i))
                                .role(Role::Button)
                                .aria_label(SharedString::from(format!(
                                    "Close session {}",
                                    host.name
                                )))
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(18.))
                                .rounded(px(5.))
                                .hover(|el| el.bg(pressed()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.close_host_tab(i);
                                    cx.notify();
                                }))
                                .child(icon(IconName::X, 12., text_faint())),
                        ),
                );
            }
        }
        // The new-tab page as a pseudo-tab in this same strip.
        if new_tab_open {
            sessions = sessions.child(
                div()
                    .id("new-tab-chip")
                    .role(Role::Tab)
                    .aria_selected(true)
                    .aria_label("New tab")
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .text_color(rgb(text()))
                    .bg(rgb(raised()))
                    .border_1()
                    .border_color(stroke())
                    .child(
                        div()
                            .id("new-tab-chip-open")
                            .flex()
                            .items_center()
                            .gap_2()
                            .on_click(cx.listener(|this, _, window, cx| {
                                let handle = this.new_tab_focus.clone();
                                window.focus(&handle, cx);
                                cx.notify();
                            }))
                            .child(icon(IconName::Plus, 13., accent()))
                            .child("New tab"),
                    )
                    .child(
                        div()
                            .id("new-tab-chip-close")
                            .role(Role::Button)
                            .aria_label("Close new tab")
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(18.))
                            .rounded(px(5.))
                            .hover(|el| el.bg(pressed()))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.close_new_tab(window, cx);
                            }))
                            .child(icon(IconName::X, 12., text_faint())),
                    ),
            );
        }
        sessions = sessions.child(focus_ring(
            icon_button(
                if focus {
                    "focus-bar-new-tab"
                } else {
                    "title-new-tab"
                },
                IconName::Plus,
                "New tab (Ctrl+T)",
                26.,
            )
            .aria_keyshortcuts("Ctrl+T")
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_new_tab(window, cx);
            })),
            if focus {
                &self.new_tab_button_focus_focusbar
            } else {
                &self.new_tab_button_focus_title
            },
        ));
        Some(sessions)
    }

    /// Slim focus-mode top bar: session tabs + "+", the
    /// Terminal/Monitor/Files/Docker view switcher, quick host
    /// search, terminal copy/paste (Terminal view only), the
    /// Snippets toggle and the exit control. Everything else
    /// (sidebars, inspector, workspace header, sub-tabs,
    /// status bar) is collapsed so the current view fills the
    /// window. Switching views here stays in focus mode.
    fn focus_bar(&self, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .when(self.rtl(), |el| el.flex_row_reverse())
            .items_center()
            .gap_2()
            .h(px(40.))
            .px_2()
            .bg(sidebar_bg())
            .border_b_1()
            .border_color(stroke())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(24.))
                    .rounded(px(7.))
                    .bg(gpui::linear_gradient(
                        135.0,
                        gpui::linear_color_stop(rgb(accent_deep()), 0.0),
                        gpui::linear_color_stop(rgb(cpu()), 1.0),
                    ))
                    .child(icon(IconName::Server, 14., on_accent())),
            );
        if let Some(tabs) = self.session_tabs(cx, true) {
            bar = bar.child(tabs);
        }
        // View switcher: segmented pill group mirroring the
        // workspace sub-tabs it replaces, with its own element
        // ids and one focus handle per button (issue #33).
        let mut switcher = div()
            .flex()
            .items_center()
            .gap_1()
            .p_1()
            .rounded(px(10.))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke());
        for (i, (tab, label, ic)) in FOCUS_TABS.iter().enumerate() {
            let (tab, label, ic) = (*tab, *label, *ic);
            let active = tab == self.tab && self.main_view == MainView::Workspace;
            switcher = switcher.child(focus_ring(
                div()
                    .id(("focus-view", i))
                    .role(Role::Tab)
                    .aria_selected(active)
                    .aria_label(SharedString::from(format!("{label} view")))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(4.))
                    .rounded(px(7.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(rgb(if active { text() } else { text_muted() }))
                    .when(active, |el| {
                        el.bg(rgb(raised()))
                            .border_1()
                            .border_color(stroke_strong())
                    })
                    .hover(|el| el.bg(rgb(surface())))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.main_view = MainView::Workspace;
                        this.switch_focus_view(tab, window, cx);
                    }))
                    .child(icon(ic, 15., if active { accent() } else { text_muted() }))
                    .child(self.t(label)),
                &self.focus_view_focus[i],
            ));
        }
        bar = bar.child(switcher);
        bar = bar.child(div().flex_1()).child(search_field(
            "palette-focus-bar",
            &self.palette_focus_focusbar,
            &self.palette_query,
            self.t("Search hosts…"),
            if self.viewport_w < breakpoints::COMPACT {
                160.
            } else {
                240.
            },
            false,
            self.input_caret("palette", &self.palette_query, self.palette_cursor),
        ));
        // Copy/Paste act on the terminal selection/clipboard:
        // only relevant (and only rendered) on the Terminal view.
        if self.tab == Tab::Terminal {
            bar = bar
                .child(focus_ring(
                    icon_button(
                        "focus-bar-copy",
                        IconName::Copy,
                        "Copy selection (Ctrl+Shift+C)",
                        28.,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.term_copy_selection(cx);
                        cx.notify();
                    })),
                    &self.term_copy_focus_focusbar,
                ))
                .child(focus_ring(
                    icon_button(
                        "focus-bar-paste",
                        IconName::ClipboardPaste,
                        "Paste (Ctrl+Shift+V)",
                        28.,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.term_paste_clipboard(window, cx);
                    })),
                    &self.term_paste_focus_focusbar,
                ));
        }
        // Snippets toggle, mirroring the title bar's Zap button
        // with its own id/handle; the panel renders above the
        // focus view (root-level overlay).
        bar = bar.child(self.snippets_button(
            cx,
            "focus-bar-snippets",
            &self.snippets_focus_focusbar,
        ));
        bar.child(focus_ring(
            tool_button("focus-bar-exit", IconName::Minimize, "Exit focus (F11)").on_click(
                cx.listener(|this, _, window, cx| {
                    this.toggle_focus_mode(window, cx);
                }),
            ),
            &self.focus_mode_focus_focusbar,
        ))
    }

    /// Snippets panel toggle (Zap): one builder, but every
    /// rendered instance passes its own element id and focus
    /// handle — title bar and focus bar never share either
    /// (issue #33).
    fn snippets_button(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        handle: &FocusHandle,
    ) -> gpui::Stateful<Div> {
        focus_ring(
            div()
                .id(id)
                .role(Role::Button)
                .aria_expanded(self.snippets_open)
                .aria_label(self.t("Snippets"))
                .tooltip(tooltip_view(SharedString::from(self.t("Snippets"))))
                .relative()
                .flex()
                .items_center()
                .justify_center()
                .size(px(30.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .when(self.snippets_open, |el| el.bg(selection()))
                .hover(|el| el.bg(rgb(surface())))
                .active(|el| el.bg(pressed()))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_snippets();
                    cx.notify();
                }))
                .when(self.snippets_open, |el| {
                    el.child(
                        div()
                            .absolute()
                            .bottom(px(1.))
                            .w(px(14.))
                            .h(px(2.))
                            .rounded_full()
                            .bg(rgb(accent())),
                    )
                })
                .child(icon(
                    IconName::Zap,
                    16.,
                    if self.snippets_open {
                        accent()
                    } else {
                        text_secondary()
                    },
                )),
            handle,
        )
    }

    /// True when the platform gives us no system header
    /// (client-side decorations, e.g. GNOME Wayland): the shell
    /// must draw working close/minimize/maximize controls.
    /// `VEYHOST_FORCE_CLIENT_DECORATIONS=1` forces them for
    /// screenshot verification under Xvfb.
    fn client_decorations(window: &Window) -> bool {
        std::env::var("VEYHOST_FORCE_CLIENT_DECORATIONS").as_deref() == Ok("1")
            || matches!(window.window_decorations(), Decorations::Client { .. })
    }

    fn window_controls(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .items_center()
            .gap_1()
            .child(focus_ring(
                icon_button("window-minimize", IconName::Minus, "Minimize", 30.)
                    .on_click(cx.listener(|_, _, window, _| window.minimize_window())),
                &self.window_minimize_focus,
            ))
            .child(focus_ring(
                icon_button(
                    "window-maximize",
                    IconName::Square,
                    "Maximize / restore",
                    30.,
                )
                .on_click(cx.listener(|_, _, window, _| window.zoom_window())),
                &self.window_maximize_focus,
            ))
            .child(focus_ring(
                icon_button("window-close", IconName::X, "Close", 30.)
                    .on_click(cx.listener(|this, _, _, cx| this.request_quit(cx))),
                &self.window_close_focus,
            ))
    }

    fn title_bar(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .when(self.rtl(), |el| el.flex_row_reverse())
            .items_center()
            .gap_3()
            .h(px(scaled(48.)))
            .px_3()
            .bg(sidebar_bg())
            .border_b_1()
            .border_color(stroke())
            .child(focus_ring(
                icon_button(
                    "title-sidebar-toggle",
                    IconName::PanelLeft,
                    if self.sidebar_collapsed {
                        "Expand sidebar (Ctrl+B)"
                    } else {
                        "Collapse sidebar (Ctrl+B)"
                    },
                    30.,
                )
                .aria_expanded(!self.sidebar_collapsed)
                .aria_keyshortcuts("Ctrl+B")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_sidebar();
                    cx.notify();
                })),
                &self.sidebar_toggle_focus_title,
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(28.))
                            .rounded(px(radius::CONTROL))
                            .bg(gpui::linear_gradient(
                                135.0,
                                gpui::linear_color_stop(rgb(accent_deep()), 0.0),
                                gpui::linear_color_stop(rgb(cpu()), 1.0),
                            ))
                            .child(icon(IconName::Server, 16., on_accent())),
                    )
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Veyhost"),
                    ),
            );

        if let Some(tabs) = self.session_tabs(cx, false) {
            bar = bar.child(tabs);
        }

        bar.child(div().flex_1())
            .child(search_field(
                "palette-title",
                &self.palette_focus_title,
                &self.palette_query,
                self.t("Search hosts, run a command…"),
                if self.viewport_w < breakpoints::COMPACT {
                    220.
                } else {
                    360.
                },
                self.viewport_w >= breakpoints::COMPACT,
                self.input_caret("palette", &self.palette_query, self.palette_cursor),
            ))
            .child(div().flex_1())
            // Snippets panel toggle (sooz, 2026-12-28): Zap icon
            // next to the day/night theme toggle; Snippets is no
            // longer a left-sidebar page. The focus bar carries
            // its own copy (own id/handle).
            .child(focus_ring(
                icon_button(
                    "title-shortcuts",
                    IconName::Command,
                    "Keyboard shortcuts (Ctrl+/)",
                    30.,
                )
                .aria_keyshortcuts("Ctrl+/")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_shortcuts(cx);
                })),
                &self.shortcuts_focus,
            ))
            .child(self.snippets_button(cx, "title-snippets", &self.snippets_focus))
            .child(focus_ring(
                icon_button(
                    "title-theme",
                    match self.theme_kind(window) {
                        ThemeKind::Light => IconName::Moon,
                        ThemeKind::Dark => IconName::Sun,
                    },
                    "Toggle light and dark theme (Ctrl+Shift+L)",
                    30.,
                )
                .aria_keyshortcuts("Ctrl+Shift+L")
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_theme(window);
                    cx.notify();
                })),
                &self.theme_focus,
            ))
            .child(focus_ring(
                icon_button(
                    "title-lock",
                    IconName::Lock,
                    self.t("Lock vault (Ctrl+L)"),
                    30.,
                )
                .aria_keyshortcuts("Ctrl+L")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.lock_vault();
                    this.status_message = Some("Vault locked".into());
                    cx.notify();
                })),
                &self.lock_focus,
            ))
            .when(Self::client_decorations(window), |el| {
                el.child(self.window_controls(cx))
            })
    }

    // ---------- merged sidebar ----------

    /// Left sidebar: expanded (nav labels + grouped host list)
    /// or collapsed to an icon rail (Ctrl+B / toggle button,
    /// persisted in the vault settings). Both forms carry the
    /// same destinations and hosts; only the presentation and
    /// the focus handles differ.
    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        if self.sidebar_collapsed {
            self.sidebar_rail(cx)
        } else {
            self.sidebar_expanded(cx)
        }
    }

    /// Hosts matching the one global search (title-bar palette,
    /// issue #70 — there is no second sidebar filter field), with
    /// their index in `hosts()` (the selection identity both
    /// sidebar forms use).
    fn sidebar_visible_hosts<'a>(&self, hosts: &'a [HostInfo]) -> Vec<(usize, &'a HostInfo)> {
        let query = self.palette_query.trim().to_lowercase();
        hosts
            .iter()
            .enumerate()
            .filter(|(_, h)| host_matches_query(h, &query))
            .collect()
    }

    /// Collapse/expand toggle pinned at the sidebar's own
    /// bottom in both forms: a labelled "Collapse" row when
    /// expanded, an icon button in the collapsed rail. Each
    /// form owns its element id and focus handle (issue #33),
    /// even though only one form renders at a time.
    fn sidebar_toggle(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let collapsed = self.sidebar_collapsed;
        let label = if collapsed {
            "Expand sidebar (Ctrl+B)"
        } else {
            "Collapse sidebar (Ctrl+B)"
        };
        focus_ring(
            div()
                .id(if collapsed {
                    "sidebar-expand-toggle"
                } else {
                    "sidebar-collapse-toggle"
                })
                .role(Role::Button)
                .aria_expanded(!collapsed)
                .aria_keyshortcuts("Ctrl+B")
                .aria_label(label)
                .tooltip(tooltip_view(SharedString::from(label)))
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py(px(7.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .text_size(px(scaled(type_scale::BODY)))
                .text_color(rgb(text_secondary()))
                .when(collapsed, |el| el.justify_center().px(px(0.)).size(px(38.)))
                .hover(|el| el.bg(hover()))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_sidebar();
                    cx.notify();
                }))
                .child(icon(IconName::PanelLeft, 17., text_muted()))
                .when(!collapsed, |el| el.child(self.t("Collapse"))),
            if collapsed {
                &self.sidebar_toggle_focus_collapsed
            } else {
                &self.sidebar_toggle_focus_expanded
            },
        )
    }

    /// Collapsed left sidebar: nav icons, add-host, and host
    /// distro tiles with the online dot, all with tooltips.
    /// Groups/filter text collapse away; the filter itself
    /// still applies so collapsing never changes which hosts
    /// are shown.
    fn sidebar_rail(&self, cx: &mut Context<Self>) -> Div {
        let mut rail = div()
            .flex()
            .flex_col()
            .items_center()
            .w(px(scaled(52.)))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .when(self.rtl(), |el| el.border_l_1())
            .when(!self.rtl(), |el| el.border_r_1())
            .border_color(stroke())
            .py_2()
            .gap_1();

        for (i, (label, ic)) in NAV.iter().enumerate() {
            let active = i == self.nav;
            rail = rail.child(focus_ring(
                div()
                    .id(("nav-rail", i))
                    .role(Role::Button)
                    .aria_selected(active)
                    .aria_label(self.t(label))
                    .tooltip(tooltip_view(SharedString::from(self.t(label))))
                    .relative()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(38.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.activate_nav(i);
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(10.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(icon(*ic, 18., if active { accent() } else { text_muted() })),
                &self.nav_rail_focus[i],
            ));
        }

        rail = rail.child(div().w(px(28.)).h(px(1.)).my_2().bg(stroke()));

        rail = rail.child(focus_ring(
            div()
                .id("add-host-rail")
                .role(Role::Button)
                .aria_label(self.t("Add host"))
                .tooltip(tooltip_view(SharedString::from("Add host")))
                .flex()
                .items_center()
                .justify_center()
                .size(px(38.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .bg(tint(accent(), 0.16))
                .hover(|el| el.bg(tint(accent(), 0.24)))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_add_host();
                    cx.notify();
                }))
                .child(icon(IconName::Plus, 16., accent())),
            &self.add_rail_focus,
        ));

        if self.main_view == MainView::Hosts {
            return rail.child(div().flex_1()).child(self.sidebar_toggle(cx));
        }
        let hosts = self.hosts();
        let visible = self.sidebar_visible_hosts(&hosts);
        let mut list = div()
            .id("host-rail-list-content")
            .role(Role::List)
            .aria_label("Hosts")
            .flex()
            .flex_col()
            .items_center()
            .gap_1()
            .w_full();
        for (i, host) in visible {
            let active = i == self.host;
            let label = format!(
                "{} ({})",
                host.name,
                if host.online { "online" } else { "offline" }
            );
            let row =
                div()
                    .id(("host-rail", i))
                    .role(Role::ListItem)
                    .aria_selected(active)
                    .aria_label(SharedString::from(label.clone()))
                    .tooltip(tooltip_view(SharedString::from(label)))
                    .relative()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(38.))
                    .flex_shrink_0()
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_host(i);
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(10.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(
                        div()
                            .relative()
                            .flex_shrink_0()
                            .child(crate::distro::distro_tile(host.distro.as_ref(), 24.))
                            .child(div().absolute().right(px(-2.)).bottom(px(-2.)).child(dot(
                                if host.online { success() } else { text_faint() },
                                7.,
                            ))),
                    );
            list = list.child(match self.host_rail_focus.get(i) {
                Some(handle) => focus_ring(row, handle),
                None => row,
            });
        }

        rail.child(scroll_area(
            &self.scroll_state("host-rail-list"),
            div().w_full().flex_1().min_h(px(0.)),
            list,
        ))
        .child(self.sidebar_toggle(cx))
    }

    fn sidebar_expanded(&self, cx: &mut Context<Self>) -> Div {
        let mut side = div()
            .flex()
            .flex_col()
            .w(px(scaled(264.)))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .when(self.rtl(), |el| el.border_l_1())
            .when(!self.rtl(), |el| el.border_r_1())
            .border_color(stroke())
            .p_2()
            .gap_1();

        for (i, (label, ic)) in NAV.iter().enumerate() {
            let active = i == self.nav;
            side = side.child(focus_ring(
                div()
                    .id(("nav", i))
                    .role(Role::Button)
                    .aria_selected(active)
                    .aria_label(self.t(label))
                    .relative()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py(px(7.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(if active { text() } else { text_secondary() }))
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.activate_nav(i);
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(7.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(icon(*ic, 17., if active { accent() } else { text_muted() }))
                    .child(self.t(label)),
                &self.nav_focus[i],
            ));
        }

        side = side.child(div().h(px(1.)).my_2().bg(stroke()));

        side = side.child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .px_2()
                .child(focus_ring(
                    div()
                        .id("add-host")
                        .role(Role::Button)
                        .aria_label(self.t("Add host"))
                        .flex()
                        .items_center()
                        .gap_1()
                        .px(px(8.))
                        .py(px(3.))
                        .rounded(px(7.))
                        .cursor_pointer()
                        .bg(tint(accent(), 0.16))
                        .text_size(px(11.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(accent()))
                        .hover(|el| el.bg(tint(accent(), 0.24)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_add_host();
                            cx.notify();
                        }))
                        .child(icon(IconName::Plus, 12., accent()))
                        .child(self.t("Add host")),
                    &self.add_focus,
                )),
        );

        // On the Hosts page the grid/list in the main area IS the
        // host list; repeating it in the sidebar was the
        // duplication issue #70 removes. The sidebar keeps nav +
        // Add host there and the list returns in the workspace.
        if self.main_view == MainView::Hosts {
            return side.child(div().flex_1()).child(self.sidebar_toggle(cx));
        }
        let hosts = self.hosts();
        let visible = self.sidebar_visible_hosts(&hosts);

        if visible.is_empty() {
            return side
                .child(
                    div()
                        .px_3()
                        .py_4()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(if hosts.is_empty() {
                            "No hosts yet. Add one to get started."
                        } else {
                            "No hosts match the search."
                        }),
                )
                .child(div().flex_1())
                .child(self.sidebar_toggle(cx));
        }

        let mut list = div()
            .id("host-list-content")
            .role(Role::List)
            .aria_label("Hosts")
            .flex()
            .flex_col()
            .gap_1();
        let mut last_group = String::new();
        for (i, host) in visible {
            if host.group != last_group {
                last_group = host.group.clone();
                let group_id = self.vault.as_ref().and_then(|v| {
                    v.data
                        .groups
                        .iter()
                        .find(|g| g.name == host.group)
                        .map(|g| g.id)
                });
                let group_name = host.group.clone();
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .pt_2()
                        .pb_1()
                        .child(icon(IconName::ChevronDown, 12., text_faint()))
                        .child(div().flex_1().child(caption(&host.group)))
                        .when_some(group_id, |el, group_id| {
                            el.child(
                                row_action(
                                    SharedString::from(format!("sidebar-delete-group-{group_id}")),
                                    IconName::Trash,
                                    "Delete group",
                                    true,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.confirm = Some(Confirm::DeleteGroup(
                                            group_id,
                                            group_name.clone(),
                                        ));
                                        cx.notify();
                                    },
                                )),
                            )
                        }),
                );
            }
            let active = i == self.host;
            // One handle per row from the pool; rows past the pool
            // render unfocusable instead of sharing the last
            // handle, which would crash a11y like issue #33.
            let row = div()
                .id(("host", i))
                .role(Role::ListItem)
                .aria_selected(active)
                .aria_label(SharedString::from(format!(
                    "{} {}",
                    host.name,
                    if host.online { "online" } else { "offline" }
                )))
                .relative()
                .flex()
                .flex_col()
                .gap_1()
                .px_3()
                .py_2()
                .rounded(px(9.))
                .cursor_pointer()
                .when(active, |el| el.bg(selection()))
                .hover(|el| el.bg(hover()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_host(i);
                    cx.notify();
                }))
                .when(active, |el| {
                    el.child(
                        div()
                            .absolute()
                            .left(px(0.))
                            .top(px(10.))
                            .w(px(3.))
                            .h(px(34.))
                            .rounded_full()
                            .bg(rgb(accent())),
                    )
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            // Distro tile (issue #35) with the
                            // online dot kept as a corner badge —
                            // status must not be lost to branding.
                            div()
                                .relative()
                                .flex_shrink_0()
                                .child(crate::distro::distro_tile(host.distro.as_ref(), 20.))
                                .child(div().absolute().right(px(-2.)).bottom(px(-2.)).child(dot(
                                    if host.online { success() } else { text_faint() },
                                    7.,
                                ))),
                        )
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(scaled(type_scale::BODY_STRONG)))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child(host.name.clone()),
                        )
                        .when_some(host.id, |el, host_id| {
                            el.child(
                                row_action(
                                    SharedString::from(format!("sidebar-edit-host-{host_id}")),
                                    IconName::Pencil,
                                    "Edit host",
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.open_edit_host(host_id);
                                        cx.notify();
                                    },
                                )),
                            )
                        }),
                )
                .child(
                    div()
                        .pl(px(28.))
                        .text_size(px(11.5))
                        .text_color(rgb(text_muted()))
                        .truncate()
                        .child(if host.username.is_empty() {
                            format!("{}:{}", host.address, host.port)
                        } else {
                            format!("{}@{}:{}", host.username, host.address, host.port)
                        }),
                )
                .when(!host.tags.is_empty(), |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_1()
                            .pl(px(28.))
                            .children(host.tags.iter().map(|tag| chip(tag.clone(), info()))),
                    )
                })
                .when_some(
                    // Live mini-bars for a connected real host,
                    // from the agentless collector snapshot.
                    if host.online {
                        host.id.and_then(|id| self.monitors.get(&id)).and_then(|m| {
                            m.snapshot.as_ref().map(|snap| {
                                (
                                    snap.cpu_percent.map(|p| (p / 100.0) as f32).unwrap_or(0.0),
                                    (snap.mem.used_percent() / 100.0) as f32,
                                    m.is_stale(Instant::now()),
                                )
                            })
                        })
                    } else {
                        None
                    },
                    |el, (cpu_fraction, mem_fraction, stale)| {
                        el.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .pl(px(16.))
                                .pt(px(2.))
                                .child(meter(
                                    cpu_fraction,
                                    if stale { text_faint() } else { cpu() },
                                    px(64.),
                                ))
                                .child(meter(
                                    mem_fraction,
                                    if stale { text_faint() } else { memory() },
                                    px(64.),
                                ))
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(rgb(if stale {
                                            warning()
                                        } else {
                                            text_faint()
                                        }))
                                        .child(if stale {
                                            "stale".to_string()
                                        } else {
                                            format!(
                                                "{:.0}% · {:.0}%",
                                                cpu_fraction * 100.0,
                                                mem_fraction * 100.0
                                            )
                                        }),
                                ),
                        )
                    },
                );
            list = list.child(match self.host_focus.get(i) {
                Some(handle) => focus_ring(row, handle),
                None => row,
            });
        }
        side.child(scroll_area(
            &self.scroll_state("host-list"),
            div().flex_1().min_h(px(0.)),
            list,
        ))
        .child(self.sidebar_toggle(cx))
    }

    // ---------- placeholder pages (Keys / Tunnels / Settings) ----------

    pub fn placeholder_page(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        if self.nav == 3 {
            return self.settings_page(cx).into_any_element();
        }
        if self.nav == 1 {
            return self.keys_page(cx).into_any_element();
        }
        if self.nav == 2 {
            return self.tunnels_page(cx).into_any_element();
        }
        let (title, body, issue) = (
            "Tunnels",
            "Local, remote and dynamic port forwarding with live state.",
            "Not available yet",
        );
        div()
            .flex_1()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_3()
            .bg(canvas_bg())
            .child(icon(NAV[self.nav].1, 40., text_faint()))
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child(body),
            )
            .child(chip(issue, info()))
            .into_any_element()
    }
}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.apply_pending_input(cx);
        set_appearance(
            self.theme_kind(window),
            self.effective_preset(),
            self.effective_terminal(),
            self.glass,
        );
        set_terminal_prefs(
            self.terminal_font,
            self.terminal_font_size as f32,
            self.terminal_cursor,
        );
        set_ui_scale(self.ui_scale as f32 / 100.0);
        if self.glass_applied != Some(self.glass) {
            window.set_background_appearance(glass_background_appearance(self.glass));
            self.glass_applied = Some(self.glass);
        }
        self.reconcile_layout();
        self.term_focused = self.terminal_capture(window);
        // Which search/filter input holds keyboard focus, so
        // exactly that field draws its caret. Derived from the
        // window each frame (like term_focused): on_focus
        // subscriptions registered in Shell::new never fired in
        // live Xvfb testing. Two rendered copies of one field
        // (palette title/focus-bar, docker containers/resources)
        // share the field key and cursor.
        self.focused_input = if self.term_search_focus.is_focused(window) {
            Some("term-search")
        } else if self.palette_focused(window) {
            Some("palette")
        } else if self.process_search_focus_monitor.is_focused(window) {
            Some("process")
        } else if self.docker_search_focused(window) {
            Some("docker")
        } else if self.docker_log_search_focus.is_focused(window) {
            Some("docker-log")
        } else if self.docker_pull_focus.is_focused(window) {
            Some("docker-pull")
        } else if self.git_commit_focus.is_focused(window) {
            Some("git-commit")
        } else if self.git_clone_focus.is_focused(window) {
            Some("git-clone")
        } else if self.git_clone_dir_focus.is_focused(window) {
            Some("git-clone-dir")
        } else if self.git_branch_focus.is_focused(window) {
            Some("git-branch")
        } else if self.logs_unit_focus.is_focused(window) {
            Some("logs-unit")
        } else if self.logs_search_focus.is_focused(window) {
            Some("logs-search")
        } else if self.ops_form_focused(window) {
            Some("ops-form")
        } else if self.ops_form2_focused(window) {
            Some("ops-form2")
        } else if self.network_search_focus.is_focused(window) {
            Some("network")
        } else if self.services_search_focus.is_focused(window) {
            Some("services")
        } else if self.snippets_search_focus.is_focused(window) {
            Some("snippets-search")
        } else if self.new_tab_focus.is_focused(window) {
            Some("new-tab")
        } else if self.quick_focus.is_focused(window) {
            Some("quick")
        } else if self.ai_focus[crate::ai_ui::AI_FIELD_ENDPOINT].is_focused(window) {
            Some("ai-endpoint")
        } else if self.ai_focus[crate::ai_ui::AI_FIELD_MODEL].is_focused(window) {
            Some("ai-model")
        } else if self.ai_focus[crate::ai_ui::AI_FIELD_KEY].is_focused(window) {
            Some("ai-key")
        } else if self.ai_focus[crate::ai_ui::AI_FIELD_PROMPT].is_focused(window) {
            Some("ai-prompt")
        } else if self.update_focus[crate::update_ui::UPDATE_FIELD_URL].is_focused(window) {
            Some("update-url")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_SERVER].is_focused(window) {
            Some("sync-server")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_EMAIL].is_focused(window) {
            Some("sync-email")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_ACCOUNT_PW].is_focused(window) {
            Some("sync-account-pw")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_DEVICE].is_focused(window) {
            Some("sync-device")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_MASTER_PW].is_focused(window) {
            Some("sync-master-pw")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_TEAM_NAME].is_focused(window) {
            Some("team-name")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_INVITE_EMAIL].is_focused(window) {
            Some("team-invite-email")
        } else {
            None
        };
        // Window geometry persistence (issue #74): note changes
        // here, persist debounced from the ticker.
        {
            let (bounds, maximized) = match window.window_bounds() {
                gpui::WindowBounds::Windowed(bounds) => (bounds, false),
                gpui::WindowBounds::Maximized(bounds) => (bounds, true),
                gpui::WindowBounds::Fullscreen(bounds) => (bounds, false),
            };
            let state = WindowState {
                x: bounds.origin.x.as_f32(),
                y: bounds.origin.y.as_f32(),
                width: bounds.size.width.as_f32(),
                height: bounds.size.height.as_f32(),
                maximized,
            }
            .clamped();
            let changed = self.window_state.is_none_or(|old| {
                (old.x - state.x).abs() > 1.0
                    || (old.y - state.y).abs() > 1.0
                    || (old.width - state.width).abs() > 1.0
                    || (old.height - state.height).abs() > 1.0
                    || old.maximized != state.maximized
            });
            if changed {
                self.window_state = Some(state);
                self.window_state_dirty_at = Some(Instant::now());
            }
        }
        let width = window.viewport_size().width.as_f32();
        self.viewport_w = width;
        self.viewport_h = window.viewport_size().height.as_f32();
        // Inspector collapses below the width where it would crush the
        // workspace; it also hides when there is nothing to inspect.
        // It starts closed on every tab (issue #71) and opens from
        // the workspace-header Inspector toggle (Docker: toolbar
        // "Details" or key I).
        let focus = self.focus_active();
        // An explicit Docker "Details" open wins over the
        // narrow auto-collapse (the toggle must never be a
        // dead control); the default-closed state still gives
        // the table the full width.
        let docker_details = self.tab == Tab::Docker && self.docker_inspector_open;
        let ops_tab = matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network);
        let ops_details = ops_tab && self.ops_inspector_open;
        let show_inspector = !focus
            && self.main_view == MainView::Workspace
            && self.selected_host_id().is_some()
            // A local terminal has no host to inspect.
            && !self
                .active_session()
                .is_some_and(|session| session.is_local())
            && self.nav == 0
            && ((width >= breakpoints::COMPACT
                && (self.inspector_open || docker_details || ops_details)
                && (self.tab != Tab::Docker || self.docker_inspector_open)
                && (!ops_tab || self.ops_inspector_open))
                || ((docker_details || ops_details) && width >= breakpoints::INSPECTOR_MIN));
        let gate = self.gate_visible();

        div()
            .id("root")
            .track_focus(&self.root_focus)
            .on_action(cx.listener(|this, _: &FocusNext, window, cx| {
                // Tab is shell completion while the terminal is
                // captured (issue #118): propagate so GPUI still
                // delivers the keystroke to `on_key_down`, where
                // terminal capture encodes it as `\t` for the PTY.
                // A no-op handler would swallow it — a matched
                // keybinding action stops propagation by default.
                let editor_capture = this.files_focus_editor.is_focused(window);
                match tab_key_action(this.term_focused || editor_capture, false) {
                    TabKeyAction::Terminal => cx.propagate(),
                    _ => window.focus_next(cx),
                }
            }))
            .on_action(cx.listener(|this, _: &FocusPrev, window, cx| {
                // Shift-Tab likewise: backtab (`ESC [ Z`) for the
                // shell, focus traversal everywhere else.
                let editor_capture = this.files_focus_editor.is_focused(window);
                match tab_key_action(this.term_focused || editor_capture, true) {
                    TabKeyAction::Terminal => cx.propagate(),
                    _ => window.focus_prev(cx),
                }
            }))
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                // Ctrl+K is kill-line in the terminal; Ctrl+Shift+K is
                // the search chord that works from inside it. On the
                // new-tab page Ctrl+K focuses its centered search.
                if this.main_view == MainView::NewTab {
                    let handle = this.new_tab_focus.clone();
                    window.focus(&handle, cx);
                } else if !this.term_focused {
                    // Focus the palette copy that is actually
                    // rendered: focus bar in focus mode, title
                    // bar otherwise (issue #33).
                    let handle = if this.focus_active() {
                        this.palette_focus_focusbar.clone()
                    } else {
                        this.palette_focus_title.clone()
                    };
                    window.focus(&handle, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &FocusSearchAlt, window, cx| {
                // From inside the terminal, search hosts/tabs is
                // the new-tab page (Termius gesture); Escape
                // returns to the fullscreen terminal.
                this.open_new_tab(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewTab, window, cx| {
                // Ctrl+T is transpose-chars in the terminal.
                if !this.term_focused {
                    this.open_new_tab(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &TabTerminal, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Terminal);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabFiles, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Files);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabMonitor, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Monitor);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabDocker, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Docker);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabServices, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Services);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabLogs, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Logs);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabNetwork, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Network);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabOps, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Ops);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleTheme, window, cx| {
                this.toggle_theme(window);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Quit, _, cx| {
                // Ctrl+Q is XON in the terminal.
                if !this.term_focused {
                    this.request_quit(cx);
                }
            }))
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, _| {
                    this.last_activity = Instant::now();
                }),
            )
            .relative()
            .flex()
            .flex_col()
            .size_full()
            // Glass: root paints nothing so chrome alpha is
            // single-layer and the backdrop actually shows.
            .when(!glass(), |el| el.bg(canvas_bg()))
            .text_color(rgb(text()))
            .font_family(if self.rtl() { FA_FONT } else { UI_FONT })
            .when(self.rtl(), |el| el.text_right())
            .when(gate, |el| {
                el.when(Self::client_decorations(window), |el| {
                    el.child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .h(px(40.))
                            .px_3()
                            .child(self.window_controls(cx)),
                    )
                })
                .child(self.vault_gate(cx))
            })
            .when(!gate && (focus || self.focus_new_tab()), |el| {
                // Focus mode: slim bar + the current workspace
                // view only. No sidebars, inspector, header,
                // sub-tabs or status bar — the view (and, on
                // Terminal, the grid/PTY size) follows the freed
                // space through the normal geometry watcher. The
                // new-tab page opened from the slim bar takes the
                // same full-width slot; Escape returns here.
                el.child(self.focus_bar(cx)).child(
                    div().flex().flex_row().flex_1().min_h(px(0.)).child(
                        if self.main_view == MainView::NewTab {
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w(px(0.))
                                .child(self.new_tab_page(cx))
                        } else {
                            self.workspace(cx)
                        },
                    ),
                )
            })
            .when(!gate && !focus && !self.focus_new_tab(), |el| {
                el.child(self.title_bar(window, cx))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .when(self.rtl(), |el| el.flex_row_reverse())
                            .flex_1()
                            .min_h(px(0.))
                            .child(self.sidebar(cx))
                            .child(if self.nav >= 1 {
                                self.placeholder_page(cx)
                            } else if self.main_view == MainView::NewTab {
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(self.new_tab_page(cx))
                                    .into_any_element()
                            } else if self.main_view == MainView::Hosts {
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(self.hosts_page(cx))
                                    .into_any_element()
                            } else {
                                self.workspace(cx).into_any_element()
                            })
                            .when(show_inspector, |el| el.child(self.inspector(cx))),
                    )
                    .child(self.status_bar())
            })
            .children(self.crash_banner(cx))
            .children(self.snippets_panel(cx))
            .children(self.host_key_dialog(cx))
            .children(self.confirm_dialog(cx))
            .children(self.host_form_dialog(cx))
            .children(self.connect_prompt_dialog(cx))
            .children(self.identity_form_dialog(cx))
            .children(self.files_dialog_view(cx))
            .children(self.docker_dialogs(cx))
            .children(self.snippet_form_dialog(cx))
            .children(self.snippet_run_dialog(cx))
            .children(self.ops_dialog_view(cx))
    }
}
