//! Host workspace: header, segmented tabs, real tab content
//! and the honest empty state.

use gpui::{Context, Div, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::shell::{Confirm, Shell, TABS, Tab, is_focus_tab};
use crate::theme::*;

impl Shell {
    // ---------- workspace ----------

    pub(crate) fn workspace(&self, cx: &mut Context<Self>) -> Div {
        // Terminal panes (incl. a local terminal) render even with
        // no host selected — the layout is session-based, not
        // host-based (issue #5).
        if self.tab == Tab::Terminal
            && (!self.layout_leaves().is_empty() || self.replay.is_some())
            && (self.selected_host_id().is_none()
                || self
                    .active_session()
                    .is_some_and(|session| session.is_local()))
        {
            return div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .bg(canvas_bg())
                .pt_3()
                .child(self.terminal_workspace_view(cx, self.focus_active()));
        }
        let Some(host) = self.host() else {
            // One clear empty composition with next actions. No
            // sample data exists to preview.
            return div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_3()
                .bg(canvas_bg())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(64.))
                        .rounded(px(18.))
                        .bg(tint(accent(), 0.14))
                        .border_1()
                        .border_color(tint(accent(), 0.3))
                        .child(icon(IconName::Server, 30., accent())),
                )
                .child(
                    div()
                        .text_size(px(19.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Connect your first server"),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .child("Hosts, keys and snippets live in your encrypted vault and sync across devices."),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .pt_2()
                        .child(
                            action_button("empty-add-host", IconName::Plus, "Add host", ButtonVariant::Primary)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.open_add_host();
                                    cx.notify();
                                })),
                        )
                        .child(
                            action_button(
                                "empty-local-terminal",
                                IconName::SquareTerminal,
                                self.t("Local terminal"),
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_local_terminal(window, cx);
                            })),
                        )
                        .child(
                            action_button("empty-import-ssh-config", 
                                IconName::Download,
                                "Import from ~/.ssh/config",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.status_message =
                                    Some("SSH config import is not available yet".into());
                                cx.notify();
                            })),
                        )
                );
        };

        self.real_host_workspace(cx, &host)
    }

    /// Workspace section tabs: one underline row (issue #70 —
    /// session chips in the title bar are layer one, these
    /// underlined sections layer two, and in-view sub-views are
    /// plain text toggles; no pill-in-pill nesting). Focus
    /// handles follow the canonical TABS order so Ctrl+1..8 and
    /// Tab order agree.
    pub(crate) fn segmented_tabs(
        &self,
        cx: &mut Context<Self>,
        tabs: &[(Tab, &'static str, IconName)],
    ) -> Stateful<Div> {
        let mut segmented = div()
            .id("workspace-tabs")
            .role(Role::TabList)
            .aria_label("Workspace sections")
            .flex()
            .items_center()
            .gap_1();
        // All eight sections always render (there is no right
        // rail to carry Services/Logs/Network); on a narrow
        // window the pills tighten instead of dropping tabs.
        let compact = self.viewport_w < breakpoints::MEDIUM;
        for (tab, label, ic) in tabs {
            let (tab, label, ic) = (*tab, *label, *ic);
            let active = tab == self.tab;
            let focus_index = TABS.iter().position(|(t, _, _)| *t == tab).unwrap_or(0);
            segmented = segmented.child(focus_ring(
                div()
                    .id(("workspace-tab", focus_index))
                    .role(Role::Tab)
                    .aria_selected(active)
                    .aria_keyshortcuts(SharedString::from(format!("Ctrl+{}", focus_index + 1)))
                    .aria_label(self.t(label))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(if compact { 8. } else { 12. }))
                    .py(px(7.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(rgb(if active { text() } else { text_muted() }))
                    .border_b_2()
                    .border_color(if active {
                        rgb(accent())
                    } else {
                        tint(accent(), 0.0)
                    })
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tab = tab;
                        if tab == Tab::Files
                            && let Some(host_id) = this.files_host_id()
                        {
                            this.ensure_files(host_id);
                        }
                        if tab == Tab::Docker
                            && let Some(host_id) = this.docker_host_id()
                        {
                            this.ensure_docker(host_id);
                        }
                        if matches!(tab, Tab::Services | Tab::Logs | Tab::Network)
                            && let Some(host_id) = this.ops_host_id()
                        {
                            this.ensure_ops(host_id);
                        }
                        if tab == Tab::Ops
                            && let Some(host_id) = this.ops_host_id()
                        {
                            this.ensure_ops_center(host_id);
                        }
                        if tab == Tab::Monitor {
                            this.reconcile_monitor_cadence();
                        }
                        cx.notify();
                    }))
                    .child(icon(ic, 15., if active { accent() } else { text_muted() }))
                    .child(self.t(label)),
                &self.tab_focus[focus_index],
            ));
        }
        segmented
    }

    /// Honest placeholder for a real-host tab whose issue has not
    /// landed yet. No sample data, ever.
    fn real_tab_placeholder(&self, cx: &mut Context<Self>) -> Div {
        let (title, body, ic) = match self.tab {
            Tab::Files => (
                "Files",
                "Dual-pane SFTP over this host's SSH connection.",
                IconName::Folder,
            ),
            Tab::Docker => (
                "Docker",
                "Containers over the Docker/Podman socket forwarded through SSH.",
                IconName::Container,
            ),
            _ => (
                "Terminal",
                "The real SSH terminal for this host.",
                IconName::SquareTerminal,
            ),
        };
        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_3()
            .flex_1()
            .px_5()
            .pb_5()
            .child(icon(ic, 40., text_faint()))
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(
                div()
                    .max_w(px(480.))
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .text_center()
                    .child(body),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .pt_2()
                    .child(
                        action_button(
                            "placeholder-open-terminal",
                            IconName::SquareTerminal,
                            "Open terminal",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.tab = Tab::Terminal;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "placeholder-open-monitor",
                            IconName::Activity,
                            "Open monitor",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.tab = Tab::Monitor;
                            cx.notify();
                        })),
                    ),
            )
    }

    /// Terminal view content: toolbar, banners and the split
    /// layout (or replay viewer) from `terminal_workspace.rs`.
    /// `focus` tightens padding so the surface is almost fullscreen.
    fn terminal_with_banner(
        &self,
        cx: &mut Context<Self>,
        _session: &crate::session::TermSession,
        focus: bool,
    ) -> Div {
        self.terminal_workspace_view(cx, focus)
    }

    /// Real host page: Terminal and Monitor tabs over the same SSH
    /// connection. Without a session the terminal tab shows stored
    /// connection details and the pinned host key, and the monitor
    /// tab an honest not-connected state. No simulated metrics
    /// anywhere on this page.
    fn real_host_workspace(&self, cx: &mut Context<Self>, host: &crate::shell::HostInfo) -> Div {
        let host_id = host.id;
        let sessions: Vec<&crate::session::TermSession> = host_id
            .map(|id| self.sessions_for_host(id))
            .unwrap_or_default();
        let active = self
            .active_session()
            .filter(|s| Some(s.host_id) == host_id)
            .or_else(|| {
                sessions
                    .iter()
                    .rev()
                    .find(|s| s.is_live())
                    .copied()
                    .or_else(|| sessions.last().copied())
            });
        let state_chip = match active.map(|s| &s.state) {
            Some(crate::session::SessionState::Connected) => chip("● Connected", success()),
            Some(crate::session::SessionState::Connecting) => chip("◐ Connecting", warning()),
            Some(crate::session::SessionState::Failed(_)) => chip("✕ Connection failed", danger()),
            Some(crate::session::SessionState::Disconnected(_)) => {
                chip("○ Disconnected", text_muted())
            }
            None => chip("○ Not connected", text_muted()),
        };

        // Focus mode: no host header, no sub-tabs — the slim
        // focus bar (session tabs + view switcher + search +
        // exit) is the only chrome above the current view, which
        // renders full-area. Monitor/Files/Docker keep their own
        // internal padding plus the top spacing the header used
        // to provide; Terminal pads tighter (8px) for max rows.
        if self.focus_active() {
            let page = div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .bg(canvas_bg());
            return match self.tab {
                Tab::Terminal => match active {
                    Some(session) => page.child(self.terminal_with_banner(cx, session, true)),
                    // Replay is host-independent; a leftover split
                    // layout is not — it belongs to another host and
                    // must never render under this host's header.
                    None if self.replay.is_some() => {
                        page.child(self.terminal_workspace_view(cx, true))
                    }
                    // No session: details + Connect full-area, so
                    // the switcher never lands on a dead view.
                    None => page
                        .pt_3()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_3()
                                .px_5()
                                .pb_3()
                                .child(
                                    div()
                                        .text_size(px(17.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(host.name.clone()),
                                )
                                .child(state_chip)
                                .child(div().flex_1())
                                .when_some(host_id, |el, host_id| {
                                    el.child(
                                        action_button(
                                            "focus-terminal-connect",
                                            IconName::SquareTerminal,
                                            self.t("Connect"),
                                            ButtonVariant::Primary,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, window, cx| {
                                                this.connect_host(host_id, window, cx);
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                }),
                        )
                        .child(self.terminal_details(cx, host)),
                },
                Tab::Monitor => page.pt_3().child(self.real_monitor_view(cx, host)),
                Tab::Files => page.pt_3().child(self.real_files_view(cx, host)),
                Tab::Docker => page.pt_3().child(self.real_docker_view(cx, host)),
                // focus_active() only holds for the four views.
                _ => page.child(self.real_tab_placeholder(cx)),
            };
        }

        let mut header_actions = div().flex().items_center().gap_2();
        if let Some(session) = active {
            let session_id = session.id;
            if session.is_live() {
                header_actions = header_actions.child(
                    action_button(
                        "real-header-disconnect",
                        IconName::Power,
                        self.t("Disconnect"),
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.disconnect_session(session_id);
                        cx.notify();
                    })),
                );
            } else {
                header_actions = header_actions.child(
                    action_button(
                        "real-header-reconnect",
                        IconName::RefreshCw,
                        self.t("Reconnect"),
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.reconnect_session(session_id, window, cx);
                        cx.notify();
                    })),
                );
            }
            if let Some(host_id) = host_id {
                header_actions = header_actions.child(
                    action_button(
                        "real-header-new-session",
                        IconName::Plus,
                        self.t("New session"),
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.connect_new_session(host_id, window, cx);
                        cx.notify();
                    })),
                );
            }
        } else if let Some(host_id) = host_id {
            header_actions = header_actions.child(
                action_button(
                    "real-header-connect",
                    IconName::SquareTerminal,
                    self.t("Connect"),
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.connect_host(host_id, window, cx);
                    cx.notify();
                })),
            );
        }
        if is_focus_tab(self.tab) {
            // Maximize the current view: collapse every other
            // region (focus mode, F11 / Ctrl+Shift+F) from any of
            // Terminal/Monitor/Files/Docker, session or not. The
            // slim focus bar carries the matching exit control.
            header_actions = header_actions.child(focus_ring(
                icon_button(
                    "real-header-focus-mode",
                    IconName::Maximize,
                    "Focus (F11)",
                    34.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_focus_mode(window, cx);
                })),
                &self.focus_mode_focus_workspace,
            ));
        }
        // Inspector toggle: clearly visible in the workspace
        // header on every tab — the only Inspector control
        // since the right sidebar rail was removed. Own
        // element id + focus handle, tooltip and aria label
        // naming the action.
        {
            let inspector_open = self.inspector_open_for_tab();
            let label = if inspector_open {
                self.t("Hide inspector")
            } else {
                self.t("Show inspector")
            };
            header_actions = header_actions.child(focus_ring(
                div()
                    .id("workspace-inspector-toggle")
                    .role(Role::Button)
                    .aria_expanded(inspector_open)
                    .aria_label(label)
                    .tooltip(tooltip_view(SharedString::from(label)))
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
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_secondary()))
                    .when(inspector_open, |el| el.bg(selection()))
                    .hover(|el| el.bg(rgb(raised())))
                    .active(|el| el.bg(pressed()))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_inspector();
                        cx.notify();
                    }))
                    .child(icon(
                        IconName::PanelRight,
                        14.,
                        if inspector_open {
                            accent()
                        } else {
                            text_secondary()
                        },
                    ))
                    .child(self.t("Inspector")),
                &self.inspector_toggle_focus,
            ));
        }
        // Edit/Delete live in the inspector; the header carries
        // them only while the inspector is closed, so the same
        // actions never render twice (issue #71).
        if let Some(host_id) = host_id
            && !self.inspector_open_for_tab()
            && self.viewport_w >= breakpoints::MEDIUM
        {
            header_actions = header_actions
                .child(
                    action_button(
                        "real-header-edit-host",
                        IconName::Pencil,
                        self.t("Edit host"),
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_edit_host(host_id);
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "real-header-delete-host",
                        IconName::Trash,
                        self.t("Delete host"),
                        ButtonVariant::Danger,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(host) = this.host() {
                            this.confirm = Some(Confirm::DeleteHost(host_id, host.name.clone()));
                        }
                        cx.notify();
                    })),
                );
        }

        let mut page = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .bg(canvas_bg())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_5()
                    .pt_4()
                    .pb_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(42.))
                            .rounded(px(11.))
                            .bg(tint(accent(), 0.16))
                            .border_1()
                            .border_color(tint(accent(), 0.35))
                            .child(icon(IconName::Server, 21., accent())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(1.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(19.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(host.name.clone()),
                                    )
                                    .child(state_chip)
                                    .when(
                                        self.monitor_for(host_id)
                                            .is_some_and(|m| m.is_stale(std::time::Instant::now())),
                                        |el| el.child(chip("◐ Stale data", warning())),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(rgb(text_muted()))
                                    .child({
                                        let address = if host.username.is_empty() {
                                            format!("{}:{}", host.address, host.port)
                                        } else {
                                            format!(
                                                "{}@{}:{}",
                                                host.username, host.address, host.port
                                            )
                                        };
                                        match self
                                            .monitor_for(host_id)
                                            .and_then(|m| m.snapshot.as_ref())
                                        {
                                            Some(snap) if !snap.host.os.is_empty() => format!(
                                                "{address} · {} · up {}",
                                                snap.host.os,
                                                crate::monitor::fmt_uptime(snap.uptime_s)
                                            ),
                                            _ => address,
                                        }
                                    }),
                            ),
                    )
                    .child(div().flex_1())
                    .child(header_actions),
            );

        // All seven workspace sections in the sub-tabs at every
        // width (there is no right rail); Ctrl+1..8 mirrors
        // them and the focus switcher covers the four focus
        // views. Narrow windows tighten the pills (see
        // `segmented_tabs`) instead of dropping sections.
        let segmented: &[(Tab, &'static str, IconName)] = &TABS;
        page = page.child(
            div()
                .flex()
                .px_5()
                .border_b_1()
                .border_color(stroke())
                .child(self.segmented_tabs(cx, segmented)),
        );
        match self.tab {
            Tab::Monitor => return page.child(self.real_monitor_view(cx, host)),
            Tab::Files => return page.child(self.real_files_view(cx, host)),
            Tab::Docker => return page.child(self.real_docker_view(cx, host)),
            Tab::Services => return page.child(self.real_services_view(cx, host)),
            Tab::Logs => return page.child(self.real_logs_view(cx, host)),
            Tab::Network => return page.child(self.real_network_view(cx, host)),
            Tab::Ops => return page.child(self.ops_center_view(cx, host)),
            Tab::Terminal => {}
        }

        // No in-workspace session strip: the title-bar tabs are
        // the one session switcher (issue 2 — the duplicate row
        // that used to sit here is gone).
        if let Some(session) = active {
            return page.child(self.terminal_with_banner(cx, session, false));
        }
        if self.replay.is_some() {
            return page.child(self.terminal_workspace_view(cx, false));
        }

        page.child(self.terminal_details(cx, host))
    }

    /// Terminal view without a session: connection details,
    /// pinned host key and the honest roadmap. Shared by the
    /// normal workspace (under the header) and focus mode
    /// (full-area under the slim bar, with its own Connect row).
    fn terminal_details(&self, cx: &mut Context<Self>, host: &crate::shell::HostInfo) -> Div {
        // No session: connection details + pinned key + honest roadmap.
        let detail_row = |label: &'static str, value: String| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .px_4()
                .py(px(8.))
                .text_size(px(scaled(type_scale::BODY)))
                .child(div().text_color(rgb(text_muted())).child(label))
                .child(div().font_weight(FontWeight::MEDIUM).child(value))
        };
        let pinned = self.vault.as_ref().and_then(|v| {
            v.data
                .known_host(&host.address, host.port)
                .map(|k| (k.key_type.clone(), k.fingerprint_sha256.clone()))
        });
        let mut details = card()
            .flex()
            .flex_col()
            .mx_5()
            .py_1()
            .child(detail_row("Address", host.address.clone()))
            .child(detail_row("Port", host.port.to_string()))
            .child(detail_row(
                "User",
                if host.username.is_empty() {
                    "—".into()
                } else {
                    host.username.clone()
                },
            ))
            .child(detail_row(
                "Identity",
                host.identity_name.clone().unwrap_or_else(|| "None".into()),
            ))
            .child(detail_row("Group", host.group.clone()))
            .child(detail_row(
                "Tags",
                if host.tags.is_empty() {
                    "—".into()
                } else {
                    host.tags.join(", ")
                },
            ));
        match &pinned {
            Some((key_type, fingerprint)) => {
                let hostname = host.address.clone();
                let port = host.port;
                details = details.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .px_4()
                        .py(px(8.))
                        .text_size(px(scaled(type_scale::BODY)))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .text_color(rgb(text_muted()))
                                .child(icon(IconName::ShieldCheck, 14., success()))
                                .child("Host key"),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .font_family(MONO_FONT)
                                        .text_size(px(11.5))
                                        .text_color(rgb(text_secondary()))
                                        .child(format!("{key_type} {fingerprint}")),
                                )
                                .child(
                                    tool_button("real-forget-pin", IconName::Trash, "Forget pin")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.confirm = Some(Confirm::ForgetHostKey(
                                                hostname.clone(),
                                                port,
                                            ));
                                            cx.notify();
                                        })),
                                ),
                        ),
                );
            }
            None => {
                details = details.child(detail_row(
                    "Host key",
                    "Not pinned yet — first connection will ask".into(),
                ));
            }
        }
        if host.identity_name.is_none() {
            details = details.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(warning()))
                    .child(icon(IconName::TriangleAlert, 14., warning()))
                    .child(
                        "No credential stored — Connect will ask for a password (with the option to save it), or edit this host to add one inline.",
                    ),
            );
        }
        div().flex().flex_col().child(details).child(
            card()
                .flex()
                .flex_col()
                .gap_2()
                .mx_5()
                .mt_3()
                .p_4()
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY_STRONG)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("What happens next"),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "Connect opens a real SSH terminal and starts agentless monitoring over the same connection — nothing is installed on the server. Files is a dual-pane SFTP manager, Docker forwards the daemon socket through SSH, and Services, Logs and Network read systemd, the journal and the network state over exec channels; nothing here is simulated.",
                        ),
                ),
        )
    }
}
