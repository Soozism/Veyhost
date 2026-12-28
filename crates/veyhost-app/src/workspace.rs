//! Workspace header, overview band and Monitor view.

use gpui::{AnyElement, Context, Div, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::charts;
use crate::components::*;
use crate::demo;
use crate::shell::{Confirm, Shell, TABS, Tab};
use crate::theme::*;

pub(crate) struct MetricSpec {
    label: &'static str,
    ic: IconName,
    color: u32,
    seed: f32,
    base: f32,
    swing: f32,
    format_value: fn(f32) -> String,
    sub: String,
}

impl Shell {
    // ---------- workspace ----------

    pub(crate) fn workspace(&self, cx: &mut Context<Self>) -> Div {
        let Some(host) = self.host() else {
            // One clear empty composition with next actions. Demo data is
            // opt-in from here, never the silent default.
            return div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_3()
                .bg(rgb(canvas()))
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
                        .text_size(px(type_scale::BODY))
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
                            action_button("empty-import-ssh-config", 
                                IconName::Download,
                                "Import from ~/.ssh/config",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.status_message =
                                    Some("ssh config import arrives with issue #2".into());
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button("empty-demo-preview", 
                                IconName::Gauge,
                                "Preview with demo data",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_demo(true);
                                cx.notify();
                            })),
                        ),
                );
        };

        if !host.demo {
            return self.real_host_workspace(cx, &host);
        }

        // Workspace header: identity first, segmented tabs below it.
        let segmented = self.segmented_tabs(cx, &TABS);

        let header = div()
            .flex()
            .flex_col()
            .gap_3()
            .px_5()
            .pt_4()
            .pb_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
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
                                    .child(chip(
                                        if host.online {
                                            "● Connected"
                                        } else {
                                            "○ Offline"
                                        },
                                        if host.online { success() } else { text_muted() },
                                    ))
                                    .when(host.demo, |el| el.child(chip("Demo data", warning()))),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(rgb(text_muted()))
                                    .child(format!(
                                        "{} · {} · up {}",
                                        host.address, host.os, host.uptime
                                    )),
                            ),
                    )
                    .child(div().flex_1())
                    .when(self.viewport_w >= 1180.0, |el| {
                        el.child(
                            action_button(
                                "demo-header-terminal",
                                IconName::SquareTerminal,
                                "Terminal",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.tab = Tab::Terminal;
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "demo-header-reconnect",
                                IconName::RefreshCw,
                                "Reconnect",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.status_message = Some(match this.host() {
                                    Some(h) if h.online => {
                                        format!("Reconnected to {} · {} ms", h.name, h.latency_ms)
                                    }
                                    Some(h) => format!("{} is offline", h.name),
                                    None => "No host selected".into(),
                                });
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "demo-header-power",
                                IconName::Power,
                                "Power",
                                ButtonVariant::Danger,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm = Some(Confirm::PowerHost);
                                cx.notify();
                            })),
                        )
                    })
                    .when(self.viewport_w < 1180.0, |el| {
                        el.child(
                            icon_button(
                                "demo-header-terminal-icon",
                                IconName::SquareTerminal,
                                "Open terminal",
                                34.,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.tab = Tab::Terminal;
                                cx.notify();
                            })),
                        )
                        .child(
                            icon_button(
                                "demo-header-power-icon",
                                IconName::Power,
                                "Power actions",
                                34.,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm = Some(Confirm::PowerHost);
                                cx.notify();
                            })),
                        )
                    }),
            )
            .child(div().flex().child(segmented));

        let content = match self.tab {
            Tab::Monitor => self.monitor_view(cx),
            Tab::Terminal => self.terminal_view(cx),
            Tab::Docker => self.docker_view(cx),
            Tab::Files => self.files_view(cx),
            Tab::Services => self.services_view(cx),
            Tab::Logs => self.logs_view(cx),
            Tab::Network => self.network_view(cx),
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .bg(rgb(canvas()))
            .child(header)
            .child(content)
    }

    /// Segmented workspace tabs (Fluent pill group). Focus handles
    /// follow the canonical TABS order so Ctrl+1..7 and Tab order
    /// agree between demo and real hosts.
    pub(crate) fn segmented_tabs(
        &self,
        cx: &mut Context<Self>,
        tabs: &[(Tab, &'static str, IconName)],
    ) -> Div {
        let mut segmented = div()
            .flex()
            .items_center()
            .gap_1()
            .p_1()
            .rounded(px(10.))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke());
        for (tab, label, ic) in tabs {
            let (tab, label, ic) = (*tab, *label, *ic);
            let active = tab == self.tab;
            let focus_index = TABS.iter().position(|(t, _, _)| *t == tab).unwrap_or(0);
            segmented = segmented.child(focus_ring(
                div()
                    .id(("workspace-tab", focus_index))
                    .role(Role::Tab)
                    .aria_label(label)
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(12.))
                    .py(px(6.))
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
                        cx.notify();
                    }))
                    .child(icon(ic, 15., if active { accent() } else { text_muted() }))
                    .child(label),
                &self.tab_focus[focus_index],
            ));
        }
        segmented
    }

    /// Honest placeholder for a real-host tab whose issue has not
    /// landed yet. No sample data, ever.
    fn real_tab_placeholder(&self, cx: &mut Context<Self>) -> Div {
        let (title, body, issue, ic) = match self.tab {
            Tab::Files => (
                "Files",
                "Dual-pane SFTP over this host's SSH connection.",
                "Issue #6",
                IconName::Folder,
            ),
            Tab::Docker => (
                "Docker",
                "Containers over the Docker/Podman socket forwarded through SSH (issue #16).",
                "Issue #16",
                IconName::Container,
            ),
            Tab::Services => (
                "Services",
                "systemd units and timers with start, stop and logs.",
                "Arrives with issue #14",
                IconName::Layers,
            ),
            Tab::Logs => (
                "Logs",
                "journalctl with unit, priority and time filters, following live.",
                "Arrives with issue #15",
                IconName::ScrollText,
            ),
            Tab::Network => (
                "Network",
                "Listening ports, connections, interfaces and firewall state.",
                "Arrives with issue #19",
                IconName::Network,
            ),
            _ => (
                "Terminal",
                "The real SSH terminal for this host.",
                "Issues #4/#5",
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
                    .text_size(px(type_scale::BODY))
                    .text_color(rgb(text_muted()))
                    .text_center()
                    .child(body),
            )
            .child(chip(issue, info()))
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
            .or_else(|| sessions.last().copied());
        let state_chip = match active.map(|s| &s.state) {
            Some(crate::session::SessionState::Connected) => chip("● Connected", success()),
            Some(crate::session::SessionState::Connecting) => chip("◐ Connecting", warning()),
            Some(crate::session::SessionState::Failed(_)) => chip("✕ Connection failed", danger()),
            Some(crate::session::SessionState::Disconnected(_)) => {
                chip("○ Disconnected", text_muted())
            }
            None => chip("○ Not connected", text_muted()),
        };

        let mut header_actions = div().flex().items_center().gap_2();
        if let Some(session) = active {
            let session_id = session.id;
            if session.is_live() {
                header_actions = header_actions.child(
                    action_button(
                        "real-header-disconnect",
                        IconName::Power,
                        "Disconnect",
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
                        "Reconnect",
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
                        "New session",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.connect_host(host_id, window, cx);
                        cx.notify();
                    })),
                );
            }
        } else if let Some(host_id) = host_id {
            header_actions = header_actions.child(
                action_button(
                    "real-header-connect",
                    IconName::SquareTerminal,
                    "Connect",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.connect_host(host_id, window, cx);
                    cx.notify();
                })),
            );
        }
        if let Some(host_id) = host_id
            && self.viewport_w >= 1180.0
        {
            header_actions = header_actions
                .child(
                    action_button(
                        "real-header-edit-host",
                        IconName::Pencil,
                        "Edit host",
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
                        "Delete host",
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
            .bg(rgb(canvas()))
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

        // Terminal | Monitor over the one connection. Other tabs are
        // reachable by keyboard/nav and answer honestly until their
        // issues land.
        page = page.child(div().flex().px_5().pb_3().child(self.segmented_tabs(
            cx,
            &[
                (Tab::Terminal, "Terminal", IconName::SquareTerminal),
                (Tab::Monitor, "Monitor", IconName::Activity),
                (Tab::Files, "Files", IconName::Folder),
                (Tab::Docker, "Docker", IconName::Container),
            ],
        )));
        match self.tab {
            Tab::Monitor => return page.child(self.real_monitor_view(cx, host)),
            Tab::Files => return page.child(self.real_files_view(cx, host)),
            Tab::Docker => return page.child(self.real_docker_view(cx, host)),
            Tab::Terminal => {}
            _ => return page.child(self.real_tab_placeholder(cx)),
        }

        // Session strip when this host has sessions.
        if !sessions.is_empty() {
            let mut strip = div().flex().items_center().gap_2().px_5().pb_2();
            for session in &sessions {
                let session_id = session.id;
                let is_active = active.map(|s| s.id) == Some(session_id);
                let dot_color = match session.state {
                    crate::session::SessionState::Connected => success(),
                    crate::session::SessionState::Connecting => warning(),
                    crate::session::SessionState::Failed(_) => danger(),
                    crate::session::SessionState::Disconnected(_) => text_faint(),
                };
                strip = strip.child(
                    div()
                        .id(("host-session", session_id as usize))
                        .role(Role::Tab)
                        .aria_label(SharedString::from(format!(
                            "Terminal session ({})",
                            session.state.label()
                        )))
                        .flex()
                        .items_center()
                        .gap_2()
                        .px(px(10.))
                        .py(px(5.))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .text_color(rgb(if is_active { text() } else { text_muted() }))
                        .when(is_active, |el| {
                            el.bg(rgb(raised())).border_1().border_color(stroke())
                        })
                        .hover(|el| el.bg(rgb(surface())))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.active_session = Some(session_id);
                            let handle = this.term_focus.clone();
                            window.focus(&handle, cx);
                            cx.notify();
                        }))
                        .child(dot(dot_color, 7.))
                        .child(
                            session
                                .title
                                .clone()
                                .unwrap_or_else(|| "Terminal".to_string()),
                        )
                        .child(
                            div()
                                .id(("host-session-close", session_id as usize))
                                .role(Role::Button)
                                .aria_label("Close session")
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(18.))
                                .rounded(px(5.))
                                .hover(|el| el.bg(pressed()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.close_session(session_id);
                                    cx.notify();
                                }))
                                .child(icon(IconName::X, 12., text_faint())),
                        ),
                );
            }
            page = page.child(strip);
        }

        if let Some(session) = active {
            // Failure/disconnect banner above the preserved terminal.
            let banner = match &session.state {
                crate::session::SessionState::Failed(message) => Some((message.clone(), danger())),
                crate::session::SessionState::Disconnected(Some(reason)) => {
                    Some((reason.clone(), warning()))
                }
                _ => None,
            };
            if let Some((message, color)) = banner {
                page = page.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .mx_5()
                        .mb_2()
                        .px_4()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(tint(color, 0.12))
                        .border_1()
                        .border_color(tint(color, 0.4))
                        .text_size(px(type_scale::BODY))
                        .text_color(rgb(text()))
                        .child(icon(IconName::TriangleAlert, 15., color))
                        .child(message),
                );
            }
            return page.child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.))
                    .px_5()
                    .pb_5()
                    .child(self.terminal_pane(cx, session)),
            );
        }

        // No session: connection details + pinned key + honest roadmap.
        let detail_row = |label: &'static str, value: String| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .px_4()
                .py(px(8.))
                .text_size(px(type_scale::BODY))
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
                        .text_size(px(type_scale::BODY))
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
                    .text_size(px(type_scale::META))
                    .text_color(rgb(warning()))
                    .child(icon(IconName::TriangleAlert, 14., warning()))
                    .child(
                        "No credential stored — Connect will ask for a password (with the option to save it), or edit this host to add one inline.",
                    ),
            );
        }
        page.child(details).child(
            card()
                .flex()
                .flex_col()
                .gap_2()
                .mx_5()
                .mt_3()
                .p_4()
                .child(
                    div()
                        .text_size(px(type_scale::BODY_STRONG))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("What happens next"),
                )
                .child(
                    div()
                        .text_size(px(type_scale::BODY))
                        .text_color(rgb(text_muted()))
                        .child(
                            "Connect opens a real SSH terminal (issues #4/#5) and starts agentless monitoring on the Monitor tab (issues #11/#12) over the same connection — nothing is installed on the server. Files (#6) is a dual-pane SFTP manager and Docker (#16) forwards the daemon socket through SSH; nothing here is simulated.",
                        ),
                ),
        )
    }

    // ---------- monitor ----------

    fn metric_card(&self, spec: MetricSpec) -> Div {
        let MetricSpec {
            label,
            ic,
            color,
            seed,
            base,
            swing,
            format_value,
            sub,
        } = spec;
        let series = charts::demo_series(seed, self.phase, base, swing, 72);
        let value = series.last().copied().flatten().unwrap_or(0.0);
        card()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .px_4()
                    .pt_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(icon(ic, 15., color))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(text_secondary()))
                                    .child(label.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(if self.viewport_w < 1180.0 {
                                24.
                            } else {
                                type_scale::DISPLAY
                            }))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(text()))
                            .truncate()
                            .child(format_value(value)),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(sub),
                    ),
            )
            .child(charts::flow_chart(series, color, 38.))
    }

    fn monitor_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let host = self.host().unwrap();
        let overview = div()
            .flex()
            .gap_3()
            .px_5()
            .child(self.metric_card(MetricSpec {
                label: "CPU",
                ic: IconName::Cpu,
                color: cpu(),
                seed: 1.3,
                base: host.cpu,
                swing: 0.22,
                format_value: |v| format!("{:.0}%", v * 100.0),
                sub: "8 cores · 3.4 GHz".into(),
            }))
            .child(self.metric_card(MetricSpec {
                label: "Memory",
                ic: IconName::MemoryStick,
                color: memory(),
                seed: 4.1,
                base: host.mem,
                swing: 0.08,
                format_value: |v| format!("{:.1} GB", v * 16.0),
                sub: "of 16 GB".into(),
            }))
            .child(self.metric_card(MetricSpec {
                label: "Disk",
                ic: IconName::HardDrive,
                color: disk(),
                seed: 7.7,
                base: 0.58,
                swing: 0.03,
                format_value: |v| format!("{:.0}%", v * 100.0),
                sub: "232 / 400 GB".into(),
            }))
            .child(self.metric_card(MetricSpec {
                label: "Network",
                ic: IconName::Network,
                color: network(),
                seed: 2.9,
                base: 0.34,
                swing: 0.30,
                format_value: |v| format!("{:.0}", v * 240.0),
                sub: "Mb/s · ↓ 182 · ↑ 41".into(),
            }))
            .child(self.metric_card(MetricSpec {
                label: "Load",
                ic: IconName::Gauge,
                color: gpu(),
                seed: 5.5,
                base: 0.40,
                swing: 0.18,
                format_value: |v| format!("{:.2}", v * 8.0),
                sub: format!("up {}", host.uptime),
            }));

        // Large chart pair
        let cpu_series = charts::demo_series(1.3, self.phase, host.cpu, 0.22, 110);
        let net_series = charts::demo_series(2.9, self.phase, 0.34, 0.30, 110);
        let charts_row = div()
            .flex()
            .gap_3()
            .px_5()
            .pt_3()
            .child(chart_card(
                "CPU history",
                "last 60 seconds",
                cpu(),
                cpu_series,
            ))
            .child(chart_card(
                "Network throughput",
                "eth0 · last 60 seconds",
                network(),
                net_series,
            ));

        // Process table
        let mut table = card()
            .flex()
            .flex_col()
            .mx_5()
            .mt_3()
            .mb_5()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Processes"),
                            )
                            .child(chip("214 total", accent())),
                    )
                    .child(search_field(
                        "demo-process-search",
                        &self.process_search_focus,
                        &self.process_query,
                        "Search processes",
                        220.,
                        false,
                    )),
            );
        table = table.child(table_header(&[
            ("PID", 70.),
            ("Process", 0.),
            ("User", 110.),
            ("CPU %", 80.),
            ("Memory", 90.),
            ("Threads", 80.),
            ("State", 100.),
        ]));
        let pq = self.process_query.to_lowercase();
        for (i, p) in demo::PROCESSES.iter().enumerate().filter(|(_, p)| {
            pq.is_empty()
                || p.name.to_lowercase().contains(&pq)
                || p.user.to_lowercase().contains(&pq)
        }) {
            let active = i == self.selected_process;
            table = table.child(
                div()
                    .id(("proc", i))
                    .relative()
                    .flex()
                    .items_center()
                    .px_4()
                    .py(px(7.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_process = i;
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(6.))
                                .w(px(3.))
                                .h(px(20.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(cell(format!("{}", p.pid), 70., text_muted()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .child(p.name),
                    )
                    .child(cell(p.user.into(), 110., text_secondary()))
                    .child(
                        div()
                            .w(px(80.))
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(meter((p.cpu / 25.0).min(1.0), cpu(), px(34.)))
                            .child(format!("{:.1}", p.cpu)),
                    )
                    .child(cell(format!("{} MB", p.mem_mb), 90., text_secondary()))
                    .child(cell(format!("{}", p.threads), 80., text_muted()))
                    .child(div().w(px(100.)).child(chip(
                        p.state,
                        if p.state == "Running" {
                            success()
                        } else {
                            text_muted()
                        },
                    ))),
            );
        }

        div()
            .id("monitor-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .child(overview)
            .child(charts_row)
            .child(table)
            .into_any_element()
    }
}
