//! Inspector pane and status bar.

use gpui::{Context, Div, FontWeight, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::charts;
use crate::components::*;
use crate::distro::{distro_label, distro_tile};
use crate::shell::{Confirm, Shell, Tab};
use crate::theme::*;

impl Shell {
    // ---------- inspector ----------

    pub(crate) fn inspector(&self, cx: &mut Context<Self>) -> Div {
        // Issue 3: on the real Docker tab the inspector is
        // narrower and starts closed (shell decides visibility);
        // other tabs keep the established 296px pane.
        let docker_real = self.tab == Tab::Docker;
        // Frame: fixed width, full height, chrome. Content:
        // padding/gap, laid out at natural height so its cards
        // overflow and scroll instead of shrinking (issue #121).
        let frame = div()
            .min_h(px(0.))
            .max_h_full()
            .w(px(if docker_real { 272. } else { 296. }))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .border_l_1()
            .border_color(stroke());
        let base = div().flex().flex_col().p_4().gap_3();

        let Some(host) = self.host() else {
            return scroll_area(
                &self.scroll_state("inspector-pane"),
                frame,
                base.items_center()
                    .justify_center()
                    .child(icon(IconName::PanelRight, 30., text_faint()))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child("Select a host to see its details here."),
                    ),
            );
        };

        // Inspector follows context: container details on the Docker tab,
        // process details on Monitor, host details elsewhere.
        let docker_title = if self.tab == Tab::Docker {
            host.id.and_then(|id| self.docker_inspector_title(id))
        } else {
            None
        };
        let docker_icon = docker_title.as_ref().map(|(_, _, icon)| *icon);
        let (title, subtitle, rows): (String, String, Vec<(&str, String)>) = match self.tab {
            Tab::Docker if docker_title.is_some() => {
                let (name, subtitle, _) = docker_title.clone().expect("checked");
                (name, subtitle, Vec::new())
            }
            Tab::Monitor if self.selected_real_process().is_some() => {
                let p = self.selected_real_process().expect("checked above");
                let monitor = self.monitor_for(host.id);
                let age = monitor
                    .and_then(|m| m.age(std::time::Instant::now()))
                    .map(crate::monitor::fmt_age)
                    .unwrap_or_else(|| "—".into());
                (
                    p.command
                        .split_whitespace()
                        .next()
                        .unwrap_or(&p.command)
                        .rsplit('/')
                        .next()
                        .unwrap_or(&p.command)
                        .to_string(),
                    format!("PID {} · {}", p.pid, p.user),
                    vec![
                        ("State", format!("{} ({})", p.state_label(), p.state)),
                        (
                            "CPU",
                            p.cpu_percent
                                .map(|v| format!("{v:.1}% of one core"))
                                .unwrap_or_else(|| "collecting…".into()),
                        ),
                        (
                            "Memory",
                            format!(
                                "{} · {:.1}%",
                                crate::monitor::fmt_bytes(p.rss_bytes),
                                p.mem_percent
                            ),
                        ),
                        ("Threads", format!("{}", p.threads)),
                        ("Parent PID", format!("{}", p.ppid)),
                        ("User", format!("{} (uid {})", p.user, p.uid)),
                        ("Host", host.name.clone()),
                        ("Sample", age),
                        ("Command", p.command.clone()),
                    ],
                )
            }
            _ => (
                host.name.clone(),
                format!("{}:{}", host.address, host.port),
                vec![
                    ("Address", host.address.clone()),
                    ("Port", host.port.to_string()),
                    (
                        "User",
                        if host.username.is_empty() {
                            "—".into()
                        } else {
                            host.username.clone()
                        },
                    ),
                    (
                        "Identity",
                        host.identity_name.clone().unwrap_or_else(|| "None".into()),
                    ),
                    ("Group", host.group.clone()),
                    (
                        "OS",
                        distro_label(host.distro.as_ref())
                            .unwrap_or_else(|| "Not detected yet".into()),
                    ),
                    (
                        "Tags",
                        if host.tags.is_empty() {
                            "—".into()
                        } else {
                            host.tags.join(", ")
                        },
                    ),
                    (
                        "State",
                        self.term_sessions
                            .iter()
                            .rev()
                            .find(|t| Some(t.host_id) == host.id)
                            .map(|t| t.state.label().to_string())
                            .unwrap_or_else(|| "Not connected".into()),
                    ),
                    (
                        "Host key",
                        self.vault
                            .as_ref()
                            .and_then(|v| v.data.known_host(&host.address, host.port))
                            .map(|k| format!("Pinned · {}", k.key_type))
                            .unwrap_or_else(|| "Not pinned yet".into()),
                    ),
                ],
            ),
        };

        let hero_icon = match self.tab {
            Tab::Docker => docker_icon.unwrap_or(IconName::Container),
            Tab::Monitor => IconName::Activity,
            _ => IconName::Server,
        };
        let mut panel = base.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(caption("Inspector"))
                .when(docker_real, |el| {
                    el.child(
                        row_action(
                            "inspector-close-docker",
                            IconName::X,
                            "Hide details (I)",
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.docker_inspector_open = false;
                            cx.notify();
                        })),
                    )
                })
                .when(!docker_real, |el| {
                    el.child(icon(IconName::PanelRight, 15., text_muted()))
                }),
        );
        if docker_real {
            // Compact identity block: the big centered hero was
            // part of the crowding (issue 3); details start
            // immediately under one title row.
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(38.))
                            .flex_shrink_0()
                            .rounded(px(10.))
                            .bg(tint(accent(), 0.16))
                            .border_1()
                            .border_color(tint(accent(), 0.35))
                            .child(icon(hero_icon, 19., accent())),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(subtitle),
                            ),
                    ),
            );
        } else {
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .py_2()
                    .child(if matches!(self.tab, Tab::Docker | Tab::Monitor) {
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(56.))
                            .rounded(px(16.))
                            .bg(tint(accent(), 0.16))
                            .border_1()
                            .border_color(tint(accent(), 0.35))
                            .child(icon(hero_icon, 27., accent()))
                    } else {
                        // Host context: the distro tile is the
                        // identity (issue #35).
                        distro_tile(host.distro.as_ref(), 56.)
                    })
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_center()
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child(subtitle),
                    ),
            );
        }

        let mut meta = card().flex().flex_col().py_1().flex_shrink_0();
        let has_rows = !rows.is_empty();
        for (k, v) in rows {
            meta = meta.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.5))
                    .child(div().text_color(rgb(text_muted())).child(k.to_string()))
                    .child(div().font_weight(FontWeight::MEDIUM).text_right().child(v)),
            );
        }
        if has_rows {
            panel = panel.child(meta);
        }
        if self.tab == Tab::Docker
            && let Some(host_id) = host.id
            && let Some(docker_panel) = self.docker_inspector(cx, host_id)
        {
            panel = panel.child(docker_panel);
        }

        // Live CPU mini chart for a connected real host, from the
        // collector history; stale data is labelled, never smoothed over.
        if self.tab != Tab::Docker
            && let Some(monitor) = self.monitor_for(host.id)
            && let Some(snapshot) = &monitor.snapshot
        {
            let now = self.epoch.elapsed().as_secs_f64();
            let series = monitor.history.series(
                veyhost_monitor::Metric::Cpu,
                now,
                180.0,
                72,
                self.reduced_motion,
            );
            let stale = monitor.is_stale(std::time::Instant::now());
            panel = panel.child(
                card()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .gap_2()
                            .px_3()
                            .pt_3()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("CPU"),
                            )
                            .child(
                                div()
                                    .text_size(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if stale { text_muted() } else { cpu() }))
                                    .child(
                                        snapshot
                                            .cpu_percent
                                            .map(|p| format!("{p:.0}%"))
                                            .unwrap_or_else(|| "—".into()),
                                    ),
                            )
                            .when(stale, |el| el.child(chip("Stale", warning()))),
                    )
                    .child(charts::flow_chart(
                        series,
                        if stale { text_faint() } else { cpu() },
                        56.,
                    )),
            );
        }
        // Actions sit directly under the content they act on.
        if let Some(host_id) = host.id {
            panel = panel.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        action_button(
                            "inspector-edit-host",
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
                            "inspector-delete-host",
                            IconName::Trash,
                            "Delete host",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(host) = this.host() {
                                this.confirm =
                                    Some(Confirm::DeleteHost(host_id, host.name.clone()));
                            }
                            cx.notify();
                        })),
                    ),
            );
        }
        scroll_area(&self.scroll_state("inspector-pane"), frame, panel)
    }

    // ---------- status bar ----------

    pub(crate) fn status_bar(&self) -> Div {
        let host = self.host();
        div()
            .flex()
            .items_center()
            .gap_4()
            .h(px(30.))
            .px_3()
            .bg(sidebar_bg())
            .border_t_1()
            .border_color(stroke())
            .text_size(px(11.5))
            .text_color(rgb(text_muted()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .flex_shrink_0()
                    .child(dot(
                        if host.as_ref().map(|h| h.online).unwrap_or(false) {
                            success()
                        } else {
                            text_faint()
                        },
                        7.,
                    ))
                    .child(match host {
                        Some(h) if h.online => format!("Connected · {}", h.name),
                        Some(h) => match self
                            .term_sessions
                            .iter()
                            .rev()
                            .find(|t| Some(t.host_id) == h.id)
                        {
                            Some(session) => {
                                format!("{} · {}", h.name, session.state.label().to_lowercase())
                            }
                            None => format!("{} · not connected", h.name),
                        },
                        None => "Not connected".into(),
                    }),
            )
            .child(status_item(
                if self.vault_unlocked() {
                    IconName::LockOpen
                } else {
                    IconName::Lock
                },
                if self.vault_unlocked() {
                    "Vault unlocked"
                } else {
                    "Vault locked"
                },
            ))
            .child({
                let (label, color) = self.sync_status();
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .flex_shrink_0()
                    .child(icon(IconName::RefreshCw, 12., color))
                    .child(label)
            })
            .when_some(self.status_message.clone(), |el, msg| {
                // One line, always: the bar is fixed-height, so a
                // multi-line message (collector stderr) must collapse
                // and truncate with an ellipsis instead of wrapping
                // over the bar's other items. The full text stays in
                // the tooltip and on the surface that owns the error
                // (e.g. the Monitor error card). This item is the one
                // that shrinks; its neighbours keep their size.
                el.child(
                    div()
                        .id("status-message")
                        .flex()
                        .items_center()
                        .gap_1()
                        .flex_1()
                        .min_w(px(0.))
                        .text_color(rgb(text_secondary()))
                        .tooltip(tooltip_view(SharedString::from(msg.clone())))
                        .child(
                            div()
                                .flex_shrink_0()
                                .child(icon(IconName::Info, 12., accent())),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .child(single_line(&msg)),
                        ),
                )
            })
            // Spacer only when no status message is claiming the
            // flexible space (the message truncates into it).
            .when(self.status_message.is_none(), |el| el.child(div().flex_1()))
            .when_some(
                // Live stats for the selected real host; absent (not
                // zeroed) until a collector snapshot exists.
                self.host()
                    .and_then(|h| h.id)
                    .and_then(|id| self.monitors.get(&id))
                    .and_then(|m| {
                        m.snapshot
                            .as_ref()
                            .map(|snap| (snap.clone(), m.is_stale(std::time::Instant::now())))
                    }),
                |el, (snap, stale)| {
                    let color = |c: u32| if stale { text_faint() } else { c };
                    el.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .flex_shrink_0()
                            .child(colored_stat(
                                &format!(
                                    "CPU {}",
                                    snap.cpu_percent
                                        .map(|p| format!("{p:.0}%"))
                                        .unwrap_or_else(|| "—".into())
                                ),
                                color(cpu()),
                            ))
                            .child(colored_stat(
                                &format!("Memory {:.0}%", snap.mem.used_percent()),
                                color(memory()),
                            ))
                            .child(colored_stat(
                                &format!(
                                    "Disk {}",
                                    snap.headline_filesystem()
                                        .map(|fs| format!("{:.0}%", fs.used_percent()))
                                        .unwrap_or_else(|| "—".into())
                                ),
                                color(disk()),
                            ))
                            .child(colored_stat(
                                &format!(
                                    "Network {}",
                                    match (snap.net_rx_bytes_per_s, snap.net_tx_bytes_per_s) {
                                        (Some(rx), Some(tx)) => crate::monitor::fmt_rate(rx + tx),
                                        _ => "—".into(),
                                    }
                                ),
                                color(network()),
                            ))
                            .when(stale, |el| {
                                el.child(div().text_color(rgb(warning())).child("stale"))
                            }),
                    )
                },
            )
            .child(div().flex_shrink_0().child("UTF-8"))
    }
}

fn status_item(ic: IconName, label: &str) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
        .flex_shrink_0()
        .child(icon(ic, 12., text_muted()))
        .child(label.to_string())
}

fn colored_stat(label: &str, color: u32) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
        .child(dot(color, 6.))
        .child(label.to_string())
}
