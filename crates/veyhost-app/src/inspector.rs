//! Inspector pane and status bar.

use gpui::{Context, Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::charts;
use crate::components::*;
use crate::demo;
use crate::shell::{Shell, Tab};
use crate::theme::*;

impl Shell {
    // ---------- inspector ----------

    pub(crate) fn inspector(&self, cx: &mut Context<Self>) -> Div {
        let base = div()
            .flex()
            .flex_col()
            .w(px(296.))
            .flex_shrink_0()
            .h_full()
            .bg(rgb(sidebar()))
            .border_l_1()
            .border_color(stroke())
            .p_4()
            .gap_3();

        let Some(host) = self.host() else {
            return base
                .items_center()
                .justify_center()
                .child(icon(IconName::PanelRight, 30., text_faint()))
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(rgb(text_muted()))
                        .text_center()
                        .child("Select a host to see its details here."),
                );
        };

        // Inspector follows context: container details on the Docker tab,
        // process details on Monitor, host details elsewhere.
        let (title, subtitle, rows): (String, String, Vec<(&str, String)>) = match self.tab {
            Tab::Docker => {
                let fallback = crate::shell::ContainerInfo {
                    name: "No container".into(),
                    image: String::new(),
                    state: "—".into(),
                    health: "—".into(),
                    cpu: 0.0,
                    mem: 0.0,
                    ports: "—".into(),
                    uptime: "—".into(),
                };
                let c = self
                    .containers
                    .get(self.selected_container)
                    .unwrap_or(&fallback);
                (
                    c.name.clone(),
                    c.image.clone(),
                    vec![
                        ("State", c.state.clone()),
                        ("Health", c.health.clone()),
                        ("Ports", c.ports.clone()),
                        ("Uptime", c.uptime.clone()),
                        ("CPU", format!("{:.0}%", c.cpu * 100.0)),
                        ("Memory", format!("{:.0}%", c.mem * 100.0)),
                        ("Restart policy", "unless-stopped".into()),
                        ("Network", "app_default".into()),
                    ],
                )
            }
            Tab::Monitor => {
                let p = &demo::PROCESSES[self.selected_process];
                (
                    p.name.into(),
                    format!("PID {} · {}", p.pid, p.user),
                    vec![
                        ("State", p.state.into()),
                        ("CPU", format!("{:.1}%", p.cpu)),
                        ("Memory", format!("{} MB", p.mem_mb)),
                        ("Threads", format!("{}", p.threads)),
                        ("User", p.user.into()),
                        ("Host", host.name.clone()),
                    ],
                )
            }
            _ => (
                host.name.clone(),
                host.address.clone(),
                vec![
                    ("OS", host.os.clone()),
                    ("Kernel", host.kernel.clone()),
                    ("Uptime", host.uptime.clone()),
                    ("Latency", format!("{} ms", host.latency_ms)),
                    ("Group", host.group.clone()),
                    ("Auth", "Ed25519 key".into()),
                    ("Jump host", "—".into()),
                    ("Last backup", "Dec 27, 03:00".into()),
                ],
            ),
        };

        let mut panel = base
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(caption("Inspector"))
                    .child(icon(IconName::PanelRight, 15., text_muted())),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .py_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(56.))
                            .rounded(px(16.))
                            .bg(tint(accent(), 0.16))
                            .border_1()
                            .border_color(tint(accent(), 0.35))
                            .child(icon(
                                match self.tab {
                                    Tab::Docker => IconName::Container,
                                    Tab::Monitor => IconName::Activity,
                                    _ => IconName::Server,
                                },
                                27.,
                                accent(),
                            )),
                    )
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

        let mut meta = card().flex().flex_col().py_1();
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
        panel = panel.child(meta);

        // Live mini chart in the inspector (host cpu()).
        if self.tab != Tab::Docker {
            let series = charts::demo_series(1.3, self.phase, host.cpu, 0.22, 72);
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
                                    .text_color(rgb(cpu()))
                                    .child(format!(
                                        "{:.0}%",
                                        series.last().copied().unwrap_or(0.0) * 100.0
                                    )),
                            ),
                    )
                    .child(charts::flow_chart(series, cpu(), 56.)),
            );
        }

        // Actions sit directly under the content they act on.
        panel.child(
            div()
                .flex()
                .gap_2()
                .child(
                    action_button(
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
                    action_button(IconName::Folder, "Files", ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.tab = Tab::Files;
                            cx.notify();
                        }),
                    ),
                ),
        )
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
            .bg(rgb(sidebar()))
            .border_t_1()
            .border_color(stroke())
            .text_size(px(11.5))
            .text_color(rgb(text_muted()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(
                        if host.as_ref().map(|h| h.online).unwrap_or(false) {
                            success()
                        } else {
                            text_faint()
                        },
                        7.,
                    ))
                    .child(match host {
                        Some(h) if h.online => {
                            format!("Connected · {} · {} ms", h.name, h.latency_ms)
                        }
                        Some(h) => format!("{} offline", h.name),
                        None => "Not connected".into(),
                    }),
            )
            .child(status_item(
                IconName::Lock,
                if self.locked {
                    "Vault locked"
                } else {
                    "Vault unlocked"
                },
            ))
            .child(status_item(IconName::RefreshCw, "Not signed in"))
            .when_some(self.status_message.clone(), |el, msg| {
                el.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_color(rgb(text_secondary()))
                        .child(icon(IconName::Info, 12., accent()))
                        .child(msg),
                )
            })
            .when(self.demo && self.transfer_progress < 1.0, |el| {
                el.child(status_item(
                    IconName::Download,
                    &format!(
                        "1 transfer · {:.0}%{}",
                        self.transfer_progress * 100.0,
                        if self.transfer_paused {
                            " · paused"
                        } else {
                            ""
                        }
                    ),
                ))
            })
            .child(div().flex_1())
            .when(self.demo, |el| {
                el.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(colored_stat("CPU 42%", cpu()))
                        .child(colored_stat("Memory 63%", memory()))
                        .child(colored_stat("Disk 58%", disk()))
                        .child(colored_stat("Network 182 Mb/s", network())),
                )
            })
            .child("UTF-8")
    }
}

fn status_item(ic: IconName, label: &str) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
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
