//! Workspace header, overview band and Monitor view.

use gpui::{AnyElement, Context, Div, FontWeight, Role, div, prelude::*, px, rgb};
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
                            action_button(IconName::Plus, "Add host", ButtonVariant::Primary)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.add_host_open = true;
                                    this.add_field = 0;
                                    cx.notify();
                                })),
                        )
                        .child(
                            action_button(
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
                            action_button(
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

        // Workspace header: identity first, segmented tabs below it.
        let mut segmented = div()
            .flex()
            .items_center()
            .gap_1()
            .p_1()
            .rounded(px(10.))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke());
        for (ti, (tab, label, ic)) in TABS.iter().enumerate() {
            let (tab, label, ic) = (*tab, *label, *ic);
            let active = tab == self.tab;
            segmented = segmented.child(focus_ring(
                div()
                    .id(label)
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
                        cx.notify();
                    }))
                    .child(icon(ic, 15., if active { accent() } else { text_muted() }))
                    .child(label),
                &self.tab_focus[ti],
            ));
        }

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
                            action_button(IconName::Power, "Power", ButtonVariant::Danger)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.confirm = Some(Confirm::PowerHost);
                                    cx.notify();
                                })),
                        )
                    })
                    .when(self.viewport_w < 1180.0, |el| {
                        el.child(
                            icon_button(IconName::SquareTerminal, "Open terminal", 34.).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.tab = Tab::Terminal;
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            icon_button(IconName::Power, "Power actions", 34.).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.confirm = Some(Confirm::PowerHost);
                                    cx.notify();
                                }),
                            ),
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
        let value = *series.last().unwrap_or(&0.0);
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
                        "process-search",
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
