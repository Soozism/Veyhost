//! Terminal, Docker, Files, Services, Logs and Network views.

use gpui::{AnyElement, Context, Div, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::demo;
use crate::shell::{Confirm, Shell, Tab};
use crate::theme::*;

impl Shell {
    // ---------- terminal ----------

    pub(crate) fn terminal_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let host = self.host().unwrap();
        let lines: Vec<(&str, u32)> = vec![
            (
                "Last login: Mon Dec 28 09:58:11 2026 from 192.0.2.44",
                terminal_muted(),
            ),
            ("", terminal_text()),
            (
                "deploy@api-prod-01:~$ systemctl status docker --no-pager",
                terminal_accent(),
            ),
            (
                "● docker.service - Docker Application Container Engine",
                terminal_text(),
            ),
            (
                "     Loaded: loaded (/lib/systemd/system/docker.service; enabled)",
                terminal_muted(),
            ),
            (
                "     Active: active (running) since Mon 2026-12-05 03:14:22 UTC; 3 weeks ago",
                terminal_muted(),
            ),
            (
                "   Main PID: 913 (dockerd)    Tasks: 38    Memory: 312.4M",
                terminal_muted(),
            ),
            ("", terminal_text()),
            ("deploy@api-prod-01:~$ docker compose ps", terminal_accent()),
            (
                "NAME        IMAGE                        STATUS          PORTS",
                terminal_muted(),
            ),
            (
                "api         ghcr.io/example/api:1.4.2    Up 6 days       127.0.0.1:8080->8080/tcp",
                terminal_text(),
            ),
            (
                "postgres    postgres:17-alpine           Up 3 weeks      5432/tcp",
                terminal_text(),
            ),
            (
                "redis       redis:7-alpine               Up 3 weeks      6379/tcp",
                terminal_text(),
            ),
            (
                "caddy       caddy:2-alpine               Up 3 weeks      0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp",
                terminal_text(),
            ),
            ("", terminal_text()),
            ("deploy@api-prod-01:~$ uptime", terminal_accent()),
            (
                " 10:48:03 up 23 days,  7:12,  2 users,  load average: 1.84, 1.62, 1.41",
                terminal_text(),
            ),
            ("", terminal_text()),
            ("deploy@api-prod-01:~$ █", terminal_accent()),
        ];
        let mut term = div()
            .flex()
            .flex_col()
            .flex_1()
            .px_4()
            .py_3()
            .font_family(MONO_FONT)
            .text_size(px(13.));
        for (line, color) in lines {
            term = term.child(
                div()
                    .h(px(19.))
                    .text_color(rgb(color))
                    .whitespace_nowrap()
                    .child(if line.is_empty() { " " } else { line }),
            );
        }

        let focus = self.focus_active();
        div()
            .flex()
            .flex_col()
            .flex_1()
            .px(if focus { px(8.) } else { px(20.) })
            .pt(if focus { px(8.) } else { px(0.) })
            .pb(if focus { px(8.) } else { px(20.) })
            .child(
                // Terminal toolbar only — no session chips here:
                // the title-bar tabs are the one session strip
                // (issue 2). Split/copy stay; focus joins them.
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .pb_2()
                    .child(div().flex_1())
                    .child(
                        tool_button(
                            "demo-terminal-split-right",
                            IconName::Columns2,
                            "Split right",
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.split_terminal = !this.split_terminal;
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button("demo-terminal-split-down", IconName::Rows2, "Split down")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.split_terminal = !this.split_terminal;
                                cx.notify();
                            })),
                    )
                    .child(
                        tool_button("demo-terminal-copy", IconName::Copy, "Copy").on_click(
                            cx.listener(|this, _, _, cx| {
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                    "deploy@api-prod-01:~$ uptime".into(),
                                ));
                                this.status_message = Some("Copied to clipboard".into());
                                cx.notify();
                            }),
                        ),
                    )
                    // In focus mode the slim bar carries Exit
                    // focus; no second copy of the control here.
                    .when(!focus, |el| {
                        el.child(focus_ring(
                            tool_button("demo-terminal-focus-mode", IconName::Maximize, "Focus")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.toggle_focus_mode(window, cx);
                                })),
                            &self.focus_mode_focus_views,
                        ))
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w(px(0.))
                            .rounded(px(radius::PANEL))
                            .overflow_hidden()
                            .bg(rgb(terminal()))
                            .border_1()
                            .border_color(stroke_strong())
                            .child(term)
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .px_4()
                                    .py_2()
                                    .bg(hover())
                                    .text_size(px(11.5))
                                    .text_color(rgb(text_muted()))
                                    .child(dot(success(), 7.))
                                    .child(format!(
                                        "SSH · {} ms · xterm-256color · UTF-8",
                                        host.latency_ms
                                    ))
                                    .child(div().flex_1())
                                    .child("Broadcast off"),
                            ),
                    )
                    .when(self.split_terminal, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w(px(0.))
                                .rounded(px(radius::PANEL))
                                .overflow_hidden()
                                .bg(rgb(terminal()))
                                .border_1()
                                .border_color(stroke_strong())
                                .p_4()
                                .font_family(MONO_FONT)
                                .text_size(px(13.))
                                .text_color(rgb(terminal_accent()))
                                .child("deploy@api-prod-01:~$ journalctl -f")
                                .child(
                                    div()
                                        .pt_2()
                                        .text_color(rgb(terminal_muted()))
                                        .child("— Logs begin at Mon 2026-12-28 09:41:02 UTC —"),
                                ),
                        )
                    }),
            )
            .into_any_element()
    }

    // ---------- docker ----------

    pub(crate) fn docker_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self
            .containers
            .iter()
            .filter(|c| c.state == "Running")
            .count();
        // Same calm hierarchy as the real Docker tab (issue 3):
        // one slim line instead of summary cards.
        let summary = div()
            .flex()
            .items_center()
            .gap_2()
            .px_5()
            .pb_1()
            .text_size(px(type_scale::META))
            .text_color(rgb(text_muted()))
            .child(icon(IconName::Container, 13., text_faint()))
            .child(format!(
                "Demo daemon · {running} running · {} containers · 14 images · 6 volumes · 4 networks · 2 Compose projects",
                self.containers.len()
            ));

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
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Containers"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                action_button(
                                    "demo-docker-pull-image",
                                    IconName::Download,
                                    "Pull image",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.status_message =
                                            Some("Image pull arrives with issue #17".into());
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                action_button(
                                    "demo-docker-new-container",
                                    IconName::Plus,
                                    "New container",
                                    ButtonVariant::Primary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.status_message = Some(
                                            "Container creation arrives with issue #16".into(),
                                        );
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        table = table.child(table_header(&[
            ("Name", 0.),
            ("State", 104.),
            ("CPU", 92.),
            ("Memory", 92.),
            ("Ports", 148.),
            ("Uptime", 64.),
            ("Actions", 150.),
        ]));
        for (i, c) in self.containers.iter().enumerate() {
            let active = i == self.selected_container;
            let running = c.state == "Running";
            let show_actions = active || self.docker_hover_row == Some(i);
            table = table.child(
                div()
                    .id(("container", i))
                    .relative()
                    .flex()
                    .items_center()
                    .px_4()
                    .py(px(9.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                        let next = if *hovered { Some(i) } else { None };
                        if this.docker_hover_row != next
                            && (*hovered || this.docker_hover_row == Some(i))
                        {
                            this.docker_hover_row = next;
                            cx.notify();
                        }
                    }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_container = i;
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(9.))
                                .w(px(3.))
                                .h(px(30.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(34.))
                                    .rounded(px(9.))
                                    .bg(tint(accent(), 0.14))
                                    .child(icon(IconName::Container, 17., accent())),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w(px(0.))
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_size(px(13.))
                                            .child(c.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(rgb(text_muted()))
                                            .truncate()
                                            .child(c.image.clone()),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w(px(104.))
                            .flex()
                            .flex_col()
                            .items_start()
                            .gap(px(2.))
                            .child(chip(
                                c.state.clone(),
                                if running { success() } else { text_muted() },
                            ))
                            .when(c.health != "—", |el| {
                                el.child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(rgb(text_faint()))
                                        .child(c.health.clone()),
                                )
                            }),
                    )
                    .child(usage_cell(c.cpu, cpu(), 92.))
                    .child(usage_cell(c.mem, memory(), 92.))
                    .child(cell(c.ports.clone(), 148., text_secondary()))
                    .child(cell(c.uptime.clone(), 64., text_muted()))
                    .when(show_actions, |el| {
                        el.child(
                            div()
                                .w(px(150.))
                                .flex()
                                .gap_1()
                                .child(
                                    row_action(
                                        ("demo-container-toggle", i),
                                        if running {
                                            IconName::Pause
                                        } else {
                                            IconName::Play
                                        },
                                        if running {
                                            "Stop container"
                                        } else {
                                            "Start container"
                                        },
                                        running,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            if running {
                                                this.confirm = Some(Confirm::StopContainer(i));
                                            } else if let Some(c) = this.containers.get_mut(i) {
                                                c.state = "Running".into();
                                                this.status_message =
                                                    Some(format!("Container {} started", c.name));
                                            }
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    row_action(
                                        ("demo-container-restart", i),
                                        IconName::RotateCw,
                                        "Restart container",
                                        false,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.confirm = Some(Confirm::RestartContainer(i));
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    row_action(
                                        ("demo-container-logs", i),
                                        IconName::ScrollText,
                                        "Container logs",
                                        false,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.tab = Tab::Logs;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    row_action(
                                        ("demo-container-exec", i),
                                        IconName::SquareTerminal,
                                        "Exec into container",
                                        false,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.tab = Tab::Terminal;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    row_action(
                                        ("demo-container-remove", i),
                                        IconName::Trash,
                                        "Remove container",
                                        true,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.confirm = Some(Confirm::RemoveContainer(i));
                                            cx.notify();
                                        },
                                    )),
                                ),
                        )
                    })
                    .when(!show_actions, |el| {
                        el.child(div().w(px(150.)).flex_shrink_0())
                    }),
            );
        }

        div()
            .id("docker-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .child(summary)
            .child(table)
            .into_any_element()
    }

    // ---------- files ----------

    pub(crate) fn files_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let host = self.host().unwrap();
        div()
            .flex()
            .flex_col()
            .flex_1()
            .px_5()
            .pb_5()
            .child(
                div()
                    .flex()
                    .gap_3()
                    .flex_1()
                    .child(file_pane(
                        "This PC",
                        "C:\\Users\\soozism",
                        demo::LOCAL_FILES,
                        false,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap_2()
                            .child(
                                row_action(
                                    "demo-files-upload",
                                    IconName::Upload,
                                    "Upload selected file",
                                    false,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.transfer_paused = false;
                                        this.transfer_progress = 0.0;
                                        this.status_message =
                                            Some("Upload started (demo transfer)".into());
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                row_action(
                                    "demo-files-download",
                                    IconName::Download,
                                    "Download selected file",
                                    false,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.transfer_paused = false;
                                        this.transfer_progress = 0.0;
                                        this.status_message =
                                            Some("Download started (demo transfer)".into());
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
                    .child(file_pane(
                        &host.name,
                        "/home/deploy",
                        demo::REMOTE_FILES,
                        true,
                    )),
            )
            .child(
                // Status center strip (RustyFiles)
                card()
                    .flex()
                    .items_center()
                    .gap_3()
                    .mt_3()
                    .px_4()
                    .py_3()
                    .child(icon(IconName::Download, 16., accent()))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .text_size(px(12.))
                                    .child(
                                        div()
                                            .font_weight(FontWeight::MEDIUM)
                                            .child("release-1.4.2.tar.gz → Downloads"),
                                    )
                                    .child(div().text_color(rgb(text_muted())).child(format!(
                                        "{:.0}% · 41 MB/s{}",
                                        self.transfer_progress * 100.0,
                                        if self.transfer_paused {
                                            " · paused"
                                        } else {
                                            ""
                                        }
                                    ))),
                            )
                            .child(meter(self.transfer_progress, accent(), px(520.))),
                    )
                    .child(
                        tool_button(
                            "demo-files-transfer-toggle",
                            if self.transfer_paused {
                                IconName::Play
                            } else {
                                IconName::Pause
                            },
                            if self.transfer_paused {
                                "Resume"
                            } else {
                                "Pause"
                            },
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.transfer_paused = !this.transfer_paused;
                            cx.notify();
                        })),
                    ),
            )
            .into_any_element()
    }

    // ---------- services / logs / network ----------

    pub(crate) fn services_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut table = card().flex().flex_col().mx_5().mb_5().overflow_hidden();
        table = table.child(table_header(&[
            ("Unit", 0.),
            ("State", 120.),
            ("Enabled", 110.),
            ("Since", 130.),
            ("", 120.),
        ]));
        for s in demo::SERVICES {
            let unit = s.unit.to_string();
            let unit2 = unit.clone();
            let unit3 = unit.clone();
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .px_4()
                    .py(px(9.))
                    .text_size(px(12.5))
                    .hover(|el| el.bg(hover()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_size(px(13.))
                                    .child(s.unit),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(s.description),
                            ),
                    )
                    .child(div().w(px(120.)).flex().child(chip(
                        s.state,
                        match s.state {
                            "Active" => success(),
                            "Waiting" => warning(),
                            _ => text_muted(),
                        },
                    )))
                    .child(cell(
                        if s.enabled {
                            "enabled".into()
                        } else {
                            "disabled".into()
                        },
                        110.,
                        text_secondary(),
                    ))
                    .child(cell(s.since.into(), 130., text_muted()))
                    .child(
                        div()
                            .w(px(120.))
                            .flex()
                            .gap_1()
                            .child(
                                row_action(
                                    SharedString::from(format!("demo-service-start-{unit}")),
                                    IconName::Play,
                                    "Start service",
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.status_message =
                                            Some(format!("Service {unit} started (demo)"));
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                row_action(
                                    SharedString::from(format!("demo-service-restart-{unit2}")),
                                    IconName::RotateCw,
                                    "Restart service",
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.confirm = Some(Confirm::RestartService(unit2.clone()));
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                row_action(
                                    SharedString::from(format!("demo-service-logs-{unit3}")),
                                    IconName::ScrollText,
                                    "Service logs",
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.log_unit = Some(unit3.clone());
                                        this.tab = Tab::Logs;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        }
        div()
            .id("services-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .child(table)
            .into_any_element()
    }

    pub(crate) fn logs_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut list = card()
            .flex()
            .flex_col()
            .mx_5()
            .mb_5()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_3()
                    .child(
                        div()
                            .id("log-filter-all")
                            .role(Role::Button)
                            .aria_label("Show all log levels")
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.log_filter = "All".into();
                                this.log_unit = None;
                                cx.notify();
                            }))
                            .child(chip(
                                "All levels",
                                if self.log_filter == "All" {
                                    accent()
                                } else {
                                    text_muted()
                                },
                            )),
                    )
                    .child(
                        div()
                            .id("log-filter-errors")
                            .role(Role::Button)
                            .aria_label("Show errors only")
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.log_filter = "ERROR".into();
                                cx.notify();
                            }))
                            .child(chip(
                                "Errors",
                                if self.log_filter == "ERROR" {
                                    danger()
                                } else {
                                    text_muted()
                                },
                            )),
                    )
                    .child(
                        div()
                            .id("log-filter-warnings")
                            .role(Role::Button)
                            .aria_label("Show warnings only")
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.log_filter = "WARN".into();
                                cx.notify();
                            }))
                            .child(chip(
                                "Warnings",
                                if self.log_filter == "WARN" {
                                    warning()
                                } else {
                                    text_muted()
                                },
                            )),
                    )
                    .when_some(self.log_unit.clone(), |el, unit| {
                        el.child(chip(format!("Unit: {unit}"), accent()))
                    })
                    .child(div().flex_1())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .text_size(px(12.))
                            .text_color(rgb(success()))
                            .child(dot(success(), 7.))
                            .child("Following"),
                    ),
            );
        for log in demo::LOGS.iter().filter(|log| {
            (self.log_filter == "All" || log.level == self.log_filter)
                && self.log_unit.as_deref().is_none_or(|u| log.unit == u)
        }) {
            let color = match log.level {
                "ERROR" => danger(),
                "WARN" => warning(),
                _ => text_muted(),
            };
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_4()
                    .py(px(7.))
                    .font_family(MONO_FONT)
                    .text_size(px(12.5))
                    .hover(|el| el.bg(hover()))
                    .child(cell(log.time.into(), 80., text_faint()))
                    .child(div().w(px(72.)).flex().child(chip(log.level, color)))
                    .child(cell(log.unit.into(), 90., accent()))
                    .child(div().flex_1().min_w(px(0.)).truncate().child(log.message)),
            );
        }
        div()
            .id("logs-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .child(list)
            .into_any_element()
    }

    pub(crate) fn network_view(&self, _cx: &mut Context<Self>) -> AnyElement {
        let cards = div()
            .flex()
            .gap_3()
            .px_5()
            .child(summary_card(
                IconName::EthernetPort,
                network(),
                "eth0",
                "↓ 182 Mb/s · ↑ 41 Mb/s".into(),
            ))
            .child(summary_card(
                IconName::Wifi,
                cpu(),
                "wg0 · WireGuard",
                "3 peers · handshake 42s ago".into(),
            ))
            .child(summary_card(
                IconName::Globe,
                memory(),
                "Public IP",
                "203.0.113.14".into(),
            ))
            .child(summary_card(
                IconName::ShieldCheck,
                success(),
                "Firewall",
                "ufw active · 5 rules".into(),
            ));

        let mut table = card()
            .flex()
            .flex_col()
            .mx_5()
            .mt_3()
            .mb_5()
            .overflow_hidden()
            .child(
                div()
                    .px_4()
                    .py_3()
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Listening ports"),
            );
        table = table.child(table_header(&[
            ("Protocol", 100.),
            ("Address", 0.),
            ("Process", 240.),
            ("Exposure", 160.),
        ]));
        for p in demo::PORTS {
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .px_4()
                    .py(px(8.))
                    .text_size(px(12.5))
                    .hover(|el| el.bg(hover()))
                    .child(cell(p.proto.into(), 100., text_muted()))
                    .child(
                        div()
                            .flex_1()
                            .font_family(MONO_FONT)
                            .font_weight(FontWeight::MEDIUM)
                            .child(p.address),
                    )
                    .child(cell(p.process.into(), 240., text_secondary()))
                    .child(div().w(px(160.)).flex().child(chip(
                        p.exposure,
                        match p.exposure {
                            "Public" => warning(),
                            "Loopback" => success(),
                            _ => accent(),
                        },
                    ))),
            );
        }
        div()
            .id("network-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .child(cards)
            .child(table)
            .into_any_element()
    }
}

fn file_pane(title: &str, path: &str, files: &[demo::DemoFile], remote: bool) -> Div {
    let mut pane = card()
        .flex()
        .flex_col()
        .flex_1()
        .min_w(px(0.))
        .overflow_hidden()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .px_4()
                .py_3()
                .border_b_1()
                .border_color(stroke())
                .child(icon(
                    if remote {
                        IconName::Server
                    } else {
                        IconName::HardDrive
                    },
                    16.,
                    if remote { accent() } else { text_secondary() },
                ))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(13.5))
                        .child(title.to_string()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .truncate()
                        .text_size(px(12.))
                        .text_color(rgb(text_muted()))
                        .child(path.to_string()),
                ),
        );
    for (i, f) in files.iter().enumerate() {
        let (ic, color) = match f.kind {
            "folder" => (IconName::Folder, disk()),
            "code" => (IconName::FileCode, cpu()),
            "image" => (IconName::Image, memory()),
            "archive" => (IconName::Archive, gpu()),
            _ => (IconName::FileText, text_muted()),
        };
        pane = pane.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py(px(8.))
                .text_size(px(12.5))
                .cursor_pointer()
                .when(i == 0, |el| el.bg(selection()))
                .hover(|el| el.bg(hover()))
                .child(icon(ic, 17., color))
                .child(div().flex_1().min_w(px(0.)).truncate().child(f.name))
                .child(cell(f.size.into(), 80., text_muted()))
                .child(cell(f.modified.into(), 110., text_faint())),
        );
    }
    pane.child(div().flex_1())
}
