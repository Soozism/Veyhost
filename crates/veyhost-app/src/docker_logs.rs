//! Docker logs drawer (split from `docker.rs`, issue #79/#89):
//! virtualized `uniform_list` over the buffered log lines.

use std::rc::Rc;

use gpui::{Context, Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_docker::{LogStreamKind, PrefixedLogLine};

use crate::components::*;
use crate::docker::{DockerLogCache, HostDocker, contains_ci};
use crate::shell::Shell;
use crate::theme::*;

/// Fixed log-row height: `uniform_list` measures one row and
/// lays out the rest at that height, so rows are single-line
/// (long lines truncate; search still matches the full text).
const LOG_ROW_H: f32 = 18.;

impl Shell {
    pub(crate) fn docker_logs_pane(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        let logs = &docker.logs;
        let query = self.docker_log_query.to_lowercase();
        let mut pane = card()
            .flex()
            .flex_col()
            .mx(px(space::PAGE))
            .mt_3()
            .mb_4()
            // Fixed drawer height: the table keeps the rest
            // (issue 3); close with the X, the toolbar toggle
            // or key L.
            .h(px(240.))
            .flex_shrink_0()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(stroke())
                    .child(icon(IconName::ScrollText, icon_size::MEDIUM, text_muted()))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(scaled(type_scale::BODY)))
                            .child(if logs.title.is_empty() {
                                "Logs".to_string()
                            } else {
                                format!("Logs · {}", logs.title)
                            }),
                    )
                    .when(logs.streaming && logs.follow, |el| {
                        el.child(chip("● Following", success()))
                    })
                    .when(!logs.streaming && !logs.targets.is_empty(), |el| {
                        el.child(chip("○ Stream ended", text_muted()))
                    })
                    .child(div().flex_1())
                    .child(search_field(
                        "docker-log-search",
                        &self.docker_log_search_focus,
                        &self.docker_log_query,
                        "Search logs…",
                        190.,
                        false,
                        self.input_caret(
                            "docker-log",
                            &self.docker_log_query,
                            self.docker_log_cursor,
                        ),
                    ))
                    .child(
                        tool_button(
                            "docker-log-follow",
                            if logs.follow {
                                IconName::Pause
                            } else {
                                IconName::Play
                            },
                            if logs.follow { "Following" } else { "Follow" },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id) {
                                docker.logs.follow = !docker.logs.follow;
                            }
                            this.docker_restart_logs(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            "docker-log-tail",
                            IconName::List,
                            &format!("Tail {}", logs.tail),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id) {
                                docker.logs.tail = match docker.logs.tail {
                                    50 => 200,
                                    200 => 1000,
                                    1000 => 5000,
                                    _ => 50,
                                };
                            }
                            this.docker_restart_logs(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            "docker-log-timestamps",
                            IconName::Clock,
                            if logs.timestamps {
                                "Timestamps on"
                            } else {
                                "Timestamps"
                            },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id) {
                                docker.logs.timestamps = !docker.logs.timestamps;
                            }
                            this.docker_restart_logs(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        row_action("docker-log-close", IconName::X, "Close logs (L)", false)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.docker_close_logs(host_id);
                                cx.notify();
                            })),
                    ),
            );
        // Virtualized log list (issue #89): only visible rows
        // are built, however many lines are buffered (the old
        // render cap hid everything past the last 300). The
        // filtered lines are cached in the shell; the list
        // closure owns an Rc to them.
        let visible: Rc<Vec<Rc<PrefixedLogLine>>> = {
            let mut cache = self.docker_log_cache.borrow_mut();
            let hit = cache
                .as_ref()
                .is_some_and(|c| c.matches(host_id, logs.op, logs.received, &query));
            if !hit {
                *cache = Some(DockerLogCache {
                    host_id,
                    op: logs.op,
                    received: logs.received,
                    query: query.clone(),
                    lines: Rc::new(
                        logs.lines
                            .iter()
                            .filter(|entry| {
                                query.is_empty()
                                    || contains_ci(&entry.line.text, &query)
                                    || contains_ci(&entry.prefix, &query)
                            })
                            .cloned()
                            .collect(),
                    ),
                });
            }
            cache.as_ref().expect("cache just filled").lines.clone()
        };
        if logs.follow && logs.streaming {
            self.docker_log_scroll.scroll_to_bottom();
        }
        let body: Div = if visible.is_empty() {
            div()
                .flex_1()
                .min_h(px(0.))
                .px_3()
                .py_2()
                .font_family(MONO_FONT)
                .text_size(px(scaled(type_scale::CAPTION)))
                .text_color(rgb(text_muted()))
                .child(if logs.targets.is_empty() {
                    "Select a container or Compose project, then open Logs.".to_string()
                } else if !query.is_empty() {
                    format!(
                        "No log lines match \u{201c}{}\u{201d}.",
                        self.docker_log_query
                    )
                } else if logs.streaming {
                    "Waiting for log output\u{2026}".to_string()
                } else {
                    "No log output.".to_string()
                })
        } else {
            let rows = visible.clone();
            virtual_scroll_area(
                &self.virtual_scroll_state("docker-log-lines", &self.docker_log_scroll),
                gpui::uniform_list("docker-log-lines", visible.len(), move |range, _, _| {
                    range
                        .map(|ix| {
                            let entry = &rows[ix];
                            let line = &entry.line;
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .h(px(LOG_ROW_H))
                                .px_3()
                                .font_family(MONO_FONT)
                                .text_size(px(scaled(type_scale::CAPTION)))
                                .when(!entry.prefix.is_empty(), |el| {
                                    el.child(chip(entry.prefix.to_string(), info()))
                                })
                                .when(line.stream == LogStreamKind::Stderr, |el| {
                                    el.child(chip("stderr", danger()))
                                })
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .truncate()
                                        .text_color(rgb(if line.stream == LogStreamKind::Stderr {
                                            danger()
                                        } else {
                                            text_secondary()
                                        }))
                                        .child(line.text.clone()),
                                )
                        })
                        .collect::<Vec<_>>()
                })
                .track_scroll(&self.docker_log_scroll),
            )
        };
        pane = pane.child(body);
        if let Some(error) = &logs.ended_error {
            pane = pane.child(
                div()
                    .px_3()
                    .py_2()
                    .flex_shrink_0()
                    .font_family(MONO_FONT)
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(danger()))
                    .child(format!("Log stream ended: {error}")),
            );
        }
        pane
    }
}
