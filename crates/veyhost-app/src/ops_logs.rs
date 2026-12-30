//! Logs page (issue #15), split out of the `ops.rs` god object
//! (issue #79). Rendering only; all state stays on `Shell`.

use gpui::{Context, Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use veyhost_ops::logs::priority_label;

use crate::components::*;
use crate::ops::{
    LOG_ENTRY_CAP, LOG_LINES, LOG_RENDER_CAP, LOG_SINCE, banner, filter_chip, log_failure_text,
    ops_not_connected, priority_color, text_field,
};
use crate::shell::{HostInfo, Shell};
use crate::theme::*;
use veyhost_ops::logs::LogEntry;

impl Shell {
    // ---------- Logs page (issue #15) ----------

    pub(crate) fn real_logs_view(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let Some(host_id) = host.id else {
            return div().flex_1();
        };
        let connected = self.ops_owner(host_id).is_some();
        let page = self.ops.get(&host_id).map(|ops| &ops.logs);
        let has_data = page.is_some_and(|p| p.loaded || !p.entries.is_empty());
        if !connected && !has_data {
            return ops_not_connected(
                cx,
                host_id,
                "logs-connect",
                IconName::ScrollText,
                "Journal logs",
                "Connect to this host and Veyhost reads its systemd journal over the SSH connection (journalctl) — nothing is installed on the server.",
            );
        }

        let follow = page.is_some_and(|p| p.follow);
        let following = page.is_some_and(|p| p.following);
        let paused = page.is_some_and(|p| p.paused);
        let loading = page.is_some_and(|p| p.loading);

        // Toolbar: unit filter, client-side search, refresh,
        // follow/pause. Priority/since/lines chips below refetch
        // immediately (the server applies them).
        let mut toolbar = div()
            .flex()
            .items_center()
            .flex_wrap()
            .gap_2()
            .px_5()
            .pb_2()
            .child(text_field(
                "logs-unit",
                &self.logs_unit_focus,
                &self.ops_ui.logs_unit,
                "Unit (e.g. nginx.service)",
                210.,
                self.input_caret(
                    "logs-unit",
                    &self.ops_ui.logs_unit,
                    self.ops_ui.logs_unit_cursor,
                ),
            ))
            .child(search_field(
                "logs-search",
                &self.logs_search_focus,
                &self.ops_ui.logs_search,
                "Filter entries…",
                220.,
                false,
                self.input_caret(
                    "logs-search",
                    &self.ops_ui.logs_search,
                    self.ops_ui.logs_search_cursor,
                ),
            ))
            .child(
                tool_button("logs-refresh", IconName::RefreshCw, "Refresh").on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.ops_fetch_logs(host_id);
                        cx.notify();
                    },
                )),
            )
            .child(
                tool_button(
                    "logs-follow",
                    if follow {
                        IconName::Square
                    } else {
                        IconName::Play
                    },
                    if follow { "Stop following" } else { "Follow" },
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.logs_toggle_follow(host_id);
                    cx.notify();
                })),
            );
        if following || paused {
            toolbar = toolbar.child(
                tool_button(
                    "logs-pause",
                    if paused {
                        IconName::Play
                    } else {
                        IconName::Pause
                    },
                    if paused { "Resume" } else { "Pause" },
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.logs_toggle_pause(host_id);
                    cx.notify();
                })),
            );
        }
        if loading {
            toolbar = toolbar.child(busy_chip("ops-logs-loading", "Loading…"));
        } else if following && paused {
            let buffered = page.map(|p| p.paused_buffer.len()).unwrap_or(0);
            toolbar = toolbar.child(chip(format!("⏸ Paused · {buffered} buffered"), warning()));
        } else if following {
            toolbar = toolbar.child(chip("● Following", success()));
        }
        if !connected {
            toolbar = toolbar.child(chip("○ Disconnected — last entries", warning()));
        }

        // Filter chips: priority (All + 0..7), since, lines.
        let mut priority_row = div()
            .flex()
            .items_center()
            .flex_wrap()
            .gap_1()
            .child(
                div()
                    .w(px(62.))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Priority"),
            )
            .child(
                filter_chip(
                    "logs-priority-all",
                    "All".into(),
                    self.ops_ui.logs_priority.is_none(),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ops_ui.logs_priority = None;
                    this.ops_fetch_logs(host_id);
                    cx.notify();
                })),
            );
        for priority in 0..=7u8 {
            let active = self.ops_ui.logs_priority == Some(priority);
            priority_row = priority_row.child(
                filter_chip(
                    ("logs-priority", priority as usize),
                    format!("≤{priority} {}", priority_label(priority)),
                    active,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ops_ui.logs_priority = Some(priority);
                    this.ops_fetch_logs(host_id);
                    cx.notify();
                })),
            );
        }
        let mut since_row = div().flex().items_center().flex_wrap().gap_1().child(
            div()
                .w(px(62.))
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child("Since"),
        );
        for (index, (label, _)) in LOG_SINCE.iter().enumerate() {
            since_row = since_row.child(
                filter_chip(
                    ("logs-since", index),
                    label.to_string(),
                    self.ops_ui.logs_since == index,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ops_ui.logs_since = index;
                    this.ops_fetch_logs(host_id);
                    cx.notify();
                })),
            );
        }
        since_row = since_row.child(
            div()
                .pl_3()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child("Lines"),
        );
        for (index, lines) in LOG_LINES.iter().enumerate() {
            let lines = *lines;
            since_row = since_row.child(
                filter_chip(
                    ("logs-lines", index),
                    lines.to_string(),
                    self.ops_ui.logs_lines == lines,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ops_ui.logs_lines = lines;
                    this.ops_fetch_logs(host_id);
                    cx.notify();
                })),
            );
        }

        let mut view = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .child(toolbar)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px_5()
                    .pb_2()
                    .child(priority_row)
                    .child(since_row),
            );

        if let Some(error) = page.and_then(|p| p.error.clone()) {
            view = view.child(banner(error, danger()));
        }
        if let Some(hint) = page.and_then(|p| p.hint.clone()) {
            view = view.child(banner(single_line(&hint), warning()));
        }

        // Entries, newest first.
        let query = self.ops_ui.logs_search.to_lowercase();
        let entries: Vec<&LogEntry> = page.map(|p| p.entries.iter().collect()).unwrap_or_default();
        let matching: Vec<&LogEntry> = entries
            .iter()
            .rev()
            .filter(|entry| {
                query.is_empty()
                    || entry.message.to_lowercase().contains(&query)
                    || entry
                        .unit
                        .as_deref()
                        .is_some_and(|unit| unit.to_lowercase().contains(&query))
            })
            .copied()
            .collect();
        let total = entries.len();
        let shown = matching.len().min(LOG_RENDER_CAP);

        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx_5()
            .mb_4()
            .overflow_hidden()
            .child(table_header(&[
                ("Time", 150.),
                ("Priority", 96.),
                ("Unit", 210.),
                ("Message", 0.),
            ]));
        let mut rows = div().flex().flex_col();
        if matching.is_empty() {
            let (title, body) = if loading || (connected && !has_data) {
                (
                    "Loading journal entries…".to_string(),
                    "Running journalctl on the host over the SSH connection.".to_string(),
                )
            } else if !query.is_empty() && total > 0 {
                (
                    format!("No entries match “{}”.", self.ops_ui.logs_search),
                    "The filter only narrows entries already loaded; clear it or widen the journal filters above.".to_string(),
                )
            } else if let Some(failure) = page.and_then(|p| p.failure.as_ref()) {
                log_failure_text(failure)
            } else {
                (
                    "No entries".to_string(),
                    "The journal returned nothing for the current filters.".to_string(),
                )
            };
            rows = rows.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .py_8()
                    .px_5()
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY_STRONG)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(
                        div()
                            .max_w(px(520.))
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child(body),
                    ),
            );
        }
        for entry in matching.iter().take(LOG_RENDER_CAP) {
            let time = entry
                .timestamp
                .with_timezone(&chrono::Local)
                .format("%m-%d %H:%M:%S")
                .to_string();
            rows = rows.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py(px(5.))
                    .border_b_1()
                    .border_color(stroke())
                    .text_size(px(12.5))
                    .child(
                        div()
                            .w(px(142.))
                            .flex_shrink_0()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .child(time),
                    )
                    .child(div().w(px(88.)).flex().flex_shrink_0().child(chip(
                        format!("{} {}", entry.priority, entry.priority_label()),
                        priority_color(entry.priority),
                    )))
                    .child(
                        div()
                            .w(px(202.))
                            .flex_shrink_0()
                            .truncate()
                            .text_color(rgb(text_secondary()))
                            .child(entry.unit.clone().unwrap_or_else(|| "—".into())),
                    )
                    .child(div().flex_1().min_w(px(0.)).child(highlighted_message(
                        &single_line(&entry.message),
                        self.ops_ui.logs_search.trim(),
                    ))),
            );
        }
        table = table.child(scroll_area(
            &self.scroll_state("logs-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));
        // Footer: counts and the storage cap, stated plainly.
        let mut footer = format!("{total} entries loaded · newest first");
        if matching.len() > shown {
            footer.push_str(&format!(
                " · showing newest {shown} of {} matching",
                matching.len()
            ));
        } else if !query.is_empty() {
            footer.push_str(&format!(" · {} matching the filter", matching.len()));
        }
        if page.is_some_and(|p| p.dropped_oldest) {
            footer.push_str(&format!(" · older entries dropped (cap {LOG_ENTRY_CAP})"));
        }
        table = table.child(
            div()
                .px_4()
                .py_2()
                .border_t_1()
                .border_color(stroke())
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child(footer),
        );
        // Fleet log search (#113): same query across other hosts'
        // already-loaded journals; nothing is pulled unopened.
        if self.ops_ui.logs_search.trim().len() >= 2 {
            let owned: Vec<(String, Vec<String>)> = self
                .ops
                .iter()
                .filter(|(id, _)| **id != host_id)
                .filter_map(|(id, ops)| {
                    if ops.logs.entries.is_empty() {
                        return None;
                    }
                    Some((
                        self.host_name(*id),
                        ops.logs
                            .entries
                            .iter()
                            .map(|entry| {
                                format!("{} {}", entry.unit.as_deref().unwrap_or(""), entry.message)
                            })
                            .collect(),
                    ))
                })
                .collect();
            let refs: Vec<(&str, &[String])> = owned
                .iter()
                .map(|(h, l)| (h.as_str(), l.as_slice()))
                .collect();
            let hits =
                veyhost_monitor::fleet::search_fleet_logs(refs, self.ops_ui.logs_search.trim(), 20);
            if !hits.is_empty() {
                let mut section = card()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .mx_5()
                    .mb_3()
                    .px_4()
                    .py_3()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(scaled(type_scale::BODY_STRONG)))
                            .child(format!(
                                "Fleet log search — {} hit(s) on other hosts",
                                hits.len()
                            )),
                    );
                for hit in hits {
                    section = section.child(
                        div()
                            .flex()
                            .gap_2()
                            .text_size(px(12.5))
                            .child(chip(hit.host, info()))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .text_color(rgb(text_secondary()))
                                    .child(single_line(&hit.line)),
                            ),
                    );
                }
                view = view.child(section);
            }
        }
        view.child(table)
    }
}

/// Case-insensitive match ranges of `query` in `text`
/// (issue #15 search highlighting), non-overlapping, byte
/// ranges on char boundaries of the original text.
pub(crate) fn match_ranges(text: &str, query: &str) -> Vec<std::ops::Range<usize>> {
    if query.is_empty() {
        return Vec::new();
    }
    let haystack = text.to_lowercase();
    let needle = query.to_lowercase();
    // Lowercasing can change byte lengths for some Unicode;
    // only highlight when lengths agree so ranges stay valid.
    if haystack.len() != text.len() || needle.len() != query.len() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut start = 0;
    while let Some(found) = haystack[start..].find(&needle) {
        let begin = start + found;
        let end = begin + needle.len();
        ranges.push(begin..end);
        start = end;
    }
    ranges
}

/// Message text with search matches highlighted (issue #15).
fn highlighted_message(text: &str, query: &str) -> Div {
    let ranges = match_ranges(text, query);
    if ranges.is_empty() {
        return div().truncate().child(text.to_string());
    }
    let mut row = div().flex().min_w(px(0.)).overflow_hidden();
    let mut cursor = 0;
    for range in ranges {
        if range.start > cursor {
            row = row.child(
                div()
                    .flex_shrink_0()
                    .child(text[cursor..range.start].to_string()),
            );
        }
        row = row.child(
            div()
                .flex_shrink_0()
                .rounded(px(3.))
                .bg(tint(warning(), 0.35))
                .child(text[range.clone()].to_string()),
        );
        cursor = range.end;
    }
    if cursor < text.len() {
        row = row.child(div().truncate().child(text[cursor..].to_string()));
    }
    row
}
