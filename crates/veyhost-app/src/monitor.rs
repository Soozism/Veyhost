//! Live agentless monitoring UI (Stage C, issues #11/#12 core).
//!
//! State per host lives here; the collector itself runs in the session
//! worker over the existing SSH connection (see `session.rs`). The
//! shell owns exactly one collector per host, attached to one live
//! session: when that session ends, monitoring hands over to another
//! live session for the host or becomes honestly disconnected with
//! the last snapshot kept and its age shown.

use std::time::{Duration, Instant};

use gpui::{AnyElement, Context, Div, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_monitor::{History, HistoryPoint, Metric, ProcessInfo, Sample, Snapshot};

use crate::charts;
use crate::components::*;
use crate::session::SessionState;
use crate::shell::{HostInfo, Shell, Tab};
use crate::theme::*;

/// A sample older than this (more than two missed 2 s samples) is
/// stale: banner, muted values, age always visible.
pub(crate) const STALE_AFTER: Duration = Duration::from_secs(5);
/// Chart history window shown in the overview band.
const HISTORY_WINDOW_S: f64 = 180.0;
/// Process rows rendered at once (sorted/filtered first). The footer
/// says how many of how many are shown; full virtualization is a
/// shell-wide follow-up (issue #1 acceptance).
const MAX_PROCESS_ROWS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MonitorState {
    /// Collector starting; waiting for the first sample.
    Starting,
    Live,
    /// Collector failed; message is user-facing. Terminal unaffected.
    Error(String),
    /// No live session/collector. Last snapshot (if any) is kept.
    Disconnected,
    /// User paused the collector; snapshot kept, clearly labelled.
    Paused,
}

/// Monitoring state for one real host.
pub(crate) struct HostMonitor {
    /// Session whose connection carries the collector.
    pub owner_session: u64,
    pub state: MonitorState,
    pub snapshot: Option<Snapshot>,
    pub history: History,
    pub last_sample_at: Option<Instant>,
    pub samples: u64,
    prev_sample: Option<Sample>,
    prev_sample_at: Option<Instant>,
}

impl HostMonitor {
    pub fn new(owner_session: u64) -> Self {
        Self {
            owner_session,
            state: MonitorState::Starting,
            snapshot: None,
            history: History::default(),
            last_sample_at: None,
            samples: 0,
            prev_sample: None,
            prev_sample_at: None,
        }
    }

    /// Apply one collector sample: derive rates against the previous
    /// sample and append to the bounded chart history. A long gap
    /// (disconnect/reconnect) resets rate derivation so a stale
    /// counter delta is never presented as a current rate, and clears
    /// history older than the chart window gap.
    pub fn on_sample(&mut self, sample: Sample, now: Instant, epoch: Instant) {
        let elapsed = self
            .prev_sample_at
            .map(|at| now.duration_since(at))
            .unwrap_or(Duration::ZERO);
        let gap = elapsed > Duration::from_secs(30);
        let prev = if gap { None } else { self.prev_sample.as_ref() };
        let snapshot = veyhost_monitor::derive(prev, &sample, elapsed);
        if gap {
            self.history.clear();
        }
        let t = now.duration_since(epoch).as_secs_f64();
        self.history.push(HistoryPoint::from_snapshot(t, &snapshot));
        self.snapshot = Some(snapshot);
        self.prev_sample = Some(sample);
        self.prev_sample_at = Some(now);
        self.last_sample_at = Some(now);
        self.samples += 1;
        self.state = MonitorState::Live;
    }

    pub fn age(&self, now: Instant) -> Option<Duration> {
        self.last_sample_at.map(|at| now.duration_since(at))
    }

    pub fn is_stale(&self, now: Instant) -> bool {
        match self.state {
            MonitorState::Live => self.age(now).is_some_and(|age| age > STALE_AFTER),
            MonitorState::Disconnected | MonitorState::Error(_) | MonitorState::Paused => {
                self.snapshot.is_some()
            }
            MonitorState::Starting => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcSort {
    Cpu,
    Memory,
    Pid,
    Threads,
    Name,
}

impl ProcSort {
    pub fn label(&self) -> &'static str {
        match self {
            ProcSort::Cpu => "CPU",
            ProcSort::Memory => "memory",
            ProcSort::Pid => "PID",
            ProcSort::Threads => "threads",
            ProcSort::Name => "name",
        }
    }
}

/// Filter + sort a snapshot's processes for display. Pure so the
/// ordering rules are obvious: unknown CPU (first sample) sorts last,
/// ties break by PID for stability across samples.
pub(crate) fn sorted_processes<'a>(
    processes: &'a [ProcessInfo],
    query: &str,
    sort: ProcSort,
    descending: bool,
) -> Vec<&'a ProcessInfo> {
    let query = query.to_lowercase();
    let mut rows: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|p| {
            query.is_empty()
                || p.command.to_lowercase().contains(&query)
                || p.user.to_lowercase().contains(&query)
                || p.pid.to_string().contains(&query)
        })
        .collect();
    if sort == ProcSort::Name {
        // Cached lowercase keys instead of allocating per
        // comparison on every chart-flow frame (issue #38).
        rows.sort_by_cached_key(|p| (p.command.to_lowercase(), p.pid));
        if descending {
            rows.reverse();
        }
        return rows;
    }
    rows.sort_by(|a, b| {
        let ordering = match sort {
            ProcSort::Cpu => b
                .cpu_percent
                .unwrap_or(-1.0)
                .partial_cmp(&a.cpu_percent.unwrap_or(-1.0))
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSort::Memory => b.rss_bytes.cmp(&a.rss_bytes),
            ProcSort::Pid => a.pid.cmp(&b.pid),
            ProcSort::Threads => b.threads.cmp(&a.threads),
            ProcSort::Name => std::cmp::Ordering::Equal, // handled above
        };
        let ordering = if descending && sort != ProcSort::Pid && sort != ProcSort::Name {
            ordering
        } else if descending {
            ordering.reverse()
        } else if sort == ProcSort::Pid || sort == ProcSort::Name {
            ordering
        } else {
            ordering.reverse()
        };
        ordering.then_with(|| a.pid.cmp(&b.pid))
    });
    rows
}

/// Render a possibly multi-line message as one wrapping block per
/// line. Collector stderr arrives with real line breaks; giving each
/// line its own full-width div guarantees the lines stack and wrap
/// inside their card/banner instead of overlapping each other (the
/// CRLF-failure screenshot) or clipping at the surface edge.
fn message_lines(message: &str, centered: bool) -> Div {
    let mut column = div().flex().flex_col().w_full().min_w(px(0.)).gap(px(2.));
    for line in message.lines() {
        column = column.child(
            div()
                .w_full()
                .min_w(px(0.))
                .when(centered, |el| el.text_center())
                .child(line.to_string()),
        );
    }
    column
}

// ---------- formatting (tabular, honest units) ----------

pub(crate) fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Compact byte size for tight detail rows: `29.8G`, `287M`.
fn fmt_bytes_compact(bytes: u64) -> String {
    fmt_bytes(bytes)
        .replace(" GB", "G")
        .replace(" MB", "M")
        .replace(" KB", "K")
        .replace(" TB", "T")
}

fn fmt_rate_compact(bytes_per_s: f64) -> String {
    fmt_rate(bytes_per_s)
        .replace(" KB/s", "K/s")
        .replace(" MB/s", "M/s")
        .replace(" GB/s", "G/s")
}

pub(crate) fn fmt_rate(bytes_per_s: f64) -> String {
    if bytes_per_s < 1024.0 {
        format!("{bytes_per_s:.0} B/s")
    } else {
        format!("{}/s", fmt_bytes(bytes_per_s as u64))
    }
}

pub(crate) fn fmt_uptime(seconds: f64) -> String {
    let total = seconds as u64;
    let (days, hours, minutes) = (total / 86_400, (total % 86_400) / 3600, (total % 3600) / 60);
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

pub(crate) fn fmt_age(age: Duration) -> String {
    let secs = age.as_secs();
    if secs < 2 {
        "just now".into()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h ago", secs / 3600)
    }
}

impl Shell {
    pub(crate) fn monitor_for(&self, host_id: Option<Uuid>) -> Option<&HostMonitor> {
        host_id.and_then(|id| self.monitors.get(&id))
    }

    /// A session just connected: attach the host's collector to it
    /// unless another live session already carries it.
    pub(crate) fn ensure_monitor(&mut self, session_id: u64, host_id: Uuid) {
        if self
            .monitors
            .get(&host_id)
            .is_some_and(|m| m.state == MonitorState::Paused)
        {
            // The user paused monitoring for this host; reconnecting a
            // terminal does not silently restart the collector.
            if let Some(monitor) = self.monitors.get_mut(&host_id) {
                monitor.owner_session = session_id;
            }
            return;
        }
        let already = self.monitors.get(&host_id).is_some_and(|m| {
            m.owner_session != session_id
                && matches!(m.state, MonitorState::Live | MonitorState::Starting)
                && self
                    .term_sessions
                    .iter()
                    .any(|t| t.id == m.owner_session && t.state == SessionState::Connected)
        });
        if already {
            return;
        }
        let monitor = self
            .monitors
            .entry(host_id)
            .or_insert_with(|| HostMonitor::new(session_id));
        monitor.owner_session = session_id;
        if monitor.state != MonitorState::Live {
            monitor.state = MonitorState::Starting;
        }
        if let Some(session) = self.term_sessions.iter().find(|t| t.id == session_id) {
            session.start_monitor();
        }
    }

    /// A session ended/was disconnected/closed: hand its collector to
    /// another connected session for the host, or mark monitoring
    /// disconnected (last snapshot and age stay visible).
    pub(crate) fn release_monitor(&mut self, session_id: u64) {
        let Some(host_id) = self
            .monitors
            .iter()
            .find(|(_, m)| m.owner_session == session_id)
            .map(|(id, _)| *id)
        else {
            return;
        };
        let handover = self
            .term_sessions
            .iter()
            .find(|t| {
                t.host_id == host_id
                    && t.id != session_id
                    && t.is_shell()
                    && t.state == SessionState::Connected
            })
            .map(|t| t.id);
        match handover {
            Some(next) => {
                let paused = self
                    .monitors
                    .get(&host_id)
                    .is_some_and(|m| m.state == MonitorState::Paused);
                if let Some(monitor) = self.monitors.get_mut(&host_id) {
                    monitor.owner_session = next;
                    if !paused {
                        monitor.state = MonitorState::Starting;
                    }
                }
                if !paused && let Some(session) = self.term_sessions.iter().find(|t| t.id == next) {
                    session.start_monitor();
                }
            }
            None => {
                if let Some(monitor) = self.monitors.get_mut(&host_id)
                    && monitor.state != MonitorState::Disconnected
                {
                    // Keep an error message if that is why it stopped;
                    // otherwise this is a plain disconnect.
                    if !matches!(monitor.state, MonitorState::Error(_) | MonitorState::Paused) {
                        monitor.state = MonitorState::Disconnected;
                    }
                }
            }
        }
    }

    /// Retry button: restart the collector on a live session.
    pub(crate) fn retry_monitor(&mut self, host_id: Uuid) {
        if let Some(session) = self
            .term_sessions
            .iter()
            .find(|t| t.host_id == host_id && t.is_shell() && t.state == SessionState::Connected)
        {
            let session_id = session.id;
            session.start_monitor();
            let monitor = self
                .monitors
                .entry(host_id)
                .or_insert_with(|| HostMonitor::new(session_id));
            monitor.owner_session = session_id;
            monitor.state = MonitorState::Starting;
        }
    }

    pub(crate) fn pause_monitor(&mut self, host_id: Uuid) {
        if let Some(monitor) = self.monitors.get_mut(&host_id) {
            let owner = monitor.owner_session;
            monitor.state = MonitorState::Paused;
            if let Some(session) = self.term_sessions.iter().find(|t| t.id == owner) {
                session.stop_monitor();
            }
        }
    }

    pub(crate) fn set_proc_sort(&mut self, sort: ProcSort) {
        if self.proc_sort == sort {
            self.proc_sort_desc = !self.proc_sort_desc;
        } else {
            self.proc_sort = sort;
            self.proc_sort_desc = true;
        }
    }

    /// Sorted process PIDs for the selected host (keyboard selection).
    pub(crate) fn visible_process_pids(&self) -> Vec<u32> {
        let Some(monitor) = self.monitor_for(self.host().and_then(|h| h.id)) else {
            return Vec::new();
        };
        let Some(snapshot) = &monitor.snapshot else {
            return Vec::new();
        };
        sorted_processes(
            &snapshot.processes,
            &self.process_query,
            self.proc_sort,
            self.proc_sort_desc,
        )
        .into_iter()
        .take(MAX_PROCESS_ROWS)
        .map(|p| p.pid)
        .collect()
    }

    fn live_series(&self, monitor: &HostMonitor, metric: Metric) -> Vec<Option<f32>> {
        let now = self.epoch.elapsed().as_secs_f64();
        let raw = monitor
            .history
            .series(metric, now, HISTORY_WINDOW_S, 72, self.reduced_motion);
        match metric {
            Metric::Network => {
                // Scale to the window peak, floored at 1 Mb/s so idle
                // noise does not fill the chart.
                let peak = monitor
                    .history
                    .network_peak_bps(now, HISTORY_WINDOW_S)
                    .max(125_000.0);
                raw.into_iter()
                    .map(|v| v.map(|bps| (bps as f64 / peak) as f32))
                    .collect()
            }
            _ => raw,
        }
    }

    // ---------- monitor view (real hosts) ----------

    pub(crate) fn real_monitor_view(&self, cx: &mut Context<Self>, host: &HostInfo) -> AnyElement {
        let host_id = host.id;
        let monitor = self.monitor_for(host_id);
        let now = Instant::now();
        let live_session = host_id.and_then(|id| {
            self.term_sessions
                .iter()
                .find(|t| t.host_id == id && t.is_shell() && t.state == SessionState::Connected)
        });
        let connecting = host_id.is_some_and(|id| {
            self.term_sessions
                .iter()
                .any(|t| t.host_id == id && t.state == SessionState::Connecting)
        });

        let Some(monitor) = monitor.filter(|m| m.snapshot.is_some()) else {
            // No data yet: honest states only, never invented numbers.
            return self.monitor_empty_state(cx, host, monitor, live_session.is_some(), connecting);
        };
        let snapshot = monitor.snapshot.as_ref().expect("filtered above");
        let stale = monitor.is_stale(now);
        let age = monitor.age(now).unwrap_or_default();

        let mut page = div().flex().flex_col().gap_3().px_5().pb_5();

        // Status banner: stale / disconnected / collector error.
        let banner: Option<(String, u32, bool)> = match &monitor.state {
            MonitorState::Error(message) => Some((message.clone(), danger(), true)),
            MonitorState::Disconnected => Some((
                format!(
                    "Disconnected — showing the last sample from {}. Reconnect to resume live monitoring.",
                    fmt_age(age)
                ),
                warning(),
                false,
            )),
            MonitorState::Live if stale => Some((
                format!(
                    "Stale data — no sample for {} (collector sends every 2s). The connection may be struggling.",
                    fmt_age(age).trim_end_matches(" ago")
                ),
                warning(),
                true,
            )),
            MonitorState::Paused => Some((
                format!(
                    "Monitoring paused — showing the sample from {}. The collector is not running on the server.",
                    fmt_age(age)
                ),
                info(),
                true,
            )),
            MonitorState::Starting => Some((
                "Collector restarting — showing the previous sample until fresh data arrives."
                    .into(),
                info(),
                false,
            )),
            MonitorState::Live => None,
        };
        if let Some((message, color, can_retry)) = banner {
            let mut banner = div()
                .flex()
                .flex_shrink_0()
                .items_start()
                .gap_2()
                .px_4()
                .py_2()
                .rounded(px(radius::CONTROL))
                .bg(tint(color, 0.12))
                .border_1()
                .border_color(tint(color, 0.4))
                .text_size(px(scaled(type_scale::BODY)))
                .text_color(rgb(text()))
                .child(div().flex_shrink_0().pt(px(1.)).child(icon(
                    IconName::TriangleAlert,
                    15.,
                    color,
                )))
                // Full message, wrapped: collector stderr is
                // multi-line and must never overlap or clip here —
                // the status bar shows the one-line summary.
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .child(message_lines(&message, false)),
                );
            if can_retry
                && live_session.is_some()
                && let Some(host_id) = host_id
            {
                banner = banner.child(
                    tool_button(
                        "monitor-banner-toggle",
                        IconName::RefreshCw,
                        if monitor.state == MonitorState::Paused {
                            "Resume monitoring"
                        } else {
                            "Restart collector"
                        },
                    )
                    .flex_shrink_0()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.retry_monitor(host_id);
                        cx.notify();
                    })),
                );
            }
            page = page.child(banner);
        }

        page = page.child(self.overview_band(monitor, snapshot, stale));
        // Fleet insights (#107/#111/#112/#113/#114).
        if let Some(card) = self.fleet_card(cx, host) {
            page = page.child(card);
        }
        page = page.child(self.process_table(cx, host_id, monitor, snapshot, stale));
        page = page.child(self.monitor_details(monitor, snapshot, stale));

        // Provenance footer: where the numbers come from and how old.
        let mut footer = div()
            .flex()
            .flex_shrink_0()
            .items_center()
            .gap_2()
            .text_size(px(scaled(type_scale::CAPTION)))
            .text_color(rgb(text_faint()))
            .child(icon(IconName::Activity, 12., text_faint()))
            .child(format!(
                "Agentless collector over SSH · sample every 2s · updated {} · {} samples · nothing installed on the server",
                fmt_age(age),
                monitor.samples
            ))
            .child(div().flex_1());
        if monitor.state == MonitorState::Live
            && let Some(host_id) = host_id
        {
            footer = footer.child(
                tool_button("monitor-banner-pause", IconName::Pause, "Pause monitoring").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.pause_monitor(host_id);
                        cx.notify();
                    }),
                ),
            );
        }
        scroll_area(
            &self.scroll_state("real-monitor-scroll"),
            div().flex_1().min_h(px(0.)),
            page.child(footer),
        )
        .into_any_element()
    }

    fn monitor_empty_state(
        &self,
        cx: &mut Context<Self>,
        host: &HostInfo,
        monitor: Option<&HostMonitor>,
        has_live_session: bool,
        connecting: bool,
    ) -> AnyElement {
        let (title, body, color) = match monitor.map(|m| &m.state) {
            Some(MonitorState::Error(message)) => {
                ("Monitoring unavailable", message.clone(), danger())
            }
            Some(MonitorState::Paused) => (
                "Monitoring paused",
                "The collector is not running on the server. Resume to stream live samples again over the SSH connection.".into(),
                info(),
            ),
            Some(MonitorState::Starting) => (
                "Waiting for the first sample",
                "The agentless collector is starting over the SSH connection. It reads /proc and /sys on the server and streams a sample every 2 seconds; nothing is installed.".into(),
                info(),
            ),
            _ if connecting => (
                "Connecting",
                "Monitoring starts automatically once the SSH connection is up.".into(),
                info(),
            ),
            _ if has_live_session => (
                "Waiting for the first sample",
                "The agentless collector runs over the existing SSH connection and streams a sample every 2 seconds; nothing is installed on the server.".into(),
                info(),
            ),
            _ => (
                "Not connected",
                "Connect to this host and live CPU, memory, disk, network and processes appear here. The collector runs over the SSH connection — nothing is installed on the server, and no numbers are shown until real samples arrive.".into(),
                text_muted(),
            ),
        };
        let mut card = div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_3()
            .flex_1()
            .px_5()
            .pb_5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(64.))
                    .rounded(px(18.))
                    .bg(tint(color, 0.14))
                    .border_1()
                    .border_color(tint(color, 0.3))
                    .child(icon(IconName::Activity, 30., color)),
            )
            .child(
                div()
                    .text_size(px(19.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(
                // Full-width up to the reading measure so long and
                // multi-line bodies (collector stderr) wrap inside
                // the card instead of overflowing or overlapping.
                div()
                    .w_full()
                    .max_w(px(520.))
                    .min_w(px(0.))
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child(message_lines(&body, true)),
            );
        if let Some(host_id) = host.id {
            if has_live_session {
                card = card.child(
                    action_button(
                        "monitor-restart-collector",
                        IconName::RefreshCw,
                        "Restart collector",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.retry_monitor(host_id);
                        cx.notify();
                    })),
                );
            } else if !connecting {
                card = card.child(
                    action_button(
                        "monitor-connect",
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
        }
        card.into_any_element()
    }

    fn overview_band(&self, monitor: &HostMonitor, snapshot: &Snapshot, stale: bool) -> Div {
        let cpu_value = snapshot
            .cpu_percent
            .map(|p| format!("{p:.0}%"))
            .unwrap_or_else(|| "—".into());
        let cpu_sub = {
            let mut parts = vec![format!("{} cores", snapshot.core_count)];
            if let Some(mhz) = snapshot.freq_mhz {
                parts.push(format!("{:.1} GHz", mhz / 1000.0));
            }
            if let Some((_, temp)) = snapshot.temperatures.first() {
                parts.push(format!("{temp:.0} °C"));
            }
            if snapshot.cpu_percent.is_none() {
                parts.push("collecting…".into());
            }
            parts.join(" · ")
        };
        let mem_sub = format!(
            "of {} · swap {}",
            fmt_bytes(snapshot.mem.total_bytes),
            if snapshot.mem.swap_total_bytes == 0 {
                "none".into()
            } else {
                format!("{:.0}%", snapshot.swap_used_percent)
            }
        );
        let (disk_value, disk_sub) = match snapshot.headline_filesystem() {
            Some(fs) => (
                format!("{:.0}%", fs.used_percent()),
                format!(
                    "{} · {} / {}",
                    fs.mount_point,
                    fmt_bytes(fs.used_bytes),
                    fmt_bytes(fs.total_bytes)
                ),
            ),
            None => ("—".into(), "no local filesystems reported".into()),
        };
        let (net_value, net_sub) = match (snapshot.net_rx_bytes_per_s, snapshot.net_tx_bytes_per_s)
        {
            (Some(rx), Some(tx)) => (
                fmt_rate(rx + tx),
                format!("↓ {} · ↑ {}", fmt_rate(rx), fmt_rate(tx)),
            ),
            _ => ("—".into(), "collecting…".into()),
        };

        div()
            .flex()
            .flex_shrink_0()
            .gap_3()
            .child(self.live_metric_card(
                "CPU",
                IconName::Cpu,
                cpu(),
                cpu_value,
                cpu_sub,
                self.live_series(monitor, Metric::Cpu),
                stale,
            ))
            .child(self.live_metric_card(
                "Memory",
                IconName::MemoryStick,
                memory(),
                fmt_bytes(snapshot.mem.used_bytes()),
                mem_sub,
                self.live_series(monitor, Metric::Memory),
                stale,
            ))
            .child(self.live_metric_card(
                "Disk",
                IconName::HardDrive,
                disk(),
                disk_value,
                disk_sub,
                self.live_series(monitor, Metric::Disk),
                stale,
            ))
            .child(self.live_metric_card(
                "Network",
                IconName::Network,
                network(),
                net_value,
                net_sub,
                self.live_series(monitor, Metric::Network),
                stale,
            ))
            .child(self.live_metric_card(
                "Load",
                IconName::Gauge,
                gpu(),
                format!("{:.2}", snapshot.load.one),
                format!(
                    "{:.2} · {:.2} · up {}",
                    snapshot.load.five,
                    snapshot.load.fifteen,
                    fmt_uptime(snapshot.uptime_s)
                ),
                self.live_series(monitor, Metric::Load),
                stale,
            ))
    }

    #[allow(clippy::too_many_arguments)]
    fn live_metric_card(
        &self,
        label: &'static str,
        ic: IconName,
        color: u32,
        value: String,
        sub: String,
        series: Vec<Option<f32>>,
        stale: bool,
    ) -> Div {
        let value_color = if stale { text_muted() } else { text() };
        let chart_color = if stale { text_faint() } else { color };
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
                            .child(icon(ic, 15., chart_color))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(text_secondary()))
                                    .child(label.to_string()),
                            )
                            .when(stale, |el| el.child(chip("Stale", warning()))),
                    )
                    .child(
                        div()
                            .text_size(px(if self.viewport_w < breakpoints::COMPACT {
                                24.
                            } else {
                                type_scale::DISPLAY
                            }))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(value_color))
                            .truncate()
                            .child(value),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(sub),
                    ),
            )
            .child(charts::flow_chart(series, chart_color, 38.))
    }

    fn detail_card(&self, title: &str, ic: IconName, color: u32) -> Div {
        card()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(260.))
            .p_4()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(ic, 15., color))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY_STRONG)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title.to_string()),
                    ),
            )
    }

    fn detail_row(&self, label: String, value: String, fraction: Option<f32>, color: u32) -> Div {
        let mut row = div()
            .flex()
            .items_center()
            .gap_2()
            .text_size(px(scaled(type_scale::META)))
            .child(
                div()
                    .w(px(76.))
                    .flex_shrink_0()
                    .truncate()
                    .text_color(rgb(text_muted()))
                    .child(label),
            );
        if let Some(fraction) = fraction {
            row = row.child(meter(fraction, color, px(44.)));
        }
        row.child(
            div()
                .flex_1()
                .min_w(px(0.))
                .truncate()
                .text_color(rgb(text_secondary()))
                .child(value),
        )
    }

    fn monitor_details(&self, _monitor: &HostMonitor, snapshot: &Snapshot, stale: bool) -> Div {
        let muted = |color: u32| if stale { text_faint() } else { color };
        // Per-core bars.
        let mut cores = self.detail_card("CPU cores", IconName::Cpu, muted(cpu()));
        if snapshot.per_core_percent.is_empty() {
            cores = cores.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Per-core data unavailable."),
            );
        }
        for (i, percent) in snapshot.per_core_percent.iter().enumerate() {
            cores = cores.child(
                self.detail_row(
                    format!("Core {i}"),
                    percent
                        .map(|p| format!("{p:.0}%"))
                        .unwrap_or_else(|| "—".into()),
                    Some((percent.unwrap_or(0.0) / 100.0) as f32),
                    muted(cpu()),
                ),
            );
        }
        if !snapshot.host.cpu_model.is_empty() {
            cores = cores.child(
                div()
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(text_faint()))
                    .truncate()
                    .child(snapshot.host.cpu_model.clone()),
            );
        }

        // Filesystems + disk I/O.
        let mut disks = self.detail_card("Filesystems", IconName::HardDrive, muted(disk()));
        for fs in snapshot.filesystems.iter().take(5) {
            disks = disks.child(self.detail_row(
                fs.mount_point.clone(),
                format!(
                    "{:.0}% · {}/{}",
                    fs.used_percent(),
                    fmt_bytes_compact(fs.used_bytes),
                    fmt_bytes_compact(fs.total_bytes)
                ),
                Some((fs.used_percent() / 100.0) as f32),
                muted(disk()),
            ));
        }
        for dev in snapshot.disk.iter().take(3) {
            disks = disks.child(self.detail_row(
                dev.name.clone(),
                format!(
                    "↓{} ↑{} · {:.0}% busy",
                    fmt_rate_compact(dev.read_bytes_per_s),
                    fmt_rate_compact(dev.write_bytes_per_s),
                    dev.util_percent
                ),
                None,
                muted(disk()),
            ));
        }
        if snapshot.filesystems.is_empty() && snapshot.disk.is_empty() {
            disks = disks.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Collecting disk data…"),
            );
        }

        // Network interfaces + temperatures + system facts.
        let mut system = self.detail_card(
            "Network and system",
            IconName::EthernetPort,
            muted(network()),
        );
        for iface in snapshot.net.iter().take(4) {
            system = system.child(self.detail_row(
                iface.name.clone(),
                format!(
                    "↓ {} · ↑ {}{}",
                    fmt_rate(iface.rx_bytes_per_s),
                    fmt_rate(iface.tx_bytes_per_s),
                    if iface.rx_errors + iface.tx_errors > 0 {
                        format!(" · {} errors", iface.rx_errors + iface.tx_errors)
                    } else {
                        String::new()
                    }
                ),
                None,
                muted(network()),
            ));
        }
        for (label, temp) in snapshot.temperatures.iter().take(3) {
            system = system.child(self.detail_row(
                label.clone(),
                format!("{temp:.1} °C"),
                None,
                muted(gpu()),
            ));
        }
        let os_line = if snapshot.host.os.is_empty() {
            "Linux".to_string()
        } else {
            snapshot.host.os.clone()
        };
        system = system
            .child(self.detail_row("System".into(), os_line, None, muted(info())))
            .child(self.detail_row(
                "Kernel".into(),
                snapshot.host.kernel.clone(),
                None,
                muted(info()),
            ))
            .child(self.detail_row(
                "Uptime".into(),
                fmt_uptime(snapshot.uptime_s),
                None,
                muted(info()),
            ))
            .child(self.detail_row(
                "Logged in".into(),
                if snapshot.users.is_empty() {
                    "nobody".into()
                } else {
                    snapshot.users.join(", ")
                },
                None,
                muted(info()),
            ))
            .child(self.detail_row(
                "Threads".into(),
                format!(
                    "{} running · {} total",
                    snapshot.load.running, snapshot.load.total_threads
                ),
                None,
                muted(info()),
            ));

        if snapshot.reboot_required {
            system = system.child(self.detail_row(
                "Reboot".into(),
                "required (updates pending)".into(),
                None,
                muted(warning()),
            ));
        }

        div()
            .flex()
            .flex_shrink_0()
            .flex_wrap()
            .gap_3()
            .child(cores)
            .child(disks)
            .child(system)
    }

    fn process_table(
        &self,
        cx: &mut Context<Self>,
        host_id: Option<Uuid>,
        monitor: &HostMonitor,
        snapshot: &Snapshot,
        stale: bool,
    ) -> Div {
        let sorted = sorted_processes(
            &snapshot.processes,
            &self.process_query,
            self.proc_sort,
            self.proc_sort_desc,
        );
        // Tree view (#100): parent-before-children order with
        // depth, only without a search query (a filtered tree
        // would hide parents and mislead).
        let (rows, depths): (Vec<&ProcessInfo>, std::collections::HashMap<u32, usize>) =
            if self.proc_tree_view && self.process_query.trim().is_empty() {
                let forest = veyhost_monitor::fleet::process_tree(&snapshot.processes);
                let flat = veyhost_monitor::fleet::flatten_process_tree(&forest);
                let by_pid: std::collections::HashMap<u32, &ProcessInfo> = snapshot
                    .processes
                    .iter()
                    .map(|p| (p.pid, p))
                    .collect();
                (
                    flat.iter()
                        .filter_map(|(pid, _)| by_pid.get(pid).copied())
                        .collect(),
                    flat.into_iter().collect(),
                )
            } else {
                (sorted, std::collections::HashMap::new())
            };
        let total = rows.len();
        let narrow = self.viewport_w < breakpoints::COMPACT;

        // Fixed-height card with its own row scroll: the page scroll
        // then has predictable sections and the table never collapses
        // under flex shrink on narrow windows.
        let mut table =
            card()
                .flex()
                .flex_shrink_0()
                .flex_col()
                .h(px(380.))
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
                                .child(chip(
                                    format!("{} total", snapshot.processes.len()),
                                    accent(),
                                ))
                                .when(stale, |el| el.child(chip("Stale", warning()))),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    tool_button(
                                        "monitor-process-tree",
                                        IconName::List,
                                        if self.proc_tree_view {
                                            "Tree: on"
                                        } else {
                                            "Tree: off"
                                        },
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.proc_tree_view = !this.proc_tree_view;
                                        cx.notify();
                                    })),
                                )
                                .when_some(host_id, |el, host_id| {
                                    el.child(
                                        tool_button(
                                            "monitor-process-toggle",
                                            if monitor.state == MonitorState::Paused {
                                                IconName::Play
                                            } else {
                                                IconName::Pause
                                            },
                                            if monitor.state == MonitorState::Paused {
                                                "Resume"
                                            } else {
                                                "Pause"
                                            },
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                if this.monitors.get(&host_id).is_some_and(|m| {
                                                    m.state == MonitorState::Paused
                                                }) {
                                                    this.retry_monitor(host_id);
                                                } else {
                                                    this.pause_monitor(host_id);
                                                }
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                })
                                .child(search_field(
                                    "process-search",
                                    &self.process_search_focus_monitor,
                                    &self.process_query,
                                    "Search processes",
                                    220.,
                                    false,
                                    self.input_caret(
                                        "process",
                                        &self.process_query,
                                        self.process_cursor,
                                    ),
                                )),
                        ),
                );

        // Sortable header: click or focus + Enter; C/M/P/T/N keys too.
        let header_cell = |label: &'static str,
                           sort: ProcSort,
                           width: f32,
                           focus_index: usize,
                           cx: &mut Context<Self>| {
            let active = self.proc_sort == sort;
            let arrow = if active {
                if self.proc_sort_desc { " ↓" } else { " ↑" }
            } else {
                ""
            };
            focus_ring(
                div()
                    .id(("proc-sort", focus_index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!("Sort by {}", sort.label())))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .text_color(rgb(if active { text() } else { text_faint() }))
                    .when(width > 0.0, |el| el.w(px(width)).flex_shrink_0())
                    .when(width == 0.0, |el| el.flex_1().min_w(px(0.)))
                    .hover(|el| el.text_color(rgb(text())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.set_proc_sort(sort);
                        cx.notify();
                    }))
                    .child(format!("{label}{arrow}")),
                &self.proc_sort_focus[focus_index],
            )
        };
        let mut header = div()
            .flex()
            .items_center()
            .px_4()
            .py_2()
            .bg(rgb(inset()))
            .border_y_1()
            .border_color(stroke())
            .text_size(px(scaled(type_scale::CAPTION)))
            .font_weight(FontWeight::SEMIBOLD)
            .child(header_cell("PID", ProcSort::Pid, 70., 0, cx))
            .child(header_cell("Process", ProcSort::Name, 0., 1, cx));
        if !narrow {
            header = header.child(div().w(px(110.)).flex_shrink_0().child("User"));
        }
        header = header
            .child(header_cell("CPU %", ProcSort::Cpu, 90., 2, cx))
            .child(header_cell("Memory", ProcSort::Memory, 110., 3, cx));
        if !narrow {
            header = header.child(header_cell("Threads", ProcSort::Threads, 80., 4, cx));
        }
        header = header.child(div().w(px(110.)).flex_shrink_0().child("State"));
        table = table.child(header);

        let mut rows_div = div().flex().flex_col();
        if rows.is_empty() {
            rows_div = rows_div.child(
                div()
                    .px_4()
                    .py_4()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child(if self.process_query.is_empty() {
                        "No processes reported.".to_string()
                    } else {
                        format!("No processes match “{}”.", self.process_query)
                    }),
            );
        }

        for process in rows.into_iter().take(MAX_PROCESS_ROWS) {
            let pid = process.pid;
            let active = self.selected_pid == Some(pid);
            let state_color = match process.state.as_str() {
                "R" => success(),
                "Z" => danger(),
                "D" => warning(),
                _ => text_muted(),
            };
            let mut row = div()
                .id(("real-proc", pid as usize))
                .role(Role::ListItem)
                .aria_label(SharedString::from(format!(
                    "Process {pid} {}",
                    process.command
                )))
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
                    this.selected_pid = Some(pid);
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
                .child(cell(format!("{pid}"), 70., text_muted()))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .pl(px(depths.get(&pid).copied().unwrap_or(0) as f32 * 14.))
                        .truncate()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(if stale { text_muted() } else { text() }))
                        .child(process.command.clone()),
                );
            if !narrow {
                row = row.child(cell(process.user.clone(), 110., text_secondary()));
            }
            row = row
                .child(
                    div()
                        .w(px(90.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(meter(
                            (process.cpu_percent.unwrap_or(0.0) / 100.0).min(1.0) as f32,
                            if stale { text_faint() } else { cpu() },
                            px(34.),
                        ))
                        .child(
                            process
                                .cpu_percent
                                .map(|p| format!("{p:.1}"))
                                .unwrap_or_else(|| "—".into()),
                        ),
                )
                .child(cell(
                    format!(
                        "{} · {:.1}%",
                        fmt_bytes(process.rss_bytes),
                        process.mem_percent
                    ),
                    110.,
                    text_secondary(),
                ));
            if !narrow {
                row = row.child(cell(format!("{}", process.threads), 80., text_muted()));
            }
            row = row.child(
                div()
                    .w(px(110.))
                    .flex_shrink_0()
                    .flex()
                    .child(chip(process.state_label(), state_color)),
            );
            rows_div = rows_div.child(row);
        }

        table
            .child(scroll_area(
                &self.scroll_state("real-process-rows"),
                div().flex_1().min_h(px(0.)),
                rows_div,
            ))
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_2()
                    .border_t_1()
                    .border_color(stroke())
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(text_faint()))
                    .child(format!(
                        "Showing {} of {} processes · sorted by {}{}",
                        total.min(MAX_PROCESS_ROWS),
                        total,
                        self.proc_sort.label(),
                        if self.proc_sort_desc {
                            " descending"
                        } else {
                            " ascending"
                        }
                    ))
                    .child(match (host_id, self.selected_pid) {
                        (Some(host_id), Some(pid)) => {
                            let command = snapshot
                                .processes
                                .iter()
                                .find(|p| p.pid == pid)
                                .map(|p| p.command.clone())
                                .unwrap_or_default();
                            let cmd_term = command.clone();
                            let cmd_kill = command.clone();
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(format!("PID {pid}:"))
                                .child(
                                    tool_button("proc-terminate", IconName::Square, "Terminate")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.confirm = Some(
                                                crate::shell::Confirm::ProcessAction {
                                                    host_id,
                                                    pid,
                                                    command: cmd_term.clone(),
                                                    kill: false,
                                                },
                                            );
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    tool_button("proc-kill", IconName::X, "Kill")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.confirm = Some(
                                                crate::shell::Confirm::ProcessAction {
                                                    host_id,
                                                    pid,
                                                    command: cmd_kill.clone(),
                                                    kill: true,
                                                },
                                            );
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    tool_button("proc-renice", IconName::ArrowDown, "Renice +5")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let command =
                                                veyhost_monitor::fleet::process_action_command(
                                                    pid,
                                                    veyhost_monitor::fleet::ProcessAction::Renice(5),
                                                );
                                            this.run_remote_command(
                                                host_id,
                                                &format!("Renice process {pid}"),
                                                command,
                                                true,
                                            );
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    tool_button("proc-ports", IconName::Network, "Ports")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.run_remote_command(
                                                host_id,
                                                &format!("Listening ports (pid {pid})"),
                                                format!(
                                                    "ss -tlnp 2>/dev/null | grep -E 'pid={pid},|State' || ss -tln 2>/dev/null | head -n 50"
                                                ),
                                                false,
                                            );
                                            cx.notify();
                                        })),
                                )
                                .into_any_element()
                        }
                        _ => div()
                            .child("Sort: click a header or press C / M / P · ↑↓ select")
                            .into_any_element(),
                    }),
            )
    }

    /// Selected real process for the inspector, if still present.
    pub(crate) fn selected_real_process(&self) -> Option<ProcessInfo> {
        if self.tab != Tab::Monitor {
            return None;
        }
        let pid = self.selected_pid?;
        let monitor = self.monitor_for(self.host().and_then(|h| h.id))?;
        monitor
            .snapshot
            .as_ref()?
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .cloned()
    }
}
