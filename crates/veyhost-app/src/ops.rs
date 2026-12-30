//! Real ops pages: Services (issue #14), Logs (issue #15) and
//! Network (issue #19), agentless over the host's existing SSH
//! connection (see `veyhost-ops` for the commands/scripts and
//! parsers, and `session.rs` for the worker side).
//!
//! One connected shell session per host owns the ops channels,
//! like monitor/files/docker. Every fetch carries an operation
//! id; stale results (superseded filter, dead owner session) are
//! ignored. Nothing is invented: no systemd, no permission, no
//! firewall tool and not-connected are distinct honest states,
//! and a disconnected host keeps its last snapshot labelled as
//! such instead of pretending it is live.

use std::collections::VecDeque;

use gpui::{
    Context, Div, FocusHandle, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_ops::logs::{LogEntry, LogFailure, LogQuery, priority_label};
use veyhost_ops::network::{FirewallStatus, NetworkSnapshot, SocketEntry};
use veyhost_ops::services::{ServiceAction, ServiceFailure, ServicesSnapshot};

use crate::components::*;
use crate::session::{LogsOutcome, OpsFetchKind, SessionState};
use crate::shell::{Confirm, HostInfo, Shell, Tab};
use crate::theme::*;

/// Stored journal entries per host. A follow stream on a busy
/// server would otherwise grow without bound; the page says
/// when older entries were dropped.
pub(crate) const LOG_ENTRY_CAP: usize = 2000;
/// Rows actually rendered (newest first). Rendering thousands of
/// rows per frame is the kind of cost issue #38 removed.
const LOG_RENDER_CAP: usize = 400;
const SOCKET_RENDER_CAP: usize = 300;
const SERVICE_RENDER_CAP: usize = 300;

/// `--since` choices: label + journalctl value.
pub(crate) const LOG_SINCE: [(&str, Option<&str>); 5] = [
    ("All time", None),
    ("Last hour", Some("-1h")),
    ("Last 6 hours", Some("-6h")),
    ("Last 24 hours", Some("-24h")),
    ("Last 7 days", Some("-7d")),
];

pub(crate) const LOG_LINES: [u32; 4] = [100, 200, 500, 1000];

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ServiceFilter {
    #[default]
    All,
    Running,
    Failed,
    Enabled,
}

impl ServiceFilter {
    pub(crate) const ALL: [ServiceFilter; 4] = [
        ServiceFilter::All,
        ServiceFilter::Running,
        ServiceFilter::Failed,
        ServiceFilter::Enabled,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            ServiceFilter::All => "All",
            ServiceFilter::Running => "Running",
            ServiceFilter::Failed => "Failed",
            ServiceFilter::Enabled => "Enabled",
        }
    }

    fn matches(self, service: &veyhost_ops::services::ServiceInfo) -> bool {
        match self {
            ServiceFilter::All => true,
            ServiceFilter::Running => service.active == "active",
            ServiceFilter::Failed => service.active == "failed" || service.sub == "failed",
            ServiceFilter::Enabled => service
                .enabled_state
                .as_deref()
                .is_some_and(|state| state.starts_with("enabled")),
        }
    }
}

/// Filter/toolbar state shared by the three ops pages. Filters
/// are shell-global (like the Docker query); the data is per
/// host. Changing a journal filter refetches — the server does
/// the filtering, the search box only narrows what arrived.
pub(crate) struct OpsUi {
    pub logs_unit: String,
    pub logs_unit_cursor: usize,
    pub logs_priority: Option<u8>,
    pub logs_since: usize,
    pub logs_lines: u32,
    pub logs_search: String,
    pub logs_search_cursor: usize,
    pub network_search: String,
    pub network_cursor: usize,
    pub services_search: String,
    pub services_cursor: usize,
    pub services_filter: ServiceFilter,
}

impl Default for OpsUi {
    fn default() -> Self {
        Self {
            logs_unit: String::new(),
            logs_unit_cursor: 0,
            logs_priority: None,
            logs_since: 0,
            logs_lines: 200,
            logs_search: String::new(),
            logs_search_cursor: 0,
            network_search: String::new(),
            network_cursor: 0,
            services_search: String::new(),
            services_cursor: 0,
            services_filter: ServiceFilter::All,
        }
    }
}

#[derive(Default)]
pub(crate) struct LogsPage {
    pub entries: VecDeque<LogEntry>,
    pub loading: bool,
    pub loaded: bool,
    pub failure: Option<LogFailure>,
    pub error: Option<String>,
    pub hint: Option<String>,
    pub op: u64,
    /// Follow toggle (user intent) vs `following` (stream live).
    pub follow: bool,
    pub following: bool,
    /// Display pause: entries keep arriving into the buffer and
    /// are applied on resume, so pausing to read loses nothing
    /// up to the cap.
    pub paused: bool,
    pub paused_buffer: VecDeque<LogEntry>,
    pub dropped_oldest: bool,
}

impl LogsPage {
    fn push_entry(&mut self, entry: LogEntry) {
        if self.paused {
            self.paused_buffer.push_back(entry);
            while self.paused_buffer.len() > LOG_ENTRY_CAP {
                self.paused_buffer.pop_front();
                self.dropped_oldest = true;
            }
            return;
        }
        self.entries.push_back(entry);
        while self.entries.len() > LOG_ENTRY_CAP {
            self.entries.pop_front();
            self.dropped_oldest = true;
        }
    }

    fn resume(&mut self) {
        self.paused = false;
        let buffered: Vec<LogEntry> = self.paused_buffer.drain(..).collect();
        for entry in buffered {
            self.push_entry(entry);
        }
    }
}

#[derive(Default)]
pub(crate) struct NetworkPage {
    pub snapshot: Option<NetworkSnapshot>,
    pub loading: bool,
    pub loaded: bool,
    pub error: Option<String>,
    pub op: u64,
}

#[derive(Default)]
pub(crate) struct ServicesPage {
    pub snapshot: Option<ServicesSnapshot>,
    pub loading: bool,
    pub loaded: bool,
    pub error: Option<String>,
    pub op: u64,
    /// Unit with a systemctl action in flight.
    pub action_busy: Option<String>,
    pub action_op: u64,
}

/// Ops state for one real host.
#[derive(Default)]
pub(crate) struct HostOps {
    pub owner_session: Option<u64>,
    pub logs: LogsPage,
    pub network: NetworkPage,
    pub services: ServicesPage,
}

impl Shell {
    pub(crate) fn ops_host_id(&self) -> Option<Uuid> {
        self.host().and_then(|h| h.id)
    }

    fn ops_owner(&self, host_id: Uuid) -> Option<u64> {
        self.term_sessions
            .iter()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
            .map(|s| s.id)
    }

    fn next_ops_op(&mut self) -> u64 {
        self.next_ops_op += 1;
        self.next_ops_op
    }

    /// Make sure the shown host's current ops page is loading
    /// over a live owner session. Called on tab open, host
    /// switch, connect, and from the ticker while an ops tab is
    /// open (which covers every other route here). Returns true
    /// when it started work, so the ticker repaints the loading
    /// state.
    pub(crate) fn ensure_ops(&mut self, host_id: Uuid) -> bool {
        if !matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network) {
            return false;
        }
        let owner = self.ops_owner(host_id);
        let ops = self.ops.entry(host_id).or_default();
        if ops.owner_session != owner {
            ops.owner_session = owner;
            ops.logs.loading = false;
            ops.logs.following = false;
            ops.network.loading = false;
            ops.services.loading = false;
            if owner.is_some() {
                // New connection: whatever we had is stale.
                ops.logs.loaded = false;
                ops.network.loaded = false;
                ops.services.loaded = false;
            }
        }
        if owner.is_none() {
            return false;
        }
        match self.tab {
            Tab::Logs => {
                let page = &self.ops.entry(host_id).or_default().logs;
                if page.loading || page.following {
                    false
                } else if !page.loaded || page.follow {
                    // First open, or follow was left on across a
                    // tab switch (the stream stops when leaving).
                    self.ops_fetch_logs(host_id);
                    true
                } else {
                    false
                }
            }
            Tab::Network => {
                let page = &self.ops.entry(host_id).or_default().network;
                if !page.loaded && !page.loading {
                    self.ops_fetch_network(host_id);
                    true
                } else {
                    false
                }
            }
            Tab::Services => {
                let page = &self.ops.entry(host_id).or_default().services;
                if !page.loaded && !page.loading {
                    self.ops_fetch_services(host_id);
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// Ticker hook: keep the open ops page loading; stop log
    /// follow streams when the Logs tab is not showing so exec
    /// channels do not linger (returning restarts follow when
    /// the toggle is still on).
    pub(crate) fn ops_tick(&mut self) -> bool {
        let mut changed = false;
        // Follow streams only run for the host on screen.
        let shown = if self.tab == Tab::Logs {
            self.ops_host_id()
        } else {
            None
        };
        {
            let host_ids: Vec<Uuid> = self
                .ops
                .iter()
                .filter(|(id, ops)| ops.logs.following && Some(**id) != shown)
                .map(|(id, _)| *id)
                .collect();
            for host_id in host_ids {
                self.ops_stop_follow(host_id);
                changed = true;
            }
        }
        if matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network)
            && self.main_view == crate::shell::MainView::Workspace
            && self.nav == 0
            && let Some(host_id) = self.ops_host_id()
        {
            changed |= self.ensure_ops(host_id);
        }
        changed
    }

    fn ops_send(&self, host_id: Uuid, op: u64, kind: OpsFetchKind) {
        if let Some(owner) = self.ops_owner(host_id)
            && let Some(session) = self.term_sessions.iter().find(|s| s.id == owner)
        {
            session.ops_fetch(op, kind);
        }
    }

    pub(crate) fn ops_fetch_logs(&mut self, host_id: Uuid) {
        let Some(owner) = self.ops_owner(host_id) else {
            return;
        };
        let op = self.next_ops_op();
        let follow = self.ops.entry(host_id).or_default().logs.follow;
        let unit = self.ops_ui.logs_unit.trim().to_string();
        let query = LogQuery {
            unit: (!unit.is_empty()).then_some(unit),
            priority: self.ops_ui.logs_priority,
            since: LOG_SINCE[self.ops_ui.logs_since.min(LOG_SINCE.len() - 1)]
                .1
                .map(str::to_string),
            until: None,
            lines: self.ops_ui.logs_lines,
            follow,
        };
        let page = &mut self.ops.entry(host_id).or_default().logs;
        page.op = op;
        page.loading = !follow;
        page.following = follow;
        page.error = None;
        page.paused = false;
        if follow {
            // The stream replays its backlog; start clean so
            // entries are not duplicated against the last fetch.
            page.entries.clear();
            page.paused_buffer.clear();
            page.failure = None;
            page.hint = None;
            page.dropped_oldest = false;
        }
        self.ops.entry(host_id).or_default().owner_session = Some(owner);
        self.ops_send(host_id, op, OpsFetchKind::Logs(query));
    }

    pub(crate) fn ops_fetch_network(&mut self, host_id: Uuid) {
        let Some(owner) = self.ops_owner(host_id) else {
            return;
        };
        let op = self.next_ops_op();
        let ops = self.ops.entry(host_id).or_default();
        ops.owner_session = Some(owner);
        ops.network.op = op;
        ops.network.loading = true;
        ops.network.error = None;
        self.ops_send(host_id, op, OpsFetchKind::Network);
    }

    pub(crate) fn ops_fetch_services(&mut self, host_id: Uuid) {
        let Some(owner) = self.ops_owner(host_id) else {
            return;
        };
        let op = self.next_ops_op();
        let ops = self.ops.entry(host_id).or_default();
        ops.owner_session = Some(owner);
        ops.services.op = op;
        ops.services.loading = true;
        ops.services.error = None;
        self.ops_send(host_id, op, OpsFetchKind::Services);
    }

    pub(crate) fn ops_stop_follow(&mut self, host_id: Uuid) {
        let owner = self.ops.get(&host_id).and_then(|ops| ops.owner_session);
        if let Some(ops) = self.ops.get_mut(&host_id) {
            ops.logs.following = false;
            // Invalidate the stream's op so entries already in
            // flight are ignored as stale.
            ops.logs.op = 0;
        }
        if let Some(owner) = owner
            && let Some(session) = self.term_sessions.iter().find(|s| s.id == owner)
        {
            session.ops_logs_stop();
        }
    }

    pub(crate) fn logs_toggle_follow(&mut self, host_id: Uuid) {
        let follow = {
            let page = &mut self.ops.entry(host_id).or_default().logs;
            page.follow = !page.follow;
            page.follow
        };
        if follow {
            self.ops_fetch_logs(host_id);
        } else {
            self.ops_stop_follow(host_id);
        }
    }

    pub(crate) fn logs_toggle_pause(&mut self, host_id: Uuid) {
        if let Some(ops) = self.ops.get_mut(&host_id) {
            if ops.logs.paused {
                ops.logs.resume();
            } else {
                ops.logs.paused = true;
            }
        }
    }

    /// Run a confirmed systemctl action. One at a time per host;
    /// the snapshot refreshes when it finishes either way.
    pub(crate) fn service_run_action(
        &mut self,
        host_id: Uuid,
        unit: String,
        action: ServiceAction,
    ) {
        let label = format!("{} service {unit}", action.verb());
        if self.refuse_if_read_only(host_id, &label) {
            return;
        }
        self.audit_destructive(host_id, &label);
        let Some(owner) = self.ops_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host before managing services".into());
            return;
        };
        if self
            .ops
            .get(&host_id)
            .is_some_and(|ops| ops.services.action_busy.is_some())
        {
            self.status_message = Some("Another service action is still running".into());
            return;
        }
        let op = self.next_ops_op();
        let ops = self.ops.entry(host_id).or_default();
        ops.owner_session = Some(owner);
        ops.services.action_busy = Some(unit.clone());
        ops.services.action_op = op;
        self.status_message = Some(format!("{} {unit}…", capitalize(action.verb())));
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.service_action(op, action, unit);
        }
    }

    /// A session died: its ops pages lose their owner (last data
    /// stays, labelled disconnected) and hand over to another
    /// live session for the same host when there is one.
    pub(crate) fn release_ops(&mut self, session_id: u64) {
        let host_ids: Vec<Uuid> = self
            .ops
            .iter()
            .filter(|(_, ops)| ops.owner_session == Some(session_id))
            .map(|(id, _)| *id)
            .collect();
        for host_id in host_ids {
            if let Some(ops) = self.ops.get_mut(&host_id) {
                ops.owner_session = None;
                ops.logs.loading = false;
                ops.logs.following = false;
                ops.network.loading = false;
                ops.services.loading = false;
                ops.services.action_busy = None;
            }
            if self.ops_host_id() == Some(host_id) {
                self.ensure_ops(host_id);
            }
        }
    }

    // ---------- session events ----------

    pub(crate) fn on_ops_logs(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<LogsOutcome>, String>,
    ) {
        let Some(ops) = self.ops.get_mut(&host_id) else {
            return;
        };
        if ops.owner_session != Some(session_id) || ops.logs.op != op {
            return;
        }
        ops.logs.loading = false;
        ops.logs.loaded = true;
        match result {
            Ok(outcome) => {
                ops.logs.error = None;
                ops.logs.failure = outcome.failure;
                ops.logs.hint = outcome.hint;
                ops.logs.entries = outcome.entries.into_iter().collect();
                ops.logs.paused_buffer.clear();
                ops.logs.dropped_oldest = false;
                while ops.logs.entries.len() > LOG_ENTRY_CAP {
                    ops.logs.entries.pop_front();
                    ops.logs.dropped_oldest = true;
                }
            }
            Err(message) => ops.logs.error = Some(message),
        }
    }

    pub(crate) fn on_ops_log_entry(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        entry: LogEntry,
    ) {
        if let Some(ops) = self.ops.get_mut(&host_id)
            && ops.owner_session == Some(session_id)
            && ops.logs.op == op
            && ops.logs.following
        {
            ops.logs.loaded = true;
            ops.logs.push_entry(entry);
        }
    }

    pub(crate) fn on_ops_log_stream_ended(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        failure: Option<LogFailure>,
        error: Option<String>,
    ) {
        if let Some(ops) = self.ops.get_mut(&host_id)
            && ops.owner_session == Some(session_id)
            && ops.logs.op == op
        {
            ops.logs.following = false;
            // The stream ended on its own (failure or journalctl
            // exit): turn the toggle off so ensure_ops does not
            // restart it in a loop. Retrying is one click.
            ops.logs.follow = false;
            ops.logs.loaded = true;
            if failure.is_some() {
                ops.logs.failure = failure;
            }
            if error.is_some() {
                ops.logs.error = error;
            }
        }
    }

    pub(crate) fn on_ops_network(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<NetworkSnapshot>, String>,
    ) {
        let Some(ops) = self.ops.get_mut(&host_id) else {
            return;
        };
        if ops.owner_session != Some(session_id) || ops.network.op != op {
            return;
        }
        ops.network.loading = false;
        ops.network.loaded = true;
        match result {
            Ok(snapshot) => {
                ops.network.error = None;
                ops.network.snapshot = Some(*snapshot);
            }
            Err(message) => ops.network.error = Some(message),
        }
    }

    pub(crate) fn on_ops_services(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<ServicesSnapshot>, String>,
    ) {
        let Some(ops) = self.ops.get_mut(&host_id) else {
            return;
        };
        if ops.owner_session != Some(session_id) || ops.services.op != op {
            return;
        }
        ops.services.loading = false;
        ops.services.loaded = true;
        match result {
            Ok(snapshot) => {
                ops.services.error = None;
                ops.services.snapshot = Some(*snapshot);
            }
            Err(message) => ops.services.error = Some(message),
        }
    }

    pub(crate) fn on_service_action_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        unit: String,
        action: ServiceAction,
        message: Result<String, String>,
    ) {
        if let Some(ops) = self.ops.get_mut(&host_id)
            && ops.owner_session == Some(session_id)
            && ops.services.action_op == op
            && ops.services.action_busy.as_deref() == Some(&unit)
        {
            ops.services.action_busy = None;
        }
        self.status_message = Some(match message {
            Ok(message) => message,
            Err(message) => format!("{} {unit} failed: {message}", capitalize(action.verb())),
        });
        // Read the state back: exit 0 only means the job was
        // accepted, the refreshed snapshot is the truth.
        self.ops_fetch_services(host_id);
    }
}

pub(crate) fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Priority chip colour: errors and worse are danger, warning
/// is warning, notice/info recede. The label always carries the
/// meaning; colour is never the only signal.
fn priority_color(priority: u8) -> u32 {
    match priority {
        0..=3 => danger(),
        4 => warning(),
        5 => info(),
        6 => text_muted(),
        _ => text_faint(),
    }
}

fn log_failure_text(failure: &LogFailure) -> (String, String) {
    match failure {
        LogFailure::NoSystemd => (
            "No systemd journal on this host".into(),
            "journalctl is missing or systemd is not the init system (a container or a non-systemd distro). There is no journal to read here.".into(),
        ),
        LogFailure::NoPermission => (
            "This login may not read the system journal".into(),
            "Entries from other users and system units are hidden. Membership in the systemd-journal group (or root) fixes it; Veyhost never silently uses sudo.".into(),
        ),
        LogFailure::NoEntries => (
            "No entries match".into(),
            "The journal answered, but nothing matches the current unit, priority and time filters.".into(),
        ),
        LogFailure::Unknown(message) => ("journalctl failed".into(), message.clone()),
    }
}

fn service_failure_text(failure: &ServiceFailure) -> (String, String) {
    match failure {
        ServiceFailure::NotSystemd => (
            "systemd is not running on this host".into(),
            "systemctl is missing or systemd is not PID 1 (a container or another init system), so there are no systemd units to manage here.".into(),
        ),
        ServiceFailure::NoPermission => (
            "This login may not manage services".into(),
            "systemctl was refused for this login (polkit). Veyhost never silently uses sudo.".into(),
        ),
        ServiceFailure::UnitNotFound(unit) => (
            "Unit not found".into(),
            format!("{unit} does not exist on this host."),
        ),
        ServiceFailure::Unknown(message) => ("systemctl failed".into(), message.clone()),
    }
}

/// A selectable filter chip. `id` names the instance, never the
/// label alone.
fn filter_chip(id: impl Into<gpui::ElementId>, label: String, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.clone()))
        .px(px(10.))
        .py(px(5.))
        .rounded_full()
        .cursor_pointer()
        .border_1()
        .text_size(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .when(active, |el| {
            el.bg(rgb(accent_deep()))
                .border_color(rgb(accent_deep()))
                .text_color(rgb(on_accent()))
        })
        .when(!active, |el| {
            el.bg(rgb(surface()))
                .border_color(stroke())
                .text_color(rgb(text_secondary()))
        })
        .hover(|el| el.bg(rgb(raised())))
        .child(label)
}

/// A plain text field bound to a shell string through the key
/// router (focus handle + typing), for values that are not a
/// search query (the journal unit filter).
fn text_field(
    id: &'static str,
    handle: &FocusHandle,
    value: &str,
    placeholder_text: &'static str,
    width: f32,
    caret: Option<usize>,
) -> Stateful<Div> {
    focus_ring(
        div()
            .id(id)
            .role(Role::TextInput)
            .aria_label(placeholder_text)
            .flex()
            .items_center()
            .w(px(width))
            .px_3()
            .py(px(6.))
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .text_size(px(12.5))
            .cursor_text()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(input_text(value, placeholder_text, caret)),
            ),
        handle,
    )
}

/// Honest not-connected page for an ops tab with no snapshot.
fn ops_not_connected(
    cx: &mut Context<Shell>,
    host_id: Uuid,
    connect_id: &'static str,
    ic: IconName,
    title: &'static str,
    body: &'static str,
) -> Div {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_3()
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
                .max_w(px(540.))
                .text_size(px(scaled(type_scale::BODY)))
                .text_color(rgb(text_muted()))
                .text_center()
                .child(body),
        )
        .child(
            action_button(
                connect_id,
                IconName::SquareTerminal,
                "Connect",
                ButtonVariant::Primary,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.connect_host(host_id, window, cx);
                cx.notify();
            })),
        )
}

/// Centered honest state (loading / failure) with an optional
/// retry action.
fn ops_state_card(
    cx: &mut Context<Shell>,
    ic: IconName,
    title: String,
    body: String,
    retry: Option<(&'static str, Uuid, Tab)>,
) -> Div {
    let mut card = div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_3()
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
                .max_w(px(560.))
                .text_size(px(scaled(type_scale::BODY)))
                .text_color(rgb(text_muted()))
                .text_center()
                .child(body),
        );
    if let Some((id, host_id, tab)) = retry {
        card = card.child(
            action_button(id, IconName::RefreshCw, "Retry", ButtonVariant::Primary).on_click(
                cx.listener(move |this, _, _, cx| {
                    match tab {
                        Tab::Logs => this.ops_fetch_logs(host_id),
                        Tab::Network => this.ops_fetch_network(host_id),
                        _ => this.ops_fetch_services(host_id),
                    }
                    cx.notify();
                }),
            ),
        );
    }
    card
}

fn banner(message: String, color: u32) -> Div {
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
        .text_size(px(scaled(type_scale::BODY)))
        .text_color(rgb(text()))
        .child(icon(IconName::TriangleAlert, 15., color))
        .child(div().flex_1().min_w(px(0.)).child(message))
}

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
            toolbar = toolbar.child(busy_chip("Loading…"));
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
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .child(single_line(&entry.message)),
                    ),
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
            let refs: Vec<(&str, &[String])> =
                owned.iter().map(|(h, l)| (h.as_str(), l.as_slice())).collect();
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

fn socket_process_text(entry: &SocketEntry) -> String {
    if entry.processes.is_empty() {
        // ss hides other users' processes without root; say so
        // instead of inventing an owner.
        return "— (not visible to this login)".into();
    }
    entry
        .processes
        .iter()
        .map(|process| match process.pid {
            Some(pid) => format!("{} (pid {pid})", process.name),
            None => process.name.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn socket_matches(entry: &SocketEntry, query: &str) -> bool {
    query.is_empty()
        || entry.protocol.to_lowercase().contains(query)
        || entry.state.to_lowercase().contains(query)
        || entry.local.to_lowercase().contains(query)
        || entry.peer.to_lowercase().contains(query)
        || entry
            .processes
            .iter()
            .any(|p| p.name.to_lowercase().contains(query))
}

fn firewall_card(status: &FirewallStatus) -> Div {
    let (title, state, color, details): (String, String, u32, Vec<String>) = match status {
        FirewallStatus::Ufw { active, rules } => (
            "UFW".into(),
            if *active { "Active" } else { "Inactive" }.into(),
            if *active { success() } else { warning() },
            rules.clone(),
        ),
        FirewallStatus::Firewalld { running } => (
            "firewalld".into(),
            if *running { "Running" } else { "Not running" }.into(),
            if *running { success() } else { warning() },
            Vec::new(),
        ),
        FirewallStatus::Nftables {
            tables,
            chains,
            rules,
        } => (
            "nftables".into(),
            format!("{tables} tables · {chains} chains · {rules} rules"),
            if *rules > 0 { success() } else { warning() },
            Vec::new(),
        ),
        FirewallStatus::Iptables { rules, policies } => (
            "iptables".into(),
            format!("{rules} rules"),
            if *rules > 0 { success() } else { warning() },
            policies.clone(),
        ),
        FirewallStatus::NoneDetected => (
            "Firewall".into(),
            "None detected".into(),
            warning(),
            vec!["No ufw, firewalld, nftables or iptables tool was found on this host.".into()],
        ),
        FirewallStatus::NoPermission { backend, message } => (
            backend.clone(),
            "No permission to read".into(),
            warning(),
            vec![format!(
                "{message} — this login may not read the firewall state; Veyhost never silently uses sudo."
            )],
        ),
        FirewallStatus::Unknown { message } => (
            "Firewall".into(),
            "Unknown".into(),
            text_muted(),
            vec![message.clone()],
        ),
    };
    let mut card = card()
        .flex()
        .flex_col()
        .gap_1()
        .flex_1()
        .min_w(px(220.))
        .p_3()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(icon(IconName::ShieldCheck, 15., color))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(scaled(type_scale::BODY_STRONG)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .child(chip(state, color)),
        );
    for detail in details.iter().take(8) {
        card = card.child(
            div()
                .font_family(MONO_FONT)
                .text_size(px(11.))
                .text_color(rgb(text_muted()))
                .truncate()
                .child(detail.clone()),
        );
    }
    if details.len() > 8 {
        card = card.child(
            div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child(format!("… and {} more lines", details.len() - 8)),
        );
    }
    card
}

fn section_title(title: &str, count: usize) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .px_1()
        .pt_2()
        .child(
            div()
                .text_size(px(scaled(type_scale::SECTION)))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.to_string()),
        )
        .child(chip(count.to_string(), info()))
}

impl Shell {
    // ---------- Network page (issue #19) ----------

    /// Join listening sockets with Docker container ports,
    /// systemd services and UFW allow rules (#109). Facts the app
    /// has not loaded stay `None` — shown as unknown, not guessed.
    fn port_map_rows(
        &self,
        host_id: Uuid,
        snapshot: &NetworkSnapshot,
    ) -> Vec<veyhost_monitor::fleet::PortMapRow> {
        use std::collections::HashSet;
        let mut ufw_allowed: Option<HashSet<u16>> = None;
        for status in &snapshot.firewalls {
            if let FirewallStatus::Ufw { active: true, rules } = status {
                ufw_allowed = Some(
                    rules
                        .iter()
                        .filter(|rule| rule.contains("ALLOW"))
                        .filter_map(|rule| {
                            rule.split_whitespace()
                                .next()
                                .and_then(|first| first.split('/').next())
                                .and_then(|port| port.parse::<u16>().ok())
                        })
                        .collect(),
                );
            }
        }
        let containers: Vec<(u16, String)> = self
            .docker
            .get(&host_id)
            .and_then(|docker| docker.snapshot.as_ref())
            .map(|snap| {
                snap.containers
                    .iter()
                    .flat_map(|container| {
                        container
                            .ports
                            .iter()
                            .filter_map(|port| port.public_port)
                            .map(|port| (port, container.name.clone()))
                            .collect::<Vec<_>>()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let services: Vec<String> = self
            .ops
            .get(&host_id)
            .and_then(|ops| ops.services.snapshot.as_ref())
            .map(|snap| snap.services.iter().map(|s| s.name.clone()).collect())
            .unwrap_or_default();
        let bindings = snapshot
            .listening
            .iter()
            .filter_map(|entry| {
                let (bind, port) = entry.local.rsplit_once(':')?;
                let port: u16 = port.parse().ok()?;
                let process = entry.processes.first().map(|p| p.name.clone());
                let service = process.as_ref().and_then(|process| {
                    services
                        .iter()
                        .find(|name| name.trim_end_matches(".service") == process.as_str())
                        .cloned()
                });
                Some(veyhost_monitor::fleet::PortBinding {
                    port,
                    bind: Some(bind.trim_matches(['[', ']']).to_string()),
                    process,
                    container: containers
                        .iter()
                        .find(|(public, _)| *public == port)
                        .map(|(_, name)| name.clone()),
                    service,
                    firewall_open: ufw_allowed.as_ref().map(|a| a.contains(&port)),
                })
            })
            .collect();
        veyhost_monitor::fleet::build_port_map(bindings)
    }

    pub(crate) fn real_network_view(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let Some(host_id) = host.id else {
            return div().flex_1();
        };
        let connected = self.ops_owner(host_id).is_some();
        let page = self.ops.get(&host_id).map(|ops| &ops.network);
        let snapshot = page.and_then(|p| p.snapshot.as_ref());
        if !connected && snapshot.is_none() {
            return ops_not_connected(
                cx,
                host_id,
                "network-connect",
                IconName::Network,
                "Network",
                "Connect to this host and Veyhost reads its listening ports, connections, interfaces and firewall state over the SSH connection — read-only, nothing is installed.",
            );
        }
        if snapshot.is_none() {
            if let Some(error) = page.and_then(|p| p.error.clone()) {
                return ops_state_card(
                    cx,
                    IconName::Network,
                    "Network snapshot failed".into(),
                    error,
                    Some(("network-retry", host_id, Tab::Network)),
                );
            }
            return ops_state_card(
                cx,
                IconName::Network,
                "Reading network state…".into(),
                "Running ss and ip on the host over the SSH connection.".into(),
                None,
            );
        }
        let snapshot = snapshot.expect("checked above");
        let query = self.ops_ui.network_search.to_lowercase();

        let mut toolbar = div()
            .flex()
            .items_center()
            .gap_2()
            .px_5()
            .pb_2()
            .child(search_field(
                "network-search",
                &self.network_search_focus,
                &self.ops_ui.network_search,
                "Filter ports, processes, interfaces…",
                280.,
                false,
                self.input_caret(
                    "network",
                    &self.ops_ui.network_search,
                    self.ops_ui.network_cursor,
                ),
            ))
            .child(
                tool_button("network-refresh", IconName::RefreshCw, "Refresh").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.ops_fetch_network(host_id);
                        cx.notify();
                    }),
                ),
            );
        if page.is_some_and(|p| p.loading) {
            toolbar = toolbar.child(busy_chip("Updating…"));
        }
        if !connected {
            toolbar = toolbar.child(chip("○ Disconnected — last snapshot", warning()));
        }
        if let Some(error) = page.and_then(|p| p.error.clone()) {
            toolbar = toolbar.child(chip(format!("⚠ {error}"), danger()));
        }

        let mut body = div().flex().flex_col().gap_2().px_5().pb_4();

        // Firewall status cards.
        let mut firewalls = div().flex().flex_wrap().gap_2();
        for status in &snapshot.firewalls {
            firewalls = firewalls.child(firewall_card(status));
        }
        body = body.child(firewalls);

        for error in &snapshot.errors {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(warning(), 0.12))
                    .border_1()
                    .border_color(tint(warning(), 0.4))
                    .text_size(px(scaled(type_scale::BODY)))
                    .child(icon(IconName::TriangleAlert, 15., warning()))
                    .child(format!(
                        "{}: {}",
                        error.section,
                        single_line(&error.message)
                    )),
            );
        }

        // Port map (#109): port <- process/container/service <-
        // firewall, tunnel suggestion for loopback/closed ports.
        let port_rows = self.port_map_rows(host_id, snapshot);
        if !port_rows.is_empty() {
            body = body.child(section_title("Port map", port_rows.len()));
            let mut table = card()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(table_header(&[
                    ("Port", 90.),
                    ("Exposure", 120.),
                    ("Process / container / service", 0.),
                    ("Firewall", 110.),
                    ("Tunnel", 110.),
                ]));
            for row in port_rows.iter().take(100) {
                let owner = [
                    row.binding.process.clone(),
                    row.binding.container.as_ref().map(|c| format!("container {c}")),
                    row.binding.service.as_ref().map(|s| format!("service {s}")),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
                let (exposure, color) = match row.exposure {
                    veyhost_monitor::fleet::PortExposure::Loopback => ("loopback", info()),
                    veyhost_monitor::fleet::PortExposure::Public => ("public", warning()),
                    veyhost_monitor::fleet::PortExposure::Unknown => ("unknown", text_muted()),
                };
                table = table.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py(px(5.))
                        .border_b_1()
                        .border_color(stroke())
                        .text_size(px(12.5))
                        .child(cell(row.binding.port.to_string(), 82., text()))
                        .child(
                            div()
                                .w(px(112.))
                                .flex()
                                .flex_shrink_0()
                                .child(chip(exposure, color)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .text_color(rgb(text_secondary()))
                                .child(if owner.is_empty() { "—".to_string() } else { owner }),
                        )
                        .child(cell(
                            match row.binding.firewall_open {
                                Some(true) => "open".into(),
                                Some(false) => "closed".into(),
                                None => "unknown".into(),
                            },
                            102.,
                            text_muted(),
                        ))
                        .child(cell(
                            row.suggested_tunnel_port
                                .map(|p| format!("forward {p}"))
                                .unwrap_or_else(|| "—".into()),
                            102.,
                            text_muted(),
                        )),
                );
            }
            body = body.child(table);
        }

        // Listening ports.
        let listening: Vec<&SocketEntry> = snapshot
            .listening
            .iter()
            .filter(|entry| socket_matches(entry, &query))
            .collect();
        body = body.child(section_title("Listening ports", listening.len()));
        let mut table = card()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(table_header(&[
                ("Protocol", 90.),
                ("Local address", 280.),
                ("Process", 0.),
            ]));
        if listening.is_empty() {
            table = table.child(empty_row(if query.is_empty() {
                "No listening sockets reported.".into()
            } else {
                format!(
                    "No listening sockets match “{}”.",
                    self.ops_ui.network_search
                )
            }));
        }
        for entry in listening.iter().take(SOCKET_RENDER_CAP) {
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py(px(5.))
                    .border_b_1()
                    .border_color(stroke())
                    .text_size(px(12.5))
                    .child(cell(entry.protocol.to_uppercase(), 82., text_secondary()))
                    .child(
                        div()
                            .w(px(272.))
                            .flex_shrink_0()
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .child(entry.local.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_color(rgb(text_secondary()))
                            .child(socket_process_text(entry)),
                    ),
            );
        }
        if listening.len() > SOCKET_RENDER_CAP {
            table = table.child(empty_row(format!(
                "Showing first {SOCKET_RENDER_CAP} of {} — narrow the filter.",
                listening.len()
            )));
        }
        body = body.child(table);

        // Connections.
        let connections: Vec<&SocketEntry> = snapshot
            .connections
            .iter()
            .filter(|entry| !entry.is_listening() && socket_matches(entry, &query))
            .collect();
        body = body.child(section_title("Connections", connections.len()));
        let mut table = card()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(table_header(&[
                ("Protocol", 90.),
                ("State", 120.),
                ("Local", 250.),
                ("Peer", 250.),
                ("Process", 0.),
            ]));
        if connections.is_empty() {
            table = table.child(empty_row(if query.is_empty() {
                "No established connections reported.".into()
            } else {
                format!("No connections match “{}”.", self.ops_ui.network_search)
            }));
        }
        for entry in connections.iter().take(SOCKET_RENDER_CAP) {
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py(px(5.))
                    .border_b_1()
                    .border_color(stroke())
                    .text_size(px(12.5))
                    .child(cell(entry.protocol.to_uppercase(), 82., text_secondary()))
                    .child(
                        div()
                            .w(px(112.))
                            .flex_shrink_0()
                            .child(chip(entry.state.clone(), info())),
                    )
                    .child(
                        div()
                            .w(px(242.))
                            .flex_shrink_0()
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .child(entry.local.clone()),
                    )
                    .child(
                        div()
                            .w(px(242.))
                            .flex_shrink_0()
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .child(entry.peer.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_color(rgb(text_secondary()))
                            .child(socket_process_text(entry)),
                    ),
            );
        }
        if connections.len() > SOCKET_RENDER_CAP {
            table = table.child(empty_row(format!(
                "Showing first {SOCKET_RENDER_CAP} of {} — narrow the filter.",
                connections.len()
            )));
        }
        body = body.child(table);

        // Interfaces.
        let interfaces: Vec<&veyhost_ops::network::Interface> = snapshot
            .interfaces
            .iter()
            .filter(|iface| {
                query.is_empty()
                    || iface.name.to_lowercase().contains(&query)
                    || iface.state.to_lowercase().contains(&query)
                    || iface
                        .addresses
                        .iter()
                        .any(|addr| addr.address.to_lowercase().contains(&query))
            })
            .collect();
        body = body.child(section_title("Interfaces", interfaces.len()));
        let mut table = card()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(table_header(&[
                ("Name", 140.),
                ("State", 110.),
                ("Addresses", 0.),
                ("MAC", 170.),
                ("MTU", 80.),
            ]));
        if interfaces.is_empty() {
            table = table.child(empty_row(if query.is_empty() {
                "No interfaces reported.".into()
            } else {
                format!("No interfaces match “{}”.", self.ops_ui.network_search)
            }));
        }
        for iface in interfaces {
            let addresses = if iface.addresses.is_empty() {
                "—".to_string()
            } else {
                iface
                    .addresses
                    .iter()
                    .map(|addr| match addr.prefix_len {
                        Some(prefix) => format!("{}/{prefix}", addr.address),
                        None => addr.address.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let up = iface.state.eq_ignore_ascii_case("up");
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py(px(5.))
                    .border_b_1()
                    .border_color(stroke())
                    .text_size(px(12.5))
                    .child(cell(iface.name.clone(), 132., text()))
                    .child(div().w(px(102.)).flex().flex_shrink_0().child(chip(
                        iface.state.clone(),
                        if up { success() } else { text_muted() },
                    )))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .text_color(rgb(text_secondary()))
                            .child(addresses),
                    )
                    .child(cell(
                        iface.mac.clone().unwrap_or_else(|| "—".into()),
                        162.,
                        text_muted(),
                    ))
                    .child(cell(
                        iface
                            .mtu
                            .map(|mtu| mtu.to_string())
                            .unwrap_or_else(|| "—".into()),
                        72.,
                        text_muted(),
                    )),
            );
        }
        body = body.child(table);

        // Routes (issue #19).
        if !snapshot.routes.is_empty() {
            body = body.child(section_title("Routes", snapshot.routes.len()));
            let mut table = card()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(table_header(&[
                    ("Destination", 260.),
                    ("Via", 200.),
                    ("Device", 140.),
                    ("Source", 200.),
                    ("Metric", 0.),
                ]));
            for route in &snapshot.routes {
                table = table.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py(px(5.))
                        .border_b_1()
                        .border_color(stroke())
                        .text_size(px(12.5))
                        .child(cell(route.destination.clone(), 252., text()))
                        .child(cell(
                            route.via.clone().unwrap_or_else(|| "—".into()),
                            192.,
                            text_secondary(),
                        ))
                        .child(cell(
                            route.dev.clone().unwrap_or_else(|| "—".into()),
                            132.,
                            text_secondary(),
                        ))
                        .child(cell(
                            route.src.clone().unwrap_or_else(|| "—".into()),
                            192.,
                            text_muted(),
                        ))
                        .child(cell(
                            route
                                .metric
                                .map(|m| m.to_string())
                                .unwrap_or_else(|| "—".into()),
                            80.,
                            text_muted(),
                        )),
                );
            }
            body = body.child(table);
        }

        // DNS configuration (issue #19).
        if !snapshot.dns.nameservers.is_empty() || !snapshot.dns.search.is_empty() {
            body = body.child(section_title("DNS", snapshot.dns.nameservers.len()));
            let mut table = card().flex().flex_col().overflow_hidden();
            for server in &snapshot.dns.nameservers {
                table = table.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py(px(5.))
                        .border_b_1()
                        .border_color(stroke())
                        .text_size(px(12.5))
                        .child(cell("nameserver".into(), 140., text_muted()))
                        .child(cell(server.clone(), 300., text())),
                );
            }
            if !snapshot.dns.search.is_empty() {
                table = table.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py(px(5.))
                        .text_size(px(12.5))
                        .child(cell("search".into(), 140., text_muted()))
                        .child(cell(snapshot.dns.search.join(", "), 500., text_secondary())),
                );
            }
            body = body.child(table);
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .child(toolbar)
            .child(scroll_area(
                &self.scroll_state("network-body"),
                div().flex_1().min_h(px(0.)),
                body,
            ))
    }

    // ---------- Services page (issue #14) ----------

    pub(crate) fn real_services_view(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let Some(host_id) = host.id else {
            return div().flex_1();
        };
        let connected = self.ops_owner(host_id).is_some();
        let page = self.ops.get(&host_id).map(|ops| &ops.services);
        let snapshot = page.and_then(|p| p.snapshot.as_ref());
        if !connected && snapshot.is_none() {
            return ops_not_connected(
                cx,
                host_id,
                "services-connect",
                IconName::Layers,
                "Services",
                "Connect to this host and Veyhost lists its systemd services and timers over the SSH connection — nothing is installed on the server.",
            );
        }
        if snapshot.is_none() {
            if let Some(error) = page.and_then(|p| p.error.clone()) {
                return ops_state_card(
                    cx,
                    IconName::Layers,
                    "Services snapshot failed".into(),
                    error,
                    Some(("services-retry", host_id, Tab::Services)),
                );
            }
            return ops_state_card(
                cx,
                IconName::Layers,
                "Reading services…".into(),
                "Running systemctl on the host over the SSH connection.".into(),
                None,
            );
        }
        let snapshot = snapshot.expect("checked above");
        if let Some(failure) = &snapshot.failure {
            let (title, body) = service_failure_text(failure);
            return ops_state_card(
                cx,
                IconName::Layers,
                title,
                body,
                Some(("services-retry", host_id, Tab::Services)),
            );
        }

        let query = self.ops_ui.services_search.to_lowercase();
        let filter = self.ops_ui.services_filter;
        let services: Vec<(usize, &veyhost_ops::services::ServiceInfo)> = snapshot
            .services
            .iter()
            .enumerate()
            .filter(|(_, service)| {
                filter.matches(service)
                    && (query.is_empty()
                        || service.name.to_lowercase().contains(&query)
                        || service.description.to_lowercase().contains(&query)
                        || service.active.to_lowercase().contains(&query))
            })
            .collect();
        let running = snapshot
            .services
            .iter()
            .filter(|s| s.active == "active")
            .count();
        let failed = snapshot
            .services
            .iter()
            .filter(|s| s.active == "failed" || s.sub == "failed")
            .count();

        let mut toolbar = div()
            .flex()
            .items_center()
            .flex_wrap()
            .gap_2()
            .px_5()
            .pb_2()
            .child(search_field(
                "services-search",
                &self.services_search_focus,
                &self.ops_ui.services_search,
                "Filter services…",
                240.,
                false,
                self.input_caret(
                    "services",
                    &self.ops_ui.services_search,
                    self.ops_ui.services_cursor,
                ),
            ));
        for (index, option) in ServiceFilter::ALL.iter().enumerate() {
            let option = *option;
            toolbar = toolbar.child(
                filter_chip(
                    ("services-filter", index),
                    option.label().to_string(),
                    filter == option,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ops_ui.services_filter = option;
                    cx.notify();
                })),
            );
        }
        toolbar = toolbar
            .child(
                tool_button("services-refresh", IconName::RefreshCw, "Refresh").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.ops_fetch_services(host_id);
                        cx.notify();
                    }),
                ),
            )
            .child(chip(
                format!(
                    "{} services · {running} running · {failed} failed",
                    snapshot.services.len()
                ),
                info(),
            ));
        if page.is_some_and(|p| p.loading) {
            toolbar = toolbar.child(busy_chip("Updating…"));
        }
        if let Some(busy) = page.and_then(|p| p.action_busy.clone()) {
            toolbar = toolbar.child(busy_chip(format!("Acting on {busy}…")));
        }
        if !connected {
            toolbar = toolbar.child(chip("○ Disconnected — last snapshot", warning()));
        }
        if let Some(error) = page.and_then(|p| p.error.clone()) {
            toolbar = toolbar.child(chip(format!("⚠ {error}"), danger()));
        }

        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx_5()
            .overflow_hidden()
            .child(table_header(&[
                ("Service", 300.),
                ("State", 150.),
                ("Enabled", 120.),
                ("Description", 0.),
                ("Actions", 176.),
            ]));
        let mut rows = div().flex().flex_col();
        if services.is_empty() {
            rows = rows.child(empty_row(if snapshot.services.is_empty() {
                "No services reported by systemctl.".into()
            } else {
                format!(
                    "No services match the {} filter{}.",
                    filter.label(),
                    if query.is_empty() {
                        String::new()
                    } else {
                        format!(" and “{}”", self.ops_ui.services_search)
                    }
                )
            }));
        }
        for (index, service) in services.iter().take(SERVICE_RENDER_CAP) {
            rows = rows.child(self.service_row(cx, host_id, *index, service, connected));
        }
        if services.len() > SERVICE_RENDER_CAP {
            rows = rows.child(empty_row(format!(
                "Showing first {SERVICE_RENDER_CAP} of {} — narrow the filter.",
                services.len()
            )));
        }
        table = table.child(scroll_area(
            &self.scroll_state("services-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));

        let mut view = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .child(toolbar)
            .child(table);

        // Timers under the services table.
        if !snapshot.timers.is_empty() {
            let timers: Vec<&veyhost_ops::services::TimerInfo> = snapshot
                .timers
                .iter()
                .filter(|timer| {
                    query.is_empty()
                        || timer.unit.to_lowercase().contains(&query)
                        || timer.activates.to_lowercase().contains(&query)
                })
                .collect();
            let mut timers_card = card()
                .flex()
                .flex_col()
                .mx_5()
                .mt_2()
                .mb_4()
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .child(icon(IconName::Timer, 15., accent()))
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::BODY_STRONG)))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Timers"),
                        )
                        .child(chip(timers.len().to_string(), info())),
                )
                .child(table_header(&[
                    ("Timer", 300.),
                    ("Activates", 260.),
                    ("Next", 220.),
                    ("Left", 140.),
                    ("Last", 0.),
                ]));
            let mut timer_rows = div().flex().flex_col();
            if timers.is_empty() {
                timer_rows = timer_rows.child(empty_row(format!(
                    "No timers match “{}”.",
                    self.ops_ui.services_search
                )));
            }
            for timer in timers {
                timer_rows = timer_rows.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py(px(5.))
                        .border_b_1()
                        .border_color(stroke())
                        .text_size(px(12.5))
                        .child(cell(timer.unit.clone(), 292., text()))
                        .child(cell(timer.activates.clone(), 252., text_secondary()))
                        .child(cell(
                            timer.next.clone().unwrap_or_else(|| "—".into()),
                            212.,
                            text_secondary(),
                        ))
                        .child(cell(
                            timer.left.clone().unwrap_or_else(|| "—".into()),
                            132.,
                            text_muted(),
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .text_color(rgb(text_muted()))
                                .child(timer.last.clone().unwrap_or_else(|| "—".into())),
                        ),
                );
            }
            timers_card = timers_card.child(scroll_area(
                &self.scroll_state("services-timers"),
                div().max_h(px(168.)),
                timer_rows,
            ));
            view = view.child(timers_card);
        }
        // Cron schedules under the timers (issue #14): user
        // crontab, /etc/crontab and /etc/cron.d, read-only here.
        if !snapshot.cron.is_empty() {
            let cron: Vec<&veyhost_ops::services::CronEntry> = snapshot
                .cron
                .iter()
                .filter(|entry| {
                    query.is_empty()
                        || entry.command.to_lowercase().contains(&query)
                        || entry.schedule.to_lowercase().contains(&query)
                        || entry.source.to_lowercase().contains(&query)
                })
                .collect();
            let mut cron_card = card()
                .flex()
                .flex_col()
                .mx_5()
                .mt_2()
                .mb_4()
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .child(icon(IconName::Timer, 15., accent()))
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::BODY_STRONG)))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Cron schedules"),
                        )
                        .child(chip(cron.len().to_string(), info())),
                )
                .child(table_header(&[
                    ("Schedule", 180.),
                    ("User", 120.),
                    ("Source", 200.),
                    ("Command", 0.),
                ]));
            let mut cron_rows = div().flex().flex_col();
            if cron.is_empty() {
                cron_rows = cron_rows.child(empty_row(format!(
                    "No cron entries match “{}”.",
                    self.ops_ui.services_search
                )));
            }
            for entry in cron {
                cron_rows = cron_rows.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py(px(5.))
                        .border_b_1()
                        .border_color(stroke())
                        .text_size(px(12.5))
                        .child(cell(entry.schedule.clone(), 172., text()))
                        .child(cell(
                            entry.user.clone().unwrap_or_else(|| "—".into()),
                            112.,
                            text_secondary(),
                        ))
                        .child(cell(entry.source.clone(), 192., text_muted()))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .font_family(MONO_FONT)
                                .text_size(px(11.5))
                                .text_color(rgb(text_secondary()))
                                .child(entry.command.clone()),
                        ),
                );
            }
            cron_card = cron_card.child(scroll_area(
                &self.scroll_state("services-cron"),
                div().max_h(px(168.)),
                cron_rows,
            ));
            view = view.child(cron_card);
        } else if snapshot.timers.is_empty() {
            view = view.child(div().h(px(16.)));
        }
        view
    }

    fn service_row(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        index: usize,
        service: &veyhost_ops::services::ServiceInfo,
        connected: bool,
    ) -> Div {
        let state_color = match service.active.as_str() {
            "active" => success(),
            "failed" => danger(),
            "activating" | "deactivating" | "reloading" => warning(),
            _ => text_muted(),
        };
        let enabled = service.enabled_state.clone().unwrap_or_else(|| "—".into());
        let enabled_color = if enabled.starts_with("enabled") {
            success()
        } else if enabled == "disabled" {
            text_muted()
        } else {
            text_secondary()
        };
        let busy = self
            .ops
            .get(&host_id)
            .is_some_and(|ops| ops.services.action_busy.as_deref() == Some(&service.name));
        let mut actions = div()
            .flex()
            .items_center()
            .gap_1()
            .w(px(168.))
            .flex_shrink_0();
        if busy {
            actions = actions.child(busy_chip("Working…"));
        } else if connected {
            for (action_index, (action, ic, label, destructive)) in [
                (ServiceAction::Start, IconName::Play, "Start", false),
                (ServiceAction::Stop, IconName::Square, "Stop", true),
                (ServiceAction::Restart, IconName::RotateCw, "Restart", true),
                (
                    ServiceAction::Enable,
                    IconName::ArrowUp,
                    "Enable at boot",
                    false,
                ),
                (
                    ServiceAction::Disable,
                    IconName::ArrowDown,
                    "Disable at boot",
                    true,
                ),
            ]
            .iter()
            .enumerate()
            {
                let action = *action;
                let unit = service.name.clone();
                actions = actions.child(
                    row_action(
                        ("service-action", index * 8 + action_index),
                        *ic,
                        &format!("{label} {}", service.name),
                        *destructive,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(Confirm::ServiceAction {
                            host_id,
                            unit: unit.clone(),
                            action,
                        });
                        cx.notify();
                    })),
                );
            }
        } else {
            actions = actions.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_faint()))
                    .child("Connect to act"),
            );
        }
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
                    .w(px(292.))
                    .flex_shrink_0()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(service.name.clone()),
            )
            .child(div().w(px(142.)).flex().flex_shrink_0().child(chip(
                if service.active.is_empty() {
                    "not loaded".to_string()
                } else {
                    format!("{} · {}", service.active, service.sub)
                },
                state_color,
            )))
            .child(
                div()
                    .w(px(112.))
                    .flex()
                    .flex_shrink_0()
                    .child(chip(enabled, enabled_color)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .truncate()
                    .text_color(rgb(text_muted()))
                    .child(service.description.clone()),
            )
            .child(actions)
    }
}

fn empty_row(message: String) -> Div {
    div()
        .flex()
        .items_center()
        .justify_center()
        .py_5()
        .px_4()
        .text_size(px(scaled(type_scale::BODY)))
        .text_color(rgb(text_muted()))
        .child(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use veyhost_ops::services::ServiceInfo;

    fn service(active: &str, sub: &str, enabled: Option<&str>) -> ServiceInfo {
        ServiceInfo {
            name: "nginx.service".into(),
            load: "loaded".into(),
            active: active.into(),
            sub: sub.into(),
            description: "web server".into(),
            enabled_state: enabled.map(str::to_string),
            preset: None,
        }
    }

    fn entry(message: &str) -> LogEntry {
        LogEntry {
            timestamp: chrono::DateTime::from_timestamp(0, 0).unwrap(),
            priority: 6,
            unit: Some("nginx.service".into()),
            message: message.into(),
            pid: None,
            cursor: None,
        }
    }

    #[test]
    fn service_filter_matches_states() {
        assert!(ServiceFilter::All.matches(&service("inactive", "dead", None)));
        assert!(ServiceFilter::Running.matches(&service("active", "running", None)));
        assert!(!ServiceFilter::Running.matches(&service("inactive", "dead", None)));
        assert!(ServiceFilter::Failed.matches(&service("failed", "failed", None)));
        assert!(ServiceFilter::Failed.matches(&service("inactive", "failed", None)));
        assert!(ServiceFilter::Enabled.matches(&service("inactive", "dead", Some("enabled"))));
        assert!(!ServiceFilter::Enabled.matches(&service("active", "running", Some("disabled"))));
        assert!(!ServiceFilter::Enabled.matches(&service("active", "running", None)));
    }

    #[test]
    fn log_page_pause_buffers_and_resume_applies() {
        let mut page = LogsPage::default();
        page.push_entry(entry("one"));
        page.paused = true;
        page.push_entry(entry("two"));
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.paused_buffer.len(), 1);
        page.resume();
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[1].message, "two");
    }

    #[test]
    fn log_page_caps_entries_and_says_so() {
        let mut page = LogsPage::default();
        for i in 0..(LOG_ENTRY_CAP + 5) {
            page.push_entry(entry(&i.to_string()));
        }
        assert_eq!(page.entries.len(), LOG_ENTRY_CAP);
        assert!(page.dropped_oldest);
        assert_eq!(page.entries[0].message, "5");
    }
}
