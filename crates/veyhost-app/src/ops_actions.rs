//! Ops plumbing (issue #79 slice out of the `ops.rs` god
//! object): per-host ops state ownership, fetch/action
//! dispatch to the session worker, result handlers that fold
//! worker outcomes back into page state, and the failure-text
//! mapping those handlers and views share. The Network and
//! Services views stay in `ops.rs`, Logs in `ops_logs.rs`;
//! `ops.rs` re-exports the text helpers, so existing imports
//! are unchanged.

use uuid::Uuid;
use veyhost_ops::logs::{LogEntry, LogFailure, LogQuery};
use veyhost_ops::network::NetworkSnapshot;
use veyhost_ops::services::{ServiceAction, ServiceFailure, ServicesSnapshot};

use crate::ops::{LOG_ENTRY_CAP, LOG_SINCE};
use crate::session::{LogsOutcome, OpsFetchKind, SessionState};
use crate::shell::{Shell, Tab};
use crate::theme::*;

impl Shell {
    pub(crate) fn ops_host_id(&self) -> Option<Uuid> {
        self.selected_host_id()
    }

    pub(crate) fn ops_owner(&self, host_id: Uuid) -> Option<u64> {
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
        let mut changed = self.ops_center_tick();
        // Follow streams only run for the host on screen.
        let shown = if self.tab == Tab::Logs {
            self.ops_host_id()
        } else {
            None
        };
        if self.ops.values().any(|ops| ops.logs.following) {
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
        // Ensure-fetches are a backstop for tab/host switches
        // (which ensure directly); while the window is inactive
        // they would only spend SSH exec channels on a page
        // nobody sees. Scheduled runs in ops_center_tick above
        // still fire while inactive.
        if self.window_active
            && matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network)
            && self.main_view == crate::shell::MainView::Workspace
            && self.nav == 0
            && let Some(host_id) = self.ops_host_id()
        {
            changed |= self.ensure_ops(host_id);
        }
        if self.window_active
            && self.tab == Tab::Ops
            && self.main_view == crate::shell::MainView::Workspace
            && self.nav == 0
            && let Some(host_id) = self.ops_host_id()
        {
            changed |= self.ensure_ops_center(host_id);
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

    /// Run one ops command (issues #14/#15/#19). Mutating runs
    /// refuse on read-only hosts and audit, like service
    /// actions; read-only tools (ping, log file) do neither.
    pub(crate) fn ops_run(
        &mut self,
        host_id: Uuid,
        label: &str,
        command: String,
        mutating: bool,
        refresh: u8,
    ) {
        if mutating {
            if self.refuse_if_read_only(host_id, label) {
                return;
            }
            self.audit_destructive(host_id, label);
        }
        let Some(owner) = self.ops_owner(host_id) else {
            self.status_message = Some("Not connected — connect to the host first".into());
            return;
        };
        if self.ops.get(&host_id).is_some_and(|ops| ops.run_busy) {
            self.status_message = Some("Another ops command is still running".into());
            return;
        }
        let op = self.next_ops_op();
        let ops = self.ops.entry(host_id).or_default();
        ops.owner_session = Some(owner);
        ops.run_busy = true;
        ops.run_op = op;
        ops.run_label = label.to_string();
        ops.run_output = None;
        ops.run_error = None;
        ops.run_refresh = refresh;
        self.status_message = Some(format!("{label}…"));
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.ops_run(op, command);
        }
    }

    pub(crate) fn on_ops_run_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<String, String>,
    ) {
        let refresh = {
            let Some(ops) = self.ops.get_mut(&host_id) else {
                return;
            };
            if ops.owner_session != Some(session_id) || ops.run_op != op {
                return;
            }
            ops.run_busy = false;
            let label = ops.run_label.clone();
            match result {
                Ok(output) => {
                    self.status_message = Some(format!("{label}: done"));
                    ops.run_output = Some(output);
                    ops.run_error = None;
                }
                Err(message) => {
                    self.status_message = Some(format!("{label} failed"));
                    ops.run_error = Some(message);
                    ops.run_output = None;
                }
            }
            ops.run_refresh
        };
        match refresh {
            1 => self.ops_fetch_services(host_id),
            2 => self.ops_fetch_network(host_id),
            _ => {}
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
        cx: &mut gpui::Context<Self>,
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
        self.evaluate_flag_alerts(host_id, cx);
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
pub(crate) fn priority_color(priority: u8) -> u32 {
    match priority {
        0..=3 => danger(),
        4 => warning(),
        5 => info(),
        6 => text_muted(),
        _ => text_faint(),
    }
}

pub(crate) fn log_failure_text(failure: &LogFailure) -> (String, String) {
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

pub(crate) fn service_failure_text(failure: &ServiceFailure) -> (String, String) {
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
