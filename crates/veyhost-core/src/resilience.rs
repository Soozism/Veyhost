//! Session restore helpers, auto-reconnect backoff and the local
//! audit log model (audit section 3: parity items 2 and 9).
//!
//! Pure logic only. The app persists [`crate::Workspace`] in the
//! vault and reopens its tabs on unlock; reconnect attempts are
//! scheduled by the session worker using [`ReconnectPolicy`]; audit
//! entries are appended locally (never synced) for destructive or
//! security-relevant actions.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Id, Workspace, WorkspaceTab};

/// Exponential backoff with a cap and a hard attempt limit, so a
/// dead host is retried a few times and then honestly reported —
/// never an infinite reconnect storm against the user's server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconnectPolicy {
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub max_attempts: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay_ms: 1_000,
            max_delay_ms: 30_000,
            max_attempts: 5,
        }
    }
}

impl ReconnectPolicy {
    /// Delay before attempt `attempt` (1-based), or `None` when the
    /// policy is exhausted. Deterministic (no jitter) so behaviour
    /// is testable; callers may add small jitter.
    pub fn delay_for_attempt(&self, attempt: u32) -> Option<Duration> {
        if attempt == 0 || attempt > self.max_attempts {
            return None;
        }
        let shift = (attempt - 1).min(16);
        let delay = self
            .initial_delay_ms
            .saturating_mul(1u64 << shift)
            .min(self.max_delay_ms);
        Some(Duration::from_millis(delay))
    }
}

/// How long a connection must stay up before it counts as stable
/// and earns a fresh reconnect budget. A shell that connects and
/// drops again inside this window is flapping: counting it as a
/// success reset the attempt counter on every cycle, so the
/// terminal reopened forever (connect -> close -> reconnect ->
/// connect ...) and the policy bound never engaged.
pub const RECONNECT_STABLE_AFTER: Duration = Duration::from_secs(30);

/// Decide the next auto-reconnect after a dropped shell session.
///
/// `previous_attempts` is the consecutive-attempt count so far,
/// `connected_for` how long this session stayed connected, and
/// `clean_exit` whether the shell exited with status 0 (the user
/// typed `exit`, or a startup command finished — reopening that
/// terminal unasked is the open/close loop users reported).
/// Returns the new attempt number and its delay, or `None` when
/// no auto-reconnect should happen.
pub fn next_reconnect_attempt(
    policy: &ReconnectPolicy,
    previous_attempts: u32,
    connected_for: Duration,
    clean_exit: bool,
) -> Option<(u32, Duration)> {
    if clean_exit {
        return None;
    }
    let base = if connected_for >= RECONNECT_STABLE_AFTER {
        0
    } else {
        previous_attempts
    };
    let attempt = base.saturating_add(1);
    policy
        .delay_for_attempt(attempt)
        .map(|delay| (attempt, delay))
}

/// Filter a saved workspace down to tabs whose hosts still exist,
/// clamping the active index. Returns `None` when nothing remains,
/// so restore never opens an empty ghost workspace.
pub fn restorable_workspace(
    workspace: &Workspace,
    host_exists: impl Fn(Id) -> bool,
) -> Option<Workspace> {
    let tabs: Vec<WorkspaceTab> = workspace
        .tabs
        .iter()
        .filter(|tab| match tab {
            WorkspaceTab::Terminal { host_id }
            | WorkspaceTab::Files { host_id }
            | WorkspaceTab::Monitor { host_id }
            | WorkspaceTab::Docker { host_id }
            | WorkspaceTab::Services { host_id }
            | WorkspaceTab::Logs { host_id }
            | WorkspaceTab::Network { host_id } => host_exists(*host_id),
            WorkspaceTab::LocalTerminal => true,
        })
        .cloned()
        .collect();
    if tabs.is_empty() {
        return None;
    }
    let active_tab = workspace.active_tab.min(tabs.len() - 1);
    Some(Workspace {
        id: workspace.id,
        name: workspace.name.clone(),
        tabs,
        active_tab,
    })
}

/// One local audit-log entry. Records *what* happened and on which
/// host, never secret material or command output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub at: DateTime<Utc>,
    pub host_id: Option<Id>,
    pub action: AuditAction,
    /// Short human detail (e.g. container name), no secrets.
    pub detail: String,
    /// Outcome when known (issue #25: host, action and result),
    /// e.g. "exit 0" / "failed: …". Serde-defaulted so audit logs
    /// written before results existed still open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Connect,
    Disconnect,
    TunnelStarted,
    TunnelStopped,
    DestructiveOp,
    HostKeyTrusted,
    HostKeyChangedBlocked,
    VaultUnlocked,
    VaultLocked,
    ReadOnlyRefusal,
    SnippetRun,
    FileTransfer,
    /// AI BYOK command generated/confirmed (#101). Detail names
    /// the model only — never the prompt, command, or key.
    AiCommand,
}

/// Bounded in-memory audit log (oldest dropped past the cap).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditLog {
    pub entries: Vec<AuditEntry>,
}

pub const AUDIT_LOG_CAP: usize = 1_000;

impl AuditLog {
    pub fn record(&mut self, action: AuditAction, host_id: Option<Id>, detail: impl Into<String>) {
        self.record_result(action, host_id, detail, None);
    }

    pub fn record_result(
        &mut self,
        action: AuditAction,
        host_id: Option<Id>,
        detail: impl Into<String>,
        result: Option<String>,
    ) {
        self.entries.push(AuditEntry {
            at: Utc::now(),
            host_id,
            action,
            detail: detail.into(),
            result,
        });
        if self.entries.len() > AUDIT_LOG_CAP {
            let excess = self.entries.len() - AUDIT_LOG_CAP;
            self.entries.drain(..excess);
        }
    }

    /// Entries for one host, newest first.
    pub fn for_host(&self, host_id: Id) -> Vec<&AuditEntry> {
        self.entries
            .iter()
            .rev()
            .filter(|e| e.host_id == Some(host_id))
            .collect()
    }
}

/// Vault auto-lock decision (issue #25): due only when a limit
/// is configured and idle time strictly exceeds it.
pub fn auto_lock_due(idle: std::time::Duration, limit_minutes: Option<u32>) -> bool {
    limit_minutes.is_some_and(|minutes| idle > std::time::Duration::from_secs(minutes as u64 * 60))
}

/// Local autocomplete candidates from history, snippet names and
/// host names (audit section 3 parity item 7, local part). Prefix
/// match first, then substring; de-duplicated; bounded.
pub fn autocomplete(
    query: &str,
    history: &[String],
    snippet_names: &[String],
    host_names: &[String],
    limit: usize,
) -> Vec<String> {
    let query = query.trim().to_lowercase();
    if query.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut prefix: Vec<String> = Vec::new();
    let mut substring: Vec<String> = Vec::new();
    // History newest-first is the caller's order; keep it.
    for candidate in history.iter().chain(snippet_names).chain(host_names) {
        let lower = candidate.to_lowercase();
        if lower == query {
            continue;
        }
        let bucket = if lower.starts_with(&query) {
            &mut prefix
        } else if lower.contains(&query) {
            &mut substring
        } else {
            continue;
        };
        if !bucket.iter().any(|c| c.eq_ignore_ascii_case(candidate)) {
            bucket.push(candidate.clone());
        }
    }
    prefix.extend(substring);
    prefix.truncate(limit);
    prefix
}

/// Global command-palette destinations (issue #102): the
/// palette field matches hosts first (app side); when no host
/// matches, an exact/prefix command name navigates instead.
/// Returns the stable command id the app maps to a view.
pub const PALETTE_COMMANDS: &[(&str, &str)] = &[
    ("hosts", "Hosts"),
    ("terminal", "Terminal"),
    ("monitor", "Monitor"),
    ("docker", "Docker"),
    ("files", "Files"),
    ("services", "Services"),
    ("logs", "Logs"),
    ("network", "Network"),
    ("ops", "Ops"),
    ("tunnels", "Tunnels"),
    ("keys", "Keys"),
    ("snippets", "Snippets"),
    ("settings", "Settings"),
    ("shortcuts", "Keyboard shortcuts"),
];

pub fn palette_command(query: &str) -> Option<&'static str> {
    let query = query.trim().to_lowercase();
    if query.len() < 3 {
        return None;
    }
    PALETTE_COMMANDS
        .iter()
        .find(|(id, label)| *id == query || label.to_lowercase() == query)
        .or_else(|| {
            let mut matches = PALETTE_COMMANDS
                .iter()
                .filter(|(id, _)| id.starts_with(&query));
            match (matches.next(), matches.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            }
        })
        .map(|(id, _)| *id)
}

// Keyboard shortcuts live in the app crate registry
// (`crates/veyhost-app/src/shortcuts.rs`, issue #75), which mirrors
// the actual handlers; there is deliberately no second list here.

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn backoff_caps_and_exhausts() {
        let policy = ReconnectPolicy::default();
        assert_eq!(policy.delay_for_attempt(1), Some(Duration::from_secs(1)));
        assert_eq!(policy.delay_for_attempt(2), Some(Duration::from_secs(2)));
        assert_eq!(policy.delay_for_attempt(5), Some(Duration::from_secs(16)));
        assert_eq!(policy.delay_for_attempt(6), None);
        let capped = ReconnectPolicy {
            initial_delay_ms: 10_000,
            max_delay_ms: 30_000,
            max_attempts: 10,
        };
        assert_eq!(capped.delay_for_attempt(4), Some(Duration::from_secs(30)));
    }

    #[test]
    fn flapping_terminal_exhausts_reconnect_budget() {
        // Simulated disconnect/reconnect cycles: the shell
        // connects, drops two seconds later, auto-reconnects,
        // drops again... The budget must exhaust instead of
        // resetting on every brief Connected.
        let policy = ReconnectPolicy::default();
        let mut attempts = 0;
        let mut reconnects = 0;
        for _ in 0..20 {
            match next_reconnect_attempt(&policy, attempts, Duration::from_secs(2), false) {
                Some((attempt, _)) => {
                    attempts = attempt;
                    reconnects += 1;
                }
                None => break,
            }
        }
        assert_eq!(reconnects, policy.max_attempts);
        // A clean shell exit never auto-reopens.
        assert_eq!(
            next_reconnect_attempt(&policy, 0, Duration::from_secs(2), true),
            None
        );
        // A long-lived connection that finally drops earns a
        // fresh budget starting at attempt 1.
        assert_eq!(
            next_reconnect_attempt(&policy, 5, Duration::from_secs(3600), false),
            Some((1, Duration::from_secs(1)))
        );
    }

    #[test]
    fn restore_drops_missing_hosts_and_clamps() {
        let alive = Uuid::new_v4();
        let dead = Uuid::new_v4();
        let workspace = Workspace {
            id: Uuid::new_v4(),
            name: "main".into(),
            tabs: vec![
                WorkspaceTab::Terminal { host_id: dead },
                WorkspaceTab::Monitor { host_id: alive },
                WorkspaceTab::LocalTerminal,
            ],
            active_tab: 9,
        };
        let restored = restorable_workspace(&workspace, |id| id == alive).unwrap();
        assert_eq!(restored.tabs.len(), 2);
        assert_eq!(restored.active_tab, 1);
        assert!(restorable_workspace(&workspace, |_| false).is_some()); // local terminal
    }

    #[test]
    fn audit_log_caps_and_filters() {
        let host = Uuid::new_v4();
        let mut log = AuditLog::default();
        for i in 0..AUDIT_LOG_CAP + 5 {
            log.record(AuditAction::Connect, Some(host), format!("attempt {i}"));
        }
        assert_eq!(log.entries.len(), AUDIT_LOG_CAP);
        assert_eq!(log.for_host(host).len(), AUDIT_LOG_CAP);
        assert!(log.for_host(Uuid::new_v4()).is_empty());
    }

    #[test]
    fn audit_result_and_auto_lock() {
        // #25: host, action and result; old entries without a
        // result still deserialize.
        let host = Uuid::new_v4();
        let mut log = AuditLog::default();
        log.record_result(
            AuditAction::DestructiveOp,
            Some(host),
            "Remove container web",
            Some("exit 0".into()),
        );
        assert_eq!(log.entries[0].result.as_deref(), Some("exit 0"));
        let old: AuditEntry = serde_json::from_str(&format!(
            r#"{{"at":"2026-12-30T00:00:00Z","host_id":"{host}","action":"connect","detail":"x"}}"#
        ))
        .unwrap();
        assert_eq!(old.result, None);
        use std::time::Duration;
        assert!(!auto_lock_due(Duration::from_secs(901), None));
        assert!(!auto_lock_due(Duration::from_secs(900), Some(15)));
        assert!(auto_lock_due(Duration::from_secs(901), Some(15)));
    }

    #[test]
    fn palette_command_matches() {
        assert_eq!(palette_command("docker"), Some("docker"));
        assert_eq!(palette_command("  Tunnels "), Some("tunnels"));
        assert_eq!(palette_command("term"), Some("terminal"));
        assert_eq!(palette_command("s"), None, "too short");
        assert_eq!(palette_command("se"), None, "too short/ambiguous");
        assert_eq!(palette_command("nope"), None);
        assert_eq!(palette_command("ops"), Some("ops"));
    }

    #[test]
    fn autocomplete_ranks_prefix_first() {
        let history = vec!["systemctl restart nginx".to_string(), "syslog tail".into()];
        let snippets = vec!["restart docker".to_string()];
        let hosts = vec!["sys-01".to_string()];
        let out = autocomplete("sys", &history, &snippets, &hosts, 10);
        assert_eq!(out[0], "systemctl restart nginx");
        assert!(out.contains(&"sys-01".to_string()));
        assert!(autocomplete("", &history, &snippets, &hosts, 10).is_empty());
    }
}
