//! Shell navigation types, confirmation payloads and pure helpers
//! (issue #79: first slice out of the `shell.rs` god object).
//!
//! Everything here is state-free: tab/nav vocabulary, the owned
//! host row, the confirmation-dialog payloads, the debug-only dev
//! hooks and the small keyboard/session-cycling rules with their
//! tests. `shell.rs` re-exports these names, so existing
//! `crate::shell::{Tab, Confirm, …}` call sites are unchanged;
//! new code should import from here directly. The remaining
//! god-object slices (render tree, session orchestration) stay in
//! `shell.rs` until they can move without behaviour change —
//! `scripts/check-file-size.sh` caps regrowth meanwhile.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use gpui_kit_assets::IconName;
use uuid::Uuid;

/// Dev/screenshot hooks (`VEYHOST_DEV_*`, audit #46 item 3) exist
/// only in debug-assertions builds. Every env-name literal and
/// every use below is `#[cfg(debug_assertions)]`, so a release
/// binary contains neither the names nor the code paths: setting
/// the variables against a release build does nothing at all
/// (in particular it cannot unlock a vault, auto-trust a changed
/// host key, auto-connect, or inject terminal input).
#[cfg(debug_assertions)]
pub(crate) fn dev_trust_host_key_env() -> bool {
    std::env::var("VEYHOST_DEV_TRUST_HOST_KEY").as_deref() == Ok("1")
}

#[cfg(debug_assertions)]
pub(crate) fn dev_send_env() -> Option<String> {
    std::env::var("VEYHOST_DEV_SEND")
        .ok()
        .map(|text| text.replace("\\n", "\n").replace("\\r", "\r"))
}

#[cfg(debug_assertions)]
pub(crate) fn dev_unlock_password_env() -> Option<String> {
    std::env::var("VEYHOST_DEV_UNLOCK_PASSWORD")
        .ok()
        .filter(|password| !password.is_empty())
}

#[cfg(debug_assertions)]
pub(crate) fn dev_connect_name() -> Option<String> {
    std::env::var("VEYHOST_DEV_CONNECT").ok()
}

#[cfg(not(debug_assertions))]
pub(crate) fn dev_connect_name() -> Option<String> {
    None
}

/// Session lifecycle diagnostics (`VEYHOST_SESSION_LOG=1`):
/// one stderr line per spawn / connected / closed / failed /
/// reconnect decision, so a terminal that opens and closes by
/// itself can be traced to the exact event that did it instead
/// of guessed at. Off unless the variable is set; never logs
/// credentials or terminal content.
pub(crate) fn session_log(line: impl std::fmt::Display) {
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if *ENABLED.get_or_init(|| std::env::var("VEYHOST_SESSION_LOG").as_deref() == Ok("1")) {
        eprintln!("[veyhost-session] {line}");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Terminal,
    Files,
    Monitor,
    Docker,
    Services,
    Logs,
    Network,
    /// Ops center (issues #20-#31): file tools, users, updates,
    /// certificates, automation, health, k8s/web, protocols.
    Ops,
}

/// The four workspace views that support focus (fullscreen)
/// mode, in focus-bar switcher order. Services/Logs/Network
/// are placeholders for later issues and stay in normal chrome.
pub(crate) const FOCUS_TABS: [(Tab, &str, IconName); 4] = [
    (Tab::Terminal, "Terminal", IconName::SquareTerminal),
    (Tab::Monitor, "Monitor", IconName::Activity),
    (Tab::Files, "Files", IconName::Folder),
    (Tab::Docker, "Docker", IconName::Container),
];

pub(crate) fn is_focus_tab(tab: Tab) -> bool {
    FOCUS_TABS.iter().any(|(t, _, _)| *t == tab)
}

pub(crate) const TABS: [(Tab, &str, IconName); 8] = [
    (Tab::Terminal, "Terminal", IconName::SquareTerminal),
    (Tab::Files, "Files", IconName::Folder),
    (Tab::Monitor, "Monitor", IconName::Activity),
    (Tab::Docker, "Docker", IconName::Container),
    (Tab::Services, "Services", IconName::Layers),
    (Tab::Logs, "Logs", IconName::ScrollText),
    (Tab::Network, "Network", IconName::Network),
    (Tab::Ops, "Ops", IconName::ListChecks),
];

/// Left sidebar navigation. Monitor/Docker/Files are workspace
/// sections, not top-level destinations: they live in the
/// workspace sub-tabs (all eight sections, always rendered),
/// the focus-mode switcher and Ctrl+1..8, so they are
/// deliberately absent here. There is no right sidebar rail
/// (removed at sooz's direction, 2026-12-28). Snippets is not
/// a sidebar page either: it opens as a panel from the Zap
/// button in the top bar (next to the theme toggle) and in
/// the focus-mode bar.
pub(crate) const NAV: [(&str, IconName); 4] = [
    ("Hosts", IconName::Server),
    ("Keys", IconName::KeyRound),
    ("Tunnels", IconName::Waypoints),
    ("Settings", IconName::Settings),
];

/// What the main area shows. The host workspace is the default;
/// the new-tab page (the "+" in the one session tab strip)
/// replaces it until a host/tab is picked or Escape returns.
/// There is never a second tab strip (issue 2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MainView {
    Workspace,
    NewTab,
    /// Hosts grid/list + quick-connect (the Hosts nav landing).
    Hosts,
}

/// Owned host record shown in the sidebar, converted from a
/// vault record. There is no other source of hosts.
#[derive(Clone)]
pub(crate) struct HostInfo {
    /// Vault record id.
    pub id: Option<Uuid>,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub group: String,
    pub tags: Vec<String>,
    pub identity_name: Option<String>,
    pub online: bool,
    /// Last successful connection, for the new-tab page recents.
    pub last_connected_at: Option<chrono::DateTime<chrono::Utc>>,
    /// OS detected from `/etc/os-release` (issue #35): live from
    /// the collector snapshot when connected, else the value
    /// recorded in the vault at the last detection. `None` =
    /// never detected; surfaces show the default tile.
    pub distro: Option<veyhost_core::DistroInfo>,
    /// `Some("Team name · Viewer")` for team-vault hosts (#24).
    pub team_badge: Option<String>,
    /// False for Viewer team hosts: edit/delete are hidden and
    /// the data layer refuses them anyway.
    pub can_edit: bool,
}

/// Distro detection from one collector sample's host facts
/// (issue #35). Empty when the collector reported no os-release
/// identity — callers keep the previously recorded distro.
pub(crate) fn distro_from_facts(facts: &veyhost_monitor::HostFacts) -> veyhost_core::DistroInfo {
    veyhost_core::DistroInfo {
        id: facts.os_id.trim().to_lowercase(),
        id_like: facts
            .os_id_like
            .split_whitespace()
            .map(|token| token.to_lowercase())
            .collect(),
        pretty_name: facts.os.trim().to_string(),
        version_id: {
            let version = facts.os_version.trim();
            if version.is_empty() {
                None
            } else {
                Some(version.to_string())
            }
        },
    }
}

/// Case-insensitive substring test against an already-lowercased
/// `needle`, without allocating a lowercased copy of `haystack`.
/// Host filtering runs per host per render; the old
/// `to_lowercase().contains(..)` allocated 4+ strings per host per
/// frame. ASCII haystacks (the common case: hostnames, users,
/// groups) scan byte windows; anything else falls back to the
/// allocating Unicode path so folding semantics never change.
pub(crate) fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.is_ascii() {
        let (hay, needle) = (haystack.as_bytes(), needle.as_bytes());
        return needle.len() <= hay.len()
            && hay
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle));
    }
    haystack.to_lowercase().contains(needle)
}

/// Does a host match the global search query (already
/// lowercased)? Empty query matches everything.
pub(crate) fn host_matches_query(host: &HostInfo, query: &str) -> bool {
    query.is_empty()
        || contains_ignore_case(&host.name, query)
        || contains_ignore_case(&host.address, query)
        || contains_ignore_case(&host.group, query)
        || contains_ignore_case(&host.username, query)
        || host.tags.iter().any(|t| contains_ignore_case(t, query))
}

/// Destructive or disruptive actions always pass through a confirmation
/// dialog that names exactly what will happen.
#[derive(Clone)]
pub(crate) enum Confirm {
    /// Quit/close with live sessions (issue #74): payload is
    /// the live-session count named in the dialog.
    QuitWithSessions(usize),
    ForgetHostKey(String, u16),
    DeleteHost(Uuid, String),
    DeleteIdentity(Uuid, String),
    DeleteGroup(Uuid, String),
    /// Real container lifecycle action (Stage E). The dialog
    /// names the consequence per action.
    DockerAction {
        host_id: Uuid,
        container_id: String,
        container_name: String,
        action: veyhost_docker::ContainerAction,
    },
    /// Stage F removals. When `in_use_by` is non-empty the dialog
    /// is a blocked explanation (no force path is offered).
    DockerRemoveImage {
        host_id: Uuid,
        reference: String,
        label: String,
        in_use_by: Vec<String>,
        other_tags: Vec<String>,
    },
    DockerRemoveVolume {
        host_id: Uuid,
        name: String,
        mountpoint: String,
        in_use_by: Vec<String>,
    },
    DockerRemoveNetwork {
        host_id: Uuid,
        id: String,
        name: String,
        in_use_by: Vec<String>,
    },
    /// Compose down/restart (up/pull run directly).
    DockerCompose {
        host_id: Uuid,
        label: String,
        containers: Vec<veyhost_docker::ContainerSummary>,
        action: veyhost_docker::ComposeAction,
        project_networks: Vec<(String, String)>,
    },
    /// systemd service action (issue #14). Every action confirms
    /// with its consequence named, start included.
    ServiceAction {
        host_id: Uuid,
        unit: String,
        action: veyhost_ops::services::ServiceAction,
    },
    /// Mutating ops command (cron/timer edit #14, firewall
    /// #19): consequence named in `body`, command built by
    /// veyhost-ops validators before confirmation.
    OpsRun {
        host_id: Uuid,
        label: String,
        body: String,
        command: String,
        refresh: u8,
    },
    /// Delete a saved snippet from the vault (issue #8).
    DeleteSnippet(Uuid, String),
    /// Destructive Git action (issue #122): pull/push/checkout/
    /// discard, consequence named in the dialog.
    GitAction {
        host_id: Uuid,
        action: veyhost_ops::git::GitAction,
    },
    /// Terminate/kill a remote process (issue #100); consequence
    /// named in the dialog, SIGKILL distinguished from SIGTERM.
    ProcessAction {
        host_id: Uuid,
        pid: u32,
        command: String,
        kill: bool,
        /// Descendants to signal first (issue #12 tree
        /// terminate); empty = single process.
        tree_pids: Vec<u32>,
    },
    /// Generic confirm-gated mutating remote command (ops
    /// center, issues #20-#31): dialog names the consequence in
    /// `detail`; read-only hosts refuse before any server call.
    RemoteAction {
        host_id: Uuid,
        label: String,
        detail: String,
        command: String,
        /// Stream in the terminal instead of captured exec
        /// (package upgrades, pod exec).
        in_terminal: bool,
    },
}

/// Window for the double-Escape exit gesture in focus mode.
pub(crate) const DOUBLE_ESCAPE_WINDOW: Duration = Duration::from_millis(500);

/// Focus-mode Escape rule: a single Escape always belongs to the
/// remote shell (vim, htop, tmux all need it), so exiting takes a
/// second Escape inside [`DOUBLE_ESCAPE_WINDOW`]. The first press is
/// sent to the terminal immediately — no input latency is traded
/// for the gesture — and the second is swallowed by the exit.
/// F11 / Ctrl+Shift+F remain the primary, unambiguous toggle.
pub(crate) fn escape_exits_focus(now: Instant, last_escape: Option<Instant>) -> bool {
    last_escape.is_some_and(|last| now.duration_since(last) <= DOUBLE_ESCAPE_WINDOW)
}

/// What the global Tab / Shift-Tab keybindings do (issue #118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TabKeyAction {
    FocusNext,
    FocusPrev,
    /// Hand the keystroke on to `on_key_down`: dialogs and forms
    /// claim Tab there first, otherwise terminal capture sends
    /// it to the PTY (`\t` / backtab) for shell completion.
    Terminal,
}

/// Tab belongs to the remote shell while the terminal captures
/// the keyboard; everywhere else it traverses focus. The action
/// handler must propagate in the terminal case — GPUI stops
/// propagation for a matched keybinding by default, so merely
/// skipping `focus_next` swallows the keystroke before
/// `on_key_down` (and shell completion) ever sees it.
pub(crate) fn tab_key_action(term_focused: bool, prev: bool) -> TabKeyAction {
    if term_focused {
        TabKeyAction::Terminal
    } else if prev {
        TabKeyAction::FocusPrev
    } else {
        TabKeyAction::FocusNext
    }
}

/// Next session id when cycling the session tabs, wrapping at both
/// ends. `None` when there is nothing to switch to.
pub(crate) fn cycle_index(ids: &[u64], active: Option<u64>, forward: bool) -> Option<u64> {
    if ids.len() < 2 {
        return None;
    }
    let current = active.and_then(|id| ids.iter().position(|t| *t == id));
    let next = match (current, forward) {
        (Some(i), true) => (i + 1) % ids.len(),
        (Some(i), false) => (i + ids.len() - 1) % ids.len(),
        (None, true) => 0,
        (None, false) => ids.len() - 1,
    };
    Some(ids[next])
}

/// Expand a leading `~/` in a user-typed key path.
pub(crate) fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::{
        DOUBLE_ESCAPE_WINDOW, FOCUS_TABS, HostInfo, Tab, TabKeyAction, contains_ignore_case,
        cycle_index, escape_exits_focus, host_matches_query, is_focus_tab, tab_key_action,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn focus_views_are_the_four_workspace_views() {
        // Switcher order is the documented Terminal / Monitor /
        // Files / Docker; placeholder sections never focus.
        let labels: Vec<&str> = FOCUS_TABS.iter().map(|(_, label, _)| *label).collect();
        assert_eq!(labels, ["Terminal", "Monitor", "Files", "Docker"]);
        for tab in [Tab::Terminal, Tab::Monitor, Tab::Files, Tab::Docker] {
            assert!(is_focus_tab(tab));
        }
        for tab in [Tab::Services, Tab::Logs, Tab::Network] {
            assert!(!is_focus_tab(tab));
        }
    }

    #[test]
    fn single_escape_never_exits_focus() {
        let now = Instant::now();
        assert!(!escape_exits_focus(now, None));
        // A slow second Escape is two terminal Escapes, not a gesture.
        let slow = now + DOUBLE_ESCAPE_WINDOW + Duration::from_millis(1);
        assert!(!escape_exits_focus(slow, Some(now)));
    }

    #[test]
    fn double_escape_within_window_exits_focus() {
        let first = Instant::now();
        assert!(escape_exits_focus(
            first + Duration::from_millis(200),
            Some(first)
        ));
        assert!(escape_exits_focus(
            first + DOUBLE_ESCAPE_WINDOW,
            Some(first)
        ));
    }

    #[test]
    fn tab_reaches_terminal_when_captured() {
        // Issue #118: `cd au` + Tab must complete in the shell,
        // so a captured terminal claims Tab and Shift-Tab
        // instead of focus traversal swallowing them.
        assert_eq!(tab_key_action(true, false), TabKeyAction::Terminal);
        assert_eq!(tab_key_action(true, true), TabKeyAction::Terminal);
        // Everywhere else Tab order is unchanged.
        assert_eq!(tab_key_action(false, false), TabKeyAction::FocusNext);
        assert_eq!(tab_key_action(false, true), TabKeyAction::FocusPrev);
    }

    #[test]
    fn global_search_matches_host_fields() {
        // Issue #70: the title-bar search is the one host filter;
        // it matches name/address/group/user/tags, case-folded
        // by the caller, and an empty query shows everything.
        let host = HostInfo {
            id: None,
            name: "Prod DB".into(),
            address: "db.example.com".into(),
            port: 22,
            username: "deploy".into(),
            group: "Production".into(),
            tags: vec!["postgres".into()],
            identity_name: None,
            online: false,
            last_connected_at: None,
            distro: None,
            team_badge: None,
            can_edit: true,
        };
        assert!(host_matches_query(&host, ""));
        assert!(host_matches_query(&host, "prod"));
        assert!(host_matches_query(&host, "example"));
        assert!(host_matches_query(&host, "deploy"));
        assert!(host_matches_query(&host, "postgres"));
        assert!(!host_matches_query(&host, "staging"));
    }

    #[test]
    fn contains_ignore_case_matches_lowercase_semantics() {
        assert!(contains_ignore_case("Prod-DB-01", ""));
        assert!(contains_ignore_case("Prod-DB-01", "prod-db"));
        assert!(contains_ignore_case("Prod-DB-01", "db-01"));
        assert!(!contains_ignore_case("Prod-DB-01", "staging"));
        assert!(!contains_ignore_case("db", "database"));
        assert!(!contains_ignore_case("", "x"));
        // Non-ASCII haystacks keep Unicode folding (fallback path).
        assert!(contains_ignore_case("München-01", "münchen"));
        assert!(contains_ignore_case("سرور-01", "سرور"));
        assert!(!contains_ignore_case("München-01", "berlin"));
    }

    fn host_key_prompt(hostname: &str, fingerprint: &str) -> veyhost_ssh::HostKeyPrompt {
        veyhost_ssh::HostKeyPrompt {
            hostname: hostname.into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            fingerprint_sha256: fingerprint.into(),
            previously_trusted: None,
        }
    }

    #[test]
    fn host_key_queue_never_drops_a_prompt() {
        // Issue #81: two new hosts at once — both prompts survive,
        // oldest first, neither reply channel is dropped.
        let mut queue = super::HostKeyQueue::default();
        let (tx1, rx1) = futures::channel::oneshot::channel();
        let (tx2, rx2) = futures::channel::oneshot::channel();
        queue.push(1, host_key_prompt("a.example.com", "SHA256:a"), tx1);
        queue.push(2, host_key_prompt("b.example.com", "SHA256:b"), tx2);
        assert_eq!(queue.waiting_sessions(), 2);
        assert_eq!(queue.front().unwrap().prompt.hostname, "a.example.com");
        let first = queue.pop_front().unwrap();
        for reply in first.replies {
            let _ = reply.send(true);
        }
        assert_eq!(futures::executor::block_on(rx1), Ok(true));
        assert_eq!(queue.front().unwrap().prompt.hostname, "b.example.com");
        let second = queue.pop_front().unwrap();
        for reply in second.replies {
            let _ = reply.send(false);
        }
        assert_eq!(futures::executor::block_on(rx2), Ok(false));
        assert!(queue.is_empty());
    }

    #[test]
    fn host_key_queue_coalesces_same_address_and_key() {
        // Same server (any spelling) + same key = one decision
        // answering every waiting session; a different key for
        // the same address stays its own prompt.
        let mut queue = super::HostKeyQueue::default();
        let (tx1, rx1) = futures::channel::oneshot::channel();
        let (tx2, rx2) = futures::channel::oneshot::channel();
        let (tx3, _rx3) = futures::channel::oneshot::channel();
        queue.push(1, host_key_prompt("Example.com.", "SHA256:a"), tx1);
        queue.push(2, host_key_prompt("example.com", "SHA256:a"), tx2);
        queue.push(3, host_key_prompt("example.com", "SHA256:other"), tx3);
        assert_eq!(queue.waiting_sessions(), 3);
        let front = queue.pop_front().unwrap();
        assert_eq!(front.session_ids, vec![1, 2]);
        for reply in front.replies {
            let _ = reply.send(true);
        }
        assert_eq!(futures::executor::block_on(rx1), Ok(true));
        assert_eq!(futures::executor::block_on(rx2), Ok(true));
        assert_eq!(
            queue.front().unwrap().prompt.fingerprint_sha256,
            "SHA256:other"
        );
    }

    #[test]
    fn host_key_queue_remove_session_promotes_next() {
        let mut queue = super::HostKeyQueue::default();
        let (tx1, rx1) = futures::channel::oneshot::channel();
        let (tx2, rx2) = futures::channel::oneshot::channel();
        queue.push(1, host_key_prompt("a.example.com", "SHA256:a"), tx1);
        queue.push(2, host_key_prompt("b.example.com", "SHA256:b"), tx2);
        queue.remove_session(1);
        // Dropped reply = rejection for the closed session only.
        assert!(futures::executor::block_on(rx1).is_err());
        assert_eq!(queue.front().unwrap().prompt.hostname, "b.example.com");
        queue.clear();
        assert!(futures::executor::block_on(rx2).is_err());
        assert!(queue.is_empty());
    }

    #[test]
    fn cycle_session_wraps_both_ways() {
        let ids = [10, 20, 30];
        assert_eq!(cycle_index(&ids, Some(10), true), Some(20));
        assert_eq!(cycle_index(&ids, Some(30), true), Some(10));
        assert_eq!(cycle_index(&ids, Some(10), false), Some(30));
        assert_eq!(cycle_index(&ids, Some(30), false), Some(20));
        assert_eq!(cycle_index(&ids, None, true), Some(10));
        assert_eq!(cycle_index(&ids, None, false), Some(30));
        assert_eq!(cycle_index(&[10], Some(10), true), None);
        assert_eq!(cycle_index(&[], None, true), None);
    }
}

/// One host-key decision awaiting the user, with every session
/// waiting on that exact decision (issue #81).
pub(crate) struct PendingHostKey {
    pub session_ids: Vec<u64>,
    pub prompt: veyhost_ssh::HostKeyPrompt,
    pub replies: Vec<futures::channel::oneshot::Sender<bool>>,
}

/// Queue of host-key prompts (issue #81).
///
/// There used to be a single `Option<PendingHostKey>`: connecting
/// to several new hosts at once (or a jump chain) overwrote the
/// pending prompt, dropping the earlier session's reply channel —
/// that connection failed as "rejected" without the user ever
/// seeing its fingerprint. Now prompts queue in arrival order and
/// the dialog always shows the front. Prompts for the same
/// address presenting the same key coalesce into one decision
/// that answers every waiting session, so trusting a host once
/// does not re-prompt for its other tabs.
#[derive(Default)]
pub(crate) struct HostKeyQueue {
    entries: std::collections::VecDeque<PendingHostKey>,
}

impl HostKeyQueue {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The prompt the dialog shows: oldest first.
    pub fn front(&self) -> Option<&PendingHostKey> {
        self.entries.front()
    }

    /// Sessions waiting across all queued decisions.
    pub fn waiting_sessions(&self) -> usize {
        self.entries.iter().map(|e| e.session_ids.len()).sum()
    }

    pub fn push(
        &mut self,
        session_id: u64,
        prompt: veyhost_ssh::HostKeyPrompt,
        reply: futures::channel::oneshot::Sender<bool>,
    ) {
        let wanted = veyhost_store::normalize_pin_hostname(&prompt.hostname);
        if let Some(existing) = self.entries.iter_mut().find(|e| {
            veyhost_store::normalize_pin_hostname(&e.prompt.hostname) == wanted
                && e.prompt.port == prompt.port
                && e.prompt.fingerprint_sha256 == prompt.fingerprint_sha256
                && e.prompt.previously_trusted == prompt.previously_trusted
        }) {
            existing.session_ids.push(session_id);
            existing.replies.push(reply);
            return;
        }
        self.entries.push_back(PendingHostKey {
            session_ids: vec![session_id],
            prompt,
            replies: vec![reply],
        });
    }

    /// Take the front decision (the user answered it); the next
    /// queued prompt, if any, becomes the dialog.
    pub fn pop_front(&mut self) -> Option<PendingHostKey> {
        self.entries.pop_front()
    }

    /// A session closed while waiting: drop only its reply
    /// (dropping counts as rejection in its worker) and keep
    /// every other session's prompt. Entries left with no
    /// sessions are removed, promoting the next prompt.
    pub fn remove_session(&mut self, session_id: u64) {
        for entry in &mut self.entries {
            if let Some(pos) = entry.session_ids.iter().position(|id| *id == session_id) {
                entry.session_ids.remove(pos);
                if pos < entry.replies.len() {
                    entry.replies.remove(pos);
                }
            }
        }
        self.entries.retain(|e| !e.session_ids.is_empty());
    }

    /// Vault lock / shutdown: every waiter is rejected by drop.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}
