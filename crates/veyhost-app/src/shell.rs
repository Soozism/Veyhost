//! Shell state, title bar, merged sidebar, dialogs and the root render tree.
//!
//! State lives here, outside the view builders; render functions only read
//! it. Every interactive element is focusable with a visible focus ring and
//! a logical tab order (title bar → sidebar → workspace tabs → content),
//! and every control either works, is disabled with a reason, or is absent.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use futures::channel::mpsc;

use gpui::{
    Context, Decorations, Div, FocusHandle, FontWeight, KeyDownEvent, Role, SharedString, Task,
    Window, WindowAppearance, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;

use uuid::Uuid;
use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, UnlockedVault, create_vault, generate_ed25519,
    import_certificate_file, import_private_key_file, unlock_vault, unlock_vault_with_recovery,
    vault_exists, vault_path,
};
use zeroize::{Zeroize, Zeroizing};

use crate::components::*;
use crate::forms::{
    ConnectPrompt, HostAuthMode, HostForm, HostKeySource, IdentityForm, IdentityKind,
};
use crate::monitor::{HostMonitor, MonitorState, ProcSort};
use crate::session::{SessionEvent, SessionState, TermSession, spawn_session};
use crate::i18n::{Language, tr};
use crate::settings::{AppearanceSettings, ThemePref, WindowState, settings_path};
use crate::terminal_workspace::{
    BroadcastSet, DividerDrag, GeometryCache, MAX_PANES, PaneNode, Recordings, SnapshotCache,
    SplitDir,
};
use crate::theme::*;
use crate::{
    FocusNext, FocusPrev, FocusSearch, FocusSearchAlt, NewTab, Quit, TabDocker, TabFiles, TabLogs,
    TabMonitor, TabNetwork, TabServices, TabTerminal, ToggleTheme,
};

use crate::shell_types::dev_connect_name;
pub(crate) use crate::shell_types::{
    Confirm, FOCUS_TABS, HostInfo, HostKeyQueue, MainView, NAV, TABS, Tab, TabKeyAction,
    cycle_index, distro_from_facts, escape_exits_focus, expand_home, host_matches_query,
    is_focus_tab, tab_key_action,
};
#[cfg(debug_assertions)]
use crate::shell_types::{dev_send_env, dev_trust_host_key_env, dev_unlock_password_env};

pub(crate) struct Shell {
    pub tab: Tab,
    pub nav: usize,
    pub host: usize,
    /// Left sidebar collapsed to an icon rail (Ctrl+B or the
    /// sidebar toggle). Persisted in the encrypted vault
    /// settings (`sidebar_collapsed`); loaded on unlock.
    pub sidebar_collapsed: bool,
    /// Snippets panel open (top-bar Zap button). Session-only
    /// shell state; the panel content arrives with the snippets
    /// integration.
    pub snippets_open: bool,
    pub theme_pref: ThemePref,
    /// Applied appearance (issues #36/#37), persisted next to the
    /// vault. `preview_*` hold the not-yet-applied Settings choice:
    /// rendering uses the preview so the user sees it live, and only
    /// Apply persists it.
    pub preset: ThemePreset,
    pub terminal_scheme: TerminalScheme,
    pub glass: bool,
    pub language: Language,
    /// Last window geometry seen in render + when it last
    /// changed; the ticker persists it after a short debounce
    /// (issue #74). `allow_close` is set once the user confirms
    /// quitting with live sessions.
    pub window_state: Option<WindowState>,
    pub window_state_dirty_at: Option<Instant>,
    pub terminal_font: TerminalFont,
    pub terminal_font_size: u8,
    pub terminal_cursor: TerminalCursor,
    pub ui_scale: u8,
    pub allow_close: bool,
    pub preview_preset: Option<ThemePreset>,
    pub preview_terminal: Option<TerminalScheme>,
    /// Last glass value pushed to the window backdrop, so render
    /// only calls `set_background_appearance` on change.
    pub glass_applied: Option<bool>,
    pub appearance_path: PathBuf,
    pub reduced_motion: bool,
    pub sessions: Vec<usize>,
    /// The unlocked encrypted vault; `None` while locked. Dropping it
    /// zeroizes the vault key (see veyhost-store).
    pub vault: Option<Box<UnlockedVault>>,
    pub vault_path: PathBuf,
    pub vault_exists: bool,
    pub gate_password: String,
    pub gate_confirm: String,
    pub gate_recovery_input: String,
    pub gate_mode_recovery: bool,
    /// Password visibility on the gate (issue #34). Session-only,
    /// starts masked, and resets to masked on lock, on submit and
    /// when switching between password/recovery forms — a shown
    /// master password must never survive into the next surface.
    pub gate_show_password: bool,
    pub gate_show_confirm: bool,
    pub gate_show_recovery: bool,
    pub gate_field: usize,
    /// Gate text cursor (byte index) + which gate buffer owns
    /// it (0 password, 1 confirm, 2 recovery; `usize::MAX`
    /// before first edit, caret at end).
    pub gate_cursor: usize,
    pub gate_cursor_field: usize,
    pub gate_error: Option<String>,
    pub gate_busy: bool,
    /// Recovery key to show once after vault creation.
    pub recovery_to_show: Option<String>,
    pub host_form: Option<HostForm>,
    /// Connect-time password prompt (host without a credential).
    pub connect_prompt: Option<ConnectPrompt>,
    pub identity_form: Option<IdentityForm>,
    pub last_activity: Instant,
    /// Dev/screenshot affordance: dialog or page to open after unlock.
    pub pending_open: Option<String>,
    pub palette_query: String,
    pub palette_cursor: usize,
    /// Which search/filter input currently holds keyboard
    /// focus (by field key), tracked through focus
    /// subscriptions so its caret renders only while focused.
    pub focused_input: Option<&'static str>,
    /// Main-area view + the view Escape returns to from the
    /// new-tab page, its search query/selection and focus.
    pub main_view: MainView,
    pub prev_view: MainView,
    pub new_tab_query: String,
    pub new_tab_cursor: usize,
    pub new_tab_selected: usize,
    pub new_tab_focus: FocusHandle,
    /// Hosts page: layout preference (persisted in the vault),
    /// quick-connect field and grid keyboard focus.
    pub hosts_view: veyhost_store::HostsView,
    pub quick_query: String,
    pub quick_cursor: usize,
    pub quick_error: Option<String>,
    pub quick_focus: FocusHandle,
    pub hosts_grid_focus: FocusHandle,
    pub hosts_grid_focused: bool,
    pub process_query: String,
    pub process_cursor: usize,
    pub confirm: Option<Confirm>,
    /// Focus mode (issue 2, extended to all four workspace
    /// views): sidebars, inspector, workspace header, sub-tabs
    /// and status bar collapse so the current Terminal / Monitor
    /// / Files / Docker view fills the window under one slim bar
    /// (session tabs, view switcher, host search, exit).
    /// Session-only preference — never persisted, always starts
    /// off (except the dev screenshot affordance
    /// `VEYHOST_FOCUS=1`, with `VEYHOST_TAB=` picking the view).
    pub focus_mode: bool,
    /// Last Escape press inside the captured terminal, for the
    /// double-Escape exit gesture (a single Escape always reaches
    /// the remote shell; see `escape_exits_focus`).
    pub last_escape_at: Option<Instant>,
    /// Crash log left by a previous run, shown as a banner until
    /// dismissed (see `crash.rs`). Path of the log file.
    pub crash_notice: Option<PathBuf>,
    pub status_message: Option<String>,
    pub viewport_w: f32,
    pub viewport_h: f32,
    /// Real SSH terminal sessions. Operation ids are
    /// monotonic; events for removed sessions are ignored.
    pub term_sessions: Vec<TermSession>,
    pub active_session: Option<u64>,
    /// Stage 4 terminal workspace (issue #5): visible split-pane
    /// tree (leaves are session ids), last focused pane, broadcast
    /// mode + marked sessions, scrollback-search bar state,
    /// per-session recordings, last finished cast, replay player
    /// and an in-progress divider drag. See terminal_workspace.rs.
    pub term_layout: Option<PaneNode>,
    pub term_layout_focus: Option<u64>,
    pub broadcast_on: bool,
    pub broadcast_targets: BroadcastSet,
    pub term_search_open: bool,
    pub term_search_query: String,
    pub term_search_cursor: usize,
    pub term_search_focus: FocusHandle,
    pub recordings: Recordings,
    pub last_cast: Option<(String, veyhost_terminal::cast::Cast)>,
    pub replay: Option<veyhost_terminal::cast::CastPlayer>,
    pub replay_name: String,
    pub replay_last_tick: Option<Instant>,
    pub replay_bar_bounds: Rc<RefCell<Option<(f32, f32)>>>,
    pub divider_drag: Option<DividerDrag>,
    /// Live monitoring per real host (Stage C). One collector per
    /// host, carried by one session's connection.
    pub monitors: HashMap<Uuid, HostMonitor>,
    /// Dual-pane SFTP state per real host (Stage D, issue #6).
    pub files: HashMap<Uuid, crate::files::HostFiles>,
    /// Docker/Podman state per real host (Stage E, issue #16).
    pub docker: HashMap<Uuid, crate::docker::HostDocker>,
    pub next_docker_op: u64,
    pub docker_query: String,
    pub docker_log_query: String,
    pub docker_search_focus_containers: FocusHandle,
    pub docker_search_focus_resources: FocusHandle,
    pub docker_log_search_focus: FocusHandle,
    /// Stage F sub-view + pull/create/prune UI state.
    pub docker_subview: crate::docker::DockerSubview,
    /// Issue 3 calm hierarchy: on the real Docker tab the
    /// inspector and the logs drawer start closed so the table
    /// is the one focal point; both open from explicit toggles
    /// (toolbar "Details"/"Logs", the row Logs action, keys
    /// I/L). Other tabs keep their always-on inspector. The
    /// dev affordances `VEYHOST_DOCKER_INSPECTOR=1` /
    /// `VEYHOST_DOCKER_LOGS=1` start them open for screenshots.
    pub docker_inspector_open: bool,
    /// Inspector panel visibility outside the real Docker tab
    /// (which keeps its own default-closed state above). Toggled
    /// from the workspace-header Inspector button; starts
    /// CLOSED on every tab (issue #71: it ate workspace width
    /// by default with information the header already shows).
    /// `VEYHOST_INSPECTOR=1` opens it for screenshots.
    pub inspector_open: bool,
    /// Inspector on the ops tabs (Services/Logs/Network) also
    /// starts closed: their tables are the focal point and need
    /// the width. The workspace-header Inspector button
    /// toggles it there.
    pub ops_inspector_open: bool,
    pub docker_logs_open: bool,
    /// Set when leaving the Docker tab stopped the log stream,
    /// so returning with the drawer still open resumes it once
    /// (a stream that ended on its own is never restarted).
    pub docker_logs_resume: bool,
    /// Container row under the pointer (real Docker table):
    /// row actions render only for the hovered or selected row
    /// instead of seven icons on every row.
    pub docker_hover_row: Option<usize>,
    pub docker_pull_query: String,
    pub docker_cursor: usize,
    pub docker_log_cursor: usize,
    pub docker_pull_cursor: usize,
    pub docker_pull_focus: FocusHandle,
    pub docker_create: Option<crate::docker::DockerCreateDialog>,
    pub docker_prune: Option<crate::docker::DockerPruneDialog>,
    /// Ops pages state per real host (Services/Logs/Network).
    pub ops: HashMap<Uuid, crate::ops::HostOps>,
    pub next_ops_op: u64,
    pub ops_ui: crate::ops::OpsUi,
    /// Snippets panel/dialog state (issue #8).
    pub snippets_ui: crate::snippets::SnippetsUi,
    pub tunnels_ui: crate::tunnels_page::TunnelsUi,
    pub tunnel_focus: Vec<FocusHandle>,
    /// Fleet alert engine + persistent downsampled history
    /// (audit section 3 idea 1), local only.
    pub alert_engine: veyhost_monitor::fleet::AlertEngine,
    pub host_history: std::collections::HashMap<Uuid, Vec<veyhost_monitor::fleet::StoredPoint>>,
    /// Pending auto-reconnects: (host, attempt, fire_at).
    pub reconnect_queue: Vec<(Uuid, u32, Instant)>,
    /// Consecutive failed reconnect attempts per host; reset on
    /// a successful connect so the policy bound is real.
    pub reconnect_attempts: std::collections::HashMap<Uuid, u32>,
    pub workspace_restored: bool,
    last_tunnel_poll: Instant,
    /// Sync settings/status state (issues #9/#10); network work runs
    /// on the Tokio runtime, results drain in the ticker.
    pub sync_ui: crate::sync_ui::SyncUi,
    pub sync_focus: Vec<FocusHandle>,
    /// Auto-update settings/state (Stage 5); check/download run on
    /// the Tokio runtime, results drain in the ticker.
    pub update_ui: crate::update_ui::UpdateUi,
    pub update_focus: Vec<FocusHandle>,
    pub transfer_jobs: Vec<crate::files::TransferJob>,
    pub pending_conflict: Option<crate::files::PendingConflict>,
    pub files_dialog: Option<crate::files::FilesDialog>,
    pub next_files_op: u64,
    pub files_focus_local: FocusHandle,
    pub files_focus_remote: FocusHandle,
    /// In-app editor surface (issue #123): Tab indents while
    /// it holds focus instead of traversing.
    pub files_focus_editor: FocusHandle,
    pub selected_pid: Option<u32>,
    pub proc_sort: ProcSort,
    pub proc_sort_desc: bool,
    /// Monotonic epoch for chart-history timestamps.
    pub epoch: Instant,
    last_age_notify: Instant,
    pub next_session_id: u64,
    pub session_event_tx: mpsc::UnboundedSender<SessionEvent>,
    /// Host-key decisions waiting on the user, oldest first
    /// (issue #81: a queue, so simultaneous connects never
    /// overwrite each other's prompt).
    pub pending_host_keys: HostKeyQueue,
    /// One focus handle per visible pane (pool index = leaf
    /// order, capped by MAX_PANES). Sharing one handle across
    /// panes is the issue #33 crash; the pool is the fix.
    pub term_pane_focus: Vec<FocusHandle>,
    pub term_focused: bool,
    /// Per-pane painted geometry (issue #5 splits): each pane's
    /// PTY is resized to its own rect, never the whole surface.
    pub term_geometries: GeometryCache,
    /// Scroll state per scrollable region, keyed by the region's
    /// element id (issue #121). Render builders only hold `&self`,
    /// so the registry is interior-mutable like the geometry
    /// cache; `scroll_state` creates the entry on first render
    /// and every later render of that region reuses it, keeping
    /// scroll position across frames and tab switches.
    pub scroll_states: RefCell<HashMap<String, ScrollState>>,
    /// Reused per-pane snapshot buffers (issue #38): the canvas
    /// closure holds an Rc clone for one frame; next render
    /// refills the same allocation when it is uniquely owned.
    pub term_snapshots: SnapshotCache,
    /// Session whose pane is mouse-selecting, if any.
    pub term_selecting: Option<u64>,
    /// Dev/screenshot affordances (see main.rs): auto-trust host keys,
    /// auto-send text after connect. Debug builds only (audit #46
    /// item 3); the fields do not exist in release.
    #[cfg(debug_assertions)]
    pub dev_trust_host_key: bool,
    #[cfg(debug_assertions)]
    pub dev_send: Option<String>,
    #[cfg(debug_assertions)]
    pub dev_send_at: Option<Instant>,
    // Focus handles, in tab order.
    pub root_focus: FocusHandle,
    pub palette_focus_title: FocusHandle,
    pub palette_focus_focusbar: FocusHandle,
    pub snippets_focus: FocusHandle,
    /// Focus-bar copy of the Snippets toggle: its own handle
    /// and element id, never shared with the title-bar copy
    /// (issue #33 rule).
    pub snippets_focus_focusbar: FocusHandle,
    /// Workspace-header Inspector toggle (the only Inspector
    /// control since the right rail was removed).
    pub inspector_toggle_focus: FocusHandle,
    pub snippets_close_focus: FocusHandle,
    pub theme_focus: FocusHandle,
    /// Title-bar controls that used to be mouse-only (issue
    /// #72): lock, window controls, new-tab buttons and the
    /// session tab strip (pool by rendered index, issue #33).
    pub lock_focus: FocusHandle,
    pub shortcuts_focus: FocusHandle,
    pub window_minimize_focus: FocusHandle,
    pub window_maximize_focus: FocusHandle,
    pub window_close_focus: FocusHandle,
    pub new_tab_button_focus_title: FocusHandle,
    pub new_tab_button_focus_focusbar: FocusHandle,
    pub session_tab_focus: Vec<FocusHandle>,
    pub session_close_focus: Vec<FocusHandle>,
    /// Focus-mode toggle/exit, terminal copy and paste buttons.
    /// EVERY rendered instance owns its own handle (issue #33):
    /// GPUI's a11y layer calls `set_focus` once per element that
    /// tracks the focused handle, so a handle shared by two
    /// co-rendered elements (workspace header + terminal footer
    /// both carried the old `focus_mode_focus`) panics on Windows
    /// with "set_focus called more than once in a single frame".
    /// Never share a handle between render sites, even ones that
    /// look mutually exclusive today — `scripts/check-focus-handles.sh`
    /// enforces one render site per handle.
    pub focus_mode_focus_workspace: FocusHandle,
    pub focus_mode_focus_terminal: FocusHandle,
    pub focus_mode_focus_focusbar: FocusHandle,
    /// Focus-bar view switcher (Terminal/Monitor/Files/Docker):
    /// one handle per switcher button from this pool, indexed by
    /// the button's position in `FOCUS_TABS` (issue #33 rule).
    pub focus_view_focus: Vec<FocusHandle>,
    pub term_copy_focus_terminal: FocusHandle,
    pub term_copy_focus_focusbar: FocusHandle,
    pub term_paste_focus_terminal: FocusHandle,
    pub term_paste_focus_focusbar: FocusHandle,
    pub nav_focus: Vec<FocusHandle>,
    /// Collapsed-rail counterparts of the nav/host/add handles.
    /// Only one sidebar form renders at a time, but each rendered
    /// instance still owns its handle (issue #33 rule, enforced
    /// by scripts/check-focus-handles.sh).
    pub nav_rail_focus: Vec<FocusHandle>,
    pub host_rail_focus: Vec<FocusHandle>,
    pub add_rail_focus: FocusHandle,
    /// Sidebar collapse/expand toggle: one handle per rendered
    /// form (expanded row / collapsed-rail button), even though
    /// only one form renders at a time (issue #33 rule).
    pub sidebar_toggle_focus_expanded: FocusHandle,
    pub sidebar_toggle_focus_collapsed: FocusHandle,
    pub add_focus: FocusHandle,
    pub host_focus: Vec<FocusHandle>,
    pub tab_focus: Vec<FocusHandle>,
    pub git_commit_focus: FocusHandle,
    pub git_clone_focus: FocusHandle,
    pub git_clone_dir_focus: FocusHandle,
    pub git_branch_focus: FocusHandle,
    pub logs_unit_focus: FocusHandle,
    pub logs_search_focus: FocusHandle,
    pub network_search_focus: FocusHandle,
    pub services_search_focus: FocusHandle,
    pub snippets_search_focus: FocusHandle,
    pub process_search_focus_monitor: FocusHandle,
    pub proc_sort_focus: Vec<FocusHandle>,
    /// False while the window is inactive/minimized: the ticker
    /// stops repainting and chart flow pauses (issue #38).
    pub window_active: bool,
    _ticker: Task<()>,
    _session_events: Task<()>,
    _term_focus_subs: Vec<gpui::Subscription>,
}

impl Drop for Shell {
    fn drop(&mut self) {
        // Issue #58: gate buffers and the one-time recovery key
        // are scrubbed when the shell goes away; the vault and
        // form structs zeroize their own secrets on drop.
        self.gate_password.zeroize();
        self.gate_confirm.zeroize();
        self.gate_recovery_input.zeroize();
        if let Some(recovery) = &mut self.recovery_to_show {
            recovery.zeroize();
        }
    }
}

impl Shell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let tab = match std::env::var("VEYHOST_TAB").as_deref() {
            Ok("terminal") => Tab::Terminal,
            Ok("monitor") => Tab::Monitor,
            Ok("docker") => Tab::Docker,
            Ok("files") => Tab::Files,
            Ok("services") => Tab::Services,
            Ok("logs") => Tab::Logs,
            Ok("network") => Tab::Network,
            // `VEYHOST_FOCUS=1` alone keeps its original meaning
            // (terminal focus); with `VEYHOST_TAB=monitor|files|
            // docker` it starts in that view's focus mode instead.
            _ if std::env::var("VEYHOST_FOCUS").as_deref() == Ok("1") => Tab::Terminal,
            _ => Tab::Monitor,
        };
        let reduced_motion = std::env::var("VEYHOST_REDUCED_MOTION").as_deref() == Ok("1");

        // Adaptive ticker (issue #38): frame rate only while
        // something actually animates (monitor chart flow, a
        // pending terminal resize); otherwise it sleeps — 100 ms
        // with a live terminal, 250 ms on Docker/Files, 1 s for
        // data-age text, up to 5 s fully idle, and 1 s with no
        // repaints while the window is inactive. Chart flow
        // repaints on interpolation frames between 480 ms data
        // samples; reduced motion steps sample-to-sample.
        let ticker = cx.spawn_in(window, async move |this, cx| {
            loop {
                let delay = match this.read_with(cx, |s, _| s.ticker_delay_ms()) {
                    Ok(delay) => delay,
                    Err(_) => return,
                };
                cx.background_executor()
                    .timer(Duration::from_millis(delay))
                    .await;
                let alive = this.update_in(cx, |this, window, cx| {
                    // Sync results from the Tokio runtime; periodic
                    // delta sync while signed in (offline-first: a
                    // failure only updates the status, never blocks).
                    if this
                        .window_state_dirty_at
                        .is_some_and(|at| at.elapsed() >= Duration::from_millis(600))
                    {
                        this.window_state_dirty_at = None;
                        this.save_appearance();
                    }
                    let sync_changed = this.sync_drain_results();
                    let update_changed = this.update_drain();
                    if this.vault.is_some()
                        && this
                            .sync_ui
                            .last_attempt
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
                    {
                        this.sync_schedule(true);
                    }
                    if sync_changed || update_changed {
                        cx.notify();
                    }
                    // Auto-lock: idle means no keyboard or mouse-click
                    // activity for the configured span.
                    if let Some(vault) = &this.vault
                        && let Some(minutes) = vault.data.settings.auto_lock_minutes
                        && this.last_activity.elapsed() > Duration::from_secs(minutes as u64 * 60)
                    {
                        this.lock_vault();
                        this.status_message = Some("Vault locked after inactivity".into());
                    }
                    // Files tab: make sure the shown host's panes are
                    // loading (covers host switches and reconnects
                    // while the tab is open; ensure_files no-ops
                    // when everything is already loaded).
                    if this.tab == Tab::Files
                        && let Some(host_id) = this.files_host_id()
                    {
                        let needs = match this.files.get(&host_id) {
                            None => true,
                            Some(files) => {
                                let live = |id: Uuid| {
                                    this.term_sessions.iter().any(|s| {
                                        s.host_id == id
                                            && s.state == crate::session::SessionState::Connected
                                    })
                                };
                                (files.peer.host_id().is_none()
                                    && !files.local.loaded
                                    && !files.local.loading)
                                    || (files.owner_session.is_none() && live(host_id))
                                    || (files.owner_session.is_some()
                                        && !files.remote.loaded
                                        && !files.remote.loading)
                                    // Peer server (issue #124): picked
                                    // while disconnected, connected
                                    // since, or its pane never loaded.
                                    || files.peer.host_id().is_some_and(|peer_id| {
                                        (files.peer_owner_session.is_none() && live(peer_id))
                                            || (files.peer_owner_session.is_some()
                                                && !files.peer_pane.loaded
                                                && !files.peer_pane.loading)
                                    })
                            }
                        };
                        if needs {
                            this.ensure_files(host_id);
                        }
                    }
                    // Files/Git sub-tab: keep discovery/snapshot
                    // loading (connect, host switch, SFTP home
                    // arriving); ensure_git no-ops when loaded.
                    if this.tab == Tab::Files
                        && let Some(host_id) = this.files_host_id()
                        && this
                            .files
                            .get(&host_id)
                            .is_some_and(|f| f.sub_tab == crate::files::FilesSubTab::Git)
                    {
                        this.ensure_git(host_id);
                    }
                    let mut output_changed = false;
                    let pending_ids: Vec<u64> = this
                        .term_sessions
                        .iter()
                        .filter(|t| !t.pending_output.is_empty())
                        .map(|t| t.id)
                        .collect();
                    for id in pending_ids {
                        this.drain_pending_output(id);
                        output_changed = true;
                    }
                    // Auto-reconnect (audit parity item 2).
                    let now = Instant::now();
                    let due: Vec<(Uuid, u32)> = this
                        .reconnect_queue
                        .iter()
                        .filter(|(_, _, at)| *at <= now)
                        .map(|(host, attempt, _)| (*host, *attempt))
                        .collect();
                    if !due.is_empty() {
                        this.reconnect_queue.retain(|(_, _, at)| *at > now);
                        for (host_id, attempt) in due {
                            let already = this.term_sessions.iter().any(|t| {
                                t.host_id == host_id
                                    && t.is_shell()
                                    && matches!(
                                        t.state,
                                        SessionState::Connected | SessionState::Connecting
                                    )
                            });
                            if !already {
                                this.status_message = Some(format!(
                                    "Reconnecting (attempt {attempt})…"
                                ));
                                this.connect_host(host_id, window, cx);
                            }
                        }
                    }
                    // Live tunnel traffic while any tunnel runs.
                    if !this.tunnels_ui.running.is_empty()
                        && this.last_tunnel_poll.elapsed() >= Duration::from_secs(1)
                    {
                        this.last_tunnel_poll = Instant::now();
                        for session in this.term_sessions.iter().filter(|t| t.is_shell()) {
                            session.tunnel_stats_poll();
                        }
                    }
                    let docker_changed = this.docker_tick();
                    let ops_changed = this.ops_tick();
                    let resized = this.sync_terminal_size();
                    // Live chart flow (monitor tab) interpolates between
                    // 2 s samples; reduced motion steps. Data-age text
                    // refreshes once a second whenever monitoring exists.
                    let monitor_flow = !this.reduced_motion
                        && this.tab == Tab::Monitor
                        && this
                            .monitor_for(this.host().and_then(|h| h.id))
                            .is_some_and(|m| m.state == MonitorState::Live);
                    let age_tick = !this.monitors.is_empty()
                        && this.last_age_notify.elapsed() >= Duration::from_secs(1);
                    if age_tick {
                        this.last_age_notify = Instant::now();
                    }
                    // Dev affordance: send queued text shortly after a
                    // dev auto-connect lands (screenshot verification).
                    // Wait for every session to connect first, so a
                    // dev split/broadcast screenshot shows the text
                    // landing in all panes, not just the fastest.
                    #[cfg(debug_assertions)]
                    if this.dev_send_at.is_some_and(|at| Instant::now() >= at)
                        && this
                            .term_sessions
                            .iter()
                            .any(|s| s.state == SessionState::Connecting)
                    {
                        this.dev_send_at = Some(Instant::now() + Duration::from_millis(500));
                    }
                    #[cfg(debug_assertions)]
                    if let (Some(at), Some(text)) = (this.dev_send_at, this.dev_send.clone())
                        && Instant::now() >= at
                    {
                        this.dev_send_at = None;
                        this.dev_send = None;
                        // Through the broadcast-aware path so a dev
                        // broadcast screenshot shows every marked
                        // pane receiving the same input.
                        this.send_terminal_bytes(text.as_bytes());
                    }
                    let replay_changed = this.replay_tick();
                    // Connecting screen (issue #119): its progress
                    // line animates while a shell attempt is live
                    // on the terminal tab; reduced motion keeps
                    // the static segment and no extra repaints.
                    let connecting_animating = !this.reduced_motion
                        && this.tab == Tab::Terminal
                        && this
                            .term_sessions
                            .iter()
                            .any(|s| s.is_shell() && s.state == SessionState::Connecting);
                    // Repaint for chart flow or a terminal resize;
                    // an idle live terminal does not re-render at 30fps,
                    // and nothing repaints while the window is inactive
                    // (activation itself notifies, issue #38).
                    if this.window_active
                        && (resized
                            || monitor_flow
                            || age_tick
                            || docker_changed
                            || output_changed
                            || ops_changed
                            || replay_changed
                            || connecting_animating
                            || !this.recordings.is_empty())
                    {
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    return;
                }
            }
        });

        // Session worker events arrive on a futures channel; drain all
        // pending events per wakeup so output bursts render once.
        let (session_event_tx, mut session_event_rx) = mpsc::unbounded::<SessionEvent>();
        let session_events = cx.spawn_in(window, async move |this, cx| {
            use futures::StreamExt as _;
            while let Some(first) = session_event_rx.next().await {
                let mut batch = vec![first];
                while let Ok(event) = session_event_rx.try_recv() {
                    batch.push(event);
                }
                let alive = this.update_in(cx, |this, window, cx| {
                    for event in batch {
                        this.on_session_event(event, window, cx);
                    }
                    cx.notify();
                });
                if alive.is_err() {
                    return;
                }
            }
        });

        let root_focus = cx.focus_handle();
        window.focus(&root_focus, cx);
        let term_pane_focus: Vec<FocusHandle> = (0..MAX_PANES)
            .map(|i| cx.focus_handle().tab_index(55 + i as isize).tab_stop(true))
            .collect();
        let vault_path = vault_path();
        let vault_exists = vault_exists(&vault_path);
        // Persisted appearance (issues #36/#37); the VEYHOST_* env
        // affordances override it for screenshots without persisting.
        let appearance_path = vault_path
            .parent()
            .map(settings_path)
            .unwrap_or_else(|| PathBuf::from("appearance.settings"));
        let mut appearance = AppearanceSettings::load(&appearance_path);
        match std::env::var("VEYHOST_THEME").as_deref() {
            Ok("light") => appearance.theme_pref = ThemePref::Light,
            Ok("system") => appearance.theme_pref = ThemePref::System,
            Ok("dark") => appearance.theme_pref = ThemePref::Dark,
            _ => {}
        }
        if let Ok(id) = std::env::var("VEYHOST_PRESET")
            && let Some(preset) = ThemePreset::from_id(&id)
        {
            appearance.preset = preset;
        }
        if let Ok(id) = std::env::var("VEYHOST_TERMINAL_SCHEME")
            && let Some(scheme) = TerminalScheme::from_id(&id)
        {
            appearance.terminal_scheme = scheme;
        }
        match std::env::var("VEYHOST_GLASS").as_deref() {
            Ok("1") => appearance.glass = true,
            Ok("0") => appearance.glass = false,
            _ => {}
        }
        if let Ok(id) = std::env::var("VEYHOST_TERMINAL_FONT")
            && let Some(font) = TerminalFont::from_id(&id)
        {
            appearance.terminal_font = font;
        }
        if let Ok(size) = std::env::var("VEYHOST_TERMINAL_FONT_SIZE")
            && let Ok(size) = size.parse::<u8>()
        {
            appearance.terminal_font_size = size.clamp(10, 20);
        }
        if let Ok(id) = std::env::var("VEYHOST_TERMINAL_CURSOR")
            && let Some(cursor) = TerminalCursor::from_id(&id)
        {
            appearance.terminal_cursor = cursor;
        }
        if let Ok(scale) = std::env::var("VEYHOST_UI_SCALE")
            && let Ok(scale) = scale.parse::<u8>()
            && [90, 100, 110, 125].contains(&scale)
        {
            appearance.ui_scale = scale;
        }
        if let Ok(id) = std::env::var("VEYHOST_LANG")
            && let Some(language) = Language::from_id(&id)
        {
            appearance.language = language;
        }
        // Snippets is not a nav page: VEYHOST_NAV=snippets opens
        // the top-bar panel over the hosts landing instead.
        let snippets_open = std::env::var("VEYHOST_NAV").as_deref() == Ok("snippets");
        let nav = match std::env::var("VEYHOST_NAV").as_deref() {
            Ok("keys") => 1,
            Ok("tunnels") => 2,
            Ok("settings") => 3,
            _ => 0,
        };
        // Dev/screenshot affordance: override the persisted
        // sidebar state without touching the vault setting.
        let sidebar_collapsed_env = match std::env::var("VEYHOST_SIDEBAR").as_deref() {
            Ok("collapsed") => Some(true),
            Ok("expanded") => Some(false),
            _ => None,
        };
        let pending_open = std::env::var("VEYHOST_OPEN").ok();
        // Dev/screenshot affordance: prefill the quick field,
        // caret after the prefilled text.
        let quick_query = std::env::var("VEYHOST_QUICK").unwrap_or_default();
        let quick_cursor = quick_query.len();
        let crash_notice = vault_path
            .parent()
            .and_then(crate::crash::pending_crash_log);
        let mut shell = Self {
            tab,
            nav,
            host: 0,
            sidebar_collapsed: sidebar_collapsed_env.unwrap_or(false),
            snippets_open,
            theme_pref: appearance.theme_pref,
            preset: appearance.preset,
            terminal_scheme: appearance.terminal_scheme,
            glass: appearance.glass,
            language: appearance.language,
            window_state: appearance.window,
            terminal_font: appearance.terminal_font,
            terminal_font_size: appearance.terminal_font_size,
            terminal_cursor: appearance.terminal_cursor,
            ui_scale: appearance.ui_scale,
            window_state_dirty_at: None,
            allow_close: false,
            preview_preset: None,
            preview_terminal: None,
            glass_applied: None,
            appearance_path,
            reduced_motion,
            sessions: Vec::new(),
            palette_query: String::new(),
            palette_cursor: 0,
            focused_input: None,
            // Dev/screenshot affordances:
            // VEYHOST_VIEW=new-tab|hosts|workspace. A real vault
            // lands on the hosts grid after unlock unless a view
            // was requested here.
            main_view: match std::env::var("VEYHOST_VIEW").as_deref() {
                Ok("new-tab") => MainView::NewTab,
                Ok("hosts") => MainView::Hosts,
                _ => MainView::Workspace,
            },
            prev_view: MainView::Workspace,
            new_tab_query: String::new(),
            new_tab_cursor: 0,
            new_tab_selected: 0,
            new_tab_focus: cx.focus_handle().tab_index(22).tab_stop(true),
            hosts_view: if std::env::var("VEYHOST_HOSTS_VIEW").as_deref() == Ok("list") {
                veyhost_store::HostsView::List
            } else {
                veyhost_store::HostsView::Grid
            },
            quick_query,
            quick_cursor,
            quick_error: None,
            quick_focus: cx.focus_handle().tab_index(23).tab_stop(true),
            hosts_grid_focus: cx.focus_handle().tab_index(24).tab_stop(true),
            hosts_grid_focused: false,
            process_query: String::new(),
            process_cursor: 0,
            confirm: None,
            vault: None,
            vault_path,
            vault_exists,
            gate_password: String::new(),
            gate_confirm: String::new(),
            gate_recovery_input: String::new(),
            gate_mode_recovery: false,
            gate_show_password: false,
            gate_show_confirm: false,
            gate_show_recovery: false,
            gate_field: 0,
            gate_cursor: 0,
            gate_cursor_field: usize::MAX,
            gate_error: None,
            gate_busy: false,
            recovery_to_show: None,
            host_form: None,
            connect_prompt: None,
            identity_form: None,
            last_activity: Instant::now(),
            pending_open,
            // Dev/screenshot affordance only, like VEYHOST_TAB.
            focus_mode: std::env::var("VEYHOST_FOCUS").as_deref() == Ok("1"),
            last_escape_at: None,
            crash_notice,
            status_message: None,
            viewport_w: 1460.0,
            viewport_h: 900.0,
            root_focus,
            palette_focus_title: cx.focus_handle().tab_index(1).tab_stop(true),
            palette_focus_focusbar: cx.focus_handle().tab_index(1).tab_stop(true),
            snippets_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            snippets_focus_focusbar: cx.focus_handle().tab_index(2).tab_stop(true),
            inspector_toggle_focus: cx.focus_handle().tab_index(49).tab_stop(true),
            snippets_close_focus: cx.focus_handle().tab_index(98).tab_stop(true),
            theme_focus: cx.focus_handle().tab_index(3).tab_stop(true),
            lock_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            shortcuts_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            window_minimize_focus: cx.focus_handle().tab_index(110).tab_stop(true),
            window_maximize_focus: cx.focus_handle().tab_index(111).tab_stop(true),
            window_close_focus: cx.focus_handle().tab_index(112).tab_stop(true),
            new_tab_button_focus_title: cx.focus_handle().tab_index(1).tab_stop(true),
            new_tab_button_focus_focusbar: cx.focus_handle().tab_index(1).tab_stop(true),
            session_tab_focus: (0..32)
                .map(|_| cx.focus_handle().tab_index(1).tab_stop(true))
                .collect(),
            session_close_focus: (0..32)
                .map(|_| cx.focus_handle().tab_index(1).tab_stop(true))
                .collect(),
            focus_mode_focus_workspace: cx.focus_handle().tab_index(4).tab_stop(true),
            term_copy_focus_terminal: cx.focus_handle().tab_index(5).tab_stop(true),
            term_paste_focus_terminal: cx.focus_handle().tab_index(6).tab_stop(true),
            focus_mode_focus_terminal: cx.focus_handle().tab_index(7).tab_stop(true),
            term_copy_focus_focusbar: cx.focus_handle().tab_index(5).tab_stop(true),
            term_paste_focus_focusbar: cx.focus_handle().tab_index(6).tab_stop(true),
            focus_mode_focus_focusbar: cx.focus_handle().tab_index(7).tab_stop(true),
            focus_view_focus: (0..FOCUS_TABS.len())
                .map(|i| cx.focus_handle().tab_index(12 + i as isize).tab_stop(true))
                .collect(),
            nav_focus: (0..NAV.len())
                .map(|i| cx.focus_handle().tab_index(10 + i as isize).tab_stop(true))
                .collect(),
            // Collapsed rail: same tab order as the expanded
            // sidebar (only one form renders at a time).
            nav_rail_focus: (0..NAV.len())
                .map(|i| cx.focus_handle().tab_index(10 + i as isize).tab_stop(true))
                .collect(),
            host_rail_focus: (0..64)
                .map(|i| cx.focus_handle().tab_index(30 + i as isize).tab_stop(true))
                .collect(),
            add_rail_focus: cx.focus_handle().tab_index(20).tab_stop(true),
            sidebar_toggle_focus_expanded: cx.focus_handle().tab_index(25).tab_stop(true),
            sidebar_toggle_focus_collapsed: cx.focus_handle().tab_index(25).tab_stop(true),
            add_focus: cx.focus_handle().tab_index(20).tab_stop(true),
            // Sidebar host rows: one handle per row from this pool.
            // Rows past the pool render without a focus ring rather
            // than sharing the last handle (issue #33).
            host_focus: (0..64)
                .map(|i| cx.focus_handle().tab_index(30 + i as isize).tab_stop(true))
                .collect(),
            tab_focus: (0..TABS.len())
                .map(|i| cx.focus_handle().tab_index(50 + i as isize).tab_stop(true))
                .collect(),
            git_commit_focus: cx.focus_handle().tab_index(88).tab_stop(true),
            git_clone_focus: cx.focus_handle().tab_index(89).tab_stop(true),
            git_clone_dir_focus: cx.focus_handle().tab_index(90).tab_stop(true),
            git_branch_focus: cx.focus_handle().tab_index(91).tab_stop(true),
            logs_unit_focus: cx.focus_handle().tab_index(83).tab_stop(true),
            logs_search_focus: cx.focus_handle().tab_index(84).tab_stop(true),
            network_search_focus: cx.focus_handle().tab_index(85).tab_stop(true),
            services_search_focus: cx.focus_handle().tab_index(86).tab_stop(true),
            snippets_search_focus: cx.focus_handle().tab_index(87).tab_stop(true),
            process_search_focus_monitor: cx.focus_handle().tab_index(60).tab_stop(true),
            proc_sort_focus: (0..5)
                .map(|i| cx.focus_handle().tab_index(61 + i as isize).tab_stop(true))
                .collect(),
            term_sessions: Vec::new(),
            active_session: None,
            term_layout: None,
            term_layout_focus: None,
            broadcast_on: false,
            broadcast_targets: HashSet::new(),
            term_search_open: false,
            term_search_query: String::new(),
            term_search_cursor: 0,
            term_search_focus: cx.focus_handle().tab_index(56).tab_stop(true),
            recordings: HashMap::new(),
            last_cast: None,
            replay: None,
            replay_name: String::new(),
            replay_last_tick: None,
            replay_bar_bounds: Rc::new(RefCell::new(None)),
            divider_drag: None,
            monitors: HashMap::new(),
            files: HashMap::new(),
            docker: HashMap::new(),
            ops: HashMap::new(),
            next_ops_op: 1,
            ops_ui: crate::ops::OpsUi::default(),
            snippets_ui: crate::snippets::SnippetsUi::default(),
            tunnels_ui: crate::tunnels_page::TunnelsUi::default(),
            tunnel_focus: (0..4)
                .map(|i| cx.focus_handle().tab_index(110 + i as isize).tab_stop(true))
                .collect(),
            alert_engine: veyhost_monitor::fleet::AlertEngine::default(),
            host_history: std::collections::HashMap::new(),
            reconnect_queue: Vec::new(),
            reconnect_attempts: std::collections::HashMap::new(),
            last_tunnel_poll: Instant::now(),
            workspace_restored: false,
            sync_ui: crate::sync_ui::SyncUi::default(),
            sync_focus: (0..crate::sync_ui::SYNC_FIELDS)
                .map(|i| cx.focus_handle().tab_index(90 + i as isize).tab_stop(true))
                .collect(),
            update_ui: crate::update_ui::UpdateUi::new(veyhost_store::data_dir()),
            update_focus: (0..crate::update_ui::UPDATE_FIELDS)
                .map(|i| cx.focus_handle().tab_index(100 + i as isize).tab_stop(true))
                .collect(),
            next_docker_op: 1,
            docker_query: String::new(),
            docker_log_query: String::new(),
            docker_search_focus_containers: cx.focus_handle().tab_index(80).tab_stop(true),
            docker_search_focus_resources: cx.focus_handle().tab_index(79).tab_stop(true),
            docker_log_search_focus: cx.focus_handle().tab_index(81).tab_stop(true),
            docker_subview: match std::env::var("VEYHOST_DOCKER_VIEW").as_deref() {
                Ok("images") => crate::docker::DockerSubview::Images,
                Ok("volumes") => crate::docker::DockerSubview::Volumes,
                Ok("networks") => crate::docker::DockerSubview::Networks,
                Ok("compose") => crate::docker::DockerSubview::Compose,
                _ => crate::docker::DockerSubview::Containers,
            },
            docker_inspector_open: std::env::var("VEYHOST_DOCKER_INSPECTOR").as_deref() == Ok("1"),
            inspector_open: std::env::var("VEYHOST_INSPECTOR").as_deref() == Ok("1"),
            ops_inspector_open: std::env::var("VEYHOST_OPS_INSPECTOR").as_deref() == Ok("1"),
            docker_logs_open: std::env::var("VEYHOST_DOCKER_LOGS").as_deref() == Ok("1"),
            docker_logs_resume: false,
            docker_hover_row: None,
            docker_pull_query: String::new(),
            docker_cursor: 0,
            docker_log_cursor: 0,
            docker_pull_cursor: 0,
            docker_pull_focus: cx.focus_handle().tab_index(82).tab_stop(true),
            docker_create: None,
            docker_prune: None,
            transfer_jobs: Vec::new(),
            pending_conflict: None,
            files_dialog: None,
            next_files_op: 1,
            files_focus_local: cx.focus_handle().tab_index(70).tab_stop(true),
            files_focus_remote: cx.focus_handle().tab_index(71).tab_stop(true),
            files_focus_editor: cx.focus_handle().tab_index(72).tab_stop(true),
            selected_pid: None,
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            epoch: Instant::now(),
            last_age_notify: Instant::now(),
            next_session_id: 1,
            session_event_tx,
            pending_host_keys: HostKeyQueue::default(),
            term_pane_focus,
            term_focused: false,
            term_geometries: RefCell::new(HashMap::new()),
            scroll_states: RefCell::new(HashMap::new()),
            term_snapshots: RefCell::new(HashMap::new()),
            term_selecting: None,
            #[cfg(debug_assertions)]
            dev_trust_host_key: dev_trust_host_key_env(),
            #[cfg(debug_assertions)]
            dev_send: dev_send_env(),
            #[cfg(debug_assertions)]
            dev_send_at: None,
            window_active: true,
            _ticker: ticker,
            _session_events: session_events,
            _term_focus_subs: Vec::new(),
        };
        // Track terminal focus for cursor rendering and key routing
        // (render also derives it from the window each frame).
        let mut subs: Vec<gpui::Subscription> = Vec::new();
        for handle in shell.term_pane_focus.clone() {
            subs.push(cx.on_focus(&handle, window, |this, _, cx| {
                this.term_focused = true;
                cx.notify();
            }));
            subs.push(cx.on_focus_out(&handle, window, |this, _, _, cx| {
                this.term_focused = false;
                cx.notify();
            }));
        }
        let grid_handle = shell.hosts_grid_focus.clone();
        let on_grid_focus = cx.on_focus(&grid_handle, window, |this, _, cx| {
            this.hosts_grid_focused = true;
            cx.notify();
        });
        let on_grid_blur = cx.on_focus_out(&grid_handle, window, |this, _, _, cx| {
            this.hosts_grid_focused = false;
            cx.notify();
        });
        let on_activation = cx.observe_window_activation(window, |this, window, cx| {
            this.window_active = window.is_window_active();
            if this.window_active {
                // One repaint with fresh data after being away.
                cx.notify();
            }
        });
        subs.extend([on_grid_focus, on_grid_blur, on_activation]);
        shell._term_focus_subs = subs;
        // Closing with live sessions asks first (issue #74);
        // otherwise the geometry is saved and the close proceeds.
        let weak = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| {
            weak.update(cx, |this, cx| {
                let live = this.live_session_count();
                if this.allow_close || live == 0 {
                    this.save_appearance();
                    true
                } else {
                    this.confirm = Some(Confirm::QuitWithSessions(live));
                    cx.notify();
                    false
                }
            })
            .unwrap_or(true)
        });
        // Dev/screenshot affordance only: unlock a throwaway vault without
        // typing. Never set this for a real vault; the password is read
        // from the environment the user themselves launched with.
        #[cfg(debug_assertions)]
        if shell.vault_exists
            && let Some(password) = dev_unlock_password_env()
        {
            shell.gate_password = password;
            shell.submit_gate(window, cx);
        }
        shell
    }

    pub fn theme_kind(&self, window: &Window) -> ThemeKind {
        match self.theme_pref {
            ThemePref::Dark => ThemeKind::Dark,
            ThemePref::Light => ThemeKind::Light,
            ThemePref::System => match window.appearance() {
                WindowAppearance::Light | WindowAppearance::VibrantLight => ThemeKind::Light,
                WindowAppearance::Dark | WindowAppearance::VibrantDark => ThemeKind::Dark,
            },
        }
    }

    /// Translate a chrome string (issue #73).
    /// The one theme toggle (issue #76): title-bar button,
    /// keyboard activation and Ctrl+Shift+L all land here, so
    /// they cannot drift — flip from the *effective* kind
    /// (System resolves through the window), return to the
    /// Fluent preset, drop any preview, persist.
    pub fn toggle_theme(&mut self, window: &Window) {
        self.theme_pref = match self.theme_kind(window) {
            ThemeKind::Dark => ThemePref::Light,
            ThemeKind::Light => ThemePref::Dark,
        };
        self.preset = ThemePreset::Fluent;
        self.preview_preset = None;
        self.save_appearance();
    }

    pub fn t(&self, key: &'static str) -> &'static str {
        tr(self.language, key)
    }

    pub fn rtl(&self) -> bool {
        self.language.is_rtl()
    }

    /// The preset rendering should use: the Settings preview while
    /// one is active, otherwise the applied preset (issue #36).
    pub fn effective_preset(&self) -> ThemePreset {
        self.preview_preset.unwrap_or(self.preset)
    }

    pub fn effective_terminal(&self) -> TerminalScheme {
        self.preview_terminal.unwrap_or(self.terminal_scheme)
    }

    /// Persist the applied appearance next to the vault. A failed
    /// save is surfaced in the status bar, never silently dropped.
    pub fn save_appearance(&mut self) {
        let settings = AppearanceSettings {
            theme_pref: self.theme_pref,
            preset: self.preset,
            terminal_scheme: self.terminal_scheme,
            glass: self.glass,
            language: self.language,
            window: self.window_state,
            terminal_font: self.terminal_font,
            terminal_font_size: self.terminal_font_size,
            terminal_cursor: self.terminal_cursor,
            ui_scale: self.ui_scale,
        };
        if let Err(error) = settings.save(&self.appearance_path) {
            self.status_message = Some(format!("Could not save appearance settings: {error}"));
        }
    }

    /// Caret byte index to draw in a search/filter input:
    /// `Some` only while that field holds keyboard focus.
    pub fn input_caret(&self, field_key: &str, text: &str, cursor: usize) -> Option<usize> {
        (self.focused_input == Some(field_key)).then(|| clamp_cursor(text, cursor))
    }

    /// All hosts currently visible: only real records from the
    /// unlocked vault (empty while locked).
    pub fn hosts(&self) -> Vec<HostInfo> {
        let Some(vault) = &self.vault else {
            return Vec::new();
        };
        vault
            .data
            .search_hosts("")
            .into_iter()
            .map(|h| HostInfo {
                id: Some(h.id),
                name: h.name.clone(),
                address: h.hostname.clone(),
                port: h.port,
                username: h
                    .username
                    .clone()
                    .or_else(|| {
                        vault
                            .data
                            .identity(h.identity_id)
                            .map(|i| i.username.clone())
                    })
                    .unwrap_or_default(),
                group: vault
                    .data
                    .group_name(h.group_id)
                    .unwrap_or("Ungrouped")
                    .into(),
                tags: vault.data.tag_names(h),
                identity_name: vault.data.identity(h.identity_id).map(|i| i.name.clone()),
                team_badge: vault.data.team_badge(h.vault_id),
                can_edit: vault.data.can_edit_vault(h.vault_id),
                online: self
                    .term_sessions
                    .iter()
                    .any(|t| t.host_id == h.id && t.state == SessionState::Connected),
                last_connected_at: h.last_connected_at,
                distro: self
                    .monitors
                    .get(&h.id)
                    .and_then(|m| m.snapshot.as_ref())
                    .map(|snap| distro_from_facts(&snap.host))
                    .filter(|d| !d.is_empty())
                    .or_else(|| h.distro.clone()),
            })
            .collect()
    }

    pub fn vault_unlocked(&self) -> bool {
        self.vault.is_some()
    }

    /// The gate replaces the whole shell while locked, so no
    /// real host name can render on a locked screen.
    pub fn gate_visible(&self) -> bool {
        self.vault.is_none() || self.recovery_to_show.is_some()
    }

    pub fn host(&self) -> Option<HostInfo> {
        self.hosts().into_iter().nth(self.host)
    }

    /// Focus mode covers the four workspace views (Terminal,
    /// Monitor, Files, Docker) of a selected host. Anything else
    /// (no host, Services/Logs/Network, locked gate, another nav
    /// section) renders the normal shell even if the flag is
    /// still set. A session is NOT required: Monitor/Files/Docker
    /// show their honest not-connected states full-area, and the
    /// Terminal view shows the host details + Connect.
    pub fn focus_active(&self) -> bool {
        // The new-tab page replaces the view even in focus mode;
        // focus_mode stays armed so Escape returns here.
        self.main_view == MainView::Workspace
            && self.focus_mode
            && !self.gate_visible()
            && self.nav == 0
            && is_focus_tab(self.tab)
            && self.host().is_some()
    }

    /// New-tab page opened from focus mode: the slim bar stays,
    /// the page takes the view's full-width slot.
    pub fn focus_new_tab(&self) -> bool {
        self.main_view == MainView::NewTab
            && self.focus_mode
            && !self.gate_visible()
            && self.nav == 0
            && is_focus_tab(self.tab)
            && self.host().is_some()
    }

    /// Whether F11 / Ctrl+Shift+F / Maximize may toggle focus
    /// from here: a focus view of a selected host in the
    /// workspace, or the new-tab page opened over focus mode
    /// (toggling there disarms focus under the page).
    pub fn focus_eligible(&self) -> bool {
        !self.gate_visible()
            && self.nav == 0
            && is_focus_tab(self.tab)
            && self.host().is_some()
            && (self.main_view == MainView::Workspace || self.focus_new_tab())
    }

    /// Keyboard focus after entering/leaving focus mode or
    /// switching its view: the terminal captures typing on the
    /// Terminal view; other views start from the root so their
    /// own keys (sort, arrows, F11, Escape) work immediately
    /// instead of landing in a collapsed control.
    fn focus_view_keyboard(&self, window: &mut Window, cx: &mut Context<Self>) {
        // Only a rendered terminal pane may take keyboard focus;
        // Terminal details (no session) keep the root.
        if self.tab == Tab::Terminal && self.active_session().is_some() {
            self.focus_terminal_pane(window, cx);
        } else {
            window.focus(&self.root_focus, cx);
        }
    }

    /// Toggle focus mode. Keyboard-initiated layout changes
    /// never animate. The PTY grid follows through the geometry
    /// watcher when the Terminal view (re)paints at its new size.
    pub fn toggle_focus_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.focus_mode && !self.focus_eligible() {
            return;
        }
        self.focus_mode = !self.focus_mode;
        self.last_escape_at = None;
        if self.focus_mode {
                        // The Snippets panel renders above the focus view
            // too (its toggle is in the focus bar), so entering
            // focus mode leaves it as it is.
        }
        self.focus_view_keyboard(window, cx);
        cx.notify();
    }

    /// Leave focus mode (Escape paths). Same keyboard hand-off
    /// as the toggle, so the view underneath keeps working.
    pub fn exit_focus_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_mode = false;
        self.last_escape_at = None;
        self.focus_view_keyboard(window, cx);
        cx.notify();
    }

    /// Switch the workspace view from the focus bar (or its
    /// keyboard equivalent) WITHOUT leaving focus mode. Files
    /// and Docker start loading for the shown host exactly as
    /// the segmented sub-tabs do; returning to Terminal
    /// repaints it at the focus size and the geometry watcher
    /// resizes the PTY to match.
    pub fn switch_focus_view(&mut self, tab: Tab, window: &mut Window, cx: &mut Context<Self>) {
        if !is_focus_tab(tab) {
            return;
        }
        self.tab = tab;
        self.last_escape_at = None;
        if tab == Tab::Files
            && let Some(host_id) = self.files_host_id()
        {
            self.ensure_files(host_id);
        }
        if tab == Tab::Docker
            && let Some(host_id) = self.docker_host_id()
        {
            self.ensure_docker(host_id);
        }
        self.focus_view_keyboard(window, cx);
        cx.notify();
    }

    /// Collapse/expand the left sidebar (toggle button or
    /// Ctrl+B). The choice persists in the encrypted vault
    /// settings; without an unlocked vault it is session-only
    /// (the gate covers the shell then anyway).
    pub fn toggle_sidebar(&mut self) {
        self.sidebar_collapsed = !self.sidebar_collapsed;
        if let Some(vault) = &mut self.vault {
            vault.data.settings.sidebar_collapsed = self.sidebar_collapsed;
            self.save_vault();
        }
    }

    /// Open/close the Snippets panel (top-bar Zap button,
    /// Escape closes). Panel content arrives with the snippets
    /// integration; this is the shell state + panel shell.
    pub fn toggle_snippets(&mut self) {
        self.snippets_open = !self.snippets_open;
        if self.snippets_open {
                    }
    }

    /// Whether the Inspector panel is switched on for the
    /// current tab (Docker and the ops tabs keep their own
    /// default-closed state; the rest share `inspector_open`).
    /// Width auto-collapse in the root render can still hide
    /// the panel on a narrow window.
    pub fn inspector_open_for_tab(&self) -> bool {
        if self.tab == Tab::Docker {
            self.docker_inspector_open
        } else if matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network) {
            self.ops_inspector_open
        } else {
            self.inspector_open
        }
    }

    /// Toggle the Inspector panel from the workspace-header
    /// button. Opening it lands in the host workspace, where
    /// the panel lives, so the control is never dead.
    pub fn toggle_inspector(&mut self) {
        if self.tab == Tab::Docker && self.nav == 0 {
            self.docker_inspector_open = !self.docker_inspector_open;
            if self.docker_inspector_open {
                self.main_view = MainView::Workspace;
            }
        } else if matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network) && self.nav == 0 {
            self.ops_inspector_open = !self.ops_inspector_open;
            if self.ops_inspector_open {
                self.main_view = MainView::Workspace;
            }
        } else {
            self.inspector_open = !self.inspector_open;
            if self.inspector_open {
                self.nav = 0;
                self.main_view = MainView::Workspace;
            }
        }
    }

    pub fn activate_nav(&mut self, i: usize) {
        // Leaving the host workspace (Hosts page included)
        // leaves focus mode with it — never armed underneath.
        self.focus_mode = false;
        self.main_view = if i == 0 {
            MainView::Hosts
        } else {
            MainView::Workspace
        };
        self.nav = i;
    }

    /// Open a workspace section from a keyboard chord (the
    /// sub-tabs set `tab` directly): always lands in the host
    /// workspace,
    /// whatever page was showing, so no route is dead. Switching
    /// between the four focus views (Ctrl+1..4) stays in focus
    /// mode; opening a non-focus section leaves it.
    pub fn open_tab(&mut self, tab: Tab) {
        if !is_focus_tab(tab) {
            self.focus_mode = false;
        }
        self.nav = 0;
        self.main_view = MainView::Workspace;
        self.tab = tab;
        self.last_escape_at = None;
        if tab == Tab::Files
            && let Some(host_id) = self.files_host_id()
        {
            self.ensure_files(host_id);
        }
        if tab == Tab::Docker
            && let Some(host_id) = self.docker_host_id()
        {
            self.ensure_docker(host_id);
        }
        if matches!(tab, Tab::Services | Tab::Logs | Tab::Network)
            && let Some(host_id) = self.ops_host_id()
        {
            self.ensure_ops(host_id);
        }
    }

    pub fn live_session_count(&self) -> usize {
        self.term_sessions.iter().filter(|s| s.is_live()).count()
    }

    /// Quit/close entry point (Ctrl+Q, window close button):
    /// confirm first while sessions are live (issue #74).
    pub fn request_quit(&mut self, cx: &mut Context<Self>) {
        let live = self.live_session_count();
        if live > 0 && !self.allow_close {
            self.confirm = Some(Confirm::QuitWithSessions(live));
            cx.notify();
        } else {
            self.allow_close = true;
            self.save_appearance();
            cx.quit();
        }
    }

    /// Open Settings at the shortcuts card (issue #75).
    pub fn open_shortcuts(&mut self, cx: &mut Context<Self>) {
        self.nav = 3;
        self.main_view = MainView::Workspace;
        self.focus_mode = false;
                cx.notify();
    }

    fn apply_confirm(&mut self, cx: &mut Context<Self>) {
        match self.confirm.take() {
            Some(Confirm::QuitWithSessions(_)) => {
                self.allow_close = true;
                self.save_appearance();
                cx.quit();
            }
            Some(Confirm::ForgetHostKey(hostname, port)) => {
                if let Some(vault) = &mut self.vault
                    && vault.data.forget_host_key(&hostname, port)
                {
                    self.save_vault();
                    self.status_message = Some(format!(
                        "Host key pin for {hostname}:{port} forgotten; next connection will ask again"
                    ));
                }
            }
            Some(Confirm::DeleteHost(id, name)) => {
                self.monitors.remove(&id);
                self.ops.remove(&id);
                if let Some(vault) = &mut self.vault {
                    match vault.data.delete_host(id) {
                        Ok(()) => {
                            self.save_vault();
                            self.host = 0;
                            self.reset_sessions();
                            self.status_message = Some(format!("Host {name} deleted"));
                        }
                        Err(e) => self.status_message = Some(e.to_string()),
                    }
                }
            }
            Some(Confirm::DeleteIdentity(id, name)) => {
                if let Some(vault) = &mut self.vault {
                    match vault.data.delete_identity(id) {
                        Ok(()) => {
                            self.save_vault();
                            self.status_message = Some(format!(
                                "Identity {name} deleted and detached from its hosts"
                            ));
                        }
                        Err(e) => self.status_message = Some(e.to_string()),
                    }
                }
            }
            Some(Confirm::DeleteGroup(id, name)) => {
                if let Some(vault) = &mut self.vault {
                    match vault.data.delete_group(id) {
                        Ok(()) => {
                            self.save_vault();
                            self.status_message =
                                Some(format!("Group {name} deleted; its hosts are ungrouped"));
                        }
                        Err(e) => self.status_message = Some(e.to_string()),
                    }
                }
            }
            Some(Confirm::DockerAction {
                host_id,
                container_id,
                container_name,
                action,
            }) => {
                self.docker_run_action(host_id, container_id, container_name, action);
            }
            Some(Confirm::DockerRemoveImage {
                host_id,
                reference,
                label,
                in_use_by,
                ..
            }) => {
                if in_use_by.is_empty() {
                    self.docker_run_resource_action(
                        host_id,
                        format!("Removing image {label}…"),
                        crate::session::DockerResourceAction::RemoveImage { reference, label },
                    );
                }
            }
            Some(Confirm::DockerRemoveVolume {
                host_id,
                name,
                in_use_by,
                ..
            }) => {
                if in_use_by.is_empty() {
                    self.docker_run_resource_action(
                        host_id,
                        format!("Removing volume {name}…"),
                        crate::session::DockerResourceAction::RemoveVolume { name },
                    );
                }
            }
            Some(Confirm::DockerRemoveNetwork {
                host_id,
                id,
                name,
                in_use_by,
            }) => {
                if in_use_by.is_empty() {
                    self.docker_run_resource_action(
                        host_id,
                        format!("Removing network {name}…"),
                        crate::session::DockerResourceAction::RemoveNetwork { id, name },
                    );
                }
            }
            Some(Confirm::DockerCompose {
                host_id,
                label,
                containers,
                action,
                project_networks,
            }) => {
                self.docker_run_resource_action(
                    host_id,
                    format!("{} {label}…", action.label()),
                    crate::session::DockerResourceAction::Compose {
                        label,
                        containers,
                        action,
                        project_networks,
                    },
                );
            }
            Some(Confirm::ServiceAction {
                host_id,
                unit,
                action,
            }) => {
                self.service_run_action(host_id, unit, action);
            }
            Some(Confirm::DeleteSnippet(id, name)) => {
                self.delete_snippet(id, &name);
            }
            Some(Confirm::GitAction { host_id, action }) => {
                self.git_run_action(host_id, action);
            }
            None => {}
        }
    }

    // ---------- vault lifecycle ----------

    /// Lock now: drop the decrypted data and zeroize the vault key.
    /// Re-mask every gate secret field (issue #34).
    pub fn reset_gate_visibility(&mut self) {
        self.gate_show_password = false;
        self.gate_show_confirm = false;
        self.gate_show_recovery = false;
    }

    pub fn lock_vault(&mut self) {
        self.snippets_open = false;
                self.close_all_sessions();
        self.vault = None;
        self.host_form = None;
        self.connect_prompt = None;
        self.identity_form = None;
        self.confirm = None;
        self.files.clear();
        self.docker.clear();
        self.ops.clear();
        self.ops_ui = crate::ops::OpsUi::default();
        self.snippets_ui = crate::snippets::SnippetsUi::default();
        self.sync_ui.reset_on_lock();
        self.docker_query.clear();
        self.docker_cursor = 0;
        self.docker_log_query.clear();
        self.docker_log_cursor = 0;
        self.docker_pull_query.clear();
        self.docker_pull_cursor = 0;
        self.docker_create = None;
        self.docker_prune = None;
        self.transfer_jobs.clear();
        self.pending_conflict = None;
        self.files_dialog = None;
        self.gate_password.zeroize();
        self.gate_cursor = 0;
        self.gate_cursor_field = usize::MAX;
        self.gate_confirm.zeroize();
        self.gate_recovery_input.zeroize();
        self.gate_error = None;
        self.gate_mode_recovery = false;
        self.reset_gate_visibility();
        self.main_view = MainView::Workspace;
        self.prev_view = MainView::Workspace;
        self.new_tab_query.clear();
        self.new_tab_cursor = 0;
        self.host = 0;
        self.reset_sessions();
    }

    /// Persist after a mutation. A save failure is reported, never hidden;
    /// the in-memory change stays visible so the user can retry by making
    /// another change or locking/unlocking to see what is on disk.
    pub fn save_vault(&mut self) {
        if let Some(vault) = &self.vault
            && let Err(e) = vault.save()
        {
            self.status_message = Some(format!("Could not save vault: {e}"));
            return;
        }
        // Offline-first: every mutation is already saved locally;
        // sync pushes the delta in the background when signed in.
        self.sync_schedule(false);
    }


    /// Append to the local audit log (device-local, in the vault).
    pub(crate) fn audit(
        &mut self,
        action: veyhost_core::resilience::AuditAction,
        host_id: Option<Uuid>,
        detail: &str,
    ) {
        if let Some(vault) = &mut self.vault {
            vault.data.audit_log.record(action, host_id, detail);
            self.save_vault();
        }
    }

    /// Persist the current tab arrangement for session restore.
    pub(crate) fn save_workspace(&mut self) {
        let tabs: Vec<veyhost_core::WorkspaceTab> = self
            .term_sessions
            .iter()
            .filter(|t| t.is_shell())
            .map(|t| veyhost_core::WorkspaceTab::Terminal { host_id: t.host_id })
            .collect();
        if tabs.is_empty() {
            if let Some(vault) = &mut self.vault
                && vault.data.workspace.is_some()
            {
                vault.data.workspace = None;
                self.save_vault();
            }
            return;
        }
        let active_tab = self
            .active_session
            .and_then(|id| {
                self.term_sessions
                    .iter()
                    .filter(|t| t.is_shell())
                    .position(|t| t.id == id)
            })
            .unwrap_or(0);
        if let Some(vault) = &mut self.vault {
            vault.data.workspace = Some(veyhost_core::Workspace {
                id: vault
                    .data
                    .workspace
                    .as_ref()
                    .map(|w| w.id)
                    .unwrap_or_else(Uuid::new_v4),
                name: "main".into(),
                tabs,
                active_tab,
            });
            self.save_vault();
        }
    }

    /// Restore saved tabs once after unlock (parity item 2).
    pub(crate) fn restore_workspace(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.workspace_restored {
            return;
        }
        self.workspace_restored = true;
        let Some(workspace) = self
            .vault
            .as_ref()
            .and_then(|v| v.data.workspace.clone())
        else {
            return;
        };
        let host_ids: Vec<Uuid> = self
            .vault
            .as_ref()
            .map(|v| v.data.hosts.iter().map(|h| h.id).collect())
            .unwrap_or_default();
        let Some(restored) =
            veyhost_core::resilience::restorable_workspace(&workspace, |id| {
                host_ids.contains(&id)
            })
        else {
            return;
        };
        let mut seen = std::collections::HashSet::new();
        for tab in &restored.tabs {
            if let veyhost_core::WorkspaceTab::Terminal { host_id } = tab
                && seen.insert(*host_id)
            {
                self.connect_host(*host_id, window, cx);
            }
        }
        if !seen.is_empty() {
            self.status_message = Some(format!(
                "Restoring {} session(s) from last time",
                seen.len()
            ));
        }
    }

    /// Import hosts + tunnels from ~/.ssh/config (parity item 4).
    /// Existing name+hostname pairs are skipped; jump aliases are
    /// resolved after all hosts exist; forwards become tunnel rules.
    pub(crate) fn import_ssh_config(&mut self) {
        let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        else {
            self.status_message = Some("Could not find your home directory".into());
            return;
        };
        let path = std::path::PathBuf::from(home).join(".ssh").join("config");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) => {
                self.status_message = Some(format!("No readable {}: {e}", path.display()));
                return;
            }
        };
        let import = veyhost_core::ssh_config::parse_ssh_config(&text);
        let Some(vault) = &mut self.vault else {
            self.status_message = Some("Unlock your vault first".into());
            return;
        };
        let mut created = 0usize;
        let mut skipped = 0usize;
        let mut tunnels_created = 0usize;
        for imported in &import.hosts {
            if vault
                .data
                .hosts
                .iter()
                .any(|h| h.name == imported.name && h.hostname == imported.hostname)
            {
                skipped += 1;
                continue;
            }
            let draft = veyhost_store::HostDraft {
                name: imported.name.clone(),
                hostname: imported.hostname.clone(),
                port: imported.port.to_string(),
                username: imported.username.clone().unwrap_or_default(),
                group: String::new(),
                tags: String::new(),
                identity_id: None,
            };
            match vault.data.add_host(&draft) {
                Ok(host_id) => {
                    created += 1;
                    let vault_id = vault.data.vault.id;
                    if let Some(host) = vault.data.hosts.iter_mut().find(|h| h.id == host_id) {
                        host.agent_forwarding = imported.forward_agent;
                        if imported.keepalive_secs.is_some() {
                            host.keepalive_secs = imported.keepalive_secs;
                        }
                    }
                    for forward in &imported.forwards {
                        let rule = veyhost_core::TunnelRule {
                            id: Uuid::new_v4(),
                            vault_id,
                            host_id,
                            name: format!("{} import", imported.name),
                            kind: forward.kind,
                            listen_host: forward.listen_host.clone(),
                            listen_port: forward.listen_port,
                            destination_host: forward.destination_host.clone(),
                            destination_port: forward.destination_port,
                            auto_start: false,
                        };
                        if vault.data.upsert_tunnel(rule).is_ok() {
                            tunnels_created += 1;
                        }
                    }
                }
                Err(_) => skipped += 1,
            }
        }
        // Resolve ProxyJump aliases to host ids (nearest first:
        // imported list is first-hop-first, so reverse).
        for imported in &import.hosts {
            if imported.proxy_jump.is_empty() {
                continue;
            }
            let jump_ids: Vec<Uuid> = imported
                .proxy_jump
                .iter()
                .rev()
                .filter_map(|alias| {
                    vault
                        .data
                        .hosts
                        .iter()
                        .find(|h| &h.name == alias)
                        .map(|h| h.id)
                })
                .collect();
            if let Some(host) = vault
                .data
                .hosts
                .iter_mut()
                .find(|h| h.name == imported.name && h.hostname == imported.hostname)
            {
                host.jump_host_ids = jump_ids;
            }
        }
        self.save_vault();
        self.status_message = Some(format!(
            "ssh_config import: {created} host(s) added, {skipped} skipped, {tunnels_created} tunnel(s){}",
            if import.warnings.is_empty() {
                String::new()
            } else {
                format!(" · {} warning(s): {}", import.warnings.len(), import.warnings[0])
            }
        ));
    }

    /// Export hosts + tunnels to ~/veyhost-ssh-config.txt.
    pub(crate) fn export_ssh_config(&mut self) {
        let Some(vault) = &self.vault else { return };
        let text = veyhost_core::ssh_config::export_ssh_config(
            &vault.data.hosts,
            &vault.data.tunnels,
        );
        let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        else {
            return;
        };
        let path = std::path::PathBuf::from(home).join("veyhost-ssh-config.txt");
        match std::fs::write(&path, text) {
            Ok(()) => {
                self.status_message = Some(format!("Exported to {}", path.display()));
            }
            Err(e) => {
                self.status_message = Some(format!("Export failed: {e}"));
            }
        }
    }

    fn reset_sessions(&mut self) {
        let len = self.hosts().len();
        self.sessions = if len > 0 {
            vec![self.host.min(len - 1)]
        } else {
            Vec::new()
        };
    }

    fn select_host_id(&mut self, id: Uuid) {
        if let Some(i) = self.hosts().iter().position(|h| h.id == Some(id)) {
            self.host = i;
            self.sessions = vec![i];
        }
    }

    fn after_unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.vault_exists = true;
        self.gate_error = None;
        self.gate_busy = false;
        self.last_activity = Instant::now();
        self.host = 0;
        self.reset_sessions();
        // Persisted preferences win, except the dev affordances.
        if let Some(vault) = &self.vault {
            if std::env::var("VEYHOST_HOSTS_VIEW").is_err() {
                self.hosts_view = vault.data.settings.hosts_view;
            }
            if std::env::var("VEYHOST_SIDEBAR").is_err() {
                self.sidebar_collapsed = vault.data.settings.sidebar_collapsed;
            }
        }
        // Landing after unlock is the hosts grid, unless a view
        // was requested (VEYHOST_VIEW) or a dev auto-connect is
        // about to take over the workspace.
        if self.main_view != MainView::NewTab
            && std::env::var("VEYHOST_VIEW").is_err()
            && dev_connect_name().is_none()
        {
            self.main_view = MainView::Hosts;
            self.prev_view = MainView::Hosts;
        }
        self.restore_workspace(window, cx);
        if let Some(open) = self.pending_open.take() {
            match open.as_str() {
                "add-host" => self.open_add_host(),
                "add-identity" => self.open_add_identity(),
                // Issue #3 form kinds, for screenshot verification.
                "add-identity-certificate" => {
                    self.open_add_identity();
                    if let Some(form) = &mut self.identity_form {
                        form.kind = crate::forms::IdentityKind::Certificate;
                    }
                }
                "add-identity-security-key" => {
                    self.open_add_identity();
                    if let Some(form) = &mut self.identity_form {
                        form.kind = crate::forms::IdentityKind::SecurityKey;
                    }
                }
                _ => {}
            }
        }
        // Sync: prefill the Settings form, pull/push deltas and load
        // the device list when signed in (all background).
        self.sync_prefill();
        if self.vault.as_ref().is_some_and(|v| v.data.sync.signed_in()) {
            self.sync_schedule(true);
        }
        // Dev/screenshot affordance (debug builds only): auto-connect
        // a named host in a throwaway vault. In release
        // `dev_connect_name()` is always `None`.
        if let Some(name) = dev_connect_name()
            && let Some(host_id) = self
                .vault
                .as_ref()
                .and_then(|v| v.data.hosts.iter().find(|h| h.name == name).map(|h| h.id))
        {
            self.connect_host(host_id, window, cx);
        }
        // Dev/screenshot terminal setup (local/split/broadcast/
        // search/record/replay) after any dev auto-connect.
        self.dev_terminal_setup(window, cx);
    }

    /// Create or unlock, with Argon2id on a background thread so the UI
    /// never freezes (rust-ui skill: no I/O or heavy CPU on the UI thread).
    pub fn submit_gate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.gate_busy {
            return;
        }
        // Submitting re-masks, success or failure (issue #34):
        // the fields are taken below, and a retry starts masked.
        self.reset_gate_visibility();
        let creating = !self.vault_exists;
        let recovery_mode = self.gate_mode_recovery && !creating;
        // Zeroizing (#58): the taken buffers scrub on drop,
        // including the early-return validation paths.
        let password = Zeroizing::new(std::mem::take(&mut self.gate_password));
        let confirm = Zeroizing::new(std::mem::take(&mut self.gate_confirm));
        let recovery_input = Zeroizing::new(std::mem::take(&mut self.gate_recovery_input));
        if creating {
            if password.chars().count() < veyhost_store::MIN_MASTER_PASSWORD_LEN {
                self.gate_error = Some(format!(
                    "Master password must be at least {} characters.",
                    veyhost_store::MIN_MASTER_PASSWORD_LEN
                ));
                return;
            }
            if *password != *confirm {
                self.gate_error = Some("The two passwords do not match.".into());
                return;
            }
        } else if recovery_mode {
            if recovery_input.trim().is_empty() {
                self.gate_error = Some("Enter the recovery key.".into());
                return;
            }
        } else if password.is_empty() {
            self.gate_error = Some("Enter your master password.".into());
            return;
        }
        self.gate_busy = true;
        self.gate_error = None;
        let path = self.vault_path.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    if creating {
                        create_vault(&path, &password)
                            .map(|(vault, recovery)| (vault, Some(recovery)))
                    } else if recovery_mode {
                        unlock_vault_with_recovery(&path, &recovery_input)
                            .map(|vault| (vault, None))
                    } else {
                        unlock_vault(&path, &password).map(|vault| (vault, None))
                    }
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.gate_busy = false;
                match result {
                    Ok((vault, recovery)) => {
                        this.vault = Some(Box::new(vault));
                        this.recovery_to_show = recovery;
                        this.status_message = Some("Vault unlocked".into());
                        this.after_unlock(window, cx);
                    }
                    Err(e) => {
                        this.gate_error = Some(match e {
                            veyhost_store::StoreError::WrongPassword => {
                                if recovery_mode {
                                    "That recovery key does not unlock this vault.".into()
                                } else {
                                    "Wrong master password. Try again, or use the recovery key."
                                        .into()
                                }
                            }
                            other => other.to_string(),
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ---------- host / identity forms ----------

    pub fn open_add_host(&mut self) {
        if self.vault.is_none() {
            self.status_message = Some("Unlock your vault first".into());
            return;
        }
        self.host_form = Some(HostForm::new());
    }

    pub fn open_edit_host(&mut self, id: Uuid) {
        if let Some(vault) = &self.vault
            && let Some(host) = vault.data.host(id)
            && !vault.data.can_edit_vault(host.vault_id)
        {
            // Viewer team host (#24): read-only everywhere, not
            // just on the card that hides the edit button.
            self.status_message = Some(format!(
                "{} is shared with you read-only ({}); editing needs Editor access.",
                host.name,
                vault
                    .data
                    .team_badge(host.vault_id)
                    .unwrap_or_else(|| "team vault".into())
            ));
            return;
        }
        if let Some(vault) = &self.vault
            && let Some(host) = vault.data.host(id)
        {
            let draft = HostDraft::from_host(&vault.data, host);
            let identity = vault.data.identity(draft.identity_id);
            // Show the current auth method as the selected mode;
            // secrets are never prefilled (empty = keep stored).
            let auth_mode = match identity.map(|i| &i.auth) {
                Some(veyhost_core::AuthMethod::Password { .. }) => HostAuthMode::Password,
                Some(veyhost_core::AuthMethod::PrivateKey { .. }) => HostAuthMode::PrivateKey,
                Some(_) => HostAuthMode::Identity,
                None => HostAuthMode::None,
            };
            let mut form = HostForm::new();
            form.editing = Some(id);
            form.fields = [
                draft.name,
                draft.hostname,
                draft.port,
                // The identity's username is the login; show it
                // even when the host override is empty.
                if draft.username.is_empty() {
                    identity.map(|i| i.username.clone()).unwrap_or_default()
                } else {
                    draft.username
                },
                draft.group,
                draft.tags,
            ];
            form.auth_mode = auth_mode;
            form.identity_id = draft.identity_id;
            form.original_identity_id = draft.identity_id;
            self.host_form = Some(form);
        }
    }

    pub fn submit_host_form(&mut self) {
        // Submitting re-masks secrets, even if validation keeps
        // the form open (issue #34).
        if let Some(form) = &mut self.host_form {
            form.show_password = false;
            form.show_passphrase = false;
        }
        let Some(form) = &self.host_form else { return };
        if form.generated_public.is_some() {
            self.host_form = None;
            return;
        }
        let editing = form.editing;
        let auth_mode = form.auth_mode;
        let username = form.fields[3].trim().to_string();
        let host_name = form.fields[0].trim().to_string();
        let hostname = form.fields[1].trim().to_string();
        // Validate the host basics before creating any identity,
        // so a rejected form never leaves an orphan credential.
        let basic_error = if host_name.is_empty() {
            Some("Host name is required.")
        } else if hostname.is_empty() || hostname.contains(char::is_whitespace) {
            Some("Address (hostname or IP, no spaces) is required.")
        } else if form.fields[2]
            .trim()
            .parse::<u16>()
            .map(|port| port == 0)
            .unwrap_or(true)
        {
            Some("Port must be a number from 1 to 65535.")
        } else if matches!(auth_mode, HostAuthMode::Password | HostAuthMode::PrivateKey)
            && username.is_empty()
        {
            Some("User is required for password/key authentication.")
        } else {
            None
        };
        if let Some(error) = basic_error {
            if let Some(form) = &mut self.host_form {
                form.error = Some(error.into());
            }
            return;
        }

        // Resolve the Authentication section into an identity id,
        // creating/updating/forking the vault identity behind the
        // scenes for inline credentials. The credential lands in
        // the host's vault (personal, or the team vault for a
        // shared host edited as Editor).
        let form_vault_id = self
            .vault
            .as_ref()
            .map(|vault| {
                editing
                    .and_then(|id| vault.data.host(id))
                    .map(|host| host.vault_id)
                    .unwrap_or(vault.data.vault.id)
            })
            .unwrap_or_default();
        let original_identity_id = form.original_identity_id;
        let suggested_name = format!("{username}@{hostname}");
        let mut generated_public = None;
        let mut forked = false;
        let identity_result: Result<Option<Uuid>, String> = match auth_mode {
            HostAuthMode::None => Ok(None),
            HostAuthMode::Identity => match form.identity_id {
                Some(id) => Ok(Some(id)),
                None => Err(
                    "Choose a saved identity, or switch to Password / Private key / None.".into(),
                ),
            },
            HostAuthMode::Password => {
                let password = form.password.clone();
                let has_stored = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.data.identity(original_identity_id))
                    .is_some_and(|i| matches!(i.auth, veyhost_core::AuthMethod::Password { .. }));
                if password.is_empty() && !has_stored {
                    Err("Enter a password, or choose None to be asked when connecting.".into())
                } else {
                    match &mut self.vault {
                        Some(vault) => vault
                            .data
                            .upsert_host_credential(
                                form_vault_id,
                                original_identity_id,
                                editing,
                                &suggested_name,
                                &username,
                                IdentityAuthDraft::Password { password },
                            )
                            .map(|(id, was_forked)| {
                                forked = was_forked;
                                Some(id)
                            })
                            .map_err(|e| e.to_string()),
                        None => Err("Unlock your vault first.".into()),
                    }
                }
            }
            HostAuthMode::PrivateKey => {
                let passphrase = if form.key_passphrase.is_empty() {
                    None
                } else {
                    Some(form.key_passphrase.clone())
                };
                let stored_key = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.data.identity(original_identity_id))
                    .and_then(|i| match &i.auth {
                        veyhost_core::AuthMethod::PrivateKey {
                            key_pem,
                            passphrase,
                        } => Some((key_pem.clone(), passphrase.clone())),
                        _ => None,
                    });
                let key_material: Result<(String, Option<String>), String> = match form.key_source {
                    HostKeySource::ImportFile => {
                        if form.key_path.trim().is_empty() {
                            stored_key.ok_or_else(|| {
                                "Enter the private key file path, paste a key, or generate one."
                                    .to_string()
                            })
                        } else {
                            let path = expand_home(form.key_path.trim());
                            import_private_key_file(&path, passphrase.as_deref())
                                .map(|pem| (pem.to_string(), passphrase.clone()))
                                .map_err(|e| e.to_string())
                        }
                    }
                    HostKeySource::Paste => {
                        if form.key_text.trim().is_empty() {
                            stored_key.ok_or_else(|| {
                                "Paste the private key PEM, import a file, or generate one."
                                    .to_string()
                            })
                        } else {
                            veyhost_store::validate_private_key_pem(
                                form.key_text.trim(),
                                passphrase.as_deref(),
                            )
                            .map(|()| (form.key_text.trim().to_string(), passphrase.clone()))
                            .map_err(|e| e.to_string())
                        }
                    }
                    HostKeySource::Generate => {
                        let comment = format!("{username}@veyhost");
                        generate_ed25519(&comment, passphrase.as_deref())
                            .map(|generated| {
                                generated_public = Some(generated.public_openssh.clone());
                                (generated.private_pem.to_string(), passphrase.clone())
                            })
                            .map_err(|e| e.to_string())
                    }
                };
                match key_material {
                    Ok((key_pem, key_passphrase)) => match &mut self.vault {
                        Some(vault) => vault
                            .data
                            .upsert_host_credential(
                                form_vault_id,
                                original_identity_id,
                                editing,
                                &suggested_name,
                                &username,
                                IdentityAuthDraft::PrivateKey {
                                    key_pem,
                                    passphrase: key_passphrase,
                                },
                            )
                            .map(|(id, was_forked)| {
                                forked = was_forked;
                                Some(id)
                            })
                            .map_err(|e| e.to_string()),
                        None => Err("Unlock your vault first.".into()),
                    },
                    Err(error) => Err(error),
                }
            }
        };
        let identity_id = match identity_result {
            Ok(id) => id,
            Err(error) => {
                if let Some(form) = &mut self.host_form {
                    form.error = Some(error);
                }
                return;
            }
        };

        let Some(form) = &self.host_form else { return };
        let draft = HostDraft {
            name: form.fields[0].clone(),
            hostname: form.fields[1].clone(),
            port: form.fields[2].clone(),
            username: form.fields[3].clone(),
            group: form.fields[4].clone(),
            tags: form.fields[5].clone(),
            identity_id,
        };
        let Some(vault) = &mut self.vault else { return };
        let result = match editing {
            Some(id) => vault.data.update_host(id, &draft).map(|()| id),
            None => vault.data.add_host(&draft),
        };
        match result {
            Ok(id) => {
                self.save_vault();
                self.nav = 0;
                self.select_host_id(id);
                self.status_message = Some(match (editing.is_some(), forked) {
                    (true, true) => format!(
                        "Host {} saved — credential forked for this host only (the shared identity is unchanged)",
                        draft.name.trim()
                    ),
                    (true, false) => format!("Host {} saved", draft.name.trim()),
                    (false, _) => format!("Host {} added to your vault", draft.name.trim()),
                });
                if let Some(public) = generated_public {
                    // Keep the dialog open to show/copy the key.
                    if let Some(form) = &mut self.host_form {
                        form.generated_public = Some(public);
                        form.error = None;
                        form.password.zeroize();
                        form.key_text.zeroize();
                        form.key_passphrase.zeroize();
                    }
                } else {
                    self.host_form = None;
                }
            }
            Err(e) => {
                if let Some(form) = &mut self.host_form {
                    form.error = Some(e.to_string());
                }
            }
        }
    }

    pub fn open_add_identity(&mut self) {
        if self.vault.is_none() {
            self.status_message = Some("Unlock your vault first".into());
            return;
        }
        self.identity_form = Some(IdentityForm::new());
    }

    pub fn open_edit_identity(&mut self, id: Uuid) {
        if let Some(vault) = &self.vault
            && let Some(identity) = vault.data.identity(Some(id))
            && !vault.data.can_edit_vault(identity.vault_id)
        {
            self.status_message = Some(format!(
                "{} is shared with you read-only; editing needs Editor access.",
                identity.name
            ));
            return;
        }
        if let Some(vault) = &self.vault
            && let Some(identity) = vault.data.identity(Some(id))
        {
            let kind = match &identity.auth {
                veyhost_core::AuthMethod::PrivateKey { .. } => IdentityKind::KeyFile,
                veyhost_core::AuthMethod::Certificate { .. } => IdentityKind::Certificate,
                veyhost_core::AuthMethod::SecurityKey { .. } => IdentityKind::SecurityKey,
                _ => IdentityKind::Password,
            };
            let mut form = IdentityForm::new();
            form.editing = Some(id);
            form.kind = kind;
            form.fields[0] = identity.name.clone();
            form.fields[1] = identity.username.clone();
            // Secrets are never prefilled into the form.
            self.identity_form = Some(form);
        }
    }

    pub fn submit_identity_form(&mut self) {
        if let Some(form) = &mut self.identity_form {
            form.show_secret = false;
        }
        let Some(form) = &self.identity_form else {
            return;
        };
        let name = form.fields[0].clone();
        let username = form.fields[1].clone();
        let secret = Zeroizing::new(form.fields[2].clone());
        let editing = form.editing;
        // Resolve key material first; generation/import errors stay inline.
        let mut generated_public = None;
        let auth = match form.kind {
            IdentityKind::Password => IdentityAuthDraft::Password {
                password: (*secret).clone(),
            },
            IdentityKind::KeyFile => {
                if editing.is_some() && form.fields[3].trim().is_empty() {
                    // Editing name/username only: keep stored key material.
                    // AuthMethod zeroizes on drop (#58): match by
                    // reference and clone the fields out.
                    match self
                        .vault
                        .as_ref()
                        .and_then(|v| v.data.identity(editing))
                        .map(|i| &i.auth)
                    {
                        Some(veyhost_core::AuthMethod::PrivateKey {
                            key_pem,
                            passphrase,
                        }) => IdentityAuthDraft::PrivateKey {
                            key_pem: key_pem.clone(),
                            passphrase: passphrase.clone(),
                        },
                        _ => {
                            if let Some(form) = &mut self.identity_form {
                                form.error = Some(
                                    "Enter the private key file path to replace the key.".into(),
                                );
                            }
                            return;
                        }
                    }
                } else {
                    let raw_path = form.fields[3].trim().to_string();
                    let path = expand_home(&raw_path);
                    match import_private_key_file(
                        &path,
                        if secret.is_empty() {
                            None
                        } else {
                            Some(secret.as_str())
                        },
                    ) {
                        Ok(pem) => IdentityAuthDraft::PrivateKey {
                            key_pem: pem.to_string(),
                            passphrase: if secret.is_empty() {
                                None
                            } else {
                                Some((*secret).clone())
                            },
                        },
                        Err(e) => {
                            if let Some(form) = &mut self.identity_form {
                                form.error = Some(e.to_string());
                            }
                            return;
                        }
                    }
                }
            }
            IdentityKind::Certificate | IdentityKind::SecurityKey => {
                let security_key = form.kind == IdentityKind::SecurityKey;
                let key_path = form.fields[3].trim().to_string();
                let cert_path = form.fields[5].trim().to_string();
                if editing.is_some() && key_path.is_empty() && cert_path.is_empty() {
                    // Editing name/username only: keep stored material.
                    match self
                        .vault
                        .as_ref()
                        .and_then(|v| v.data.identity(editing))
                        .map(|i| &i.auth)
                    {
                        Some(veyhost_core::AuthMethod::Certificate {
                            key_pem,
                            certificate,
                            passphrase,
                        }) if !security_key => IdentityAuthDraft::Certificate {
                            key_pem: key_pem.clone(),
                            certificate: certificate.clone(),
                            passphrase: passphrase.clone(),
                        },
                        Some(veyhost_core::AuthMethod::SecurityKey {
                            key_pem,
                            passphrase,
                            certificate,
                        }) if security_key => IdentityAuthDraft::SecurityKey {
                            key_pem: key_pem.clone(),
                            passphrase: passphrase.clone(),
                            certificate: certificate.clone(),
                        },
                        _ => {
                            if let Some(form) = &mut self.identity_form {
                                form.error = Some(
                                    "Enter the key file path (and certificate path) to replace the stored material."
                                        .into(),
                                );
                            }
                            return;
                        }
                    }
                } else {
                    if key_path.is_empty() || (!security_key && cert_path.is_empty()) {
                        if let Some(form) = &mut self.identity_form {
                            form.error = Some(if security_key {
                                "Enter the security-key file path (e.g. ~/.ssh/id_ed25519_sk)."
                                    .into()
                            } else {
                                "Enter both the private key and certificate file paths.".into()
                            });
                        }
                        return;
                    }
                    let passphrase = if secret.is_empty() {
                        None
                    } else {
                        Some((*secret).clone())
                    };
                    let key_pem = match import_private_key_file(
                        &expand_home(&key_path),
                        passphrase.as_deref(),
                    ) {
                        Ok(pem) => pem.to_string(),
                        Err(e) => {
                            if let Some(form) = &mut self.identity_form {
                                form.error = Some(e.to_string());
                            }
                            return;
                        }
                    };
                    let certificate = if cert_path.is_empty() {
                        None
                    } else {
                        match import_certificate_file(&expand_home(&cert_path)) {
                            Ok(text) => Some(text),
                            Err(e) => {
                                if let Some(form) = &mut self.identity_form {
                                    form.error = Some(e.to_string());
                                }
                                return;
                            }
                        }
                    };
                    if security_key {
                        IdentityAuthDraft::SecurityKey {
                            key_pem,
                            passphrase,
                            certificate,
                        }
                    } else {
                        IdentityAuthDraft::Certificate {
                            key_pem,
                            certificate: certificate.expect("checked non-empty above"),
                            passphrase,
                        }
                    }
                }
            }
            IdentityKind::Generate => {
                let comment = if form.fields[4].trim().is_empty() {
                    format!("{}@veyhost", username.trim())
                } else {
                    form.fields[4].trim().to_string()
                };
                match generate_ed25519(
                    &comment,
                    if secret.is_empty() {
                        None
                    } else {
                        Some(secret.as_str())
                    },
                ) {
                    Ok(generated) => {
                        generated_public = Some(generated.public_openssh.clone());
                        IdentityAuthDraft::PrivateKey {
                            key_pem: generated.private_pem.to_string(),
                            passphrase: if secret.is_empty() {
                                None
                            } else {
                                Some((*secret).clone())
                            },
                        }
                    }
                    Err(e) => {
                        if let Some(form) = &mut self.identity_form {
                            form.error = Some(e.to_string());
                        }
                        return;
                    }
                }
            }
        };
        let draft = IdentityDraft {
            name: name.clone(),
            username,
            auth,
        };
        let Some(vault) = &mut self.vault else { return };
        let result = match editing {
            Some(id) => vault.data.update_identity(id, &draft),
            None => vault.data.add_identity(&draft).map(|_| ()),
        };
        match result {
            Ok(()) => {
                self.save_vault();
                self.status_message = Some(format!("Identity {} saved in your vault", name.trim()));
                if let Some(public) = generated_public {
                    // Keep the dialog open to show/copy the public key.
                    if let Some(form) = &mut self.identity_form {
                        form.generated_public = Some(public);
                        form.error = None;
                        form.fields[2].zeroize();
                    }
                } else {
                    self.identity_form = None;
                }
            }
            Err(e) => {
                if let Some(form) = &mut self.identity_form {
                    form.error = Some(e.to_string());
                }
            }
        }
    }

    // ---------- real SSH sessions ----------

    pub fn active_session(&self) -> Option<&TermSession> {
        self.active_session
            .and_then(|id| self.term_sessions.iter().find(|t| t.id == id))
    }

    pub fn active_session_mut(&mut self) -> Option<&mut TermSession> {
        let id = self.active_session?;
        self.term_sessions.iter_mut().find(|t| t.id == id)
    }

    /// Quick session switching (Ctrl+Tab / Ctrl+Shift+Tab): cycle
    /// the title-bar session tabs without leaving the terminal.
    pub fn cycle_session(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        let ids: Vec<u64> = self.term_sessions.iter().map(|t| t.id).collect();
        let Some(next) = cycle_index(&ids, self.active_session, forward) else {
            return;
        };
        self.active_session = Some(next);
        self.reconcile_layout();
        self.nav = 0;
        // In focus mode Ctrl+Tab changes the host underneath the
        // current view (Monitor/Files/Docker follow the session);
        // outside it, cycling lands on the terminal as before.
        if !self.focus_active() {
            self.tab = Tab::Terminal;
        }
        self.main_view = MainView::Workspace;
        if let Some(session) = self.active_session() {
            let host_id = session.host_id;
            if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                self.host = i;
            }
        }
        if self.tab == Tab::Files
            && let Some(host_id) = self.files_host_id()
        {
            self.ensure_files(host_id);
        }
        if self.tab == Tab::Docker
            && let Some(host_id) = self.docker_host_id()
        {
            self.ensure_docker(host_id);
        }
        if matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network)
            && let Some(host_id) = self.ops_host_id()
        {
            self.ensure_ops(host_id);
        }
        self.focus_view_keyboard(window, cx);
        cx.notify();
    }

    pub fn sessions_for_host(&self, host_id: Uuid) -> Vec<&TermSession> {
        self.term_sessions
            .iter()
            .filter(|t| t.host_id == host_id)
            .collect()
    }

    fn close_all_sessions(&mut self) {
        for session in &self.term_sessions {
            session.request_close();
        }
        self.term_sessions.clear();
        // Vault lock: collectors die with their
        // connections and no stale metrics survive the lock.
        self.monitors.clear();
        self.docker.clear();
        self.selected_pid = None;
        self.active_session = None;
        self.focus_mode = false;
        // Dropping the replies counts as rejection in the workers.
        self.pending_host_keys.clear();
        self.term_selecting = None;
        // Stage 4 state dies with the sessions: layout, broadcast,
        // search, recordings and casts (a cast can contain session
        // output, so it must not survive a vault lock).
        self.term_layout = None;
        self.term_layout_focus = None;
        self.broadcast_on = false;
        self.broadcast_targets.clear();
        self.term_search_open = false;
        self.term_search_query.clear();
        self.recordings.clear();
        self.last_cast = None;
        self.replay = None;
        self.replay_last_tick = None;
        self.divider_drag = None;
    }

    /// Connect to a real host from the vault. Builds the hop chain
    /// (jump hosts first, target last) from vault records; every hop's
    /// pinned fingerprint travels with its parameters.
    pub fn connect_host(&mut self, host_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let _ = self.connect_host_with(host_id, window, cx, None);
    }

    /// Connect and return the new session id (`None` when a
    /// password prompt or an error intervened) — splits need it.
    pub fn connect_host_id(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<u64> {
        self.connect_host_with(host_id, window, cx, None)
    }

    /// Connect, optionally with a transient connect-time credential
    /// for one hop (typed in the password prompt, not saved).
    fn connect_host_with(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
        transient: Option<(Uuid, veyhost_core::Identity)>,
    ) -> Option<u64> {
        let Some(vault) = &self.vault else {
            self.status_message = Some("Unlock your vault first".into());
            return None;
        };
        // Walk the jump chain (nearest first in the record), guarding
        // against cycles and missing records.
        let mut chain: Vec<Uuid> = Vec::new();
        let mut current = Some(host_id);
        while let Some(id) = current {
            if chain.contains(&id) {
                self.status_message = Some("Jump host chain loops back on itself".into());
                return None;
            }
            chain.push(id);
            current = vault
                .data
                .host(id)
                .and_then(|h| h.jump_host_ids.first().copied());
        }
        chain.reverse(); // outermost jump first, target last

        let mut hops = Vec::new();
        for id in &chain {
            let Some(host) = vault.data.host(*id) else {
                self.status_message = Some("A host in the jump chain no longer exists".into());
                return None;
            };
            // No stored credential (or an "ask at connect"
            // identity) is not a dead end: prompt for the login
            // here, with the option to save it to the vault.
            let stored = vault.data.identity(host.identity_id).cloned();
            let needs_prompt = match &stored {
                None => true,
                Some(identity) => {
                    matches!(identity.auth, veyhost_core::AuthMethod::Interactive)
                }
            };
            let identity = if needs_prompt {
                match &transient {
                    Some((transient_host, identity)) if *transient_host == host.id => {
                        identity.clone()
                    }
                    _ => {
                        self.connect_prompt = Some(ConnectPrompt {
                            target_host_id: host_id,
                            credential_host_id: host.id,
                            host_name: host.name.clone(),
                            username: host
                                .username
                                .clone()
                                .or_else(|| stored.as_ref().map(|i| i.username.clone()))
                                .unwrap_or_default(),
                            password: String::new(),
                            show_password: false,
                            save_to_vault: true,
                            active: 1,
                            cursor: 0,
                            cursor_field: usize::MAX,
                            error: None,
                        });
                        return None;
                    }
                }
            } else {
                stored.expect("checked above")
            };
            let pinned = vault
                .data
                .known_host(&host.hostname, host.port)
                .map(|k| k.fingerprint_sha256.clone());
            match veyhost_ssh::ConnectParams::from_host_identity(host, &identity, pinned) {
                Ok(params) => hops.push(params),
                Err(e) => {
                    self.status_message = Some(e.user_message());
                    return None;
                }
            }
        }
        let target = vault.data.host(host_id).expect("checked in chain walk");
        let host_name = target.name.clone();
        let identity = vault.data.identity(target.identity_id);
        let username = identity
            .map(|i| i.username.clone())
            .or_else(|| {
                transient
                    .as_ref()
                    .filter(|(id, _)| *id == host_id)
                    .map(|(_, i)| i.username.clone())
            })
            .unwrap_or_default();
        let address_label = format!("{}@{}:{}", username, target.hostname, target.port);
        // Cached Docker socket for this host (issue #120): the
        // session tries it before any discovery probe.
        let docker_socket_path = target.docker_socket_path.clone();
        let (cols, rows) = self
            .active_session()
            .map(|s| (s.term.cols() as u32, s.term.rows() as u32))
            .unwrap_or((100, 30));
        let id = self.next_session_id;
        self.next_session_id += 1;
        let session = spawn_session(
            id,
            host_id,
            host_name.clone(),
            address_label,
            hops,
            docker_socket_path,
            cols,
            rows,
            self.session_event_tx.clone(),
        );
        self.term_sessions.push(session);
        self.active_session = Some(id);
        self.nav = 0;
        let was_workspace = self.main_view == MainView::Workspace;
        self.main_view = MainView::Workspace;
        // Connecting from the Monitor, Files or Docker view
        // (focus or normal) stays there: live metrics / the
        // remote pane / the daemon appear in place. From the
        // hosts page or new-tab page the terminal is the point,
        // whatever tab was last open underneath.
        if !was_workspace {
            self.tab = Tab::Terminal;
        }
        if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
            self.host = i;
        }
        self.status_message = Some(format!("Connecting to {host_name}…"));
        self.reconcile_layout();
        if self.tab == Tab::Terminal {
            self.focus_terminal_pane(window, cx);
        }
        Some(id)
    }

    /// Submit the connect-time password prompt: optionally save
    /// the credential to the vault (identity created/updated and
    /// attached to the host), then connect — with the transient
    /// credential when not saving.
    pub fn submit_connect_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(prompt) = &mut self.connect_prompt {
            prompt.show_password = false;
        }
        let Some(prompt) = &self.connect_prompt else {
            return;
        };
        let username = prompt.username.trim().to_string();
        let password = prompt.password.clone();
        if username.is_empty() || password.is_empty() {
            if let Some(prompt) = &mut self.connect_prompt {
                prompt.error = Some("Enter both the user and the password.".into());
                prompt.active = if username.is_empty() { 0 } else { 1 };
            }
            return;
        }
        let target_host_id = prompt.target_host_id;
        let credential_host_id = prompt.credential_host_id;
        let save = prompt.save_to_vault;
        self.connect_prompt = None;
        if save {
            let Some(vault) = &mut self.vault else { return };
            let Some(host) = vault.data.host(credential_host_id).cloned() else {
                return;
            };
            let suggested_name = format!("{username}@{}", host.hostname);
            // Same login already stored? Attach that identity
            // instead of storing the secret a second time.
            if let Some(reuse_id) = vault.data.find_reusable_password_identity(
                host.vault_id,
                &username,
                &password,
                host.identity_id,
            ) {
                let mut draft = HostDraft::from_host(&vault.data, &host);
                draft.username = username;
                draft.identity_id = Some(reuse_id);
                if let Err(e) = vault.data.update_host(credential_host_id, &draft) {
                    self.status_message = Some(format!("Could not save credential: {e}"));
                    return;
                }
                self.save_vault();
                self.status_message = Some(format!("Existing identity reused for {}", host.name));
                self.connect_host(target_host_id, window, cx);
                return;
            }
            match vault.data.upsert_host_credential(
                host.vault_id,
                host.identity_id,
                Some(credential_host_id),
                &suggested_name,
                &username,
                IdentityAuthDraft::Password { password },
            ) {
                Ok((identity_id, _forked)) => {
                    let mut draft = HostDraft::from_host(&vault.data, &host);
                    draft.username = username;
                    draft.identity_id = Some(identity_id);
                    if let Err(e) = vault.data.update_host(credential_host_id, &draft) {
                        self.status_message = Some(format!("Could not save credential: {e}"));
                        return;
                    }
                    self.save_vault();
                    self.status_message =
                        Some(format!("Credential saved to your vault for {}", host.name));
                }
                Err(e) => {
                    self.status_message = Some(format!("Could not save credential: {e}"));
                    return;
                }
            }
            self.connect_host(target_host_id, window, cx);
        } else {
            let Some(vault) = &self.vault else { return };
            let identity = match veyhost_core::Identity::new(
                vault.data.vault.id,
                "connect-time login",
                username,
                veyhost_core::AuthMethod::Password { password },
            ) {
                Ok(identity) => identity,
                Err(e) => {
                    self.status_message = Some(e.to_string());
                    return;
                }
            };
            self.connect_host_with(
                target_host_id,
                window,
                cx,
                Some((credential_host_id, identity)),
            );
        }
    }

    pub fn disconnect_session(&mut self, id: u64) {
        if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
            session.request_close();
            if session.is_live() {
                self.status_message = Some(format!("Disconnected from {}", session.host_name));
                session.state = SessionState::Disconnected(Some("Disconnected by you.".into()));
            }
        }
        self.release_monitor(id);
        self.release_files(id);
        self.release_docker(id);
        self.release_ops(id);
        self.release_snippet_runs(id);
    }

    pub fn close_session(&mut self, id: u64) {
        if let Some(session) = self.term_sessions.iter().find(|t| t.id == id) {
            session.request_close();
        }
        // A recording of a closing session is kept as the last cast.
        self.finalize_recording(id);
        self.broadcast_targets.remove(&id);
        self.release_monitor(id);
        self.release_files(id);
        self.release_docker(id);
        self.release_ops(id);
        self.release_snippet_runs(id);
        self.term_sessions.retain(|t| t.id != id);
        if let Some(layout) = self.term_layout.take() {
            self.term_layout = layout.remove(id);
        }
        if self.active_session == Some(id) {
            self.active_session = self
                .layout_leaves()
                .first()
                .copied()
                .or_else(|| self.term_sessions.last().map(|t| t.id));
            // Follow the session that took over, so the workspace
            // (and focus mode) shows the host that is now active.
            if let Some(session) = self.active_session() {
                let host_id = session.host_id;
                if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                    self.host = i;
                }
            }
        }
        // Terminal focus dies with its last session; Monitor/
        // Files/Docker focus stays up on the host's honest
        // not-connected state (the view switcher still works).
        if self.term_sessions.is_empty() && self.tab == Tab::Terminal {
            self.focus_mode = false;
        }
        self.pending_host_keys.remove_session(id);
        self.reconcile_layout();
        // Session restore follows tab closes too, not just connects.
        self.save_workspace();
    }

    /// Reconnect: replace a dead session in place with a fresh
    /// attempt to the same host (or a fresh local shell), keeping
    /// tab order and the pane it occupied.
    pub fn reconnect_session(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let Some(position) = self.term_sessions.iter().position(|t| t.id == id) else {
            return;
        };
        let (host_id, is_local) = {
            let session = &self.term_sessions[position];
            (session.host_id, session.is_local())
        };
        let new_id = if is_local {
            self.active_session = Some(id);
            let new_id = self.create_local_session();
            self.tab = Tab::Terminal;
            self.main_view = MainView::Workspace;
            Some(new_id)
        } else {
            self.connect_host_id(host_id, window, cx)
        };
        let Some(new_id) = new_id else {
            return;
        };
        // The new session takes over the old pane; closing the old
        // one then cannot collapse the layout under it.
        if let Some(layout) = &mut self.term_layout {
            layout.replace(id, new_id);
        }
        self.active_session = Some(new_id);
        self.close_session(id);
        self.active_session = Some(new_id);
        // Move the new session back to the old tab position.
        if let Some(at) = self.term_sessions.iter().position(|t| t.id == new_id) {
            let session = self.term_sessions.remove(at);
            let at = position.min(self.term_sessions.len());
            self.term_sessions.insert(at, session);
        }
        self.reconcile_layout();
        if self.tab == Tab::Terminal {
            self.focus_terminal_pane(window, cx);
        }
    }

    fn on_session_event(
        &mut self,
        event: SessionEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            SessionEvent::HostKeyPrompt { id, prompt, reply } => {
                if !self.term_sessions.iter().any(|t| t.id == id) {
                    let _ = reply.send(false);
                    return;
                }
                self.pending_host_keys.push(id, prompt, reply);
                #[cfg(debug_assertions)]
                if self.dev_trust_host_key {
                    // Dev/screenshot only: same pinning path as a
                    // click, for every queued prompt.
                    while !self.pending_host_keys.is_empty() {
                        self.decide_host_key(true);
                    }
                }
            }
            SessionEvent::ConnectLog { id, line } => {
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.push_connect_log(&line);
                }
            }
            SessionEvent::Connected { id } => {
                let host_id = self
                    .term_sessions
                    .iter()
                    .find(|t| t.id == id && t.is_shell())
                    .map(|t| t.host_id);
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.state = SessionState::Connected;
                    session.connected_at = Some(Instant::now());
                    session.send_resize(session.term.cols() as u32, session.term.rows() as u32);
                    self.status_message = Some(format!("Connected to {}", session.host_name));
                    if self.active_session == Some(id) && self.tab == Tab::Terminal {
                        self.focus_terminal_pane(window, cx);
                    }
                    #[cfg(debug_assertions)]
                    if self.dev_send.is_some() {
                        self.dev_send_at = Some(Instant::now() + Duration::from_millis(900));
                    }
                }
                // Recent connections: a successful shell connect
                // stamps the host in the encrypted vault (the
                // new-tab page reads it back). Exec-only sessions
                // (monitor/files/docker carriers) do not count.
                if let Some(host_id) = host_id
                    && let Some(vault) = &mut self.vault
                    && vault.data.record_connection(host_id, chrono::Utc::now())
                {
                    self.save_vault();
                }
                if let Some(host_id) = host_id {
                    self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
                    self.reconnect_attempts.remove(&host_id);
                    self.tunnels_auto_start(host_id, id);
                    self.audit(
                        veyhost_core::resilience::AuditAction::Connect,
                        Some(host_id),
                        "connected",
                    );
                    self.save_workspace();
                }
                // Agentless monitoring starts with the connection, on
                // its own exec channel; sidebar mini-bars and the
                // Monitor tab fill in as samples arrive.
                if let Some(host_id) = host_id {
                    self.ensure_monitor(id, host_id);
                    if self.tab == Tab::Files && self.files_host_id() == Some(host_id) {
                        self.ensure_files(host_id);
                    } else if let Some(files) = self.files.get_mut(&host_id)
                        && files.owner_session.is_none()
                    {
                        files.owner_session = Some(id);
                    }
                    // This host may be another workspace's SFTP
                    // peer (issue #124): adopt the session there
                    // too, and load its pane if that workspace is
                    // the one on screen.
                    for files in self.files.values_mut() {
                        if files.peer.host_id() == Some(host_id)
                            && files.peer_owner_session.is_none()
                        {
                            files.peer_owner_session = Some(id);
                        }
                    }
                    if self.tab == Tab::Files
                        && let Some(shown) = self.files_host_id()
                        && shown != host_id
                        && self
                            .files
                            .get(&shown)
                            .is_some_and(|f| f.peer.host_id() == Some(host_id))
                    {
                        self.ensure_files(shown);
                    }
                    if self.tab == Tab::Docker && self.docker_host_id() == Some(host_id) {
                        self.ensure_docker(host_id);
                    }
                    if matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network)
                        && self.ops_host_id() == Some(host_id)
                    {
                        self.ensure_ops(host_id);
                    }
                }
            }
            SessionEvent::TunnelState { rule_id, result } => match result {
                Ok(listen) => {
                    self.tunnels_ui.errors.remove(&rule_id);
                    self.tunnels_ui
                        .running
                        .insert(rule_id, (listen.clone(), 0, 0, 0, 0));
                    self.status_message = Some(format!("Tunnel listening on {listen}"));
                }
                Err(message) => {
                    self.tunnels_ui.running.remove(&rule_id);
                    if message != "stopped" {
                        self.tunnels_ui.errors.insert(rule_id, message);
                    }
                }
            },
            SessionEvent::TunnelStats {
                rule_id,
                bytes_up,
                bytes_down,
                connections,
                active,
            } => {
                if let Some(entry) = self.tunnels_ui.running.get_mut(&rule_id) {
                    entry.1 = bytes_up;
                    entry.2 = bytes_down;
                    entry.3 = connections;
                    entry.4 = active;
                }
            }
            SessionEvent::MonitorSample {
                id,
                host_id,
                sample,
            } => {
                if self.term_sessions.iter().any(|t| t.id == id)
                    && let Some(monitor) = self.monitors.get_mut(&host_id)
                    && monitor.owner_session == id
                {
                    // Distro detection (issue #35): the collector
                    // reads /etc/os-release on the same exec
                    // channel; record it in the vault so tiles
                    // show while offline. Saves only on change.
                    let detected = distro_from_facts(&sample.host);
                    let epoch = self.epoch;
                    monitor.on_sample(*sample, Instant::now(), epoch);
                    // Fleet alerts + persistent history (idea 1):
                    // fire-once threshold alerts, downsampled local
                    // history for forecast/why-slow.
                    if let Some(snapshot) = monitor.snapshot.clone() {
                        let host_name = self
                            .vault
                            .as_ref()
                            .and_then(|v| v.data.host(host_id))
                            .map(|h| h.name.clone())
                            .unwrap_or_else(|| "host".into());
                        let events = self.alert_engine.evaluate(
                            &host_name,
                            &snapshot,
                            &veyhost_monitor::fleet::AlertThresholds::default(),
                        );
                        for event in events {
                            self.status_message = Some(event.message);
                        }
                        let now_unix = chrono::Utc::now().timestamp();
                        let point = veyhost_monitor::fleet::StoredPoint {
                            unix_s: now_unix,
                            cpu_percent: snapshot.cpu_percent,
                            memory_percent: snapshot.mem.used_percent(),
                            disk_percent: snapshot
                                .headline_filesystem()
                                .map(|fs| fs.used_percent())
                                .unwrap_or(0.0),
                            load_per_core: if snapshot.core_count == 0 {
                                snapshot.load.one
                            } else {
                                snapshot.load.one / snapshot.core_count as f64
                            },
                        };
                        let history = self.host_history.entry(host_id).or_default();
                        history.push(point);
                        if history.len() > 2_000 {
                            *history = veyhost_monitor::fleet::downsample(
                                history,
                                60,
                                7 * 86_400,
                                now_unix,
                            );
                        }
                    }
                    if let Some(vault) = &mut self.vault
                        && vault.data.record_distro(host_id, detected)
                    {
                        self.save_vault();
                    }
                }
            }
            SessionEvent::MonitorError {
                id,
                host_id,
                message,
            } => {
                if let Some(monitor) = self.monitors.get_mut(&host_id)
                    && monitor.owner_session == id
                {
                    monitor.state = MonitorState::Error(message.clone());
                    if self.host().and_then(|h| h.id) == Some(host_id) {
                        self.status_message = Some(message);
                    }
                }
            }
            SessionEvent::MonitorClosed {
                id,
                host_id,
                reason,
            } => {
                if let Some(monitor) = self.monitors.get_mut(&host_id)
                    && monitor.owner_session == id
                    && monitor.state == MonitorState::Live
                {
                    monitor.state = MonitorState::Disconnected;
                    if self.host().and_then(|h| h.id) == Some(host_id)
                        && let Some(reason) = reason
                    {
                        self.status_message = Some(reason);
                    }
                }
            }
            SessionEvent::Output { id, bytes } => {
                self.record_output(id, &bytes);
                // Feed cap (audit section 2.3): queue the bytes and
                // feed at most 256 KiB now; the ticker drains the
                // rest frame by frame so input stays responsive
                // under an output flood.
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.pending_output.extend_from_slice(&bytes);
                    const MAX_PENDING: usize = 8 * 1024 * 1024;
                    if session.pending_output.len() > MAX_PENDING {
                        let excess = session.pending_output.len() - MAX_PENDING;
                        session.pending_output.drain(..excess);
                    }
                }
                self.drain_pending_output(id);
            }
            SessionEvent::ExitStatus { id, code } => {
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.exit_status = Some(code);
                }
            }
            SessionEvent::Closed { id, reason } => {
                self.finalize_recording(id);
                // Auto-reconnect: only for shell sessions that were
                // connected and dropped (reason present), bounded by
                // ReconnectPolicy; user-initiated close has no reason.
                let dropped_host = self
                    .term_sessions
                    .iter()
                    .find(|t| {
                        t.id == id
                            && t.is_shell()
                            && t.state == SessionState::Connected
                            && reason.is_some()
                    })
                    .map(|t| t.host_id);
                if let Some(host_id) = dropped_host {
                    let attempt = {
                        let entry = self.reconnect_attempts.entry(host_id).or_insert(0);
                        *entry += 1;
                        *entry
                    };
                    let policy = veyhost_core::resilience::ReconnectPolicy::default();
                    if let Some(delay) = policy.delay_for_attempt(attempt) {
                        self.reconnect_queue
                            .push((host_id, attempt, Instant::now() + delay));
                    }
                    // Tunnels on this host died with the connection.
                    let dead_rules: Vec<Uuid> = self
                        .vault
                        .as_ref()
                        .map(|v| {
                            v.data
                                .tunnels
                                .iter()
                                .filter(|t| t.host_id == host_id)
                                .map(|t| t.id)
                                .collect()
                        })
                        .unwrap_or_default();
                    for rule_id in dead_rules {
                        self.tunnels_ui.running.remove(&rule_id);
                    }
                    self.audit(
                        veyhost_core::resilience::AuditAction::Disconnect,
                        Some(host_id),
                        "connection dropped",
                    );
                }
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id)
                    && session.is_live()
                {
                    self.status_message = Some(match &reason {
                        Some(reason) => {
                            format!("Disconnected from {} — {reason}", session.host_name)
                        }
                        None => format!("Disconnected from {}", session.host_name),
                    });
                    session.state = SessionState::Disconnected(reason);
                }
                self.release_monitor(id);
                self.release_files(id);
                self.release_docker(id);
                self.release_ops(id);
                self.release_snippet_runs(id);
            }
            SessionEvent::Failed { id, message } => {
                self.finalize_recording(id);
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.state = SessionState::Failed(message.clone());
                    self.status_message = Some(message);
                }
                self.release_monitor(id);
                self.release_files(id);
                self.release_docker(id);
                self.release_ops(id);
                self.release_snippet_runs(id);
            }
            SessionEvent::FilesList {
                id,
                host_id,
                op,
                path,
                result,
            } => {
                // Route to the host's own remote pane and to any
                // workspace using this host as its SFTP peer
                // (issue #124). The op id guard in on_files_list
                // drops whichever copy was not asked for; listings
                // from a session carrying neither are ignored.
                let peer_workspaces: Vec<Uuid> = self
                    .files
                    .iter()
                    .filter(|(_, f)| {
                        f.peer.host_id() == Some(host_id) && f.peer_owner_session == Some(id)
                    })
                    .map(|(workspace, _)| *workspace)
                    .collect();
                if self
                    .files
                    .get(&host_id)
                    .is_some_and(|f| f.owner_session == Some(id))
                {
                    let own = match &result {
                        Ok(entries) => Ok(entries.clone()),
                        Err(message) => Err(message.clone()),
                    };
                    self.on_files_list(
                        host_id,
                        op,
                        path.clone(),
                        own,
                        crate::files::PaneSide::Remote,
                    );
                }
                for workspace in peer_workspaces {
                    let copy = match &result {
                        Ok(entries) => Ok(entries.clone()),
                        Err(message) => Err(message.clone()),
                    };
                    self.on_files_list(
                        workspace,
                        op,
                        path.clone(),
                        copy,
                        crate::files::PaneSide::Local,
                    );
                }
            }
            SessionEvent::FilesOpDone {
                id,
                host_id,
                message,
            } => {
                // Own pane + peer workspaces (issue #124), as
                // with listings. No op id here: refreshing both
                // panes is harmless, partial effects stay visible.
                let peer_workspaces: Vec<Uuid> = self
                    .files
                    .iter()
                    .filter(|(_, f)| {
                        f.peer.host_id() == Some(host_id) && f.peer_owner_session == Some(id)
                    })
                    .map(|(workspace, _)| *workspace)
                    .collect();
                if self
                    .files
                    .get(&host_id)
                    .is_some_and(|f| f.owner_session == Some(id))
                {
                    self.on_files_op_done(host_id, message.clone(), crate::files::PaneSide::Remote);
                }
                for workspace in peer_workspaces {
                    self.on_files_op_done(
                        workspace,
                        message.clone(),
                        crate::files::PaneSide::Local,
                    );
                }
            }
            SessionEvent::LocalFilesList {
                host_id,
                op,
                path,
                result,
            } => {
                self.on_files_list(host_id, op, path, result, crate::files::PaneSide::Local);
            }
            SessionEvent::LocalFilesOpDone { host_id, message } => {
                self.on_files_op_done(host_id, message, crate::files::PaneSide::Local);
            }
            SessionEvent::TransferProgress { job, progress } => {
                self.on_transfer_progress(job, progress);
            }
            SessionEvent::TransferConflict { job, info, reply } => {
                self.pending_conflict = Some(crate::files::PendingConflict {
                    job,
                    info,
                    reply,
                    apply_all: false,
                    rename_input: None,
                    rename_cursor: 0,
                });
            }
            SessionEvent::TransferDone {
                host_id,
                job,
                outcome,
            } => {
                self.on_transfer_done(host_id, job, outcome);
            }
            SessionEvent::EditStatus {
                host_id,
                edit,
                message,
                finished,
            } => {
                // The edit may belong to a workspace using this
                // host as peer (issue #124); find it by edit id.
                let owner = self.files.iter().find_map(|(workspace, files)| {
                    files
                        .edits
                        .iter()
                        .find(|(id, _, _)| *id == edit)
                        .map(|(_, _, side)| (*workspace, *side))
                });
                if finished {
                    for files in self.files.values_mut() {
                        files.edits.retain(|(id, _, _)| *id != edit);
                    }
                }
                let saved_back = message.starts_with("Saved ");
                self.status_message = Some(message);
                if saved_back {
                    let (workspace, side) =
                        owner.unwrap_or((host_id, crate::files::PaneSide::Remote));
                    self.files_refresh(workspace, side);
                }
            }
            SessionEvent::EditorLoaded { op, path, result } => {
                // Routed by op in the editor: the session's host
                // may be a workspace's SFTP peer (issue #124).
                self.on_editor_loaded(op, path, result);
            }
            SessionEvent::EditorSaved { op, path, result } => {
                self.on_editor_saved(op, path, result);
            }
            SessionEvent::DockerSnapshot {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_docker_snapshot(id, host_id, op, result);
            }
            SessionEvent::DockerSocketPath { host_id, path } => {
                // Persist the re-discovered (or cleared) Docker
                // socket in the host record (issue #120) so the
                // next reconnect skips the discovery probe. Saves
                // only on an actual change, like distro recording.
                if let Some(vault) = &mut self.vault
                    && vault.data.record_docker_socket(host_id, path)
                {
                    self.save_vault();
                }
            }
            SessionEvent::DockerActionDone {
                id,
                host_id,
                op,
                message,
            } => {
                self.on_docker_action_done(id, host_id, op, message);
            }
            SessionEvent::DockerInspect {
                id,
                host_id,
                op,
                container_id,
                result,
            } => {
                self.on_docker_inspect(id, host_id, op, container_id, result);
            }
            SessionEvent::DockerLogLine {
                id,
                host_id,
                op,
                line,
            } => {
                self.on_docker_log_line(id, host_id, op, line);
            }
            SessionEvent::DockerLogsEnded {
                id,
                host_id,
                op,
                error,
            } => {
                self.on_docker_logs_ended(id, host_id, op, error);
            }
            SessionEvent::DockerDaemonEvent { id, host_id, label } => {
                self.on_docker_daemon_event(id, host_id, label);
            }
            SessionEvent::DockerResources {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_docker_resources(id, host_id, op, result);
            }
            SessionEvent::DockerResourceDone {
                id,
                host_id,
                op,
                message,
            } => {
                self.on_docker_resource_done(id, host_id, op, message);
            }
            SessionEvent::DockerInspectResource {
                id,
                host_id,
                op,
                kind,
                resource_id,
                result,
            } => {
                self.on_docker_inspect_resource(id, host_id, op, kind, resource_id, result);
            }
            SessionEvent::DockerPullProgress {
                id,
                host_id,
                op,
                label,
                progress,
            } => {
                self.on_docker_pull_progress(id, host_id, op, label, progress);
            }
            SessionEvent::DockerPullDone {
                id,
                host_id,
                op,
                message,
            } => {
                self.on_docker_pull_done(id, host_id, op, message);
            }
            SessionEvent::OpsLogs {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_ops_logs(id, host_id, op, result);
            }
            SessionEvent::OpsLogEntry {
                id,
                host_id,
                op,
                entry,
            } => {
                self.on_ops_log_entry(id, host_id, op, entry);
            }
            SessionEvent::OpsLogStreamEnded {
                id,
                host_id,
                op,
                failure,
                error,
            } => {
                self.on_ops_log_stream_ended(id, host_id, op, failure, error);
            }
            SessionEvent::OpsNetwork {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_ops_network(id, host_id, op, result);
            }
            SessionEvent::OpsServices {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_ops_services(id, host_id, op, result);
            }
            SessionEvent::ServiceActionDone {
                id,
                host_id,
                op,
                unit,
                action,
                message,
            } => {
                self.on_service_action_done(id, host_id, op, unit, action, message);
            }
            SessionEvent::SnippetRunDone {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_snippet_run_done(id, host_id, op, result);
            }
            SessionEvent::GitDiscovery {
                id,
                host_id,
                op,
                root,
                result,
            } => {
                self.on_git_discovery(id, host_id, op, &root, result);
            }
            SessionEvent::GitSnapshot {
                id,
                host_id,
                op,
                repo,
                result,
            } => {
                self.on_git_snapshot(id, host_id, op, &repo, result);
            }
            SessionEvent::GitActionDone {
                id,
                host_id,
                op,
                action,
                message,
            } => {
                self.on_git_action_done(id, host_id, op, action, message);
            }
        }
    }

    /// Apply the user's host-key decision. Accepting pins the key in
    /// the encrypted vault first, then lets the handshake continue.
    pub fn decide_host_key(&mut self, accept: bool) {
        let Some(pending) = self.pending_host_keys.pop_front() else {
            return;
        };
        if accept {
            let prompt = &pending.prompt;
            let replaced = if let Some(vault) = &mut self.vault {
                let replaced = vault.data.trust_host_key(
                    &prompt.hostname,
                    prompt.port,
                    &prompt.key_type,
                    &prompt.fingerprint_sha256,
                );
                self.save_vault();
                replaced
            } else {
                false
            };
            self.status_message = Some(if replaced {
                format!(
                    "Pinned host key for {}:{} replaced",
                    prompt.hostname, prompt.port
                )
            } else {
                format!(
                    "Host key for {}:{} pinned in your vault",
                    prompt.hostname, prompt.port
                )
            });
        }
        for reply in pending.replies {
            let _ = reply.send(accept);
        }
    }

    /// Feed at most 256 KiB of queued output to the emulator
    /// (audit section 2.3); returns true while more remains.
    pub(crate) fn drain_pending_output(&mut self, id: u64) -> bool {
        let mut replies: Vec<Vec<u8>> = Vec::new();
        if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
            let take = session.pending_output.len().min(256 * 1024);
            let chunk: Vec<u8> = session.pending_output.drain(..take).collect();
            for mark in session.osc133.feed(&chunk) {
                session.shell_integration.apply(mark);
            }
            for event in session.term.feed(&chunk) {
                match event {
                    veyhost_terminal::TermEvent::PtyWrite(bytes) => replies.push(bytes),
                    veyhost_terminal::TermEvent::Title(title) => {
                        session.title = Some(title);
                    }
                    veyhost_terminal::TermEvent::ResetTitle => session.title = None,
                    veyhost_terminal::TermEvent::ClipboardStore(_) => {
                        // OSC 52 from a remote program must not
                        // silently overwrite the local clipboard.
                    }
                    veyhost_terminal::TermEvent::Bell => {}
                }
            }
            for bytes in replies {
                session.send_input(bytes);
            }
        }
        self.term_sessions
            .iter()
            .any(|t| t.id == id && !t.pending_output.is_empty())
    }

    /// How long the ticker may sleep before its next check
    /// (issue #38). Frame rate only for real animation; a fully
    /// idle shell wakes every 5 s just to check auto-lock.
    fn ticker_delay_ms(&self) -> u64 {
        if !self.window_active {
            return 1_000;
        }
        // Geometry is only meaningful while the terminal is
        // painted; on another focus view it is stale and must
        // not resize the PTY (returning repaints + resyncs).
        let geometry_pending = self.terminal_visible()
            && self.layout_leaves().into_iter().any(|id| {
                match (
                    self.pane_geometry(id),
                    self.term_sessions.iter().find(|s| s.id == id),
                ) {
                    (Some(geometry), Some(session)) => {
                        session.term.cols() != geometry.cols || session.term.rows() != geometry.rows
                    }
                    _ => false,
                }
            });
        if self
            .replay
            .as_ref()
            .is_some_and(|player| player.is_playing())
        {
            return 50;
        }
        let monitor_flow = !self.reduced_motion
            && self.tab == Tab::Monitor
            && self
                .monitor_for(self.host().and_then(|h| h.id))
                .is_some_and(|m| m.state == MonitorState::Live);
        if self
            .term_sessions
            .iter()
            .any(|t| !t.pending_output.is_empty())
        {
            return 16;
        }
        if geometry_pending || monitor_flow {
            return motion::CHART_FRAME_MS;
        }
        if self.sync_ui.busy {
            return 250;
        }
        if !self.reduced_motion
            && self.tab == Tab::Terminal
            && self
                .term_sessions
                .iter()
                .any(|t| t.is_shell() && t.state == SessionState::Connecting)
        {
            // Connecting-screen progress line (issue #119).
            return 50;
        }
        if self.term_sessions.iter().any(|t| t.is_live()) {
            return 100;
        }
        if matches!(self.tab, Tab::Docker | Tab::Files) && self.vault.is_some() {
            return 250;
        }
        #[cfg(debug_assertions)]
        if !self.monitors.is_empty() || self.dev_send_at.is_some() {
            return 1_000;
        }
        #[cfg(not(debug_assertions))]
        if !self.monitors.is_empty() {
            return 1_000;
        }
        5_000
    }

    /// The terminal surface is actually painted right now
    /// (not covered by another focus view or the new-tab page).
    fn terminal_visible(&self) -> bool {
        self.tab == Tab::Terminal
            && self.main_view == MainView::Workspace
            && self.nav == 0
            && !self.gate_visible()
    }

    /// Resize watcher: when the painted geometry disagrees with the
    /// active session's grid, resize the emulator and tell the PTY.
    /// Entering/leaving focus mode and switching back to the
    /// Terminal view all repaint at the new size, so this one
    /// path reports every grid change; while another view covers
    /// the terminal the stale geometry is ignored.
    fn sync_terminal_size(&mut self) -> bool {
        if !self.terminal_visible() || self.replay.is_some() {
            return false;
        }
        let mut changed = false;
        for id in self.layout_leaves() {
            let Some(geometry) = self.pane_geometry(id) else {
                continue;
            };
            if let Some(session) = self.term_sessions.iter_mut().find(|s| s.id == id)
                && (session.term.cols() != geometry.cols || session.term.rows() != geometry.rows)
            {
                session.term.resize(geometry.cols, geometry.rows);
                if session.state == SessionState::Connected {
                    session.send_resize(geometry.cols as u32, geometry.rows as u32);
                }
                self.record_resize(id, geometry.cols, geometry.rows);
                changed = true;
            }
        }
        changed
    }

    // ---------- terminal input ----------

    /// Keys belong to the remote shell when the terminal pane is
    /// focused — or when a session is active and no other control
    /// (search field, nav, host list, tabs) holds focus, so typing
    /// right after connecting always reaches the shell.
    /// Any-instance focus checks for controls that render in more
    /// than one place, each with its own handle (issue #33). Key
    /// routing asks "is this control focused anywhere?", never
    /// which copy — the copies never share a handle.
    pub fn palette_focused(&self, window: &Window) -> bool {
        self.palette_focus_title.is_focused(window)
            || self.palette_focus_focusbar.is_focused(window)
    }

    pub fn focus_mode_focused(&self, window: &Window) -> bool {
        self.focus_mode_focus_workspace.is_focused(window)
            || self.focus_mode_focus_terminal.is_focused(window)
            || self.focus_mode_focus_focusbar.is_focused(window)
    }

    pub fn term_copy_focused(&self, window: &Window) -> bool {
        self.term_copy_focus_terminal.is_focused(window)
            || self.term_copy_focus_focusbar.is_focused(window)
    }

    pub fn term_paste_focused(&self, window: &Window) -> bool {
        self.term_paste_focus_terminal.is_focused(window)
            || self.term_paste_focus_focusbar.is_focused(window)
    }

    pub fn process_search_focused(&self, window: &Window) -> bool {
        self.process_search_focus_monitor.is_focused(window)
    }

    pub fn docker_search_focused(&self, window: &Window) -> bool {
        self.docker_search_focus_containers.is_focused(window)
            || self.docker_search_focus_resources.is_focused(window)
    }

    pub fn terminal_capture(&self, window: &Window) -> bool {
        // Keys belong to the remote shell only while the terminal is
        // actually on screen; on the Monitor tab they sort/select.
        if self.active_session().is_none()
            || self.tab != Tab::Terminal
            || self.main_view == MainView::NewTab
        {
            return false;
        }
        if self.term_pane_focus.iter().any(|h| h.is_focused(window)) {
            return true;
        }
        let other_focused = self.palette_focused(window)
            || self.process_search_focused(window)
            || self.docker_search_focused(window)
            || self.docker_log_search_focus.is_focused(window)
            || self.docker_pull_focus.is_focused(window)
            || self.new_tab_focus.is_focused(window)
            || self.quick_focus.is_focused(window)
            || self.hosts_grid_focus.is_focused(window)
            || self.snippets_focus.is_focused(window)
            || self.snippets_focus_focusbar.is_focused(window)
            || self.inspector_toggle_focus.is_focused(window)
            || self.snippets_close_focus.is_focused(window)
            || self.snippets_search_focus.is_focused(window)
            || self.logs_unit_focus.is_focused(window)
            || self.logs_search_focus.is_focused(window)
            || self.network_search_focus.is_focused(window)
            || self.services_search_focus.is_focused(window)
            || self.sidebar_toggle_focus_expanded.is_focused(window)
            || self.sidebar_toggle_focus_collapsed.is_focused(window)
            || self.theme_focus.is_focused(window)
            || self.focus_mode_focused(window)
            || self.focus_view_focus.iter().any(|h| h.is_focused(window))
            || self.term_copy_focused(window)
            || self.term_paste_focused(window)
            || self.term_search_focus.is_focused(window)
            || self.add_focus.is_focused(window)
            || self.add_rail_focus.is_focused(window)
            || self.nav_focus.iter().any(|h| h.is_focused(window))
            || self.nav_rail_focus.iter().any(|h| h.is_focused(window))
            || self.tab_focus.iter().any(|h| h.is_focused(window))
            || self.proc_sort_focus.iter().any(|h| h.is_focused(window))
            || self.host_focus.iter().any(|h| h.is_focused(window))
            || self.host_rail_focus.iter().any(|h| h.is_focused(window));
        !other_focused && self.nav == 0
    }

    pub fn term_paste_clipboard(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        self.send_terminal_paste(&text);
        cx.notify();
    }

    pub fn term_copy_selection(&mut self, cx: &mut Context<Self>) {
        if let Some(session) = self.active_session()
            && let Some(text) = session.term.selection_text()
            && !text.is_empty()
        {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
            self.status_message = Some("Selection copied".into());
        }
    }

    fn term_cell_at(
        &self,
        session_id: u64,
        position: gpui::Point<gpui::Pixels>,
    ) -> Option<(usize, usize)> {
        self.pane_geometry(session_id)
            .map(|g| g.cell_at(position.x.as_f32(), position.y.as_f32()))
    }

    pub fn term_mouse_down(
        &mut self,
        session_id: u64,
        event: &gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.last_activity = Instant::now();
        self.show_session(session_id);
        self.focus_terminal_pane(window, cx);
        let Some((col, row)) = self.term_cell_at(session_id, event.position) else {
            return;
        };
        let shift = event.modifiers.shift;
        if let Some(session) = self.active_session_mut() {
            if session.term.mouse_mode() && !shift && session.state == SessionState::Connected {
                let bytes = veyhost_terminal::encode_mouse(
                    veyhost_terminal::MouseButton::Left,
                    col,
                    row,
                    true,
                    false,
                    shift,
                    event.modifiers.alt,
                    event.modifiers.control,
                    session.term.sgr_mouse(),
                );
                session.send_input(bytes);
            } else {
                session.term.selection_start(col, row);
                self.term_selecting = Some(session_id);
            }
        }
        cx.notify();
    }

    pub fn term_mouse_move(
        &mut self,
        session_id: u64,
        event: &gpui::MouseMoveEvent,
        cx: &mut Context<Self>,
    ) {
        let Some((col, row)) = self.term_cell_at(session_id, event.position) else {
            return;
        };
        if self.term_selecting == Some(session_id) {
            if let Some(session) = self.active_session_mut() {
                session.term.selection_update(col, row);
            }
            cx.notify();
        } else if event.pressed_button == Some(gpui::MouseButton::Left)
            && !event.modifiers.shift
            && let Some(session) = self.active_session_mut()
            && session.term.mouse_mode()
            && session.state == SessionState::Connected
        {
            let bytes = veyhost_terminal::encode_mouse(
                veyhost_terminal::MouseButton::Left,
                col,
                row,
                true,
                true,
                event.modifiers.shift,
                event.modifiers.alt,
                event.modifiers.control,
                session.term.sgr_mouse(),
            );
            session.send_input(bytes);
        }
    }

    pub fn term_mouse_up(
        &mut self,
        session_id: u64,
        event: &gpui::MouseUpEvent,
        cx: &mut Context<Self>,
    ) {
        let cell = self.term_cell_at(session_id, event.position);
        if self.term_selecting == Some(session_id) {
            self.term_selecting = None;
            if let (Some((col, row)), Some(session)) = (cell, self.active_session_mut()) {
                session.term.selection_update(col, row);
            }
            // Copy on select, like Termius/iTerm2 defaults.
            self.term_copy_selection(cx);
        } else if !event.modifiers.shift
            && let Some((col, row)) = cell
            && let Some(session) = self.active_session_mut()
            && session.term.mouse_mode()
            && session.state == SessionState::Connected
        {
            let bytes = veyhost_terminal::encode_mouse(
                veyhost_terminal::MouseButton::Left,
                col,
                row,
                false,
                false,
                event.modifiers.shift,
                event.modifiers.alt,
                event.modifiers.control,
                session.term.sgr_mouse(),
            );
            session.send_input(bytes);
        }
        cx.notify();
    }

    pub fn term_scroll_wheel(
        &mut self,
        session_id: u64,
        event: &gpui::ScrollEvent,
        cx: &mut Context<Self>,
    ) {
        self.last_activity = Instant::now();
        let lines = match event.delta {
            gpui::ScrollDelta::Lines(delta) => delta.y,
            gpui::ScrollDelta::Pixels(delta) => {
                delta.y.as_f32() / crate::terminal_view::TERM_LINE_HEIGHT
            }
        };
        if lines == 0.0 {
            return;
        }
        let Some((col, row)) = self.term_cell_at(session_id, event.position) else {
            return;
        };
        if let Some(session) = self.term_sessions.iter_mut().find(|s| s.id == session_id) {
            if session.term.mouse_mode()
                && !event.modifiers.shift
                && session.state == SessionState::Connected
            {
                let button = if lines > 0.0 {
                    veyhost_terminal::MouseButton::WheelUp
                } else {
                    veyhost_terminal::MouseButton::WheelDown
                };
                let count = lines.abs().ceil().clamp(1.0, 10.0) as usize;
                for _ in 0..count {
                    let bytes = veyhost_terminal::encode_mouse(
                        button,
                        col,
                        row,
                        true,
                        false,
                        event.modifiers.shift,
                        event.modifiers.alt,
                        event.modifiers.control,
                        session.term.sgr_mouse(),
                    );
                    session.send_input(bytes);
                }
            } else {
                // Positive delta = scroll up into history.
                session.term.scroll_lines(lines.round() as i32);
            }
        }
        cx.notify();
    }

    // ---------- keyboard ----------

    fn on_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.last_activity = Instant::now();
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        // Paste into whichever text field is active. The raw
        // variant keeps newlines for the pasted-private-key field.
        let paste_raw = if mods.control && key == "v" {
            cx.read_from_clipboard().and_then(|item| item.text())
        } else {
            None
        };
        let paste = paste_raw
            .as_ref()
            .map(|text| text.replace(['\n', '\r'], ""));

        // Vault gate first: nothing behind it is reachable while locked.
        if self.gate_visible() {
            if self.recovery_to_show.is_some() {
                if key == "enter" || key == "escape" {
                    self.recovery_to_show = None;
                    cx.notify();
                }
                return;
            }
            // Which gate buffer is being edited (0 password,
            // 1 confirm, 2 recovery) — the cursor owner key.
            let gate_buf = if self.gate_mode_recovery && self.vault_exists {
                2
            } else if self.gate_field == 1 && !self.vault_exists {
                1
            } else {
                0
            };
            match key {
                "enter" => {
                    if !self.vault_exists && self.gate_field == 0 {
                        self.gate_field = 1;
                    } else {
                        self.submit_gate(window, cx);
                    }
                }
                "tab" | "down" => {
                    if !self.vault_exists {
                        self.gate_field = 1;
                    }
                }
                "up" => self.gate_field = 0,
                _ => {
                    let insert = if let Some(text) = paste.as_deref() {
                        Some(text)
                    } else if !mods.control && !mods.platform {
                        event.keystroke.key_char.as_deref()
                    } else {
                        None
                    };
                    let buf: &mut String = match gate_buf {
                        2 => &mut self.gate_recovery_input,
                        1 => &mut self.gate_confirm,
                        _ => &mut self.gate_password,
                    };
                    let mut cursor =
                        field_caret(self.gate_cursor, self.gate_cursor_field, gate_buf, buf);
                    text_edit(buf, &mut cursor, key, insert);
                    self.gate_cursor = cursor;
                    self.gate_cursor_field = gate_buf;
                }
            }
            cx.notify();
            return;
        }

        // Connect-time password prompt.
        if self.connect_prompt.is_some() {
            match key {
                "escape" => self.connect_prompt = None,
                "enter" => {
                    let active = self.connect_prompt.as_ref().expect("checked").active;
                    if active == 0 {
                        if let Some(prompt) = &mut self.connect_prompt {
                            prompt.active = 1;
                        }
                    } else {
                        self.submit_connect_prompt(window, cx);
                    }
                }
                "tab" | "down" => {
                    if let Some(prompt) = &mut self.connect_prompt {
                        prompt.active = (prompt.active + 1).min(2);
                    }
                }
                "up" => {
                    if let Some(prompt) = &mut self.connect_prompt {
                        prompt.active = prompt.active.saturating_sub(1);
                    }
                }
                "space" if self.connect_prompt.as_ref().expect("checked").active == 2 => {
                    if let Some(prompt) = &mut self.connect_prompt {
                        prompt.save_to_vault = !prompt.save_to_vault;
                    }
                }
                _ => {
                    if let Some(prompt) = &mut self.connect_prompt
                        && prompt.active < 2
                    {
                        let insert = if let Some(text) = paste.as_deref() {
                            Some(text)
                        } else if !mods.control && !mods.platform {
                            event.keystroke.key_char.as_deref()
                        } else {
                            None
                        };
                        let active = prompt.active;
                        let buf = if active == 0 {
                            &mut prompt.username
                        } else {
                            &mut prompt.password
                        };
                        let mut cursor =
                            field_caret(prompt.cursor, prompt.cursor_field, active, buf);
                        text_edit(buf, &mut cursor, key, insert);
                        prompt.cursor = cursor;
                        prompt.cursor_field = active;
                    }
                }
            }
            cx.notify();
            return;
        }

        // Host form.
        if self.host_form.is_some() {
            if self
                .host_form
                .as_ref()
                .is_some_and(|f| f.generated_public.is_some())
            {
                if key == "enter" || key == "escape" {
                    self.host_form = None;
                }
                cx.notify();
                return;
            }
            match key {
                "escape" => self.host_form = None,
                "enter" => {
                    let form = self.host_form.as_mut().expect("checked above");
                    if form.active == 8 {
                        // Pasted key: Enter is a newline at the
                        // cursor, not advance.
                        let mut cursor =
                            field_caret(form.cursor, form.cursor_field, 8, &form.key_text);
                        text_edit(&mut form.key_text, &mut cursor, "x", Some("\n"));
                        form.cursor = cursor;
                        form.cursor_field = 8;
                    } else {
                        let visible = form.visible_fields();
                        let pos = visible.iter().position(|f| *f == form.active).unwrap_or(0);
                        if pos + 1 < visible.len() {
                            form.active = visible[pos + 1];
                        } else {
                            self.submit_host_form();
                        }
                    }
                }
                "tab" | "down" => {
                    let form = self.host_form.as_mut().expect("checked above");
                    let visible = form.visible_fields();
                    let pos = visible.iter().position(|f| *f == form.active).unwrap_or(0);
                    form.active = visible[(pos + 1).min(visible.len() - 1)];
                }
                "up" => {
                    let form = self.host_form.as_mut().expect("checked above");
                    let visible = form.visible_fields();
                    let pos = visible.iter().position(|f| *f == form.active).unwrap_or(0);
                    form.active = visible[pos.saturating_sub(1)];
                }
                _ => {
                    let form = self.host_form.as_mut().expect("checked above");
                    let active = form.active;
                    // The pasted-key field keeps PEM newlines;
                    // every other field is single-line.
                    let insert = if active == 8 {
                        paste_raw.as_deref()
                    } else {
                        paste.as_deref()
                    }
                    .or(if !mods.control && !mods.platform {
                        event.keystroke.key_char.as_deref()
                    } else {
                        None
                    });
                    let mut cursor = form.cursor;
                    let cursor_field = form.cursor_field;
                    if let Some(field) = form.field_mut(active) {
                        let mut pos = field_caret(cursor, cursor_field, active, field);
                        text_edit(field, &mut pos, key, insert);
                        cursor = pos;
                    }
                    form.cursor = cursor;
                    form.cursor_field = active;
                }
            }
            cx.notify();
            return;
        }

        // Identity form.
        if self.identity_form.is_some() {
            let generated_shown = self
                .identity_form
                .as_ref()
                .map(|f| f.generated_public.is_some())
                .unwrap_or(false);
            if generated_shown {
                if key == "enter" || key == "escape" {
                    self.identity_form = None;
                    cx.notify();
                }
                return;
            }
            match key {
                "escape" => self.identity_form = None,
                "enter" | "down" => {
                    let form = self.identity_form.as_mut().expect("checked above");
                    let visible = form.visible_fields();
                    let pos = visible.iter().position(|f| *f == form.active).unwrap_or(0);
                    if pos + 1 < visible.len() {
                        form.active = visible[pos + 1];
                    } else if key == "enter" {
                        self.submit_identity_form();
                    }
                }
                "up" => {
                    let form = self.identity_form.as_mut().expect("checked above");
                    let visible = form.visible_fields();
                    let pos = visible.iter().position(|f| *f == form.active).unwrap_or(0);
                    form.active = visible[pos.saturating_sub(1)];
                }
                _ => {
                    let form = self.identity_form.as_mut().expect("checked above");
                    let active = form.active;
                    let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                        event.keystroke.key_char.as_deref()
                    } else {
                        None
                    });
                    let mut cursor =
                        field_caret(form.cursor, form.cursor_field, active, &form.fields[active]);
                    text_edit(&mut form.fields[active], &mut cursor, key, insert);
                    form.cursor = cursor;
                    form.cursor_field = active;
                }
            }
            cx.notify();
            return;
        }

        // Snippet form / run dialogs claim the keyboard.
        if self.snippets_ui.form.is_some() || self.snippets_ui.run.is_some() {
            let text = if let Some(text) = paste.clone() {
                Some(text)
            } else if !mods.control && !mods.platform {
                event.keystroke.key_char.clone()
            } else {
                None
            };
            if self.snippet_dialog_on_key(key, text.as_deref()) {
                cx.notify();
                return;
            }
        }

        // Focus-mode chords work from every focus view — inside
        // the captured terminal (where F11 and Ctrl+Shift+F
        // would otherwise go to the remote shell), on Monitor /
        // Files / Docker, and from the slim focus bar's search
        // field. Modal dialogs still claim the keyboard first.
        let modal_open = self.confirm.is_some()
            || self.snippets_ui.form.is_some()
            || self.snippets_ui.run.is_some()
            || !self.pending_host_keys.is_empty()
            || self.docker_create.is_some()
            || self.docker_prune.is_some()
            || self.pending_conflict.is_some()
            || self.files_dialog.is_some();
        // Ctrl+B collapses/expands the left sidebar — except
        // inside the captured terminal, where Ctrl+B belongs to
        // the remote shell (tmux prefix); the toggle button
        // still works there. Escape closes the Snippets panel
        // before anything underneath it, with the same terminal
        // exception (Escape is the remote shell's there).
        if !modal_open
            && mods.control
            && !mods.alt
            && !mods.platform
            && key == "b"
            && !self.terminal_capture(window)
        {
            self.toggle_sidebar();
            cx.notify();
            return;
        }
        if !modal_open
            && mods.control
            && key == "/"
            && !self.terminal_capture(window)
        {
            self.open_shortcuts(cx);
            return;
        }
        if !modal_open && key == "escape" && self.snippets_open && !self.terminal_capture(window) {
            self.snippets_open = false;
            cx.notify();
            return;
        }
        if !modal_open
            && self.focus_eligible()
            && ((key == "f11" && !mods.control && !mods.alt && !mods.platform)
                || (mods.control && mods.shift && key == "f"))
        {
            self.toggle_focus_mode(window, cx);
            return;
        }
        // Quick session switching; in focus mode the current
        // view stays up and follows the session's host.
        if !modal_open && mods.control && key == "tab" && !self.term_sessions.is_empty() {
            self.cycle_session(!mods.shift, window, cx);
            return;
        }
        // Escape in the (empty) palette exits focus mode; with text
        // in the field it clears the query first, as before.
        if key == "escape"
            && self.focus_active()
            && self.palette_focus_focusbar.is_focused(window)
            && self.palette_query.is_empty()
        {
            self.exit_focus_mode(window, cx);
            return;
        }
        // Any non-Escape key breaks a pending double-Escape on
        // the non-terminal focus views (the captured terminal
        // resets its own below, after sending keys remotely).
        if key != "escape" && self.focus_active() && self.tab != Tab::Terminal {
            self.last_escape_at = None;
        }

        // New-tab page: its search owns the keyboard while
        // focused. Arrows move the selection, Enter connects /
        // switches, Escape returns to the previous view (the
        // fullscreen terminal when opened from focus mode).
        // Modals above it keep their keys.
        if self.main_view == MainView::NewTab && !modal_open {
            if key == "escape" {
                self.close_new_tab(window, cx);
                return;
            }
            if self.new_tab_focus.is_focused(window) {
                let rows = self.new_tab_rows();
                match key {
                    "down" | "up" => {
                        let delta = if key == "down" { 1 } else { -1 };
                        self.new_tab_selected = crate::hosts_page::move_selection(
                            self.new_tab_selected,
                            delta,
                            rows.len(),
                        );
                    }
                    "enter" => {
                        if let Some(row) =
                            rows.get(self.new_tab_selected.min(rows.len().saturating_sub(1)))
                        {
                            let item = row.item;
                            self.activate_new_tab_item(item, window, cx);
                        }
                    }
                    _ => {
                        // Cursor keys edit the query; only an
                        // actual text change resets the
                        // selection to the first row.
                        let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                            event.keystroke.key_char.as_deref()
                        } else {
                            None
                        });
                        if text_edit(
                            &mut self.new_tab_query,
                            &mut self.new_tab_cursor,
                            key,
                            insert,
                        ) == Some(true)
                        {
                            self.new_tab_selected = 0;
                        }
                    }
                }
                cx.notify();
                return;
            }
        }

        // Hosts page: the quick field filters / quick-connects,
        // the grid takes arrows + Enter (connect) + Delete
        // (confirm). Modals above it keep their keys.
        if self.main_view == MainView::Hosts && !modal_open {
            if self.quick_focus.is_focused(window) {
                match key {
                    "enter" => self.submit_quick_connect(window, cx),
                    "down" => {
                        let handle = self.hosts_grid_focus.clone();
                        window.focus(&handle, cx);
                    }
                    "escape" => {
                        if self.quick_query.is_empty() {
                            window.focus(&self.root_focus, cx);
                        } else {
                            self.quick_query.clear();
                            self.quick_cursor = 0;
                            self.quick_error = None;
                        }
                    }
                    _ => {
                        let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                            event.keystroke.key_char.as_deref()
                        } else {
                            None
                        });
                        if text_edit(&mut self.quick_query, &mut self.quick_cursor, key, insert)
                            == Some(true)
                        {
                            self.quick_error = None;
                        }
                    }
                }
                cx.notify();
                return;
            }
            if self.hosts_grid_focus.is_focused(window) {
                let filtered = self.hosts_page_filtered();
                let position = filtered.iter().position(|(i, _)| *i == self.host);
                let cols = if self.hosts_view == veyhost_store::HostsView::List {
                    1
                } else {
                    (((self.viewport_w - 264.0 - 40.0) / 276.0).floor() as isize).max(1)
                };
                match key {
                    "left" | "right" | "up" | "down" | "home" | "end" => {
                        if !filtered.is_empty() {
                            let current = position.unwrap_or(0) as isize;
                            let next = match key {
                                "left" => current - 1,
                                "right" => current + 1,
                                "up" => current - cols,
                                "down" => current + cols,
                                "home" => 0,
                                _ => filtered.len() as isize - 1,
                            }
                            .clamp(0, filtered.len() as isize - 1)
                                as usize;
                            self.host = filtered[next].0;
                        }
                    }
                    "enter" => {
                        let index = self.host;
                        self.connect_host_index(index, window, cx);
                    }
                    "delete" | "backspace" => {
                        if let Some(host) = self.host()
                            && host.can_edit
                            && let Some(host_id) = host.id
                        {
                            self.confirm = Some(Confirm::DeleteHost(host_id, host.name.clone()));
                        }
                    }
                    "escape" => {
                        let handle = self.quick_focus.clone();
                        window.focus(&handle, cx);
                    }
                    _ => {}
                }
                cx.notify();
                return;
            }
        }

        // Update form field (Settings → Updates): manifest URL
        // only — the verification key is compile-time pinned and
        // has no UI field (audit #46 item 4). Enter checks,
        // Escape leaves.
        if self.nav == 3 && !modal_open {
            let update_field = (0..crate::update_ui::UPDATE_FIELDS)
                .find(|i| self.update_focus[*i].is_focused(window));
            if let Some(index) = update_field {
                match key {
                    "escape" => {
                        window.focus(&self.root_focus, cx);
                    }
                    "enter" => {
                        self.update_check(false);
                    }
                    _ => {
                        let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                            event.keystroke.key_char.as_deref()
                        } else {
                            None
                        });
                        let (buf, cursor) = self.update_ui.field_mut(index);
                        text_edit(buf, cursor, key, insert);
                    }
                }
                cx.notify();
                return;
            }
        }

        // Sync form fields (Settings): real text inputs with
        // cursors; Enter signs in (or confirms adoption from the
        // master-password field), Escape just leaves the field.
        if self.nav == 3 && !modal_open {
            let sync_field =
                (0..crate::sync_ui::SYNC_FIELDS).find(|i| self.sync_focus[*i].is_focused(window));
            if let Some(index) = sync_field {
                match key {
                    "escape" => {
                        window.focus(&self.root_focus, cx);
                    }
                    "enter" => {
                        if index == crate::sync_ui::SYNC_FIELD_MASTER_PW
                            && self.sync_ui.confirm_adopt
                        {
                            self.sync_adopt();
                        } else if index == crate::sync_ui::SYNC_FIELD_TEAM_NAME {
                            self.team_create();
                        } else if index == crate::sync_ui::SYNC_FIELD_INVITE_EMAIL {
                            if let Some(vault_id) = self.selected_team_vault() {
                                self.team_invite(vault_id);
                            }
                        } else if index != crate::sync_ui::SYNC_FIELD_MASTER_PW {
                            self.sync_sign_in();
                        }
                    }
                    _ => {
                        let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                            event.keystroke.key_char.as_deref()
                        } else {
                            None
                        });
                        let (buf, cursor) = self.sync_ui.field_mut(index);
                        text_edit(buf, cursor, key, insert);
                    }
                }
                cx.notify();
                return;
            }
        }

        // Text inputs: palette, process search,
        // docker/ops/snippet filters — each with its cursor. Git
        // fields bind to the shown host's per-host Git state.
        let git_host = self.files_host_id();
        let input: Option<(&mut String, &mut usize)> = if self.palette_focused(window) {
            Some((&mut self.palette_query, &mut self.palette_cursor))
        } else if self.process_search_focused(window) {
            Some((&mut self.process_query, &mut self.process_cursor))
        } else if self.docker_search_focused(window) {
            Some((&mut self.docker_query, &mut self.docker_cursor))
        } else if self.docker_log_search_focus.is_focused(window) {
            Some((&mut self.docker_log_query, &mut self.docker_log_cursor))
        } else if self.docker_pull_focus.is_focused(window) {
            Some((&mut self.docker_pull_query, &mut self.docker_pull_cursor))
        } else if self.git_commit_focus.is_focused(window) {
            git_host
                .and_then(|id| self.files.get_mut(&id))
                .map(|f| (&mut f.git.commit_message, &mut f.git.commit_cursor))
        } else if self.git_clone_focus.is_focused(window) {
            git_host
                .and_then(|id| self.files.get_mut(&id))
                .map(|f| (&mut f.git.clone_url, &mut f.git.clone_cursor))
        } else if self.git_clone_dir_focus.is_focused(window) {
            git_host
                .and_then(|id| self.files.get_mut(&id))
                .map(|f| (&mut f.git.clone_dir, &mut f.git.clone_dir_cursor))
        } else if self.git_branch_focus.is_focused(window) {
            git_host
                .and_then(|id| self.files.get_mut(&id))
                .map(|f| (&mut f.git.new_branch, &mut f.git.new_branch_cursor))
        } else if self.logs_unit_focus.is_focused(window) {
            Some((
                &mut self.ops_ui.logs_unit,
                &mut self.ops_ui.logs_unit_cursor,
            ))
        } else if self.logs_search_focus.is_focused(window) {
            Some((
                &mut self.ops_ui.logs_search,
                &mut self.ops_ui.logs_search_cursor,
            ))
        } else if self.network_search_focus.is_focused(window) {
            Some((
                &mut self.ops_ui.network_search,
                &mut self.ops_ui.network_cursor,
            ))
        } else if self.services_search_focus.is_focused(window) {
            Some((
                &mut self.ops_ui.services_search,
                &mut self.ops_ui.services_cursor,
            ))
        } else if self.snippets_search_focus.is_focused(window) {
            Some((
                &mut self.snippets_ui.query,
                &mut self.snippets_ui.query_cursor,
            ))
        } else if let Some(i) = self
            .tunnel_focus
            .iter()
            .position(|handle| handle.is_focused(window))
        {
            Some((
                &mut self.tunnels_ui.fields[i],
                &mut self.tunnels_ui.cursors[i],
            ))
        } else {
            None
        };
        if let Some((buf, cursor)) = input {
            match key {
                "escape" => {
                    buf.clear();
                    *cursor = 0;
                    window.focus(&self.root_focus, cx);
                }
                "enter" => {
                    if self.git_commit_focus.is_focused(window) {
                        if let Some(host_id) = self.files_host_id() {
                            self.git_commit(host_id);
                        }
                    } else if self.git_clone_focus.is_focused(window)
                        || self.git_clone_dir_focus.is_focused(window)
                    {
                        if let Some(host_id) = self.files_host_id() {
                            self.git_clone(host_id);
                        }
                    } else if self.git_branch_focus.is_focused(window) {
                        if let Some(host_id) = self.files_host_id() {
                            self.git_create_branch(host_id);
                        }
                    } else if self.logs_unit_focus.is_focused(window) {
                        if let Some(host_id) = self.ops_host_id() {
                            self.ops_fetch_logs(host_id);
                        }
                    } else if self.docker_pull_focus.is_focused(window) {
                        let reference = self.docker_pull_query.trim().to_string();
                        if !reference.is_empty()
                            && !reference.contains(char::is_whitespace)
                            && let Some(host_id) = self.docker_host_id()
                        {
                            self.docker_pull_query.clear();
                            self.docker_pull_cursor = 0;
                            self.docker_pull(host_id, reference);
                        } else if !reference.is_empty() {
                            self.status_message = Some(
                                "Image reference must not contain spaces (e.g. nginx:1.27).".into(),
                            );
                        }
                    } else if self.palette_focused(window) {
                        let q = self.palette_query.to_lowercase();
                        if let Some(i) = self
                            .hosts()
                            .iter()
                            .position(|h| h.name.to_lowercase().contains(&q))
                        {
                            self.host = i;
                            self.palette_query.clear();
                            self.palette_cursor = 0;
                            // Quick switching: land on that host's
                            // latest session if it has one. In
                            // focus mode the current view stays up
                            // and follows the host — even without a
                            // session, Monitor/Files/Docker show
                            // their not-connected state and Terminal
                            // shows details + Connect. Outside
                            // focus, a session lands on Terminal.
                            let host_id = self.hosts().get(i).and_then(|h| h.id);
                            let session = host_id.and_then(|id| {
                                self.term_sessions
                                    .iter()
                                    .rev()
                                    .find(|t| t.host_id == id)
                                    .map(|t| t.id)
                            });
                            if let Some(id) = session {
                                self.active_session = Some(id);
                            }
                            self.nav = 0;
                            self.main_view = MainView::Workspace;
                            if !self.focus_active() && session.is_some() {
                                self.tab = Tab::Terminal;
                            }
                            if self.tab == Tab::Files
                                && let Some(host_id) = self.files_host_id()
                            {
                                self.ensure_files(host_id);
                            }
                            if self.tab == Tab::Docker
                                && let Some(host_id) = self.docker_host_id()
                            {
                                self.ensure_docker(host_id);
                            }
                            self.focus_view_keyboard(window, cx);
                        }
                    }
                }
                _ => {
                    let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                        event.keystroke.key_char.as_deref()
                    } else {
                        None
                    });
                    text_edit(buf, cursor, key, insert);
                }
            }
            cx.notify();
            return;
        }

        // Stage F create/prune modals claim keys before confirm.
        if self.docker_create.is_some() {
            let text = if let Some(text) = paste.clone() {
                Some(text)
            } else if !mods.control && !mods.platform {
                event.keystroke.key_char.clone()
            } else {
                None
            };
            self.docker_create_on_key(key, text.as_deref());
            cx.notify();
            return;
        }
        if self.docker_prune.is_some() {
            match key {
                "escape" => self.docker_prune = None,
                "enter" => self.docker_apply_prune(),
                _ => {}
            }
            cx.notify();
            return;
        }

        if self.confirm.is_some() {
            match key {
                "enter" => self.apply_confirm(cx),
                "escape" => self.confirm = None,
                _ => {}
            }
            cx.notify();
            return;
        }

        // Host-key decision dialog: Enter trusts a *new* key; for a
        // changed key Enter/Escape both disconnect (safe default) and
        // replacing the pin requires the explicit danger button.
        if let Some(pending) = self.pending_host_keys.front() {
            let changed = pending.prompt.is_changed();
            match key {
                "enter" if !changed => self.decide_host_key(true),
                "enter" | "escape" => self.decide_host_key(false),
                _ => {}
            }
            cx.notify();
            return;
        }

        // Files dialogs / conflict prompt claim keys first.
        if (self.pending_conflict.is_some() || self.files_dialog.is_some())
            && self.files_dialog_on_key(key, mods.control)
        {
            cx.notify();
            return;
        }

        // Scrollback search bar (issue #5): while it holds focus it
        // owns typing; Enter/Shift+Enter step matches, Esc closes
        // and returns focus to the pane.
        if self.term_search_open && self.term_search_focus.is_focused(window) {
            match key {
                "enter" => self.search_step(!mods.shift, cx),
                "escape" => self.close_search(window, cx),
                "f3" => self.search_step(!mods.shift, cx),
                _ => {
                    let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                        event.keystroke.key_char.as_deref()
                    } else {
                        None
                    });
                    if text_edit(
                        &mut self.term_search_query,
                        &mut self.term_search_cursor,
                        key,
                        insert,
                    ) == Some(true)
                    {
                        self.apply_search();
                    }
                }
            }
            cx.notify();
            return;
        }

        // Focus-bar / Maximize keyboard activation claims Enter,
        // Space and switcher arrows before the view handlers:
        // Files would open the cursor entry on Enter, Docker and
        // Monitor would eat the letters, and the focused button
        // would be dead. (Text inputs above already returned.)
        if !mods.control && !mods.alt && !mods.platform {
            let switcher = self
                .focus_view_focus
                .iter()
                .position(|h| h.is_focused(window));
            if (key == "enter" || key == "space")
                && (switcher.is_some()
                    || self.focus_mode_focused(window)
                    || self.term_copy_focused(window)
                    || self.term_paste_focused(window))
            {
                if let Some(i) = switcher {
                    self.switch_focus_view(FOCUS_TABS[i].0, window, cx);
                } else if self.focus_mode_focused(window) {
                    self.toggle_focus_mode(window, cx);
                } else if self.term_copy_focused(window) {
                    self.term_copy_selection(cx);
                    cx.notify();
                } else {
                    self.term_paste_clipboard(window, cx);
                }
                return;
            }
            if let Some(i) = switcher
                && (key == "left" || key == "right")
            {
                let delta: isize = if key == "right" { 1 } else { -1 };
                let next = (i as isize + delta).clamp(0, FOCUS_TABS.len() as isize - 1) as usize;
                self.switch_focus_view(FOCUS_TABS[next].0, window, cx);
                let handle = self.focus_view_focus[next].clone();
                window.focus(&handle, cx);
                return;
            }
        }

        // Escape on a non-terminal focus view: a single Escape
        // exits (nothing remote needs it), except where the view
        // itself owns Escape — Files path editing cancels, Files
        // selection clears — and there a quick second Escape
        // (Esc-Esc) exits instead of being eaten twice.
        if key == "escape"
            && !mods.control
            && !mods.alt
            && !mods.platform
            && self.focus_active()
            && self.tab != Tab::Terminal
        {
            let now = Instant::now();
            if escape_exits_focus(now, self.last_escape_at) {
                self.exit_focus_mode(window, cx);
                return;
            }
            let files_owns_escape = self.tab == Tab::Files
                && self.files_host_id().is_some_and(|host_id| {
                    self.files.get(&host_id).is_some_and(|f| {
                        f.editing_path.is_some() || !f.pane(f.active).selected.is_empty()
                    })
                });
            if files_owns_escape {
                self.last_escape_at = Some(now);
                // Fall through: files_on_key cancels/clears.
            } else {
                self.exit_focus_mode(window, cx);
                return;
            }
        }

        // Files tab keyboard navigation (F6/Tab pane switch, arrows,
        // Enter, Backspace, F5/F7, Delete…). Text inputs above
        // already claimed typing when focused; the path entry is
        // handled inside files_on_key.
        let files_insert = if mods.control && key == "v" {
            paste_raw.as_deref()
        } else if !mods.control && !mods.platform {
            event.keystroke.key_char.as_deref()
        } else {
            None
        };
        if self.files_on_key(key, mods.control, mods.shift, files_insert, window, cx) {
            return;
        }

        // Monitor tab (real host): sort + process selection keys.
        // Text inputs above already claimed typing when focused.
        if self.tab == Tab::Monitor && !mods.control && !mods.alt && !mods.platform {
            let sort = match key {
                "c" => Some(ProcSort::Cpu),
                "m" => Some(ProcSort::Memory),
                "p" => Some(ProcSort::Pid),
                "t" => Some(ProcSort::Threads),
                "n" => Some(ProcSort::Name),
                _ => None,
            };
            if let Some(sort) = sort {
                self.set_proc_sort(sort);
                cx.notify();
                return;
            }
            if (key == "down" || key == "up")
                && !self.host_focus.iter().any(|h| h.is_focused(window))
                && !self.nav_focus.iter().any(|h| h.is_focused(window))
                && !self.tab_focus.iter().any(|h| h.is_focused(window))
                && !self.proc_sort_focus.iter().any(|h| h.is_focused(window))
            {
                let pids = self.visible_process_pids();
                if !pids.is_empty() {
                    let current = self
                        .selected_pid
                        .and_then(|pid| pids.iter().position(|p| *p == pid));
                    let next = match (current, key) {
                        (Some(i), "down") => (i + 1).min(pids.len() - 1),
                        (Some(i), _) => i.saturating_sub(1),
                        (None, "down") => 0,
                        (None, _) => pids.len() - 1,
                    };
                    self.selected_pid = Some(pids[next]);
                    cx.notify();
                    return;
                }
            }
        }

        // Docker tab (real host): arrow-key selection plus the
        // selected row's actions (L logs, I details, E exec,
        // S start/stop, R restart, Delete remove — destructive
        // ones still confirm). Text inputs above already claimed
        // typing when focused, so these never eat filter text.
        if self.tab == Tab::Docker
            && !mods.control
            && !mods.alt
            && !mods.platform
            && self.docker_on_key(key, window, cx)
        {
            cx.notify();
            return;
        }

        // Terminal capture: while the terminal is focused, keys belong
        // to the remote shell (Ctrl+C, Ctrl+K, Tab completion, …).
        // App chords that still work: Ctrl+Shift+C/V copy/paste,
        // Ctrl+Shift+K search, Ctrl+Shift+L theme (action handlers).
        if self.terminal_capture(window) {
            // Focus-mode exit gesture: double-Escape. The first
            // Escape falls through and reaches the remote shell
            // immediately; a second one inside the window exits
            // instead of being sent. Any other key resets it.
            if key == "escape" && !mods.control && !mods.alt && !mods.platform {
                if self.focus_active() {
                    let now = Instant::now();
                    if escape_exits_focus(now, self.last_escape_at) {
                        self.exit_focus_mode(window, cx);
                        return;
                    }
                    self.last_escape_at = Some(now);
                }
            } else {
                self.last_escape_at = None;
            }
            if mods.control && mods.shift && !mods.alt {
                // App chords inside the terminal (issue #5): copy/
                // paste, scrollback search, broadcast, local
                // terminal, recording, splits, close pane. Every
                // other Ctrl+Shift combination is swallowed rather
                // than sent (existing behavior).
                match key {
                    "c" => self.term_copy_selection(cx),
                    "v" => self.term_paste_clipboard(window, cx),
                    "s" => self.open_search(window, cx),
                    "b" => self.toggle_broadcast(cx),
                    "t" => self.open_local_terminal(window, cx),
                    "r" => self.toggle_recording(window, cx),
                    "right" => self.split_focused(SplitDir::Right, window, cx),
                    "down" => self.split_focused(SplitDir::Down, window, cx),
                    "w" => {
                        if let Some(id) = self.active_session {
                            self.close_session(id);
                        }
                    }
                    _ => {}
                }
                cx.notify();
                return;
            }
            // Pane focus/resize (issue #5), only with >1 pane so
            // Alt+Arrow keeps reaching the shell in a single pane.
            if self.layout_leaves().len() > 1
                && mods.alt
                && !mods.platform
                && matches!(key, "left" | "right" | "up" | "down")
            {
                let dir = match key {
                    "left" => (-1, 0),
                    "right" => (1, 0),
                    "up" => (0, -1),
                    _ => (0, 1),
                };
                if mods.control {
                    self.resize_focused_split(dir, cx);
                } else if !mods.shift {
                    self.focus_pane_direction(dir, window, cx);
                }
                cx.notify();
                return;
            }
            if key == "f3" && self.term_search_open {
                self.search_step(!mods.shift, cx);
                cx.notify();
                return;
            }
            if mods.shift && (key == "pageup" || key == "pagedown") {
                if let Some(session) = self.active_session_mut() {
                    session.term.scroll_page(key == "pageup");
                }
                cx.notify();
                return;
            }
            let input = veyhost_terminal::KeyInput {
                key,
                key_char: event.keystroke.key_char.as_deref(),
                ctrl: mods.control,
                alt: mods.alt,
                shift: mods.shift,
                platform: mods.platform,
            };
            // Encoded per recipient: broadcast targets may differ
            // in app-cursor mode.
            self.send_terminal_key(&input);
            cx.notify();
            return;
        }

        if mods.control && key == "l" {
            self.lock_vault();
            self.status_message = Some("Vault locked".into());
            cx.notify();
            return;
        }

        match key {
            "enter" | "space" => {
                if let Some(i) = self
                    .focus_view_focus
                    .iter()
                    .position(|h| h.is_focused(window))
                {
                    self.switch_focus_view(FOCUS_TABS[i].0, window, cx);
                    return;
                } else if self.focus_mode_focused(window) {
                    self.toggle_focus_mode(window, cx);
                    return;
                } else if self.term_copy_focused(window) {
                    self.term_copy_selection(cx);
                } else if self.term_paste_focused(window) {
                    self.term_paste_clipboard(window, cx);
                } else if self.snippets_focus.is_focused(window)
                    || self.snippets_focus_focusbar.is_focused(window)
                {
                    self.toggle_snippets();
                } else if self.inspector_toggle_focus.is_focused(window) {
                    self.toggle_inspector();
                } else if self.snippets_close_focus.is_focused(window) {
                    self.snippets_open = false;
                } else if self.sidebar_toggle_focus_expanded.is_focused(window)
                    || self.sidebar_toggle_focus_collapsed.is_focused(window)
                {
                    self.toggle_sidebar();
                } else if self.shortcuts_focus.is_focused(window) {
                    self.open_shortcuts(cx);
                    return;
                } else if self.lock_focus.is_focused(window) {
                    self.lock_vault();
                    self.status_message = Some("Vault locked".into());
                } else if self.new_tab_button_focus_title.is_focused(window)
                    || self.new_tab_button_focus_focusbar.is_focused(window)
                {
                    self.open_new_tab(window, cx);
                    return;
                } else if self.window_minimize_focus.is_focused(window) {
                    window.minimize_window();
                } else if self.window_maximize_focus.is_focused(window) {
                    window.zoom_window();
                } else if self.window_close_focus.is_focused(window) {
                    self.request_quit(cx);
                    return;
                } else if let Some(i) = self
                    .session_close_focus
                    .iter()
                    .position(|h| h.is_focused(window))
                    && let Some(session) = self.term_sessions.get(i)
                {
                    let id = session.id;
                    self.close_session(id);
                } else if let Some(i) = self
                    .session_tab_focus
                    .iter()
                    .position(|h| h.is_focused(window))
                    && let Some(session) = self.term_sessions.get(i)
                {
                    let (id, host_id) = (session.id, session.host_id);
                    self.show_session(id);
                    self.nav = 0;
                    self.tab = Tab::Terminal;
                    self.main_view = MainView::Workspace;
                    if let Some(h) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                        self.host = h;
                    }
                    self.focus_view_keyboard(window, cx);
                } else if self.theme_focus.is_focused(window) {
                    self.toggle_theme(window);
                } else if self.add_focus.is_focused(window)
                    || self.add_rail_focus.is_focused(window)
                {
                    self.open_add_host();
                } else if let Some(i) = self
                    .proc_sort_focus
                    .iter()
                    .position(|h| h.is_focused(window))
                {
                    let sort = [
                        ProcSort::Pid,
                        ProcSort::Name,
                        ProcSort::Cpu,
                        ProcSort::Memory,
                        ProcSort::Threads,
                    ][i];
                    self.set_proc_sort(sort);
                } else if let Some(i) = self
                    .nav_focus
                    .iter()
                    .chain(self.nav_rail_focus.iter())
                    .position(|h| h.is_focused(window))
                {
                    // Position in the chained pools: the rail pool
                    // repeats the same nav indices.
                    self.activate_nav(i % NAV.len());
                } else if let Some(i) = self.tab_focus.iter().position(|h| h.is_focused(window)) {
                    self.tab = TABS[i].0;
                } else if let Some(i) = self
                    .host_focus
                    .iter()
                    .chain(self.host_rail_focus.iter())
                    .position(|h| h.is_focused(window))
                    && i % 64 < self.hosts().len()
                {
                    self.host = i % 64;
                }
                cx.notify();
            }
            "down" | "up" => {
                let delta: isize = if key == "down" { 1 } else { -1 };
                let host_pool = if self.host_rail_focus.iter().any(|h| h.is_focused(window)) {
                    Some(&self.host_rail_focus)
                } else if self.host_focus.iter().any(|h| h.is_focused(window)) {
                    Some(&self.host_focus)
                } else {
                    None
                };
                if let Some(pool) = host_pool {
                    let len = self.hosts().len();
                    if len > 0 {
                        self.host =
                            (self.host as isize + delta).clamp(0, len as isize - 1) as usize;
                        if let Some(handle) = pool.get(self.host).cloned() {
                            window.focus(&handle, cx);
                        }
                    }
                } else if let Some((pool, i)) = self
                    .nav_rail_focus
                    .iter()
                    .position(|h| h.is_focused(window))
                    .map(|i| (&self.nav_rail_focus, i))
                    .or_else(|| {
                        self.nav_focus
                            .iter()
                            .position(|h| h.is_focused(window))
                            .map(|i| (&self.nav_focus, i))
                    })
                {
                    let next = (i as isize + delta).clamp(0, NAV.len() as isize - 1) as usize;
                    let handle = pool[next].clone();
                    window.focus(&handle, cx);
                }
                cx.notify();
            }
            "left" | "right" => {
                if let Some(i) = self
                    .focus_view_focus
                    .iter()
                    .position(|h| h.is_focused(window))
                {
                    let delta: isize = if key == "right" { 1 } else { -1 };
                    let next =
                        (i as isize + delta).clamp(0, FOCUS_TABS.len() as isize - 1) as usize;
                    self.switch_focus_view(FOCUS_TABS[next].0, window, cx);
                    let handle = self.focus_view_focus[next].clone();
                    window.focus(&handle, cx);
                } else if let Some(i) = self.tab_focus.iter().position(|h| h.is_focused(window)) {
                    let delta: isize = if key == "right" { 1 } else { -1 };
                    let next = (i as isize + delta).clamp(0, TABS.len() as isize - 1) as usize;
                    self.tab = TABS[next].0;
                    let handle = self.tab_focus[next].clone();
                    window.focus(&handle, cx);
                    cx.notify();
                }
            }
            "escape" => {
                // Outside the captured terminal a single Escape
                // exits focus mode (nothing remote needs it here).
                if self.focus_active() {
                    self.exit_focus_mode(window, cx);
                }
                                cx.notify();
            }
            _ => {}
        }
    }
}

impl Shell {
    /// The persistent scroll state for the region with element
    /// id `id`, created on first render (issue #121). Pass the
    /// result to `scroll_area`; the id must name one rendered
    /// instance — regions rendered twice key by instance
    /// (`files-list-local`/`-remote`, `snippet-output-{n}`).
    pub(crate) fn scroll_state(&self, id: &str) -> ScrollState {
        self.scroll_states
            .borrow_mut()
            .entry(id.to_string())
            .or_insert_with(|| ScrollState::new(SharedString::from(id.to_string())))
            .clone()
    }

    // ---------- title / tab bar ----------

    /// The ONE session tab strip (Argus/RustyFiles title-bar
    /// pattern). Rendered in the normal title bar or, in focus
    /// mode, in the slim focus bar — never both, and there is no
    /// second strip inside the workspace. The "+" opens the
    /// new-tab page (search + recent connections), which joins
    /// this same strip as a "New tab" pseudo-tab while open;
    /// Add host lives in the sidebar, the hosts page and the
    /// new-tab page itself.
    fn session_tabs(&self, cx: &mut Context<Self>, focus: bool) -> Option<gpui::Stateful<Div>> {
        let hosts = self.hosts();
        let new_tab_open = self.main_view == MainView::NewTab;
        let mut sessions = div()
            .id(if focus { "focus-session-tabs" } else { "title-session-tabs" })
            .role(Role::TabList)
            .aria_label("Sessions")
            .flex()
            .items_center()
            .gap_1()
            .ml_2()
            .overflow_x_scroll()
            .max_w(px((self.viewport_w
                - if focus { 560. } else { 700. })
            .max(220.)));
        // Session tabs: real SSH sessions; before any session
        // exists, the selected host shows as a tab chip.
        if !self.term_sessions.is_empty() {
            for (tab_index, session) in self.term_sessions.iter().enumerate() {
                let id = session.id;
                let host_id = session.host_id;
                let active = !new_tab_open && self.active_session == Some(id);
                let dot_color = match session.state {
                    SessionState::Connected => success(),
                    SessionState::Connecting => warning(),
                    SessionState::Failed(_) => danger(),
                    SessionState::Disconnected(_) => text_faint(),
                };
                let label = session
                    .title
                    .clone()
                    .unwrap_or_else(|| session.host_name.clone());
                let tab_el = div()
                        .id(("term-session", id as usize))
                        .role(Role::Tab)
                        .aria_selected(active)
                        .aria_label(SharedString::from(format!(
                            "Session {} ({})",
                            session.host_name,
                            session.state.label()
                        )))
                        .flex()
                        .flex_shrink_0()
                        .items_center()
                        .gap_2()
                        .px(px(10.))
                        .py(px(5.))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .text_color(rgb(if active { text() } else { text_muted() }))
                        .when(active, |el| {
                            el.bg(rgb(raised())).border_1().border_color(stroke())
                        })
                        .hover(|el| el.bg(rgb(surface())))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.show_session(id);
                            this.nav = 0;
                            // From the focus bar the current view
                            // stays up and follows the session's
                            // host; from the title bar a session
                            // click lands on its terminal.
                            if !focus {
                                this.tab = Tab::Terminal;
                            }
                            this.main_view = MainView::Workspace;
                            if let Some(i) = this.hosts().iter().position(|h| h.id == Some(host_id))
                            {
                                this.host = i;
                            }
                            if this.tab == Tab::Files
                                && let Some(host_id) = this.files_host_id()
                            {
                                this.ensure_files(host_id);
                            }
                            if this.tab == Tab::Docker
                                && let Some(host_id) = this.docker_host_id()
                            {
                                this.ensure_docker(host_id);
                            }
                            this.focus_view_keyboard(window, cx);
                            cx.notify();
                        }))
                        .child(dot(dot_color, 7.))
                        .child(div().max_w(px(180.)).truncate().child(label))
                        // Recording indicator on the tab itself.
                        .when(self.is_recording(id), |el| el.child(dot(danger(), 7.)))
                        // Broadcast mark toggle: only while broadcast
                        // is on, so tabs stay calm otherwise. The
                        // mark is text+icon, never color alone.
                        .when(self.broadcast_on, |el| {
                            let marked = self.broadcast_targets.contains(&id);
                            el.child(
                                div()
                                    .id(("term-session-broadcast", id as usize))
                                    .role(Role::Button)
                                    .aria_toggled(if marked {
                                        gpui::Toggled::True
                                    } else {
                                        gpui::Toggled::False
                                    })
                                    .aria_label(SharedString::from(format!(
                                        "{} {} in broadcast input",
                                        if marked { "Exclude" } else { "Include" },
                                        session.host_name
                                    )))
                                    .tooltip(tooltip_view(SharedString::from(if marked {
                                        "Receiving broadcast input — click to exclude"
                                    } else {
                                        "Not receiving broadcast — click to include"
                                    })))
                                    .flex()
                                    .items_center()
                                    .gap(px(3.))
                                    .px(px(5.))
                                    .py(px(2.))
                                    .rounded(px(5.))
                                    .text_size(px(10.))
                                    .when(marked, |el| {
                                        el.bg(tint(danger(), 0.18)).text_color(rgb(danger()))
                                    })
                                    .when(!marked, |el| {
                                        el.text_color(rgb(text_faint()))
                                            .hover(|el| el.bg(pressed()))
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.toggle_broadcast_target(id, cx);
                                    }))
                                    .child(icon(
                                        IconName::Radio,
                                        11.,
                                        if marked { danger() } else { text_faint() },
                                    ))
                                    .child(if marked { "on" } else { "off" }),
                            )
                        })
                        .child(match self.session_close_focus.get(tab_index) {
                            Some(handle) => focus_ring(
                                div()
                                    .id(("term-session-close", id as usize))
                                .role(Role::Button)
                                .aria_label(SharedString::from(format!(
                                    "Close session {}",
                                    session.host_name
                                )))
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(18.))
                                .rounded(px(5.))
                                .hover(|el| el.bg(pressed()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.close_session(id);
                                    cx.notify();
                                }))
                                    .child(icon(IconName::X, 12., text_faint())),
                                handle,
                            ),
                            None => div()
                                .id(("term-session-close", id as usize))
                                .role(Role::Button)
                                .aria_label(SharedString::from(format!(
                                    "Close session {}",
                                    session.host_name
                                )))
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(18.))
                                .rounded(px(5.))
                                .hover(|el| el.bg(pressed()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.close_session(id);
                                    cx.notify();
                                }))
                                .child(icon(IconName::X, 12., text_faint())),
                        });
                sessions = sessions.child(match self.session_tab_focus.get(tab_index) {
                    Some(handle) => focus_ring(tab_el, handle),
                    None => tab_el,
                });
            }
        } else if !hosts.is_empty() {
            for &i in &self.sessions {
                let Some(host) = hosts.get(i) else { continue };
                let active = !new_tab_open && i == self.host;
                sessions = sessions.child(
                    div()
                        .id(("session", i))
                        .role(Role::Tab)
                        .aria_selected(active)
                        .aria_label(SharedString::from(format!("Session {}", host.name)))
                        .flex()
                        .flex_shrink_0()
                        .items_center()
                        .gap_2()
                        .px(px(10.))
                        .py(px(5.))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .text_color(rgb(if active { text() } else { text_muted() }))
                        .when(active, |el| {
                            el.bg(rgb(raised())).border_1().border_color(stroke())
                        })
                        .hover(|el| el.bg(rgb(surface())))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.host = i;
                            this.main_view = MainView::Workspace;
                            cx.notify();
                        }))
                        .child(dot(if host.online { success() } else { text_faint() }, 7.))
                        .child(host.name.clone())
                        .child(
                            div()
                                .id(("session-close", i))
                                .role(Role::Button)
                                .aria_label(SharedString::from(format!(
                                    "Close session {}",
                                    host.name
                                )))
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(18.))
                                .rounded(px(5.))
                                .hover(|el| el.bg(pressed()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.sessions.retain(|s| *s != i);
                                    cx.notify();
                                }))
                                .child(icon(IconName::X, 12., text_faint())),
                        ),
                );
            }
        }
        // The new-tab page as a pseudo-tab in this same strip.
        if new_tab_open {
            sessions = sessions.child(
                div()
                    .id("new-tab-chip")
                    .role(Role::Tab)
                    .aria_selected(true)
                    .aria_label("New tab")
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .text_color(rgb(text()))
                    .bg(rgb(raised()))
                    .border_1()
                    .border_color(stroke())
                    .on_click(cx.listener(|this, _, window, cx| {
                        let handle = this.new_tab_focus.clone();
                        window.focus(&handle, cx);
                        cx.notify();
                    }))
                    .child(icon(IconName::Plus, 13., accent()))
                    .child("New tab")
                    .child(
                        div()
                            .id("new-tab-chip-close")
                            .role(Role::Button)
                            .aria_label("Close new tab")
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(18.))
                            .rounded(px(5.))
                            .hover(|el| el.bg(pressed()))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.close_new_tab(window, cx);
                            }))
                            .child(icon(IconName::X, 12., text_faint())),
                    ),
            );
        }
        sessions = sessions.child(focus_ring(
            icon_button(
                if focus {
                    "focus-bar-new-tab"
                } else {
                    "title-new-tab"
                },
                IconName::Plus,
                "New tab (Ctrl+T)",
                26.,
            )
            .aria_keyshortcuts("Ctrl+T")
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_new_tab(window, cx);
            })),
            if focus {
                &self.new_tab_button_focus_focusbar
            } else {
                &self.new_tab_button_focus_title
            },
        ));
        Some(sessions)
    }

    /// Slim focus-mode top bar: session tabs + "+", the
    /// Terminal/Monitor/Files/Docker view switcher, quick host
    /// search, terminal copy/paste (Terminal view only), the
    /// Snippets toggle and the exit control. Everything else
    /// (sidebars, inspector, workspace header, sub-tabs,
    /// status bar) is collapsed so the current view fills the
    /// window. Switching views here stays in focus mode.
    fn focus_bar(&self, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .when(self.rtl(), |el| el.flex_row_reverse())
            .items_center()
            .gap_2()
            .h(px(40.))
            .px_2()
            .bg(sidebar_bg())
            .border_b_1()
            .border_color(stroke())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(24.))
                    .rounded(px(7.))
                    .bg(gpui::linear_gradient(
                        135.0,
                        gpui::linear_color_stop(rgb(accent_deep()), 0.0),
                        gpui::linear_color_stop(rgb(cpu()), 1.0),
                    ))
                    .child(icon(IconName::Server, 14., on_accent())),
            );
        if let Some(tabs) = self.session_tabs(cx, true) {
            bar = bar.child(tabs);
        }
        // View switcher: segmented pill group mirroring the
        // workspace sub-tabs it replaces, with its own element
        // ids and one focus handle per button (issue #33).
        let mut switcher = div()
            .flex()
            .items_center()
            .gap_1()
            .p_1()
            .rounded(px(10.))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke());
        for (i, (tab, label, ic)) in FOCUS_TABS.iter().enumerate() {
            let (tab, label, ic) = (*tab, *label, *ic);
            let active = tab == self.tab && self.main_view == MainView::Workspace;
            switcher = switcher.child(focus_ring(
                div()
                    .id(("focus-view", i))
                    .role(Role::Tab)
                    .aria_selected(active)
                    .aria_label(SharedString::from(format!("{label} view")))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(4.))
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
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.main_view = MainView::Workspace;
                        this.switch_focus_view(tab, window, cx);
                    }))
                    .child(icon(ic, 15., if active { accent() } else { text_muted() }))
                    .child(self.t(label)),
                &self.focus_view_focus[i],
            ));
        }
        bar = bar.child(switcher);
        bar = bar.child(div().flex_1()).child(search_field(
            "palette-focus-bar",
            &self.palette_focus_focusbar,
            &self.palette_query,
            self.t("Search hosts…"),
            if self.viewport_w < breakpoints::COMPACT { 160. } else { 240. },
            false,
            self.input_caret("palette", &self.palette_query, self.palette_cursor),
        ));
        // Copy/Paste act on the terminal selection/clipboard:
        // only relevant (and only rendered) on the Terminal view.
        if self.tab == Tab::Terminal {
            bar = bar
                .child(focus_ring(
                    icon_button(
                        "focus-bar-copy",
                        IconName::Copy,
                        "Copy selection (Ctrl+Shift+C)",
                        28.,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.term_copy_selection(cx);
                        cx.notify();
                    })),
                    &self.term_copy_focus_focusbar,
                ))
                .child(focus_ring(
                    icon_button(
                        "focus-bar-paste",
                        IconName::ClipboardPaste,
                        "Paste (Ctrl+Shift+V)",
                        28.,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.term_paste_clipboard(window, cx);
                    })),
                    &self.term_paste_focus_focusbar,
                ));
        }
        // Snippets toggle, mirroring the title bar's Zap button
        // with its own id/handle; the panel renders above the
        // focus view (root-level overlay).
        bar = bar.child(self.snippets_button(
            cx,
            "focus-bar-snippets",
            &self.snippets_focus_focusbar,
        ));
        bar.child(focus_ring(
            tool_button("focus-bar-exit", IconName::Minimize, "Exit focus (F11)").on_click(
                cx.listener(|this, _, window, cx| {
                    this.toggle_focus_mode(window, cx);
                }),
            ),
            &self.focus_mode_focus_focusbar,
        ))
    }

    /// Snippets panel toggle (Zap): one builder, but every
    /// rendered instance passes its own element id and focus
    /// handle — title bar and focus bar never share either
    /// (issue #33).
    fn snippets_button(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        handle: &FocusHandle,
    ) -> gpui::Stateful<Div> {
        focus_ring(
            div()
                .id(id)
                .role(Role::Button)
                .aria_expanded(self.snippets_open)
                .aria_label(self.t("Snippets"))
                .tooltip(tooltip_view(SharedString::from(self.t("Snippets"))))
                .relative()
                .flex()
                .items_center()
                .justify_center()
                .size(px(30.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .when(self.snippets_open, |el| el.bg(selection()))
                .hover(|el| el.bg(rgb(surface())))
                .active(|el| el.bg(pressed()))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_snippets();
                    cx.notify();
                }))
                .when(self.snippets_open, |el| {
                    el.child(
                        div()
                            .absolute()
                            .bottom(px(1.))
                            .w(px(14.))
                            .h(px(2.))
                            .rounded_full()
                            .bg(rgb(accent())),
                    )
                })
                .child(icon(
                    IconName::Zap,
                    16.,
                    if self.snippets_open {
                        accent()
                    } else {
                        text_secondary()
                    },
                )),
            handle,
        )
    }

    /// True when the platform gives us no system header
    /// (client-side decorations, e.g. GNOME Wayland): the shell
    /// must draw working close/minimize/maximize controls.
    /// `VEYHOST_FORCE_CLIENT_DECORATIONS=1` forces them for
    /// screenshot verification under Xvfb.
    fn client_decorations(window: &Window) -> bool {
        std::env::var("VEYHOST_FORCE_CLIENT_DECORATIONS").as_deref() == Ok("1")
            || matches!(window.window_decorations(), Decorations::Client { .. })
    }

    fn window_controls(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .items_center()
            .gap_1()
            .child(focus_ring(
                icon_button("window-minimize", IconName::Minus, "Minimize", 30.)
                    .on_click(cx.listener(|_, _, window, _| window.minimize_window())),
                &self.window_minimize_focus,
            ))
            .child(focus_ring(
                icon_button(
                    "window-maximize",
                    IconName::Square,
                    "Maximize / restore",
                    30.,
                )
                .on_click(cx.listener(|_, _, window, _| window.zoom_window())),
                &self.window_maximize_focus,
            ))
            .child(focus_ring(
                icon_button("window-close", IconName::X, "Close", 30.)
                    .on_click(cx.listener(|this, _, _, cx| this.request_quit(cx))),
                &self.window_close_focus,
            ))
    }

    fn title_bar(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .when(self.rtl(), |el| el.flex_row_reverse())
            .items_center()
            .gap_3()
            .h(px(scaled(48.)))
            .px_3()
            .bg(sidebar_bg())
            .border_b_1()
            .border_color(stroke())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(28.))
                            .rounded(px(radius::CONTROL))
                            .bg(gpui::linear_gradient(
                                135.0,
                                gpui::linear_color_stop(rgb(accent_deep()), 0.0),
                                gpui::linear_color_stop(rgb(cpu()), 1.0),
                            ))
                            .child(icon(IconName::Server, 16., on_accent())),
                    )
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Veyhost"),
                    ),
            );

        if let Some(tabs) = self.session_tabs(cx, false) {
            bar = bar.child(tabs);
        }

        bar.child(div().flex_1())
            .child(search_field(
                "palette-title",
                &self.palette_focus_title,
                &self.palette_query,
                self.t("Search hosts, run a command…"),
                if self.viewport_w < breakpoints::COMPACT { 220. } else { 360. },
                self.viewport_w >= breakpoints::COMPACT,
                self.input_caret("palette", &self.palette_query, self.palette_cursor),
            ))
            .child(div().flex_1())
            // Snippets panel toggle (sooz, 2026-12-28): Zap icon
            // next to the day/night theme toggle; Snippets is no
            // longer a left-sidebar page. The focus bar carries
            // its own copy (own id/handle).
            .child(focus_ring(
                icon_button(
                    "title-shortcuts",
                    IconName::Command,
                    "Keyboard shortcuts (Ctrl+/)",
                    30.,
                )
                .aria_keyshortcuts("Ctrl+/")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_shortcuts(cx);
                })),
                &self.shortcuts_focus,
            ))
            .child(self.snippets_button(cx, "title-snippets", &self.snippets_focus))
            .child(focus_ring(
                icon_button(
                    "title-theme",
                    match self.theme_kind(window) {
                        ThemeKind::Light => IconName::Moon,
                        ThemeKind::Dark => IconName::Sun,
                    },
                    "Toggle light and dark theme (Ctrl+Shift+L)",
                    30.,
                )
                .aria_keyshortcuts("Ctrl+Shift+L")
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_theme(window);
                    cx.notify();
                })),
                &self.theme_focus,
            ))
            .child(focus_ring(
                icon_button("title-lock", IconName::Lock, self.t("Lock vault (Ctrl+L)"), 30.)
                    .aria_keyshortcuts("Ctrl+L")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.lock_vault();
                        this.status_message = Some("Vault locked".into());
                        cx.notify();
                    })),
                &self.lock_focus,
            ))
            .when(Self::client_decorations(window), |el| {
                el.child(self.window_controls(cx))
            })
    }

    // ---------- merged sidebar ----------

    /// Left sidebar: expanded (nav labels + grouped host list)
    /// or collapsed to an icon rail (Ctrl+B / toggle button,
    /// persisted in the vault settings). Both forms carry the
    /// same destinations and hosts; only the presentation and
    /// the focus handles differ.
    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        if self.sidebar_collapsed {
            self.sidebar_rail(cx)
        } else {
            self.sidebar_expanded(cx)
        }
    }

    /// Hosts matching the one global search (title-bar palette,
    /// issue #70 — there is no second sidebar filter field), with
    /// their index in `hosts()` (the selection identity both
    /// sidebar forms use).
    fn sidebar_visible_hosts<'a>(&self, hosts: &'a [HostInfo]) -> Vec<(usize, &'a HostInfo)> {
        let query = self.palette_query.trim().to_lowercase();
        hosts
            .iter()
            .enumerate()
            .filter(|(_, h)| host_matches_query(h, &query))
            .collect()
    }

    /// Collapse/expand toggle pinned at the sidebar's own
    /// bottom in both forms: a labelled "Collapse" row when
    /// expanded, an icon button in the collapsed rail. Each
    /// form owns its element id and focus handle (issue #33),
    /// even though only one form renders at a time.
    fn sidebar_toggle(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let collapsed = self.sidebar_collapsed;
        let label = if collapsed {
            "Expand sidebar (Ctrl+B)"
        } else {
            "Collapse sidebar (Ctrl+B)"
        };
        focus_ring(
            div()
                .id(if collapsed {
                    "sidebar-expand-toggle"
                } else {
                    "sidebar-collapse-toggle"
                })
                .role(Role::Button)
                .aria_expanded(!collapsed)
                .aria_keyshortcuts("Ctrl+B")
                .aria_label(label)
                .tooltip(tooltip_view(SharedString::from(label)))
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py(px(7.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .text_size(px(scaled(type_scale::BODY)))
                .text_color(rgb(text_secondary()))
                .when(collapsed, |el| el.justify_center().px(px(0.)).size(px(38.)))
                .hover(|el| el.bg(hover()))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_sidebar();
                    cx.notify();
                }))
                .child(icon(IconName::PanelLeft, 17., text_muted()))
                .when(!collapsed, |el| el.child(self.t("Collapse"))),
            if collapsed {
                &self.sidebar_toggle_focus_collapsed
            } else {
                &self.sidebar_toggle_focus_expanded
            },
        )
    }

    /// Collapsed left sidebar: nav icons, add-host, and host
    /// distro tiles with the online dot, all with tooltips.
    /// Groups/filter text collapse away; the filter itself
    /// still applies so collapsing never changes which hosts
    /// are shown.
    fn sidebar_rail(&self, cx: &mut Context<Self>) -> Div {
        let mut rail = div()
            .flex()
            .flex_col()
            .items_center()
            .w(px(scaled(52.)))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .when(self.rtl(), |el| el.border_l_1())
            .when(!self.rtl(), |el| el.border_r_1())
            .border_color(stroke())
            .py_2()
            .gap_1();

        for (i, (label, ic)) in NAV.iter().enumerate() {
            let active = i == self.nav;
            rail = rail.child(focus_ring(
                div()
                    .id(("nav-rail", i))
                    .role(Role::Button)
                    .aria_selected(active)
                    .aria_label(self.t(label))
                    .tooltip(tooltip_view(SharedString::from(self.t(label))))
                    .relative()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(38.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.activate_nav(i);
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(10.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(icon(*ic, 18., if active { accent() } else { text_muted() })),
                &self.nav_rail_focus[i],
            ));
        }

        rail = rail.child(div().w(px(28.)).h(px(1.)).my_2().bg(stroke()));

        rail = rail.child(focus_ring(
            div()
                .id("add-host-rail")
                .role(Role::Button)
                .aria_label(self.t("Add host"))
                .tooltip(tooltip_view(SharedString::from("Add host")))
                .flex()
                .items_center()
                .justify_center()
                .size(px(38.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .bg(tint(accent(), 0.16))
                .hover(|el| el.bg(tint(accent(), 0.24)))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_add_host();
                    cx.notify();
                }))
                .child(icon(IconName::Plus, 16., accent())),
            &self.add_rail_focus,
        ));

        if self.main_view == MainView::Hosts {
            return rail.child(div().flex_1()).child(self.sidebar_toggle(cx));
        }
        let hosts = self.hosts();
        let visible = self.sidebar_visible_hosts(&hosts);
        let mut list = div()
            .id("host-rail-list-content")
            .role(Role::List)
            .aria_label("Hosts")
            .flex()
            .flex_col()
            .items_center()
            .gap_1()
            .w_full();
        for (i, host) in visible {
            let active = i == self.host;
            let label = format!(
                "{} ({})",
                host.name,
                if host.online { "online" } else { "offline" }
            );
            let row =
                div()
                    .id(("host-rail", i))
                    .role(Role::ListItem)
                    .aria_selected(active)
                    .aria_label(SharedString::from(label.clone()))
                    .tooltip(tooltip_view(SharedString::from(label)))
                    .relative()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(38.))
                    .flex_shrink_0()
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.host = i;
                        this.main_view = MainView::Workspace;
                        if !this.sessions.contains(&i) {
                            this.sessions.push(i);
                        }
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(10.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(
                        div()
                            .relative()
                            .flex_shrink_0()
                            .child(crate::distro::distro_tile(host.distro.as_ref(), 24.))
                            .child(div().absolute().right(px(-2.)).bottom(px(-2.)).child(dot(
                                if host.online { success() } else { text_faint() },
                                7.,
                            ))),
                    );
            list = list.child(match self.host_rail_focus.get(i) {
                Some(handle) => focus_ring(row, handle),
                None => row,
            });
        }

        rail.child(scroll_area(
            &self.scroll_state("host-rail-list"),
            div().w_full().flex_1().min_h(px(0.)),
            list,
        ))
        .child(self.sidebar_toggle(cx))
    }

    fn sidebar_expanded(&self, cx: &mut Context<Self>) -> Div {
        let mut side = div()
            .flex()
            .flex_col()
            .w(px(scaled(264.)))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .when(self.rtl(), |el| el.border_l_1())
            .when(!self.rtl(), |el| el.border_r_1())
            .border_color(stroke())
            .p_2()
            .gap_1();

        for (i, (label, ic)) in NAV.iter().enumerate() {
            let active = i == self.nav;
            side = side.child(focus_ring(
                div()
                    .id(("nav", i))
                    .role(Role::Button)
                    .aria_selected(active)
                    .aria_label(self.t(label))
                    .relative()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py(px(7.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(if active { text() } else { text_secondary() }))
                    .when(active, |el| el.bg(selection()))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.activate_nav(i);
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .left(px(0.))
                                .top(px(7.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(icon(*ic, 17., if active { accent() } else { text_muted() }))
                    .child(self.t(label)),
                &self.nav_focus[i],
            ));
        }

        side = side.child(div().h(px(1.)).my_2().bg(stroke()));

        side = side.child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .px_2()
                .child(focus_ring(
                    div()
                        .id("add-host")
                        .role(Role::Button)
                        .aria_label(self.t("Add host"))
                        .flex()
                        .items_center()
                        .gap_1()
                        .px(px(8.))
                        .py(px(3.))
                        .rounded(px(7.))
                        .cursor_pointer()
                        .bg(tint(accent(), 0.16))
                        .text_size(px(11.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(accent()))
                        .hover(|el| el.bg(tint(accent(), 0.24)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_add_host();
                            cx.notify();
                        }))
                        .child(icon(IconName::Plus, 12., accent()))
                        .child(self.t("Add host")),
                    &self.add_focus,
                )),
        );

        // On the Hosts page the grid/list in the main area IS the
        // host list; repeating it in the sidebar was the
        // duplication issue #70 removes. The sidebar keeps nav +
        // Add host there and the list returns in the workspace.
        if self.main_view == MainView::Hosts {
            return side.child(div().flex_1()).child(self.sidebar_toggle(cx));
        }
        let hosts = self.hosts();
        let visible = self.sidebar_visible_hosts(&hosts);

        if visible.is_empty() {
            return side
                .child(
                    div()
                        .px_3()
                        .py_4()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(if hosts.is_empty() {
                            "No hosts yet. Add one to get started."
                        } else {
                            "No hosts match the search."
                        }),
                )
                .child(div().flex_1())
                .child(self.sidebar_toggle(cx));
        }

        let mut list = div()
            .id("host-list-content")
            .role(Role::List)
            .aria_label("Hosts")
            .flex()
            .flex_col()
            .gap_1();
        let mut last_group = String::new();
        for (i, host) in visible {
            if host.group != last_group {
                last_group = host.group.clone();
                let group_id = self.vault.as_ref().and_then(|v| {
                    v.data
                        .groups
                        .iter()
                        .find(|g| g.name == host.group)
                        .map(|g| g.id)
                });
                let group_name = host.group.clone();
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .pt_2()
                        .pb_1()
                        .child(icon(IconName::ChevronDown, 12., text_faint()))
                        .child(div().flex_1().child(caption(&host.group)))
                        .when_some(group_id, |el, group_id| {
                            el.child(
                                row_action(
                                    SharedString::from(format!("sidebar-delete-group-{group_id}")),
                                    IconName::Trash,
                                    "Delete group",
                                    true,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.confirm = Some(Confirm::DeleteGroup(
                                            group_id,
                                            group_name.clone(),
                                        ));
                                        cx.notify();
                                    },
                                )),
                            )
                        }),
                );
            }
            let active = i == self.host;
            // One handle per row from the pool; rows past the pool
            // render unfocusable instead of sharing the last
            // handle, which would crash a11y like issue #33.
            let row = div()
                .id(("host", i))
                .role(Role::ListItem)
                .aria_selected(active)
                .aria_label(SharedString::from(format!(
                    "{} {}",
                    host.name,
                    if host.online { "online" } else { "offline" }
                )))
                .relative()
                .flex()
                .flex_col()
                .gap_1()
                .px_3()
                .py_2()
                .rounded(px(9.))
                .cursor_pointer()
                .when(active, |el| el.bg(selection()))
                .hover(|el| el.bg(hover()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.host = i;
                    this.main_view = MainView::Workspace;
                    if !this.sessions.contains(&i) {
                        this.sessions.push(i);
                    }
                    cx.notify();
                }))
                .when(active, |el| {
                    el.child(
                        div()
                            .absolute()
                            .left(px(0.))
                            .top(px(10.))
                            .w(px(3.))
                            .h(px(34.))
                            .rounded_full()
                            .bg(rgb(accent())),
                    )
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            // Distro tile (issue #35) with the
                            // online dot kept as a corner badge —
                            // status must not be lost to branding.
                            div()
                                .relative()
                                .flex_shrink_0()
                                .child(crate::distro::distro_tile(host.distro.as_ref(), 20.))
                                .child(div().absolute().right(px(-2.)).bottom(px(-2.)).child(dot(
                                    if host.online { success() } else { text_faint() },
                                    7.,
                                ))),
                        )
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(scaled(type_scale::BODY_STRONG)))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child(host.name.clone()),
                        )
                        .when_some(host.id, |el, host_id| {
                            el.child(
                                row_action(
                                    SharedString::from(format!("sidebar-edit-host-{host_id}")),
                                    IconName::Pencil,
                                    "Edit host",
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.open_edit_host(host_id);
                                        cx.notify();
                                    },
                                )),
                            )
                        }),
                )
                .child(
                    div()
                        .pl(px(28.))
                        .text_size(px(11.5))
                        .text_color(rgb(text_muted()))
                        .truncate()
                        .child(if host.username.is_empty() {
                            format!("{}:{}", host.address, host.port)
                        } else {
                            format!("{}@{}:{}", host.username, host.address, host.port)
                        }),
                )
                .when(!host.tags.is_empty(), |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_1()
                            .pl(px(28.))
                            .children(host.tags.iter().map(|tag| chip(tag.clone(), info()))),
                    )
                })
                .when_some(
                    // Live mini-bars for a connected real host,
                    // from the agentless collector snapshot.
                    if host.online {
                        host.id.and_then(|id| self.monitors.get(&id)).and_then(|m| {
                            m.snapshot.as_ref().map(|snap| {
                                (
                                    snap.cpu_percent.map(|p| (p / 100.0) as f32).unwrap_or(0.0),
                                    (snap.mem.used_percent() / 100.0) as f32,
                                    m.is_stale(Instant::now()),
                                )
                            })
                        })
                    } else {
                        None
                    },
                    |el, (cpu_fraction, mem_fraction, stale)| {
                        el.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .pl(px(16.))
                                .pt(px(2.))
                                .child(meter(
                                    cpu_fraction,
                                    if stale { text_faint() } else { cpu() },
                                    px(64.),
                                ))
                                .child(meter(
                                    mem_fraction,
                                    if stale { text_faint() } else { memory() },
                                    px(64.),
                                ))
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(rgb(if stale {
                                            warning()
                                        } else {
                                            text_faint()
                                        }))
                                        .child(if stale {
                                            "stale".to_string()
                                        } else {
                                            format!(
                                                "{:.0}% · {:.0}%",
                                                cpu_fraction * 100.0,
                                                mem_fraction * 100.0
                                            )
                                        }),
                                ),
                        )
                    },
                );
            list = list.child(match self.host_focus.get(i) {
                Some(handle) => focus_ring(row, handle),
                None => row,
            });
        }
        side.child(scroll_area(
            &self.scroll_state("host-list"),
            div().flex_1().min_h(px(0.)),
            list,
        ))
        .child(self.sidebar_toggle(cx))
    }

    // ---------- placeholder pages (Keys / Tunnels / Settings) ----------

    pub fn placeholder_page(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        if self.nav == 3 {
            return self.settings_page(cx).into_any_element();
        }
        if self.nav == 1 {
            return self.keys_page(cx).into_any_element();
        }
        if self.nav == 2 {
            return self.tunnels_page(cx).into_any_element();
        }
        let (title, body, issue) = (
            "Tunnels",
            "Local, remote and dynamic port forwarding with live state.",
            "Not available yet",
        );
        div()
            .flex_1()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_3()
            .bg(canvas_bg())
            .child(icon(NAV[self.nav].1, 40., text_faint()))
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child(body),
            )
            .child(chip(issue, info()))
            .into_any_element()
    }

    fn settings_page(&self, cx: &mut Context<Self>) -> Div {
        let theme_btn = |label: &'static str, pref: ThemePref, cx: &mut Context<Self>| {
            let active = self.theme_pref == pref;
            div()
                .id(("settings-theme", pref as usize))
                .role(Role::Button)
                .aria_selected(active)
                .aria_label(label)
                .px(px(12.))
                .py(px(6.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .text_size(px(12.5))
                .font_weight(FontWeight::SEMIBOLD)
                .when(active, |el| {
                    el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                })
                .when(!active, |el| {
                    el.bg(rgb(surface()))
                        .border_1()
                        .border_color(stroke())
                        .text_color(rgb(text_secondary()))
                        .hover(|el| el.bg(rgb(raised())))
                })
                .when(active, |el| {
                    el.hover(|el| el.bg(rgb(accent_hover())))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.theme_pref = pref;
                    this.save_appearance();
                    cx.notify();
                }))
                .child(label)
        };
        let switch = |id: &'static str,
                      label: &'static str,
                      on: bool,
                      on_click: fn(&mut Shell),
                      cx: &mut Context<Self>| {
            div()
                .id(id)
                .role(Role::Switch)
                .aria_toggled(if on {
                    gpui::Toggled::True
                } else {
                    gpui::Toggled::False
                })
                .aria_label(label)
                .flex()
                .items_center()
                .gap_3()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_click(this);
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .w(px(40.))
                        .h(px(22.))
                        .rounded_full()
                        .px(px(3.))
                        .when(on, |el| el.bg(rgb(accent_deep())).justify_end())
                        .when(!on, |el| {
                            el.bg(rgb(inset())).border_1().border_color(stroke())
                        })
                        .child(div().size(px(16.)).rounded_full().bg(rgb(on_accent()))),
                )
                .child(div().text_size(px(scaled(type_scale::BODY))).child(label))
        };

        // Theme preset cards (issue #36): each card previews its own
        // tokens; clicking previews live across the whole window,
        // and only Apply persists. Cancel restores the applied one.
        let fluent_kind = match self.theme_pref {
            ThemePref::Light => ThemeKind::Light,
            _ => ThemeKind::Dark,
        };
        let mut preset_cards = div().flex().gap_3().flex_wrap();
        for (index, preset) in ThemePreset::ALL.into_iter().enumerate() {
            let tokens = preset.theme(fluent_kind);
            let applied = self.preset == preset;
            let previewing = self.preview_preset == Some(preset);
            preset_cards = preset_cards.child(
                div()
                    .id(("settings-preset", index))
                    .role(Role::Button)
                    .aria_selected(previewing || (applied && self.preview_preset.is_none()))
                    .aria_label(SharedString::from(format!(
                        "Preview {} theme{}",
                        preset.label(),
                        if applied { " (applied)" } else { "" }
                    )))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .rounded(px(radius::CARD))
                    .cursor_pointer()
                    .border_1()
                    .when(
                        previewing || (applied && self.preview_preset.is_none()),
                        |el| el.border_color(rgb(accent())),
                    )
                    .when(
                        !previewing && !(applied && self.preview_preset.is_none()),
                        |el| el.border_color(stroke()),
                    )
                    .hover(|el| el.bg(rgb(raised())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.preview_preset = Some(preset);
                        cx.notify();
                    }))
                    .child(
                        // Miniature of the preset: sidebar strip,
                        // surface card, text lines, accent dot.
                        div()
                            .flex()
                            .w(px(132.))
                            .h(px(76.))
                            .rounded(px(radius::CONTROL))
                            .overflow_hidden()
                            .bg(rgb(tokens.canvas))
                            .child(div().w(px(30.)).h_full().bg(rgb(tokens.sidebar)))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .flex_1()
                                    .p_2()
                                    .child(
                                        div()
                                            .h(px(7.))
                                            .w(px(56.))
                                            .rounded_full()
                                            .bg(rgb(tokens.text)),
                                    )
                                    .child(
                                        div()
                                            .h(px(7.))
                                            .w(px(78.))
                                            .rounded_full()
                                            .bg(rgb(tokens.text_muted)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .mt_1()
                                            .child(dot(tokens.accent, 9.))
                                            .child(
                                                div()
                                                    .h(px(7.))
                                                    .w(px(40.))
                                                    .rounded_full()
                                                    .bg(rgb(tokens.surface)),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::BODY)))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(preset.label()),
                            )
                            .when(applied, |el| el.child(chip("Applied", success())))
                            .when(previewing && !applied, |el| {
                                el.child(chip("Previewing", info()))
                            }),
                    ),
            );
        }

        // Terminal scheme rows (issue #36): sample prompt rendered
        // in the scheme itself; same preview/apply contract.
        let mut scheme_rows = div().flex().flex_col().gap_2();
        for (index, scheme) in TerminalScheme::ALL.into_iter().enumerate() {
            let palette = scheme.palette();
            let applied = self.terminal_scheme == scheme;
            let previewing = self.preview_terminal == Some(scheme);
            scheme_rows = scheme_rows.child(
                div()
                    .id(("settings-terminal-scheme", index))
                    .role(Role::Button)
                    .aria_selected(previewing || (applied && self.preview_terminal.is_none()))
                    .aria_label(SharedString::from(format!(
                        "Preview {} terminal scheme{}",
                        scheme.label(),
                        if applied { " (applied)" } else { "" }
                    )))
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .border_1()
                    .bg(rgb(palette.background))
                    .when(
                        previewing || (applied && self.preview_terminal.is_none()),
                        |el| el.border_color(rgb(accent())),
                    )
                    .when(
                        !previewing && !(applied && self.preview_terminal.is_none()),
                        |el| el.border_color(stroke()),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.preview_terminal = Some(scheme);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(130.))
                            .flex_shrink_0()
                            .text_size(px(scaled(type_scale::BODY)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(palette.text))
                            .child(scheme.label()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .font_family(MONO_FONT)
                            .text_size(px(12.))
                            .child(div().text_color(rgb(palette.accent)).child("user@host:~$"))
                            .child(div().text_color(rgb(palette.text)).child("ls -la"))
                            .child(div().text_color(rgb(palette.ansi[4])).child("src/"))
                            .child(div().text_color(rgb(palette.ansi[2])).child("run.sh"))
                            .child(div().text_color(rgb(palette.muted)).child("# ok")),
                    )
                    .when(applied, |el| el.child(chip("Applied", success())))
                    .when(previewing && !applied, |el| {
                        el.child(chip("Previewing", info()))
                    }),
            );
        }

        let preview_actions = |cx: &mut Context<Self>| {
            div()
                .flex()
                .gap_2()
                .child(
                    action_button(
                        "settings-appearance-apply",
                        IconName::Check,
                        "Apply preview",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(preset) = this.preview_preset.take() {
                            this.preset = preset;
                        }
                        if let Some(scheme) = this.preview_terminal.take() {
                            this.terminal_scheme = scheme;
                        }
                        this.save_appearance();
                        this.status_message = Some("Appearance applied".into());
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "settings-appearance-cancel",
                        IconName::X,
                        "Cancel preview",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.preview_preset = None;
                        this.preview_terminal = None;
                        cx.notify();
                    })),
                )
        };
        let previewing = self.preview_preset.is_some() || self.preview_terminal.is_some();

        // One simple Appearance box (sooz, 2026-12-28): mode,
        // preset, terminal scheme, glass and motion grouped in a
        // single card with label-left / control-right rows and one
        // preview footer. The Vault card stays separate below.
        let row = |label: &'static str, hint: &'static str| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .w(px(220.))
                .flex_shrink_0()
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(hint),
                )
        };
        let divider = || div().h(px(1.)).bg(stroke());

        let page = div()
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .child(
                div()
                    .text_size(px(scaled(type_scale::TITLE)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.t("Settings")),
            )
            .child(
                card()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_5()
                    .max_w(px(820.))
                    .child(caption(self.t("Appearance")))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Mode"),
                                "Fluent preset follows this. Ctrl+Shift+L toggles.",
                            ))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(theme_btn(self.t("Dark"), ThemePref::Dark, cx))
                                    .child(theme_btn(self.t("Light"), ThemePref::Light, cx))
                                    .child(theme_btn(self.t("System"), ThemePref::System, cx)),
                            ),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(caption(self.t("Theme")))
                            .child(preset_cards),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(caption(self.t("Terminal colors")))
                            .child(scheme_rows),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Terminal font"),
                                "Falls back if the family is not installed.",
                            ))
                            .child(div().flex().flex_wrap().gap_2().children(
                                TerminalFont::ALL.into_iter().enumerate().map(|(index, font)| {
                                    let active = self.terminal_font == font;
                                    div()
                                        .id(("settings-terminal-font", index))
                                        .role(Role::Button)
                                        .aria_selected(active)
                                        .aria_label(font.label())
                                        .px(px(10.))
                                        .py(px(5.))
                                        .rounded(px(radius::CONTROL))
                                        .cursor_pointer()
                                        .font_family(font.family())
                                        .text_size(px(12.))
                                        .when(active, |el| {
                                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                        })
                                        .when(!active, |el| {
                                            el.bg(rgb(surface()))
                                                .border_1()
                                                .border_color(stroke())
                                                .text_color(rgb(text_secondary()))
                                                .hover(|el| el.bg(rgb(raised())))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.terminal_font = font;
                                            this.save_appearance();
                                            cx.notify();
                                        }))
                                        .child(font.label())
                                }),
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Terminal font size"),
                                "10–20 px; the PTY grid follows.",
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        icon_button(
                                            "settings-terminal-size-down",
                                            IconName::Minus,
                                            "Decrease terminal font size",
                                            28.,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.terminal_font_size =
                                                this.terminal_font_size.saturating_sub(1).max(10);
                                            this.save_appearance();
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        div()
                                            .w(px(44.))
                                            .text_center()
                                            .text_size(px(scaled(type_scale::BODY)))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(format!("{} px", self.terminal_font_size)),
                                    )
                                    .child(
                                        icon_button(
                                            "settings-terminal-size-up",
                                            IconName::Plus,
                                            "Increase terminal font size",
                                            28.,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.terminal_font_size =
                                                (this.terminal_font_size + 1).min(20);
                                            this.save_appearance();
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Terminal cursor"),
                                "Auto follows the remote program.",
                            ))
                            .child(div().flex().gap_2().children(
                                TerminalCursor::ALL.into_iter().enumerate().map(|(index, cursor)| {
                                    let active = self.terminal_cursor == cursor;
                                    div()
                                        .id(("settings-terminal-cursor", index))
                                        .role(Role::Button)
                                        .aria_selected(active)
                                        .aria_label(cursor.label())
                                        .px(px(10.))
                                        .py(px(5.))
                                        .rounded(px(radius::CONTROL))
                                        .cursor_pointer()
                                        .text_size(px(12.))
                                        .when(active, |el| {
                                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                        })
                                        .when(!active, |el| {
                                            el.bg(rgb(surface()))
                                                .border_1()
                                                .border_color(stroke())
                                                .text_color(rgb(text_secondary()))
                                                .hover(|el| el.bg(rgb(raised())))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.terminal_cursor = cursor;
                                            this.save_appearance();
                                            cx.notify();
                                        }))
                                        .child(cursor.label())
                                }),
                            )),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Glass"),
                                "Translucent chrome over a blurred backdrop (acrylic on Windows).",
                            ))
                            .child(switch(
                                "settings-glass",
                                "Glass material",
                                self.glass,
                                |s| {
                                    s.glass = !s.glass;
                                    s.save_appearance();
                                },
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("UI scale"),
                                "Scales text and chrome; terminal has its own size.",
                            ))
                            .child(div().flex().gap_2().children(
                                [90_u8, 100, 110, 125].into_iter().enumerate().map(
                                    |(index, scale)| {
                                        let active = self.ui_scale == scale;
                                        div()
                                            .id(("settings-ui-scale", index))
                                            .role(Role::Button)
                                            .aria_selected(active)
                                            .aria_label(format!("UI scale {scale} percent"))
                                            .px(px(12.))
                                            .py(px(6.))
                                            .rounded(px(radius::CONTROL))
                                            .cursor_pointer()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .when(active, |el| {
                                                el.bg(rgb(accent_deep()))
                                                    .text_color(rgb(on_accent()))
                                            })
                                            .when(!active, |el| {
                                                el.bg(rgb(surface()))
                                                    .border_1()
                                                    .border_color(stroke())
                                                    .text_color(rgb(text_secondary()))
                                                    .hover(|el| el.bg(rgb(raised())))
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.ui_scale = scale;
                                                this.save_appearance();
                                                cx.notify();
                                            }))
                                            .child(format!("{scale}%"))
                                    },
                                ),
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Reduce motion"),
                                "Stops chart flow; values still update.",
                            ))
                            .child(switch(
                                "settings-reduce-motion",
                                "Reduce motion",
                                self.reduced_motion,
                                |s| s.reduced_motion = !s.reduced_motion,
                                cx,
                            )),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Language"),
                                "Persian mirrors the chrome right-to-left; terminal and host data stay LTR.",
                            ))
                            .child(div().flex().gap_2().children(
                                Language::ALL.into_iter().enumerate().map(|(index, lang)| {
                                    let active = self.language == lang;
                                    div()
                                        .id(("settings-language", index))
                                        .role(Role::Button)
                                        .aria_selected(active)
                                        .aria_label(lang.label())
                                        .px(px(12.))
                                        .py(px(6.))
                                        .rounded(px(radius::CONTROL))
                                        .cursor_pointer()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .when(active, |el| {
                                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                        })
                                        .when(!active, |el| {
                                            el.bg(rgb(surface()))
                                                .border_1()
                                                .border_color(stroke())
                                                .text_color(rgb(text_secondary()))
                                                .hover(|el| el.bg(rgb(raised())))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.language = lang;
                                            this.save_appearance();
                                            cx.notify();
                                        }))
                                        .child(lang.label())
                                }),
                            )),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .child(if previewing {
                                        "Previewing — apply to save, cancel to restore."
                                    } else {
                                        "Click a theme or terminal color to preview it live."
                                    }),
                            )
                            .when(previewing, |el| el.child(preview_actions(cx))),
                    ),
            )
            .child(self.shortcuts_card(cx))
            .child(self.vault_settings_card(cx))
            .child(self.update_settings_card(cx))
            .child(self.sync_settings_card(cx))
            .child(self.team_settings_card(cx));
        scroll_area(
            &self.scroll_state("settings-scroll"),
            div().flex_1().min_h(px(0.)).bg(canvas_bg()),
            page,
        )
    }

    /// Keyboard shortcuts page (issue #75), rendered from the
    /// single registry in `shortcuts.rs`, plus ssh_config
    /// export/import (audit section 3 parity item 8).
    fn shortcuts_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_2()
            .p_5()
            .max_w(px(820.))
            .child(caption(self.t("Keyboard shortcuts")))
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Ctrl+/ opens this list from anywhere outside the terminal."),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        action_button(
                            "settings-export-ssh-config",
                            IconName::Upload,
                            "Export ssh_config",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.export_ssh_config();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "settings-import-ssh-config",
                            IconName::Download,
                            "Import ~/.ssh/config",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.import_ssh_config();
                            cx.notify();
                        })),
                    ),
            );
        let mut last_category = "";
        for (category, keys, action) in crate::shortcuts::SHORTCUTS {
            if *category != last_category {
                last_category = category;
                card = card.child(div().pt_2().child(caption(category)));
            }
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .py(px(3.))
                    .child(
                        div()
                            .w(px(220.))
                            .flex_shrink_0()
                            .child(
                                div()
                                    .flex()
                                    .px(px(8.))
                                    .py(px(2.))
                                    .rounded(px(6.))
                                    .bg(rgb(inset()))
                                    .border_1()
                                    .border_color(stroke())
                                    .font_family(MONO_FONT)
                                    .text_size(px(11.5))
                                    .child(*keys),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_secondary()))
                            .child(*action),
                    ),
            );
        }
        card
    }

    fn vault_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .child(caption("Vault"));
        let Some(vault) = &self.vault else {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Vault is locked."),
            );
        };
        let current = vault.data.settings.auto_lock_minutes;
        let options: [(Option<u32>, &str); 5] = [
            (None, "Never"),
            (Some(5), "5 min"),
            (Some(15), "15 min"),
            (Some(30), "30 min"),
            (Some(60), "60 min"),
        ];
        let mut chips = div().flex().gap_2();
        for (index, (value, label)) in options.into_iter().enumerate() {
            let active = current == value;
            chips = chips.child(
                div()
                    .id(("settings-auto-lock", index))
                    .role(Role::Button)
                    .aria_selected(active)
                    .aria_label(SharedString::from(format!("Auto-lock {label}")))
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(active, |el| {
                        el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                    })
                    .when(!active, |el| {
                        el.bg(rgb(surface()))
                            .border_1()
                            .border_color(stroke())
                            .text_color(rgb(text_secondary()))
                            .hover(|el| el.bg(rgb(raised())))
                    })
                    .when(active, |el| el.hover(|el| el.bg(rgb(accent_hover()))))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(vault) = &mut this.vault {
                            vault.data.settings.auto_lock_minutes = value;
                        }
                        this.save_vault();
                        this.last_activity = Instant::now();
                        this.status_message = Some(match value {
                            Some(minutes) => {
                                format!("Vault will auto-lock after {minutes} idle minutes")
                            }
                            None => "Vault auto-lock off".into(),
                        });
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        card = card
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .child("Auto-lock after inactivity"),
            )
            .child(chips)
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "Encrypted vault file: {}. Ctrl+L locks immediately.",
                        self.vault_path.display()
                    )),
            )
            .child(
                div().flex().child(
                    action_button(
                        "settings-lock-vault",
                        IconName::Lock,
                        "Lock vault now",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.lock_vault();
                        this.status_message = Some("Vault locked".into());
                        cx.notify();
                    })),
                ),
            );
        card
    }

    // ---------- overlays: confirm ----------

    /// TOFU prompt / changed-key hard warning. A changed key blocks the
    /// connection: disconnect is the safe default, replacing the pin is
    /// an explicit danger action naming the consequence.
    fn host_key_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let pending = self.pending_host_keys.front()?;
        let prompt = &pending.prompt;
        let changed = prompt.is_changed();
        let fingerprint_row = |label: &'static str, value: String, color: u32| {
            div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(caption(label))
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .border_1()
                        .border_color(stroke())
                        .font_family(MONO_FONT)
                        .text_size(px(12.))
                        .text_color(rgb(color))
                        .child(value),
                )
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(480.))
            .p_5()
            .rounded(px(radius::PANEL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(if changed {
                tint(danger(), 0.55)
            } else {
                stroke_strong()
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(
                        if changed {
                            IconName::TriangleAlert
                        } else {
                            IconName::ShieldCheck
                        },
                        20.,
                        if changed { danger() } else { accent() },
                    ))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if changed {
                                "Host key changed — connection blocked"
                            } else {
                                "Trust this host key?"
                            }),
                    ),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_secondary()))
                    .child(if changed {
                        format!(
                            "The key presented by {}:{} does not match the key pinned in your vault. This can mean the server was rebuilt — or that someone is intercepting the connection. The connection is blocked until you decide.",
                            prompt.hostname, prompt.port
                        )
                    } else {
                        format!(
                            "First connection to {}:{}. Verify the fingerprint through a trusted channel (server console, provider panel), then trust it. It will be pinned in your encrypted vault.",
                            prompt.hostname, prompt.port
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(chip(
                        format!("{}:{}", prompt.hostname, prompt.port),
                        info(),
                    ))
                    .child(chip(prompt.key_type.clone(), text_muted()))
                    .when(self.pending_host_keys.waiting_sessions() > 1, |row| {
                        row.child(chip(
                            format!(
                                "{} sessions waiting",
                                self.pending_host_keys.waiting_sessions()
                            ),
                            text_muted(),
                        ))
                    }),
            );
        if changed {
            card = card.child(fingerprint_row(
                "Pinned in your vault",
                prompt.previously_trusted.clone().unwrap_or_default(),
                text_secondary(),
            ));
        }
        card = card
            .child(fingerprint_row(
                if changed {
                    "Presented now"
                } else {
                    "Fingerprint (SHA-256)"
                },
                prompt.fingerprint_sha256.clone(),
                if changed { danger() } else { text() },
            ))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .pt_2()
                    .children(if changed {
                        vec![
                            action_button(
                                "hostkey-disconnect",
                                IconName::X,
                                "Disconnect",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(false);
                                cx.notify();
                            }))
                            .into_any_element(),
                            action_button(
                                "hostkey-replace",
                                IconName::TriangleAlert,
                                "Replace pinned key",
                                ButtonVariant::Danger,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(true);
                                cx.notify();
                            }))
                            .into_any_element(),
                        ]
                    } else {
                        vec![
                            action_button(
                                "hostkey-cancel",
                                IconName::X,
                                "Cancel",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(false);
                                cx.notify();
                            }))
                            .into_any_element(),
                            action_button(
                                "hostkey-trust",
                                IconName::ShieldCheck,
                                "Trust and connect",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(true);
                                cx.notify();
                            }))
                            .into_any_element(),
                        ]
                    }),
            );
        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(scrim())
                .child(card),
        )
    }

    fn confirm_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let (title, body, action_label) = match &self.confirm {
            Some(Confirm::QuitWithSessions(count)) => (
                "Quit Veyhost".to_string(),
                format!(
                    "{count} session(s) are still connected. Quitting disconnects them; anything running in those shells keeps running on the server, but unsaved terminal state is lost."
                ),
                "Quit anyway",
            ),
            Some(Confirm::ForgetHostKey(hostname, port)) => (
                "Forget host key".to_string(),
                format!(
                    "Forget the pinned host key for {hostname}:{port}? The next connection will ask you to trust the presented key again."
                ),
                "Forget host key",
            ),
            Some(Confirm::DeleteHost(_, name)) => (
                "Delete host".to_string(),
                format!(
                    "Delete host {name} from your vault? This cannot be undone. The server itself is not touched."
                ),
                "Delete host",
            ),
            Some(Confirm::DeleteIdentity(_, name)) => (
                "Delete identity".to_string(),
                format!(
                    "Delete identity {name}? Hosts using it will be detached and will need another identity before they can connect."
                ),
                "Delete identity",
            ),
            Some(Confirm::DeleteGroup(_, name)) => (
                "Delete group".to_string(),
                format!("Delete group {name}? Its hosts are kept and become ungrouped."),
                "Delete group",
            ),
            Some(Confirm::DockerAction {
                container_name,
                action,
                ..
            }) => {
                use veyhost_docker::ContainerAction as Action;
                let (title, body, label) = match action {
                    Action::Stop => (
                        "Stop container",
                        format!(
                            "Stop {container_name}? It gets SIGTERM and 10 seconds to shut down, then SIGKILL. It will stop serving until started again."
                        ),
                        "Stop container",
                    ),
                    Action::Restart => (
                        "Restart container",
                        format!(
                            "Restart {container_name}? Connections to it will drop while it stops (SIGTERM, 10s grace) and starts again."
                        ),
                        "Restart container",
                    ),
                    Action::Pause => (
                        "Pause container",
                        format!(
                            "Pause {container_name}? Its processes are frozen (SIGSTOP) until unpaused; connections will hang."
                        ),
                        "Pause container",
                    ),
                    Action::Kill => (
                        "Kill container",
                        format!(
                            "Kill {container_name} with SIGKILL? It stops immediately with no cleanup; in-flight work and unflushed data are lost."
                        ),
                        "Kill container",
                    ),
                    Action::Remove { force } => (
                        "Remove container",
                        if *force {
                            format!(
                                "Force-remove {container_name} while it is running? It is killed first, then the container and its writable layer are permanently deleted. Named volumes are kept."
                            )
                        } else {
                            format!(
                                "Remove {container_name} permanently? Its writable layer is deleted. Named volumes are kept."
                            )
                        },
                        "Remove container",
                    ),
                    Action::Start | Action::Unpause => (
                        "Container action",
                        format!("{} {container_name}?", action.label()),
                        "Continue",
                    ),
                };
                (title.to_string(), body, label)
            }
            Some(Confirm::DockerRemoveImage {
                label,
                in_use_by,
                other_tags,
                ..
            }) => {
                if !in_use_by.is_empty() {
                    (
                        "Image in use".to_string(),
                        format!(
                            "{label} is used by container(s): {}. Veyhost does not force-remove images in use — remove those containers first, then remove the image.",
                            in_use_by.join(", ")
                        ),
                        "Close",
                    )
                } else if !other_tags.is_empty() {
                    (
                        "Remove image tag".to_string(),
                        format!(
                            "Remove tag {label}? The image data stays because these tags still reference it: {}. Nothing is deleted from disk yet.",
                            other_tags.join(", ")
                        ),
                        "Remove tag",
                    )
                } else {
                    (
                        "Remove image".to_string(),
                        format!(
                            "Remove {label} permanently? Its layers are deleted from the daemon (shared layers used by other images are kept). Containers using it would block this — none do."
                        ),
                        "Remove image",
                    )
                }
            }
            Some(Confirm::DockerRemoveVolume {
                name,
                mountpoint,
                in_use_by,
                ..
            }) => {
                if !in_use_by.is_empty() {
                    (
                        "Volume in use".to_string(),
                        format!(
                            "Volume {name} is mounted by container(s): {}. Remove those containers first — Veyhost does not force-remove volumes in use.",
                            in_use_by.join(", ")
                        ),
                        "Close",
                    )
                } else {
                    (
                        "Remove volume".to_string(),
                        format!(
                            "Remove volume {name} and all data in {mountpoint} permanently? This cannot be undone."
                        ),
                        "Remove volume",
                    )
                }
            }
            Some(Confirm::DockerRemoveNetwork {
                name, in_use_by, ..
            }) => {
                if !in_use_by.is_empty() {
                    (
                        "Network in use".to_string(),
                        format!(
                            "Network {name} has container(s) attached: {}. Disconnect or remove them first.",
                            in_use_by.join(", ")
                        ),
                        "Close",
                    )
                } else {
                    (
                        "Remove network".to_string(),
                        format!(
                            "Remove network {name}? Containers can no longer join it; nothing else is deleted."
                        ),
                        "Remove network",
                    )
                }
            }
            Some(Confirm::DockerCompose {
                label,
                containers,
                action,
                project_networks,
                ..
            }) => {
                use veyhost_docker::ComposeAction;
                let names = containers
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                match action {
                    ComposeAction::Down => (
                        "Compose down".to_string(),
                        format!(
                            "Down {label}? Containers {names} are stopped and removed{}. Volumes are kept. Veyhost discovers projects from container labels and cannot recreate containers from the compose file via the Engine API — bringing the project back after down needs docker compose up on the server (or Up here before down removes them).",
                            if project_networks.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    ", and project network(s) {} are removed",
                                    project_networks
                                        .iter()
                                        .map(|(_, name)| name.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            }
                        ),
                        "Down",
                    ),
                    ComposeAction::Restart => (
                        "Compose restart".to_string(),
                        format!(
                            "Restart {label}? Containers {names} restart (stopped ones are started); connections drop briefly."
                        ),
                        "Restart",
                    ),
                    _ => (
                        "Compose action".to_string(),
                        format!("{} {label} ({names})?", action.label()),
                        "Continue",
                    ),
                }
            }
            Some(Confirm::ServiceAction { unit, action, .. }) => {
                use veyhost_ops::services::ServiceAction as Action;
                let (title, body, label) = match action {
                    Action::Start => (
                        "Start service",
                        format!("Start {unit}? The service will start now on this host."),
                        "Start service",
                    ),
                    Action::Stop => (
                        "Stop service",
                        format!(
                            "Stop {unit}? The service will stop immediately and stop serving until it is started again. Anything depending on it may fail."
                        ),
                        "Stop service",
                    ),
                    Action::Restart => (
                        "Restart service",
                        format!(
                            "Restart {unit}? The service stops and starts again; connections to it will drop briefly."
                        ),
                        "Restart service",
                    ),
                    Action::Enable => (
                        "Enable service at boot",
                        format!(
                            "Enable {unit} at boot? It will start automatically when the host boots. Its current running state does not change."
                        ),
                        "Enable at boot",
                    ),
                    Action::Disable => (
                        "Disable service at boot",
                        format!(
                            "Disable {unit} at boot? It will no longer start automatically when the host boots. If it is running now, it keeps running."
                        ),
                        "Disable at boot",
                    ),
                };
                (title.to_string(), body, label)
            }
            Some(Confirm::GitAction { action, .. }) => {
                use veyhost_ops::git::GitAction as Action;
                let (title, body, label) = match action {
                    Action::Pull { repo } => (
                        "Pull (fast-forward only)",
                        format!(
                            "Pull in {repo}? This fetches from the upstream and fast-forwards the current branch and working tree. It never creates a merge commit: if history diverged or uncommitted changes would be overwritten, git refuses and nothing changes."
                        ),
                        "Pull",
                    ),
                    Action::Push { repo } => (
                        "Push",
                        format!(
                            "Push the current branch of {repo} to its upstream? Commits become visible to everyone with access to that remote. A non-fast-forward push is rejected by git, never forced."
                        ),
                        "Push",
                    ),
                    Action::Checkout { repo, branch } => (
                        "Check out branch",
                        format!(
                            "Switch {repo} to branch {branch}? Working-tree files change to that branch. Uncommitted changes are carried over where possible; git refuses where they would be overwritten."
                        ),
                        "Check out",
                    ),
                    Action::Discard { repo, path } => (
                        "Discard changes",
                        format!(
                            "Discard unstaged changes to {path} in {repo}? The file returns to its staged/committed state. This cannot be undone."
                        ),
                        "Discard changes",
                    ),
                    _ => ("Git action", format!("{}?", action.label()), "Continue"),
                };
                (title.to_string(), body, label)
            }
            Some(Confirm::DeleteSnippet(_, name)) => (
                "Delete snippet".to_string(),
                format!(
                    "Delete snippet \u{201c}{name}\u{201d} from your vault? This cannot be undone."
                ),
                "Delete snippet",
            ),
            None => return None,
        };
        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(scrim())
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .w(px(420.))
                        .p_5()
                        .rounded(px(radius::PANEL))
                        .bg(rgb(popover()))
                        .border_1()
                        .border_color(stroke_strong())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(icon(IconName::TriangleAlert, 18., danger()))
                                .child(
                                    div()
                                        .text_size(px(15.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(title),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::BODY)))
                                .text_color(rgb(text_secondary()))
                                .child(body),
                        )
                        .child(
                            div()
                                .flex()
                                .justify_end()
                                .gap_2()
                                .pt_2()
                                .child(
                                    action_button(
                                        "confirm-cancel",
                                        IconName::X,
                                        "Cancel",
                                        ButtonVariant::Secondary,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.confirm = None;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    action_button(
                                        "confirm-apply",
                                        IconName::TriangleAlert,
                                        action_label,
                                        ButtonVariant::Danger,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.apply_confirm(cx);
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                ),
        )
    }

    /// Next-launch crash notice: names the log file so a crash on a
    /// machine without a terminal (double-clicked Windows build)
    /// still leaves evidence the user can send. Dismissing renames
    /// the log aside; it is never deleted silently.
    fn crash_banner(&self, cx: &mut Context<Self>) -> Option<Div> {
        let path = self.crash_notice.as_ref()?;
        Some(
            div()
                .absolute()
                .top(px(54.))
                .left(px(12.))
                .flex()
                .flex_col()
                .gap_2()
                .w(px(420.))
                .p_4()
                .rounded(px(radius::PANEL))
                .bg(rgb(popover()))
                .border_1()
                .border_color(tint(danger(), 0.55))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon(IconName::TriangleAlert, 16., danger()))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Veyhost crashed last time"),
                        ),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_secondary()))
                        .child(format!(
                            "Details were written to {}. Please send that file with your report; it contains no vault secrets.",
                            path.display()
                        )),
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            action_button(
                                "crash-copy-path",
                                IconName::Copy,
                                "Copy path",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(path) = &this.crash_notice {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        path.display().to_string(),
                                    ));
                                    this.status_message = Some("Crash log path copied".into());
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "crash-dismiss",
                                IconName::Check,
                                "Dismiss",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(dir) = this.vault_path.parent() {
                                    match crate::crash::dismiss_crash_log(dir) {
                                        Ok(_) => this.crash_notice = None,
                                        Err(e) => {
                                            this.status_message =
                                                Some(format!("Could not dismiss crash log: {e}"))
                                        }
                                    }
                                }
                                cx.notify();
                            })),
                        ),
                ),
        )
    }

}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        set_appearance(
            self.theme_kind(window),
            self.effective_preset(),
            self.effective_terminal(),
            self.glass,
        );
        set_terminal_prefs(
            self.terminal_font,
            self.terminal_font_size as f32,
            self.terminal_cursor,
        );
        set_ui_scale(self.ui_scale as f32 / 100.0);
        if self.glass_applied != Some(self.glass) {
            window.set_background_appearance(glass_background_appearance(self.glass));
            self.glass_applied = Some(self.glass);
        }
        self.reconcile_layout();
        self.term_focused = self.terminal_capture(window);
        // Which search/filter input holds keyboard focus, so
        // exactly that field draws its caret. Derived from the
        // window each frame (like term_focused): on_focus
        // subscriptions registered in Shell::new never fired in
        // live Xvfb testing. Two rendered copies of one field
        // (palette title/focus-bar, docker containers/resources)
        // share the field key and cursor.
        self.focused_input = if self.term_search_focus.is_focused(window) {
            Some("term-search")
        } else if self.palette_focused(window) {
            Some("palette")
        } else if self.process_search_focus_monitor.is_focused(window) {
            Some("process")
        } else if self.docker_search_focused(window) {
            Some("docker")
        } else if self.docker_log_search_focus.is_focused(window) {
            Some("docker-log")
        } else if self.docker_pull_focus.is_focused(window) {
            Some("docker-pull")
        } else if self.git_commit_focus.is_focused(window) {
            Some("git-commit")
        } else if self.git_clone_focus.is_focused(window) {
            Some("git-clone")
        } else if self.git_clone_dir_focus.is_focused(window) {
            Some("git-clone-dir")
        } else if self.git_branch_focus.is_focused(window) {
            Some("git-branch")
        } else if self.logs_unit_focus.is_focused(window) {
            Some("logs-unit")
        } else if self.logs_search_focus.is_focused(window) {
            Some("logs-search")
        } else if self.network_search_focus.is_focused(window) {
            Some("network")
        } else if self.services_search_focus.is_focused(window) {
            Some("services")
        } else if self.snippets_search_focus.is_focused(window) {
            Some("snippets-search")
        } else if self.new_tab_focus.is_focused(window) {
            Some("new-tab")
        } else if self.quick_focus.is_focused(window) {
            Some("quick")
        } else if self.update_focus[crate::update_ui::UPDATE_FIELD_URL].is_focused(window) {
            Some("update-url")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_SERVER].is_focused(window) {
            Some("sync-server")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_EMAIL].is_focused(window) {
            Some("sync-email")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_ACCOUNT_PW].is_focused(window) {
            Some("sync-account-pw")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_DEVICE].is_focused(window) {
            Some("sync-device")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_MASTER_PW].is_focused(window) {
            Some("sync-master-pw")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_TEAM_NAME].is_focused(window) {
            Some("team-name")
        } else if self.sync_focus[crate::sync_ui::SYNC_FIELD_INVITE_EMAIL].is_focused(window) {
            Some("team-invite-email")
        } else {
            None
        };
        // Window geometry persistence (issue #74): note changes
        // here, persist debounced from the ticker.
        {
            let (bounds, maximized) = match window.window_bounds() {
                gpui::WindowBounds::Windowed(bounds) => (bounds, false),
                gpui::WindowBounds::Maximized(bounds) => (bounds, true),
                gpui::WindowBounds::Fullscreen(bounds) => (bounds, false),
            };
            let state = WindowState {
                x: bounds.origin.x.as_f32(),
                y: bounds.origin.y.as_f32(),
                width: bounds.size.width.as_f32(),
                height: bounds.size.height.as_f32(),
                maximized,
            }
            .clamped();
            let changed = self.window_state.is_none_or(|old| {
                (old.x - state.x).abs() > 1.0
                    || (old.y - state.y).abs() > 1.0
                    || (old.width - state.width).abs() > 1.0
                    || (old.height - state.height).abs() > 1.0
                    || old.maximized != state.maximized
            });
            if changed {
                self.window_state = Some(state);
                self.window_state_dirty_at = Some(Instant::now());
            }
        }
        let width = window.viewport_size().width.as_f32();
        self.viewport_w = width;
        self.viewport_h = window.viewport_size().height.as_f32();
        // Inspector collapses below the width where it would crush the
        // workspace; it also hides when there is nothing to inspect.
        // It starts closed on every tab (issue #71) and opens from
        // the workspace-header Inspector toggle (Docker: toolbar
        // "Details" or key I).
        let focus = self.focus_active();
        // An explicit Docker "Details" open wins over the
        // narrow auto-collapse (the toggle must never be a
        // dead control); the default-closed state still gives
        // the table the full width.
        let docker_details = self.tab == Tab::Docker && self.docker_inspector_open;
        let ops_tab = matches!(self.tab, Tab::Services | Tab::Logs | Tab::Network);
        let ops_details = ops_tab && self.ops_inspector_open;
        let show_inspector = !focus
            && self.main_view == MainView::Workspace
            && self.host().is_some()
            // A local terminal has no host to inspect.
            && !self
                .active_session()
                .is_some_and(|session| session.is_local())
            && self.nav == 0
            && ((width >= breakpoints::COMPACT
                && (self.inspector_open || docker_details || ops_details)
                && (self.tab != Tab::Docker || self.docker_inspector_open)
                && (!ops_tab || self.ops_inspector_open))
                || ((docker_details || ops_details) && width >= breakpoints::INSPECTOR_MIN));
        let gate = self.gate_visible();

        div()
            .id("root")
            .track_focus(&self.root_focus)
            .on_action(cx.listener(|this, _: &FocusNext, window, cx| {
                // Tab is shell completion while the terminal is
                // captured (issue #118): propagate so GPUI still
                // delivers the keystroke to `on_key_down`, where
                // terminal capture encodes it as `\t` for the PTY.
                // A no-op handler would swallow it — a matched
                // keybinding action stops propagation by default.
                let editor_capture = this.files_focus_editor.is_focused(window);
                match tab_key_action(this.term_focused || editor_capture, false) {
                    TabKeyAction::Terminal => cx.propagate(),
                    _ => window.focus_next(cx),
                }
            }))
            .on_action(cx.listener(|this, _: &FocusPrev, window, cx| {
                // Shift-Tab likewise: backtab (`ESC [ Z`) for the
                // shell, focus traversal everywhere else.
                let editor_capture = this.files_focus_editor.is_focused(window);
                match tab_key_action(this.term_focused || editor_capture, true) {
                    TabKeyAction::Terminal => cx.propagate(),
                    _ => window.focus_prev(cx),
                }
            }))
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                // Ctrl+K is kill-line in the terminal; Ctrl+Shift+K is
                // the search chord that works from inside it. On the
                // new-tab page Ctrl+K focuses its centered search.
                if this.main_view == MainView::NewTab {
                    let handle = this.new_tab_focus.clone();
                    window.focus(&handle, cx);
                } else if !this.term_focused {
                    // Focus the palette copy that is actually
                    // rendered: focus bar in focus mode, title
                    // bar otherwise (issue #33).
                    let handle = if this.focus_active() {
                        this.palette_focus_focusbar.clone()
                    } else {
                        this.palette_focus_title.clone()
                    };
                    window.focus(&handle, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &FocusSearchAlt, window, cx| {
                // From inside the terminal, search hosts/tabs is
                // the new-tab page (Termius gesture); Escape
                // returns to the fullscreen terminal.
                this.open_new_tab(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewTab, window, cx| {
                // Ctrl+T is transpose-chars in the terminal.
                if !this.term_focused {
                    this.open_new_tab(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &TabTerminal, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Terminal);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabFiles, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Files);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabMonitor, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Monitor);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabDocker, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Docker);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabServices, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Services);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabLogs, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Logs);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabNetwork, _, cx| {
                if this.term_focused {
                    return;
                }
                this.open_tab(Tab::Network);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleTheme, window, cx| {
                this.toggle_theme(window);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Quit, _, cx| {
                // Ctrl+Q is XON in the terminal.
                if !this.term_focused {
                    this.request_quit(cx);
                }
            }))
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, _| {
                    this.last_activity = Instant::now();
                }),
            )
            .relative()
            .flex()
            .flex_col()
            .size_full()
            // Glass: root paints nothing so chrome alpha is
            // single-layer and the backdrop actually shows.
            .when(!glass(), |el| el.bg(canvas_bg()))
            .text_color(rgb(text()))
            .font_family(if self.rtl() { FA_FONT } else { UI_FONT })
            .when(self.rtl(), |el| el.text_right())
            .when(gate, |el| {
                el.when(Self::client_decorations(window), |el| {
                    el.child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .h(px(40.))
                            .px_3()
                            .child(self.window_controls(cx)),
                    )
                })
                .child(self.vault_gate(cx))
            })
            .when(!gate && (focus || self.focus_new_tab()), |el| {
                // Focus mode: slim bar + the current workspace
                // view only. No sidebars, inspector, header,
                // sub-tabs or status bar — the view (and, on
                // Terminal, the grid/PTY size) follows the freed
                // space through the normal geometry watcher. The
                // new-tab page opened from the slim bar takes the
                // same full-width slot; Escape returns here.
                el.child(self.focus_bar(cx)).child(
                    div().flex().flex_row().flex_1().min_h(px(0.)).child(
                        if self.main_view == MainView::NewTab {
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w(px(0.))
                                .child(self.new_tab_page(cx))
                        } else {
                            self.workspace(cx)
                        },
                    ),
                )
            })
            .when(!gate && !focus && !self.focus_new_tab(), |el| {
                el.child(self.title_bar(window, cx))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .when(self.rtl(), |el| el.flex_row_reverse())
                            .flex_1()
                            .min_h(px(0.))
                            .child(self.sidebar(cx))
                            .child(if self.nav >= 1 {
                                self.placeholder_page(cx)
                            } else if self.main_view == MainView::NewTab {
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(self.new_tab_page(cx))
                                    .into_any_element()
                            } else if self.main_view == MainView::Hosts {
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(self.hosts_page(cx))
                                    .into_any_element()
                            } else {
                                self.workspace(cx).into_any_element()
                            })
                            .when(show_inspector, |el| el.child(self.inspector(cx))),
                    )
                    .child(self.status_bar())
            })
            .children(self.crash_banner(cx))
            .children(self.snippets_panel(cx))
            .children(self.host_key_dialog(cx))
            .children(self.confirm_dialog(cx))
            .children(self.host_form_dialog(cx))
            .children(self.connect_prompt_dialog(cx))
            .children(self.identity_form_dialog(cx))
            .children(self.files_dialog_view(cx))
            .children(self.docker_dialogs(cx))
            .children(self.snippet_form_dialog(cx))
            .children(self.snippet_run_dialog(cx))
    }
}
