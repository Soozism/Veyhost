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

use gpui::{Context, FocusHandle, KeyDownEvent, Task, Window, WindowAppearance, prelude::*};

use uuid::Uuid;
use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, UnlockedVault, VAULT_FILE_NAME, create_vault,
    generate_ed25519, generate_rsa, import_certificate_file, import_private_key_file, unlock_vault,
    unlock_vault_with_recovery, vault_exists,
};
use zeroize::{Zeroize, Zeroizing};

use crate::components::*;
use crate::forms::{
    ConnectPrompt, HostAuthMode, HostForm, HostKeySource, IdentityForm, IdentityKind,
};
use crate::i18n::{Language, tr};
use crate::monitor::{HostMonitor, MonitorState, ProcSort};
use crate::session::{SessionEvent, SessionState, TermSession, spawn_session};
use crate::settings::{AppearanceSettings, ThemePref, WindowState, settings_path};
use crate::shell_hosts::session_event_is_stream;
use crate::terminal_workspace::{
    BroadcastSet, DividerDrag, GeometryCache, MAX_PANES, PaneNode, Recordings, SnapshotCache,
    SplitDir,
};
use crate::theme::*;

pub(crate) use crate::shell_types::{
    Confirm, FOCUS_TABS, HostInfo, HostKeyQueue, MainView, NAV, TABS, Tab, TabKeyAction,
    contains_ignore_case, cycle_index, distro_from_facts, escape_exits_focus, expand_home,
    host_matches_query, is_focus_tab, tab_key_action,
};
use crate::shell_types::{dev_connect_name, session_log};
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
    /// Fleet alert thresholds, percent (issue #13).
    pub alert_cpu_percent: u8,
    pub alert_memory_percent: u8,
    pub alert_disk_percent: u8,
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
    /// >0 while a batch of vault mutations is in flight: saves
    /// coalesce into one encrypt+write at `end_vault_save_batch`
    /// instead of one full save per mutation on the UI thread
    /// (connect used to save three times in one frame).
    pub vault_save_defer: u32,
    pub vault_save_pending: bool,
    /// Async vault-save plumbing: sequence so an older snapshot
    /// can never overwrite a newer one, and the error channel the
    /// ticker drains (saves run on a blocking worker, never UI).
    pub vault_save_seq: u64,
    pub vault_save_errors: std::sync::mpsc::Receiver<String>,
    pub vault_save_error_tx: std::sync::mpsc::Sender<String>,
    /// A sync push is owed after a save; scheduled from the
    /// ticker instead of cloning sync snapshots in the click /
    /// connect-event handler.
    pub sync_pending: bool,
    pub vault_path: PathBuf,
    pub vault_exists: bool,
    /// Cached at startup/lock/unlock: vault file carries a
    /// biometric slot (#103), so the gate offers that button
    /// without reading the file every frame.
    pub biometric_slot_present: bool,
    /// Stay signed in across restarts on this device.
    pub stay_signed_in: bool,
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
    /// Reused replay snapshot buffer + painted geometry (the
    /// replay canvas used to allocate both every frame).
    pub replay_snapshot: Rc<RefCell<crate::terminal_view::PaneSnapshot>>,
    pub replay_geometry: Rc<RefCell<Option<crate::terminal_view::TermGeometry>>>,
    pub replay_name: String,
    pub replay_last_tick: Option<Instant>,
    pub replay_bar_bounds: Rc<RefCell<Option<(f32, f32)>>>,
    pub divider_drag: Option<DividerDrag>,
    /// Live monitoring per real host (Stage C). One collector per
    /// host, carried by one session's connection.
    pub monitors: HashMap<Uuid, HostMonitor>,
    /// Overview-band chart entities (issue #86): interpolation
    /// repaints only these, not the whole shell.
    pub chart_entities: [gpui::Entity<crate::charts::FlowChart>; 5],
    /// Connecting-screen progress entity: its sweep repaints
    /// only itself, never the whole shell (connect freeze fix).
    pub connect_progress: [gpui::Entity<crate::connect_progress::ConnectProgress>;
        crate::terminal_workspace::MAX_PANES],
    /// Cached sorted process rows (issue #86, see monitor.rs).
    pub proc_rows_cache: RefCell<Option<crate::monitor::ProcRowsCache>>,
    /// Reused chart-series scratch (one buffer for all five
    /// overview charts, refilled at chart-frame cadence).
    pub chart_scratch: Vec<Option<f32>>,
    /// Descendant pids for the selected process, cached by
    /// (host, sample count, pid) so renders do not rebuild the
    /// process adjacency map every frame.
    pub proc_tree_cache: RefCell<Option<(Uuid, u64, u32, std::rc::Rc<Vec<u32>>)>>,
    /// Cached `hosts()` list keyed by a fingerprint of every
    /// input `HostInfo` is derived from. Render asked for the
    /// list several times per frame and each call cloned every
    /// host's strings, re-sorted and re-ran linear lookups.
    pub(crate) hosts_cache: RefCell<Option<(u64, Rc<Vec<HostInfo>>)>>,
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
    /// Virtualized-list scroll handles (issue #89): Docker logs
    /// and the two Files panes (index: local 0, remote 1).
    pub docker_log_scroll: gpui::UniformListScrollHandle,
    pub docker_log_cache: RefCell<Option<crate::docker::DockerLogCache>>,
    pub files_scroll: [gpui::UniformListScrollHandle; 2],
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
    /// Ops center state (issues #20-#31).
    pub ops_center: crate::ops_center::OpsCenterUi,
    /// Snippets panel/dialog state (issue #8).
    pub snippets_ui: crate::snippets::SnippetsUi,
    pub tunnels_ui: crate::tunnels_page::TunnelsUi,
    pub tunnel_focus: Vec<FocusHandle>,
    /// Fleet alert engine + persistent downsampled history
    /// (audit section 3 idea 1), local only.
    pub alert_engine: veyhost_monitor::fleet::AlertEngine,
    pub host_history: std::collections::HashMap<Uuid, Vec<veyhost_monitor::fleet::StoredPoint>>,
    /// Fleet store/probes/runbooks (issues #105-#114).
    pub fleet: crate::fleet_ui::FleetUi,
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
    /// AI BYOK settings/generation state (issue #101).
    pub ai_ui: crate::ai_ui::AiUi,
    pub ai_focus: Vec<FocusHandle>,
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
    /// Process table tree view (issue #100).
    pub proc_tree_view: bool,
    /// Last read-only refusal audit (#103), throttled so typing
    /// at a read-only host does not save the vault per keystroke.
    pub read_only_refused_at: Option<Instant>,
    pub proc_sort: ProcSort,
    pub proc_sort_desc: bool,
    /// Monotonic epoch for chart-history timestamps.
    pub epoch: Instant,
    last_age_notify: Instant,
    /// Any monitor stale at the last age tick: the 1 Hz age tick
    /// only repaints the shell on a stale transition (or on the
    /// Monitor tab, where age text counts seconds) instead of
    /// forcing a full render every second forever.
    last_any_stale: bool,
    /// Longest recording clock (whole seconds) at the last
    /// repaint: REC clocks count seconds, so recording repaints
    /// at 1 Hz, not at ticker rate.
    last_rec_clock: Option<u64>,
    pub next_session_id: u64,
    pub session_event_tx: mpsc::UnboundedSender<SessionEvent>,
    /// Wakes the ticker out of its idle sleep (up to 5 s) when
    /// new deadline-bearing work appears — a connect attempt
    /// starting above all: the connecting screen's progress
    /// entity is first synced by the ticker, so without a wake
    /// the loading bar sat frozen until the sleep expired.
    pub ticker_wake_tx: mpsc::UnboundedSender<()>,
    /// Host-key decisions waiting on the user, oldest first
    /// (issue #81: a queue, so simultaneous connects never
    /// overwrite each other's prompt).
    pub pending_host_keys: HostKeyQueue,
    /// One focus handle per visible pane (pool index = leaf
    /// order, capped by MAX_PANES). Sharing one handle across
    /// panes is the issue #33 crash; the pool is the fix.
    pub term_pane_focus: Vec<FocusHandle>,
    /// Same pool discipline for the connecting/failed pane: it
    /// must track a rendered handle (connect focuses it at once)
    /// but may not share the terminal pane's handle (issue #33
    /// guard: one render site per handle, no exceptions).
    pub connect_pane_focus: Vec<FocusHandle>,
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
    /// Reused per-pane snapshot buffers (issue #38), shared
    /// with the canvas closure and refilled in place only when
    /// the terminal generation changes.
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
    pub sidebar_toggle_focus_title: FocusHandle,
    pub add_focus: FocusHandle,
    pub host_focus: Vec<FocusHandle>,
    pub tab_focus: Vec<FocusHandle>,
    pub git_commit_focus: FocusHandle,
    pub git_clone_focus: FocusHandle,
    pub git_clone_dir_focus: FocusHandle,
    pub git_branch_focus: FocusHandle,
    pub logs_unit_focus: FocusHandle,
    pub logs_search_focus: FocusHandle,
    /// Ops form fields render on two pages (Network tools and
    /// Services schedule editing) over the same buffers, so each
    /// rendered instance owns its handle (issue #33 rule);
    /// `ops_form_focused` / `ops_form2_focused` route keys.
    pub ops_form_focus_network: FocusHandle,
    pub ops_form_focus_services: FocusHandle,
    pub ops_form2_focus_network: FocusHandle,
    pub ops_form2_focus_services: FocusHandle,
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
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        data_dir: PathBuf,
        mut appearance: AppearanceSettings,
    ) -> Self {
        let tab = match std::env::var("VEYHOST_TAB").as_deref() {
            Ok("terminal") => Tab::Terminal,
            Ok("monitor") => Tab::Monitor,
            Ok("docker") => Tab::Docker,
            Ok("files") => Tab::Files,
            Ok("services") => Tab::Services,
            Ok("logs") => Tab::Logs,
            Ok("network") => Tab::Network,
            Ok("ops") => Tab::Ops,
            // `VEYHOST_FOCUS=1` alone keeps its original meaning
            // (terminal focus); with `VEYHOST_TAB=monitor|files|
            // docker` it starts in that view's focus mode instead.
            _ if std::env::var("VEYHOST_FOCUS").as_deref() == Ok("1") => Tab::Terminal,
            _ => Tab::Monitor,
        };
        let reduced_motion = std::env::var("VEYHOST_REDUCED_MOTION").as_deref() == Ok("1");

        // Adaptive ticker (issue #38): frame rate only while
        // something actually animates (monitor chart flow, a
        // pending terminal resize); otherwise it sleeps until
        // the next real deadline, up to 5 s fully idle — a live
        // but quiet terminal costs no wakeups, since output
        // arrives on the session-event channel. See
        // shell_idle::ticker_delay_ms for the policy. Chart flow
        // repaints on interpolation frames between 480 ms data
        // samples; reduced motion steps sample-to-sample.
        let (ticker_wake_tx, mut ticker_wake_rx) = mpsc::unbounded::<()>();
        let ticker = cx.spawn_in(window, async move |this, cx| {
            use futures::{FutureExt as _, StreamExt as _};
            loop {
                let delay = match this.read_with(cx, |s, _| s.ticker_delay_ms()) {
                    Ok(delay) => delay,
                    Err(_) => return,
                };
                // Sleep until the next deadline OR a wake: work
                // that appears mid-sleep (a connect attempt, a
                // reconnect coming due) must not wait out an idle
                // sleep chosen before it existed.
                futures::select! {
                    _ = cx.background_executor()
                        .timer(Duration::from_millis(delay)).fuse() => {}
                    _ = ticker_wake_rx.next().fuse() => {
                        while ticker_wake_rx.try_recv().is_ok() {}
                    }
                }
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
                    let vault_changed = this.vault_save_tick();
                    let sync_changed = this.sync_drain_results() || vault_changed;
                    let update_changed = this.update_drain();
                    let ai_changed = this.ai_drain();
                    if this.vault.is_some()
                        && this
                            .sync_ui
                            .last_attempt
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
                    {
                        this.sync_schedule(true);
                    }
                    // No repaint while inactive: activation
                    // repaints once with the drained state.
                    if this.window_active && (sync_changed || update_changed || ai_changed) {
                        cx.notify();
                    }
                    // Auto-lock: idle means no keyboard or mouse-click
                    // activity for the configured span.
                    if let Some(vault) = &this.vault
                        && veyhost_core::resilience::auto_lock_due(
                            this.last_activity.elapsed(),
                            vault.data.settings.auto_lock_minutes,
                        )
                    {
                        this.auto_lock_vault();
                        this.status_message = Some("Vault locked after inactivity".into());
                    }
                    // Files tab: make sure the shown host's panes are
                    // loading (covers host switches and reconnects
                    // while the tab is open; ensure_files no-ops
                    // when everything is already loaded). Not while
                    // inactive: tab/host switches already ensure,
                    // and this backstop runs on return.
                    if this.window_active
                        && this.tab == Tab::Files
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
                    if this.window_active
                        && this.tab == Tab::Files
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
                    // Per-tick byte budget across sessions: one
                    // flooding pane must not monopolise the UI
                    // thread while others wait; the rest drains
                    // next tick (16 ms while output is pending).
                    let mut budget = 1024 * 1024usize;
                    for id in pending_ids {
                        if budget == 0 {
                            break;
                        }
                        let fed = this.drain_pending_output_budget(id, budget);
                        budget = budget.saturating_sub(fed);
                        output_changed |= fed > 0;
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
                                this.status_message =
                                    Some(format!("Reconnecting (attempt {attempt})…"));
                                // Reuse the dropped tab in place;
                                // a fresh connect appended a new
                                // tab and stole focus each retry.
                                let dropped = this
                                    .term_sessions
                                    .iter()
                                    .rev()
                                    .find(|t| t.host_id == host_id && t.is_shell())
                                    .map(|t| t.id);
                                match dropped {
                                    Some(id) => this.reconnect_session_auto(id, window, cx),
                                    None => {
                                        this.connect_host_id(host_id, window, cx);
                                    }
                                }
                            }
                        }
                    }
                    // Live tunnel traffic, only while the tunnels
                    // page (the one surface that shows counters)
                    // is on screen in an active window. Counters
                    // are cumulative, so resuming on return loses
                    // nothing.
                    if this.window_active
                        && this.nav == 2
                        && !this.tunnels_ui.running.is_empty()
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
                            .monitor_for(this.selected_host_id())
                            .is_some_and(|m| m.state == MonitorState::Live);
                    let age_tick = !this.monitors.is_empty()
                        && this.last_age_notify.elapsed() >= Duration::from_secs(1);
                    // Repaint for the age tick only when something
                    // visible changes: the Monitor tab's age text
                    // counts seconds, everywhere else only a stale
                    // transition flips sidebar/inspector labels.
                    // (Chart entities refresh separately below.)
                    let mut age_changed = false;
                    if age_tick {
                        this.last_age_notify = Instant::now();
                        // Collector cadence follows window/tab/
                        // selection (issue #90), checked 1x/s.
                        this.reconcile_monitor_cadence();
                        let any_stale = this.monitors.values().any(|m| m.is_stale(Instant::now()));
                        age_changed = this.tab == Tab::Monitor || any_stale != this.last_any_stale;
                        this.last_any_stale = any_stale;
                    }
                    // Debounced terminal search catches up here
                    // after an output flood stops (150 ms debounce
                    // in veyhost-terminal; no-op when not dirty).
                    let mut search_changed = false;
                    for session in &mut this.term_sessions {
                        search_changed |= session.term.refresh_search_if_due();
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
                    // Progress sweep: update only the progress
                    // entity. Notifying the shell here rebuilt the
                    // whole window at 10 fps for the whole connect
                    // attempt and starved input on Windows.
                    {
                        let reduced = this.reduced_motion;
                        // One entity per pane: the same GPUI entity
                        // rendered in two panes at once panics.
                        let leaves = this.layout_leaves();
                        for (index, entity) in this.connect_progress.iter().enumerate() {
                            let session = leaves
                                .get(index)
                                .and_then(|id| this.term_sessions.iter().find(|s| s.id == *id));
                            let (started, failed) = match session {
                                Some(s) if s.is_shell() && s.state == SessionState::Connecting => {
                                    (Some(s.connect_started), false)
                                }
                                Some(s)
                                    if s.is_shell()
                                        && matches!(s.state, SessionState::Failed(_)) =>
                                {
                                    (Some(s.connect_started), true)
                                }
                                _ => (None, false),
                            };
                            let entity = entity.clone();
                            entity.update(cx, |progress, cx| {
                                progress.sync(started, failed, reduced, cx)
                            });
                        }
                    }
                    // Chart flow repaints only the chart entities
                    // (issue #86), never the whole shell. The 1 s
                    // age tick also refreshes them so stale colour
                    // and reduced-motion stepping stay honest.
                    if this.window_active && this.tab == Tab::Monitor && (monitor_flow || age_tick)
                    {
                        this.refresh_chart_entities(cx, true);
                    }
                    // Repaint the shell for a terminal resize or
                    // data-age text; an idle live terminal does
                    // not re-render at 30fps, and nothing repaints
                    // while the window is inactive (activation
                    // itself notifies, issue #38).
                    let rec_clock = this
                        .recordings
                        .values()
                        .map(|r| r.started.elapsed().as_secs())
                        .max();
                    let rec_changed = rec_clock != this.last_rec_clock;
                    if rec_changed {
                        this.last_rec_clock = rec_clock;
                    }
                    if this.window_active
                        && (resized
                            || age_changed
                            || search_changed
                            || docker_changed
                            || output_changed
                            || ops_changed
                            || replay_changed
                            || rec_changed)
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
        // Stream-only batches (terminal output, log lines, pull
        // progress, tunnel/monitor samples) are coalesced to one
        // batch per frame: a flood used to wake the UI per chunk
        // and force a full-shell render each time. State/attention
        // events are never delayed.
        let (session_event_tx, mut session_event_rx) = mpsc::unbounded::<SessionEvent>();
        let session_events = cx.spawn_in(window, async move |this, cx| {
            use futures::StreamExt as _;
            let mut last_stream_batch: Option<Instant> = None;
            while let Some(first) = session_event_rx.next().await {
                let mut batch = vec![first];
                while let Ok(event) = session_event_rx.try_recv() {
                    batch.push(event);
                }
                if batch.iter().all(session_event_is_stream) {
                    if let Some(last) = last_stream_batch {
                        let elapsed = last.elapsed();
                        if elapsed < Duration::from_millis(16) {
                            cx.background_executor()
                                .timer(Duration::from_millis(16) - elapsed)
                                .await;
                            while let Ok(event) = session_event_rx.try_recv() {
                                batch.push(event);
                            }
                        }
                    }
                    last_stream_batch = Some(Instant::now());
                }
                let alive = this.update_in(cx, |this, window, cx| {
                    // Decide before processing: visibility of the
                    // surfaces these events paint, and whether the
                    // window can paint at all. State is always
                    // applied; only the repaint is gated (window
                    // activation repaints with fresh data).
                    let should_notify = this.session_batch_should_notify(&batch);
                    for event in batch {
                        this.on_session_event(event, window, cx);
                    }
                    if should_notify {
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    return;
                }
            }
        });

        let (vault_save_error_tx, vault_save_error_rx) = std::sync::mpsc::channel::<String>();
        let root_focus = cx.focus_handle();
        window.focus(&root_focus, cx);
        let term_pane_focus: Vec<FocusHandle> = (0..MAX_PANES)
            .map(|i| cx.focus_handle().tab_index(55 + i as isize).tab_stop(true))
            .collect();
        let connect_pane_focus: Vec<FocusHandle> = (0..MAX_PANES)
            .map(|i| cx.focus_handle().tab_index(55 + i as isize).tab_stop(true))
            .collect();
        let vault_path = data_dir.join(VAULT_FILE_NAME);
        let vault_exists = vault_exists(&vault_path);
        // Only a vault that exists can carry a biometric slot;
        // skip the header scan on first run.
        let biometric_slot_present =
            vault_exists && veyhost_store::vault_has_biometric(&vault_path);
        // Persisted appearance (issues #36/#37), loaded once in
        // main and handed in; the VEYHOST_* env affordances
        // override it for screenshots without persisting.
        let appearance_path = settings_path(&data_dir);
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
        let crash_notice = crate::crash::pending_crash_log(&data_dir);
        // Fleet history/incidents/baselines from the local store
        // (#105): history seeds the in-memory map so forecast and
        // why-slow work across restarts. The points are moved,
        // not cloned — `save_fleet` writes them back into the
        // store before saving, and entries whose key is not a
        // host id stay in the store untouched.
        let mut fleet = crate::fleet_ui::FleetUi::load_in(&data_dir);
        let mut host_history: std::collections::HashMap<
            Uuid,
            Vec<veyhost_monitor::fleet::StoredPoint>,
        > = std::collections::HashMap::new();
        fleet
            .store
            .history
            .retain(|id, points| match Uuid::parse_str(id) {
                Ok(id) => {
                    host_history.insert(id, std::mem::take(points));
                    false
                }
                Err(_) => true,
            });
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
            alert_cpu_percent: appearance.alert_cpu_percent,
            alert_memory_percent: appearance.alert_memory_percent,
            alert_disk_percent: appearance.alert_disk_percent,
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
            biometric_slot_present,
            stay_signed_in: appearance.stay_signed_in,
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
            vault_save_defer: 0,
            vault_save_pending: false,
            vault_save_seq: 0,
            vault_save_errors: vault_save_error_rx,
            vault_save_error_tx,
            sync_pending: false,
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
            sidebar_toggle_focus_title: cx.focus_handle().tab_index(1).tab_stop(true),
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
            // Same tab order on both ops pages; only one renders.
            ops_form_focus_network: cx.focus_handle().tab_index(87).tab_stop(true),
            ops_form_focus_services: cx.focus_handle().tab_index(87).tab_stop(true),
            ops_form2_focus_network: cx.focus_handle().tab_index(88).tab_stop(true),
            ops_form2_focus_services: cx.focus_handle().tab_index(88).tab_stop(true),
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
            replay_snapshot: Rc::new(RefCell::new(crate::terminal_view::PaneSnapshot::default())),
            replay_geometry: Rc::new(RefCell::new(None)),
            replay_name: String::new(),
            replay_last_tick: None,
            replay_bar_bounds: Rc::new(RefCell::new(None)),
            divider_drag: None,
            monitors: HashMap::new(),
            chart_entities: std::array::from_fn(|_| cx.new(|_| crate::charts::FlowChart::new(38.))),
            connect_progress: std::array::from_fn(|_| {
                cx.new(|_| crate::connect_progress::ConnectProgress::new())
            }),
            proc_rows_cache: RefCell::new(None),
            chart_scratch: Vec::new(),
            proc_tree_cache: RefCell::new(None),
            hosts_cache: RefCell::new(None),
            files: HashMap::new(),
            docker: HashMap::new(),
            ops: HashMap::new(),
            next_ops_op: 1,
            ops_ui: crate::ops::OpsUi::default(),
            ops_center: crate::ops_center::OpsCenterUi::default(),
            snippets_ui: crate::snippets::SnippetsUi::default(),
            tunnels_ui: crate::tunnels_page::TunnelsUi::default(),
            tunnel_focus: (0..5)
                .map(|i| cx.focus_handle().tab_index(110 + i as isize).tab_stop(true))
                .collect(),
            alert_engine: veyhost_monitor::fleet::AlertEngine::default(),
            host_history,
            fleet,
            reconnect_queue: Vec::new(),
            reconnect_attempts: std::collections::HashMap::new(),
            last_tunnel_poll: Instant::now(),
            workspace_restored: false,
            sync_ui: crate::sync_ui::SyncUi::default(),
            sync_focus: (0..crate::sync_ui::SYNC_FIELDS)
                .map(|i| cx.focus_handle().tab_index(90 + i as isize).tab_stop(true))
                .collect(),
            update_ui: crate::update_ui::UpdateUi::new(data_dir.clone()),
            update_focus: (0..crate::update_ui::UPDATE_FIELDS)
                .map(|i| cx.focus_handle().tab_index(100 + i as isize).tab_stop(true))
                .collect(),
            ai_ui: crate::ai_ui::AiUi::default(),
            ai_focus: (0..crate::ai_ui::AI_FIELDS)
                .map(|i| cx.focus_handle().tab_index(110 + i as isize).tab_stop(true))
                .collect(),
            next_docker_op: 1,
            docker_query: String::new(),
            docker_log_query: String::new(),
            docker_search_focus_containers: cx.focus_handle().tab_index(80).tab_stop(true),
            docker_search_focus_resources: cx.focus_handle().tab_index(79).tab_stop(true),
            docker_log_search_focus: cx.focus_handle().tab_index(81).tab_stop(true),
            docker_log_scroll: gpui::UniformListScrollHandle::new(),
            docker_log_cache: RefCell::new(None),
            files_scroll: [
                gpui::UniformListScrollHandle::new(),
                gpui::UniformListScrollHandle::new(),
            ],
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
            proc_tree_view: false,
            read_only_refused_at: None,
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            epoch: Instant::now(),
            last_age_notify: Instant::now(),
            last_any_stale: false,
            last_rec_clock: None,
            next_session_id: 1,
            session_event_tx,
            ticker_wake_tx,
            pending_host_keys: HostKeyQueue::default(),
            term_pane_focus,
            connect_pane_focus,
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
        // Stay signed in: reopen unlocked from the OS credential
        // store, no master password, until explicit lock/logout.
        if shell.try_persistent_unlock() {
            shell.status_message = Some("Vault unlocked (staying signed in)".into());
            shell.after_unlock(window, cx);
        }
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
    pub fn appearance_settings(&self) -> AppearanceSettings {
        AppearanceSettings {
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
            alert_cpu_percent: self.alert_cpu_percent,
            alert_memory_percent: self.alert_memory_percent,
            alert_disk_percent: self.alert_disk_percent,
            stay_signed_in: self.stay_signed_in,
        }
    }

    /// Fleet alert thresholds from the user's settings (one
    /// construction site; monitor evaluation and fleet
    /// exceptions previously duplicated the struct literal).
    pub fn alert_thresholds(&self) -> veyhost_monitor::fleet::AlertThresholds {
        self.appearance_settings().alert_thresholds()
    }

    pub fn save_appearance(&mut self) {
        let settings = self.appearance_settings();
        if let Err(error) = settings.save(&self.appearance_path) {
            self.status_message = Some(format!("Could not save appearance settings: {error}"));
        }
    }

    /// Caret byte index to draw in a search/filter input:
    /// `Some` only while that field holds keyboard focus.
    pub fn input_caret(&self, field_key: &str, text: &str, cursor: usize) -> Option<usize> {
        (self.focused_input == Some(field_key)).then(|| clamp_cursor(text, cursor))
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
            && self.selected_host_id().is_some()
    }

    /// New-tab page opened from focus mode: the slim bar stays,
    /// the page takes the view's full-width slot.
    pub fn focus_new_tab(&self) -> bool {
        self.main_view == MainView::NewTab
            && self.focus_mode
            && !self.gate_visible()
            && self.nav == 0
            && is_focus_tab(self.tab)
            && self.selected_host_id().is_some()
    }

    /// Whether F11 / Ctrl+Shift+F / Maximize may toggle focus
    /// from here: a focus view of a selected host in the
    /// workspace, or the new-tab page opened over focus mode
    /// (toggling there disarms focus under the page).
    pub fn focus_eligible(&self) -> bool {
        !self.gate_visible()
            && self.nav == 0
            && is_focus_tab(self.tab)
            && self.selected_host_id().is_some()
            && (self.main_view == MainView::Workspace || self.focus_new_tab())
    }

    /// Keyboard focus after entering/leaving focus mode or
    /// switching its view: the terminal captures typing on the
    /// Terminal view; other views start from the root so their
    /// own keys (sort, arrows, F11, Escape) work immediately
    /// instead of landing in a collapsed control.
    pub(crate) fn focus_view_keyboard(&self, window: &mut Window, cx: &mut Context<Self>) {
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
        if self.snippets_open {}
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
        if tab == Tab::Ops
            && let Some(host_id) = self.ops_host_id()
        {
            self.ensure_ops_center(host_id);
        }
        if tab == Tab::Monitor {
            // Speed the collector up now, not on the next 1 s age
            // tick: switching to Monitor used to wait, then restart
            // the collector and wait again (video, 2026-12-30).
            self.reconcile_monitor_cadence();
        }
    }

    /// Select a host everywhere at once: sidebar, palette and
    /// session-strip clicks all route here so the active session,
    /// the current tab's data fetch and the monitor cadence follow
    /// the host immediately. Previously each click site set only
    /// the index, leaving the previous host's terminal on screen
    /// for a disconnected host and delaying Services/Logs/Network
    /// fetches until the idle ticker woke (up to 5 s).
    pub fn select_host(&mut self, index: usize) {
        self.host = index;
        self.nav = 0;
        self.main_view = MainView::Workspace;
        if !self.sessions.contains(&index) {
            self.sessions.push(index);
        }
        let host_id = self.hosts().get(index).and_then(|h| h.id);
        self.active_session = host_id.and_then(|id| {
            self.term_sessions
                .iter()
                .rev()
                .find(|t| t.host_id == id && t.is_live())
                .or_else(|| self.term_sessions.iter().rev().find(|t| t.host_id == id))
                .map(|t| t.id)
        });
        if self.active_session.is_some() {
            self.reconcile_layout();
        }
        match self.tab {
            Tab::Files => {
                if let Some(host_id) = self.files_host_id() {
                    self.ensure_files(host_id);
                }
            }
            Tab::Docker => {
                if let Some(host_id) = self.docker_host_id() {
                    self.ensure_docker(host_id);
                }
            }
            Tab::Services | Tab::Logs | Tab::Network => {
                if let Some(host_id) = self.ops_host_id() {
                    self.ensure_ops(host_id);
                }
            }
            Tab::Ops => {
                if let Some(host_id) = self.ops_host_id() {
                    self.ensure_ops_center(host_id);
                }
            }
            Tab::Monitor => self.reconcile_monitor_cadence(),
            Tab::Terminal => {}
        }
    }

    /// Close a host chip tab. Closing the selected tab moves
    /// selection to its neighbour; closing the last tab lands on
    /// the hosts page instead of leaving a phantom workspace.
    pub fn close_host_tab(&mut self, index: usize) {
        let Some(pos) = self.sessions.iter().position(|i| *i == index) else {
            return;
        };
        self.sessions.remove(pos);
        if self.host == index {
            if let Some(next) = self
                .sessions
                .get(pos)
                .or_else(|| self.sessions.last())
                .copied()
            {
                self.select_host(next);
            } else {
                self.active_session = None;
                self.main_view = MainView::Hosts;
            }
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

    /// Run a global palette command (#102): navigation
    /// destinations matched by `veyhost_core::resilience::
    /// palette_command` when no host matches the query.
    pub(crate) fn run_palette_command(&mut self, command: &str, cx: &mut Context<Self>) {
        match command {
            "hosts" => self.activate_nav(0),
            "terminal" => self.open_tab(Tab::Terminal),
            "monitor" => self.open_tab(Tab::Monitor),
            "docker" => self.open_tab(Tab::Docker),
            "files" => self.open_tab(Tab::Files),
            "services" => self.open_tab(Tab::Services),
            "logs" => self.open_tab(Tab::Logs),
            "network" => self.open_tab(Tab::Network),
            "ops" => self.open_tab(Tab::Ops),
            "keys" => self.activate_nav(1),
            "tunnels" => self.activate_nav(2),
            "settings" => self.activate_nav(3),
            "shortcuts" => self.open_shortcuts(cx),
            "snippets" => {
                self.snippets_open = true;
            }
            _ => {}
        }
    }

    /// Open Settings at the shortcuts card (issue #75).
    pub fn open_shortcuts(&mut self, cx: &mut Context<Self>) {
        self.nav = 3;
        self.main_view = MainView::Workspace;
        self.focus_mode = false;
        cx.notify();
    }

    pub(crate) fn apply_confirm(&mut self, cx: &mut Context<Self>) {
        // Safe ops (#110): a read-only host refuses destructive
        // remote actions outright, whatever dialog produced them.
        let read_only_block = match &self.confirm {
            Some(Confirm::DockerAction { host_id, .. })
            | Some(Confirm::DockerRemoveImage { host_id, .. })
            | Some(Confirm::DockerRemoveVolume { host_id, .. })
            | Some(Confirm::DockerRemoveNetwork { host_id, .. })
            | Some(Confirm::DockerCompose { host_id, .. })
            | Some(Confirm::ServiceAction { host_id, .. })
            | Some(Confirm::OpsRun { host_id, .. })
            | Some(Confirm::GitAction { host_id, .. })
            | Some(Confirm::RemoteAction { host_id, .. }) => {
                self.host_read_only(*host_id).then_some(*host_id)
            }
            _ => None,
        };
        if let Some(host_id) = read_only_block {
            self.confirm = None;
            let name = self.host_name(host_id);
            self.status_message = Some(format!("{name} is read-only — destructive action refused"));
            return;
        }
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
            Some(Confirm::OpsRun {
                host_id,
                label,
                command,
                refresh,
                ..
            }) => {
                self.ops_run(host_id, &label, command, true, refresh);
            }
            Some(Confirm::DeleteSnippet(id, name)) => {
                self.delete_snippet(id, &name);
            }
            Some(Confirm::GitAction { host_id, action }) => {
                self.git_run_action(host_id, action);
            }
            Some(Confirm::ProcessAction {
                host_id,
                pid,
                kill,
                tree_pids,
                ..
            }) => {
                let command = if tree_pids.is_empty() {
                    let action = if kill {
                        veyhost_monitor::fleet::ProcessAction::Kill
                    } else {
                        veyhost_monitor::fleet::ProcessAction::Terminate
                    };
                    veyhost_monitor::fleet::process_action_command(pid, action)
                } else {
                    veyhost_monitor::fleet::process_tree_command(pid, &tree_pids, kill)
                };
                let label = match (kill, tree_pids.is_empty()) {
                    (true, true) => format!("Kill process {pid}"),
                    (false, true) => format!("Terminate process {pid}"),
                    (true, false) => format!("Kill process tree {pid}"),
                    (false, false) => format!("Terminate process tree {pid}"),
                };
                self.run_remote_command(host_id, &label, command, true);
            }
            Some(Confirm::RemoteAction {
                host_id,
                label,
                command,
                in_terminal,
                ..
            }) => {
                if in_terminal {
                    self.run_in_terminal(host_id, &label, &command);
                } else {
                    self.run_remote_command(host_id, &label, command, true);
                }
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

    /// Explicit lock = log out of this device: the persistent
    /// session secret is deleted, so the next launch asks for
    /// the master password again.
    pub fn lock_vault(&mut self) {
        if self.vault.is_some() {
            self.persistent_session_disable();
            self.stay_signed_in = false;
            self.save_appearance();
        }
        self.lock_vault_inner();
    }

    /// Auto-lock: same teardown, but the persistent session
    /// survives — reopening the app (or the gate button)
    /// unlocks without the master password.
    pub fn auto_lock_vault(&mut self) {
        self.lock_vault_inner();
    }

    fn lock_vault_inner(&mut self) {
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
        self.ai_ui.reset_on_lock();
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
    pub fn begin_vault_save_batch(&mut self) {
        self.vault_save_defer += 1;
    }

    pub fn end_vault_save_batch(&mut self) {
        self.vault_save_defer = self.vault_save_defer.saturating_sub(1);
        if self.vault_save_defer == 0 && self.vault_save_pending {
            self.vault_save_pending = false;
            self.save_vault();
        }
    }

    pub fn save_vault(&mut self) {
        if self.vault_save_defer > 0 {
            self.vault_save_pending = true;
            return;
        }
        if let Some(vault) = &self.vault {
            // Serialize + encrypt + fsync'd write on a blocking
            // worker. This used to run inline: connect stamps,
            // audit entries and credential saves froze the window
            // for the whole write (worst on Windows with AV
            // scanning the temp file). Only the data clone stays
            // on the UI thread. Sequence-guarded so snapshots
            // landing out of order cannot resurrect older data.
            let snapshot = vault.save_snapshot();
            self.vault_save_seq += 1;
            let seq = self.vault_save_seq;
            let errors = self.vault_save_error_tx.clone();
            crate::session::runtime().spawn_blocking(move || {
                use std::sync::atomic::{AtomicU64, Ordering};
                static LAST_SAVED: AtomicU64 = AtomicU64::new(0);
                static SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
                let _guard = SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                if seq <= LAST_SAVED.load(Ordering::SeqCst) {
                    return;
                }
                match snapshot.save() {
                    Ok(()) => LAST_SAVED.store(seq, Ordering::SeqCst),
                    Err(e) => {
                        let _ = errors.send(format!("Could not save vault: {e}"));
                    }
                }
            });
        }
        // Offline-first: sync pushes the delta in the background
        // when signed in. Deferred to the ticker: scheduling
        // clones the whole vault twice for baseline+snapshot,
        // which must not happen in a click/connect handler.
        self.sync_pending = true;
    }

    /// Drain async vault-save errors + schedule owed sync.
    /// Called from the ticker; returns whether status changed.
    pub(crate) fn vault_save_tick(&mut self) -> bool {
        let mut changed = false;
        while let Ok(error) = self.vault_save_errors.try_recv() {
            self.status_message = Some(error);
            changed = true;
        }
        if self.sync_pending {
            self.sync_pending = false;
            self.sync_schedule(false);
        }
        changed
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

    /// Read-only host guard (issue #25): refuse a mutating
    /// operation before any server call, name the refusal in the
    /// status line and record it in the local audit history.
    /// Returns true when the caller must stop.
    pub(crate) fn refuse_if_read_only(&mut self, host_id: Uuid, action: &str) -> bool {
        let Some(host) = self
            .vault
            .as_ref()
            .and_then(|vault| vault.data.host(host_id))
            .filter(|host| host.read_only)
        else {
            return false;
        };
        let name = host.name.clone();
        self.status_message = Some(format!(
            "{name} is read-only — {action} refused before any server call.              Clear read-only in Edit host to allow changes."
        ));
        self.audit(
            veyhost_core::resilience::AuditAction::ReadOnlyRefusal,
            Some(host_id),
            action,
        );
        true
    }

    /// Audit an operation outcome (issue #25 result column).
    pub(crate) fn audit_result(&mut self, host_id: Uuid, detail: &str, result: String) {
        if let Some(vault) = &mut self.vault {
            vault.data.audit_log.record_result(
                veyhost_core::resilience::AuditAction::DestructiveOp,
                Some(host_id),
                detail,
                Some(result),
            );
            self.save_vault();
        }
    }

    /// Record a destructive/mutating operation in the local audit
    /// history (issue #25): host, action and detail, no secrets.
    pub(crate) fn audit_destructive(&mut self, host_id: Uuid, detail: &str) {
        self.audit(
            veyhost_core::resilience::AuditAction::DestructiveOp,
            Some(host_id),
            detail,
        );
    }

    /// Is this host marked read-only (#103)?
    pub(crate) fn host_read_only(&self, host_id: Uuid) -> bool {
        self.vault
            .as_ref()
            .and_then(|v| v.data.host(host_id))
            .is_some_and(|h| h.read_only)
    }

    /// Refuse a mutating action on a read-only host: status line
    /// every time, audit entry at most once a minute.
    pub(crate) fn refuse_read_only(&mut self, host_id: Uuid, what: &str) {
        let name = self
            .vault
            .as_ref()
            .and_then(|v| v.data.host(host_id))
            .map(|h| h.name.clone())
            .unwrap_or_default();
        self.status_message = Some(format!(
            "{name} is a read-only host — {what} refused. Turn read-only off in Edit host to allow it."
        ));
        let throttled = self
            .read_only_refused_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(60));
        if !throttled {
            self.read_only_refused_at = Some(Instant::now());
            self.audit(
                veyhost_core::resilience::AuditAction::ReadOnlyRefusal,
                Some(host_id),
                what,
            );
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
        let Some(workspace) = self.vault.as_ref().and_then(|v| v.data.workspace.clone()) else {
            return;
        };
        let host_ids: Vec<Uuid> = self
            .vault
            .as_ref()
            .map(|v| v.data.hosts.iter().map(|h| h.id).collect())
            .unwrap_or_default();
        let Some(restored) =
            veyhost_core::resilience::restorable_workspace(&workspace, |id| host_ids.contains(&id))
        else {
            return;
        };
        let mut seen = std::collections::HashSet::new();
        for tab in &restored.tabs {
            if let veyhost_core::WorkspaceTab::Terminal { host_id } = tab
                && seen.insert(*host_id)
            {
                session_log(format_args!("restore connect host={host_id}"));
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
        let import = veyhost_core::ssh_config::parse_any_import(&text);
        self.apply_import(import, "ssh_config");
    }

    /// Import PuTTY sessions from ~/putty-sessions.reg (or
    /// ~/veyhost-putty.reg, our own export name) (#98).
    pub(crate) fn import_putty_reg(&mut self) {
        let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        else {
            self.status_message = Some("Could not find your home directory".into());
            return;
        };
        let home = std::path::PathBuf::from(home);
        let path = ["putty-sessions.reg", "veyhost-putty.reg"]
            .iter()
            .map(|name| home.join(name))
            .find(|path| path.exists());
        let Some(path) = path else {
            self.status_message =
                Some("No PuTTY export found: save one as ~/putty-sessions.reg first.".into());
            return;
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let import = veyhost_core::ssh_config::parse_any_import(&text);
                self.apply_import(import, "PuTTY");
            }
            Err(e) => {
                self.status_message = Some(format!("No readable {}: {e}", path.display()));
            }
        }
    }

    /// Shared import application for ssh_config and PuTTY (#98).
    fn apply_import(&mut self, import: veyhost_core::ssh_config::SshConfigImport, label: &str) {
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
            "{label} import: {created} host(s) added, {skipped} skipped, {tunnels_created} tunnel(s){}",
            if import.warnings.is_empty() {
                String::new()
            } else {
                format!(
                    " · {} warning(s): {}",
                    import.warnings.len(),
                    import.warnings[0]
                )
            }
        ));
    }

    /// Export hosts + tunnels to ~/veyhost-ssh-config.txt.
    pub(crate) fn export_ssh_config(&mut self) {
        let Some(vault) = &self.vault else { return };
        let text =
            veyhost_core::ssh_config::export_ssh_config(&vault.data.hosts, &vault.data.tunnels);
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

    /// Export hosts as a PuTTY .reg session file (#98).
    pub(crate) fn export_putty_reg(&mut self) {
        let Some(vault) = &self.vault else { return };
        let text = veyhost_core::ssh_config::export_putty_reg(&vault.data.hosts);
        let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        else {
            return;
        };
        let path = std::path::PathBuf::from(home).join("veyhost-putty.reg");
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

    pub(crate) fn after_unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
                        this.arm_persistent_session();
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
            form.read_only = host.read_only;
            form.auth_mode = auth_mode;
            form.identity_id = draft.identity_id;
            form.original_identity_id = draft.identity_id;
            form.has_stored_password = matches!(
                identity.map(|i| &i.auth),
                Some(veyhost_core::AuthMethod::Password { .. })
            );
            form.stored_password = match identity.map(|i| &i.auth) {
                Some(veyhost_core::AuthMethod::Password { password }) => Some(password.clone()),
                _ => None,
            };
            form.jump_host_id = host.jump_host_ids.first().copied();
            form.proxy_url = host.proxy.as_ref().map(|p| p.to_url()).unwrap_or_default();
            form.agent_forwarding = host.agent_forwarding;
            form.protocol = host.protocol;
            if let Some(serial) = &host.serial {
                form.serial_device = serial.device.clone();
                form.serial_baud = serial.baud.to_string();
            }
            form.x11_forwarding = host.x11_forwarding;
            form.x11_trusted = host.x11_trusted;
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
        let proxy_error = veyhost_core::Proxy::parse_url(&form.proxy_url)
            .err()
            .map(|e| format!("Proxy: {e}"));
        let protocol = form.protocol;
        let is_serial = protocol == veyhost_core::HostProtocol::Serial;
        let protocol_error: Option<String> = if is_serial {
            veyhost_core::SerialSettings {
                device: form.serial_device.trim().to_string(),
                baud: form.serial_baud.trim().parse().unwrap_or(0),
            }
            .validate()
            .err()
            .map(|e| e.to_string())
        } else if form.x11_forwarding && protocol != veyhost_core::HostProtocol::Ssh {
            Some("X11 forwarding needs an SSH session.".into())
        } else {
            None
        };
        // Validate the host basics before creating any identity,
        // so a rejected form never leaves an orphan credential.
        let basic_error = if host_name.is_empty() {
            Some("Host name is required.")
        } else if !is_serial && (hostname.is_empty() || hostname.contains(char::is_whitespace)) {
            Some("Address (hostname or IP, no spaces) is required.")
        } else if !is_serial
            && form.fields[2]
                .trim()
                .parse::<u16>()
                .map(|port| port == 0)
                .unwrap_or(true)
        {
            Some("Port must be a number from 1 to 65535.")
        } else if protocol == veyhost_core::HostProtocol::Ssh
            && matches!(auth_mode, HostAuthMode::Password | HostAuthMode::PrivateKey)
            && username.is_empty()
        {
            Some("User is required for password/key authentication.")
        } else if protocol_error.is_some() {
            protocol_error.as_deref()
        } else if proxy_error.is_some() {
            proxy_error.as_deref()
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
        let identity_result: Result<Option<Uuid>, String> = if protocol
            != veyhost_core::HostProtocol::Ssh
        {
            // Plain transports carry no vault credential; keep
            // any existing identity link untouched.
            Ok(form.original_identity_id)
        } else {
            match auth_mode {
                HostAuthMode::None => Ok(None),
                HostAuthMode::Identity => match form.identity_id {
                    Some(id) => Ok(Some(id)),
                    None => Err(
                        "Choose a saved identity, or switch to Password / Private key / None."
                            .into(),
                    ),
                },
                HostAuthMode::Password => {
                    let password =
                        if form.stored_password.as_deref() == Some(form.password.as_str()) {
                            String::new()
                        } else {
                            form.password.clone()
                        };
                    let has_stored = self
                        .vault
                        .as_ref()
                        .and_then(|v| v.data.identity(original_identity_id))
                        .is_some_and(|i| {
                            matches!(i.auth, veyhost_core::AuthMethod::Password { .. })
                        });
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
                    let key_material: Result<(String, Option<String>), String> = match form
                        .key_source
                    {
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
            hostname: if is_serial && form.fields[1].trim().is_empty() {
                "serial".into()
            } else {
                form.fields[1].clone()
            },
            port: if is_serial && form.fields[2].trim().parse::<u16>().unwrap_or(0) == 0 {
                "22".into()
            } else {
                form.fields[2].clone()
            },
            username: form.fields[3].clone(),
            group: form.fields[4].clone(),
            tags: form.fields[5].clone(),
            identity_id,
        };
        let (jump_host_id, proxy, agent_forwarding, read_only) = (
            form.jump_host_id,
            veyhost_core::Proxy::parse_url(&form.proxy_url)
                .ok()
                .flatten(),
            form.agent_forwarding,
            form.read_only,
        );
        let serial = is_serial.then(|| veyhost_core::SerialSettings {
            device: form.serial_device.trim().to_string(),
            baud: form.serial_baud.trim().parse().unwrap_or(115200),
        });
        let (x11_forwarding, x11_trusted) = (form.x11_forwarding, form.x11_trusted);
        let Some(vault) = &mut self.vault else { return };
        let result = match editing {
            Some(id) => vault.data.update_host(id, &draft).map(|()| id),
            None => vault.data.add_host(&draft),
        };
        match result {
            Ok(id) => {
                // Connection section (#97/#103) and read-only
                // mode (#25, not part of HostDraft) onto the
                // record, so add and edit both honour them.
                if let Some(host) = vault.data.hosts.iter_mut().find(|h| h.id == id) {
                    host.jump_host_ids = jump_host_id
                        .filter(|jump| *jump != id)
                        .into_iter()
                        .collect();
                    host.proxy = proxy;
                    host.agent_forwarding = agent_forwarding;
                    host.read_only = read_only;
                    host.protocol = protocol;
                    host.serial = serial;
                    host.x11_forwarding = x11_forwarding;
                    host.x11_trusted = x11_trusted;
                }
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
            IdentityKind::Generate | IdentityKind::GenerateRsa => {
                let rsa = form.kind == IdentityKind::GenerateRsa;
                let comment = if form.fields[4].trim().is_empty() {
                    format!("{}@veyhost", username.trim())
                } else {
                    form.fields[4].trim().to_string()
                };
                let passphrase = if secret.is_empty() {
                    None
                } else {
                    Some(secret.as_str())
                };
                match if rsa {
                    generate_rsa(&comment, passphrase, 3072)
                } else {
                    generate_ed25519(&comment, passphrase)
                } {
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
        if self.tab == Tab::Monitor {
            self.refresh_chart_entities(cx, false);
        }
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

    /// Interrupt the ticker's idle sleep so it recomputes its
    /// deadlines now (connect attempts, session state changes,
    /// pane swaps onto a connecting session).
    pub(crate) fn wake_ticker(&self) {
        let _ = self.ticker_wake_tx.unbounded_send(());
    }

    /// Connect to a real host from the vault. Builds the hop chain
    /// (jump hosts first, target last) from vault records; every hop's
    /// pinned fingerprint travels with its parameters.
    pub fn connect_host(&mut self, host_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        // An explicit user connect earns a fresh auto-reconnect
        // budget; the auto-reconnect path deliberately does not
        // come through here, or a flapping host would reset its
        // own counter every cycle and reopen forever.
        self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
        self.reconnect_attempts.remove(&host_id);
        let _ = self.connect_host_with(host_id, window, cx, None, false);
    }

    /// Explicit "New session": always a fresh terminal, even
    /// when the host already has a live one. Every other connect
    /// entry point reuses the live session (see connect_host_with).
    pub fn connect_new_session(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
        self.reconnect_attempts.remove(&host_id);
        let _ = self.connect_host_with(host_id, window, cx, None, true);
    }

    /// Connect and return the new session id (`None` when a
    /// password prompt or an error intervened) — splits need it.
    pub fn connect_host_id(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<u64> {
        // Splits and reconnects deliberately open a fresh
        // terminal beside / instead of the existing one.
        self.connect_host_with(host_id, window, cx, None, true)
    }

    /// Connect, optionally with a transient connect-time credential
    /// for one hop (typed in the password prompt, not saved).
    /// `allow_duplicate` is only for explicit new-session, split
    /// and reconnect: a plain connect reuses the host's live
    /// session instead of spawning another terminal. Without
    /// this, a double-click on Connect (or clicking Connect
    /// while session restore was already connecting the same
    /// host) spawned several SSH terminals at once; they raced
    /// for channels/monitoring and opened and closed in turn.
    fn connect_host_with(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
        transient: Option<(Uuid, veyhost_core::Identity)>,
        allow_duplicate: bool,
    ) -> Option<u64> {
        let Some(vault) = &self.vault else {
            self.status_message = Some("Unlock your vault first".into());
            return None;
        };
        if !allow_duplicate
            && transient.is_none()
            && let Some(existing) = self
                .term_sessions
                .iter()
                .filter(|t| t.host_id == host_id && t.is_terminal_transport() && t.is_live())
                .max_by_key(|t| t.state == SessionState::Connected)
                .map(|t| t.id)
        {
            session_log(format_args!(
                "connect host={host_id} reuses live session={existing}"
            ));
            self.show_session(existing);
            self.nav = 0;
            if self.main_view != MainView::Workspace {
                self.tab = Tab::Terminal;
            }
            self.main_view = MainView::Workspace;
            if self.tab == Tab::Terminal {
                self.focus_terminal_pane(window, cx);
            }
            return Some(existing);
        }
        // Non-SSH transports (issue #104) are plain terminal
        // sessions: no jump chain, proxy or vault credential.
        // Refuse a configured jump/proxy instead of bypassing it.
        if let Some(target) = vault.data.host(host_id)
            && target.protocol != veyhost_core::HostProtocol::Ssh
        {
            if !target.jump_host_ids.is_empty() || target.proxy.is_some() {
                self.status_message = Some(format!(
                    "{} hosts do not support jump hosts or proxies; remove them or switch to SSH.",
                    target.protocol.label()
                ));
                return None;
            }
            if let Err(e) = target.validate() {
                self.status_message = Some(e.to_string());
                return None;
            }
            let host_name = target.name.clone();
            let username = target
                .username
                .clone()
                .or_else(|| {
                    vault
                        .data
                        .identity(target.identity_id)
                        .map(|i| i.username.clone())
                })
                .unwrap_or_default();
            let (cols, rows) = self
                .active_session()
                .map(|s| (s.term.cols() as u32, s.term.rows() as u32))
                .unwrap_or((100, 30));
            let id = self.next_session_id;
            self.next_session_id += 1;
            let session = match target.protocol {
                veyhost_core::HostProtocol::Telnet => {
                    crate::session_protocols::spawn_telnet_session(
                        id,
                        host_id,
                        host_name.clone(),
                        target.hostname.clone(),
                        target.port,
                        cols,
                        rows,
                        self.session_event_tx.clone(),
                    )
                }
                veyhost_core::HostProtocol::Serial => {
                    let serial = target.serial.clone().expect("validated above");
                    crate::session_protocols::spawn_serial_session(
                        id,
                        host_id,
                        host_name.clone(),
                        serial.device,
                        serial.baud,
                        cols,
                        rows,
                        self.session_event_tx.clone(),
                    )
                }
                veyhost_core::HostProtocol::Mosh => crate::session_protocols::spawn_mosh_session(
                    id,
                    host_id,
                    host_name.clone(),
                    username,
                    target.hostname.clone(),
                    target.port,
                    cols,
                    rows,
                    self.session_event_tx.clone(),
                ),
                veyhost_core::HostProtocol::Ssh => unreachable!("checked above"),
            };
            self.term_sessions.push(session);
            self.active_session = Some(id);
            self.nav = 0;
            let was_workspace = self.main_view == MainView::Workspace;
            self.main_view = MainView::Workspace;
            if !was_workspace {
                self.tab = Tab::Terminal;
            }
            if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                self.host = i;
            }
            self.status_message = Some(format!("Connecting to {host_name}…"));
            self.wake_ticker();
            self.reconcile_layout();
            if self.tab == Tab::Terminal {
                self.focus_terminal_pane(window, cx);
            }
            return Some(id);
        }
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
        session_log(format_args!(
            "spawn ssh session={id} host={host_name} sessions={}",
            self.term_sessions.len() + 1
        ));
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
        self.wake_ticker();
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
                false,
            );
        }
    }

    pub fn disconnect_session(&mut self, id: u64) {
        if let Some(host_id) = self
            .term_sessions
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.host_id)
        {
            self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
            self.reconnect_attempts.remove(&host_id);
        }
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
        session_log(format_args!("close_session session={id}"));
        let closing = self
            .term_sessions
            .iter()
            .position(|t| t.id == id)
            .map(|pos| (pos, self.term_sessions[pos].host_id));
        if let Some((_, host_id)) = closing {
            self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
        }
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
        // The host chip dies with its last session: otherwise
        // closing the session tab resurrects it as a host tab.
        if let Some((_, host_id)) = closing
            && !self.term_sessions.iter().any(|t| t.host_id == host_id)
            && let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id))
        {
            self.sessions.retain(|s| *s != i);
        }
        if self.active_session == Some(id) {
            self.active_session = closing
                .and_then(|(pos, _)| {
                    self.term_sessions
                        .get(pos.min(self.term_sessions.len().saturating_sub(1)))
                        .map(|t| t.id)
                })
                .or_else(|| self.layout_leaves().first().copied());
            // Follow the session that took over, so the workspace
            // (and focus mode) shows the host that is now active.
            if let Some(session) = self.active_session() {
                let host_id = session.host_id;
                if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                    self.host = i;
                }
            }
        }
        if self.active_session.is_none()
            && closing.is_some_and(|(_, host_id)| {
                self.hosts().get(self.host).and_then(|h| h.id) == Some(host_id)
            })
        {
            if let Some(next) = self.sessions.first().copied() {
                self.select_host(next);
            } else if self.term_sessions.is_empty() {
                self.main_view = MainView::Hosts;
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

    /// Manual reconnect (Start over / Reconnect button): fresh
    /// auto-reconnect budget, like an explicit connect.
    pub fn reconnect_session(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(host_id) = self
            .term_sessions
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.host_id)
        {
            self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
            self.reconnect_attempts.remove(&host_id);
        }
        self.reconnect_session_inner(id, window, cx);
    }

    /// Auto-reconnect: must NOT reset the attempt budget, or a
    /// host whose shell drops seconds after connecting loops
    /// open/close forever.
    fn reconnect_session_auto(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        self.reconnect_session_inner(id, window, cx);
    }

    /// Replace a dead session in place with a fresh attempt to
    /// the same host (or a fresh local shell), keeping tab order
    /// and the pane it occupied.
    fn reconnect_session_inner(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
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
                self.wake_ticker();
                let host_id = self
                    .term_sessions
                    .iter()
                    .find(|t| t.id == id && t.is_shell())
                    .map(|t| t.host_id);
                if let Some(session) = self
                    .term_sessions
                    .iter_mut()
                    .find(|t| t.id == id && t.state == SessionState::Connecting)
                {
                    session.state = SessionState::Connected;
                    session.connected_at = Some(Instant::now());
                    session_log(format_args!(
                        "connected session={id} host={}",
                        session.host_name
                    ));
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
                self.begin_vault_save_batch();
                if let Some(host_id) = host_id
                    && let Some(vault) = &mut self.vault
                    && vault.data.record_connection(host_id, chrono::Utc::now())
                {
                    self.save_vault();
                }
                if let Some(host_id) = host_id {
                    self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
                    // Attempts are NOT reset here: a shell that
                    // connects and drops seconds later is flapping,
                    // and resetting on every Connected made the
                    // terminal reopen forever. The budget resets
                    // after a stable connection (see Closed), a
                    // clean exit, or an explicit user connect.
                    self.tunnels_auto_start(host_id, id);
                    self.audit(
                        veyhost_core::resilience::AuditAction::Connect,
                        Some(host_id),
                        "connected",
                    );
                    self.save_workspace();
                }
                self.end_vault_save_batch();
                // Agentless monitoring starts with the connection, on
                // its own exec channel; sidebar mini-bars and the
                // Monitor tab fill in as samples arrive.
                if let Some(host_id) = host_id {
                    self.ensure_monitor(id, host_id);
                    self.request_fleet_probe(host_id);
                    let name = self.host_name(host_id);
                    self.record_incident(
                        &name,
                        veyhost_monitor::fleet::IncidentKind::HostUp,
                        format!("{name}: connected"),
                        "terminal",
                    );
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
                    // history for forecast/why-slow. Scalars only:
                    // this used to clone the entire snapshot
                    // (thousands of process strings on a busy
                    // host) per sample just to release the borrow.
                    let values = monitor.snapshot.as_ref().map(|snapshot| {
                        (
                            snapshot.cpu_percent,
                            snapshot.mem.used_percent(),
                            snapshot.headline_filesystem().map(|fs| fs.used_percent()),
                            if snapshot.core_count == 0 {
                                snapshot.load.one
                            } else {
                                snapshot.load.one / snapshot.core_count as f64
                            },
                        )
                    });
                    if let Some((cpu_percent, memory_percent, disk_percent, load_per_core)) = values
                    {
                        let host_name = self
                            .vault
                            .as_ref()
                            .and_then(|v| v.data.host(host_id))
                            .map(|h| h.name.clone())
                            .unwrap_or_else(|| "host".into());
                        let thresholds = self.alert_thresholds();
                        let events = self.alert_engine.evaluate_values(
                            &host_name,
                            cpu_percent,
                            Some(memory_percent),
                            disk_percent,
                            &thresholds,
                        );
                        for event in events {
                            self.status_message = Some(event.message.clone());
                            self.notify_alert(&event, cx);
                            self.record_incident(
                                &host_name,
                                if event.firing {
                                    veyhost_monitor::fleet::IncidentKind::AlertFired
                                } else {
                                    veyhost_monitor::fleet::IncidentKind::AlertResolved
                                },
                                event.message,
                                "monitor",
                            );
                        }
                        let now_unix = chrono::Utc::now().timestamp();
                        let point = veyhost_monitor::fleet::StoredPoint {
                            unix_s: now_unix,
                            cpu_percent,
                            memory_percent,
                            disk_percent: disk_percent.unwrap_or(0.0),
                            load_per_core,
                        };
                        let history = self.host_history.entry(host_id).or_default();
                        // One stored point per minute bucket: 2 s
                        // samples would grow the map/file for nothing.
                        let mut pushed = false;
                        if history
                            .last()
                            .is_some_and(|last| now_unix - last.unix_s < 60)
                        {
                            if let Some(last) = history.last_mut() {
                                *last = point;
                            }
                        } else {
                            history.push(point);
                            pushed = true;
                        }
                        // Only on a new bucket: gating on length
                        // alone re-downsampled the whole history
                        // every sample once the 7-day store passed
                        // 2,000 points (it holds up to 10,080).
                        if pushed && history.len() > 2_000 {
                            *history = veyhost_monitor::fleet::downsample(
                                history,
                                60,
                                7 * 86_400,
                                now_unix,
                            );
                        }
                    }
                    self.save_fleet(false);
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
                    if self.selected_host_id() == Some(host_id) {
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
                    if self.selected_host_id() == Some(host_id)
                        && let Some(reason) = reason
                    {
                        self.status_message = Some(reason);
                    }
                }
            }
            SessionEvent::Output { id, bytes } => {
                self.record_output(id, &bytes);
                // Feed cap (audit section 2.3): feed at most
                // 256 KiB now; the ticker drains the rest frame
                // by frame so input stays responsive under an
                // output flood. When nothing is queued (the
                // normal case) the chunk feeds straight through
                // with no queue copy at all.
                const MAX_PENDING: usize = 8 * 1024 * 1024;
                let mut queued = false;
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    if session.pending_output.is_empty() {
                        let split = bytes.len().min(256 * 1024);
                        let replies = feed_output_chunk(session, &bytes[..split]);
                        if split < bytes.len() {
                            session.pending_output.reserve(bytes.len() - split);
                            session
                                .pending_output
                                .extend(bytes[split..].iter().copied());
                            queued = true;
                        }
                        for reply in replies {
                            session.send_input(reply);
                        }
                    } else {
                        session.pending_output.reserve(bytes.len());
                        session.pending_output.extend(bytes.iter().copied());
                        if session.pending_output.len() > MAX_PENDING {
                            let excess = session.pending_output.len() - MAX_PENDING;
                            session.pending_output.drain(..excess);
                        }
                        queued = true;
                    }
                }
                if queued {
                    self.drain_pending_output(id);
                }
            }
            SessionEvent::ExitStatus { id, code } => {
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.exit_status = Some(code);
                }
            }
            SessionEvent::Closed { id, reason } => {
                session_log(format_args!(
                    "closed event session={id} reason={reason:?} state={:?}",
                    self.term_sessions
                        .iter()
                        .find(|t| t.id == id)
                        .map(|t| t.state.label())
                ));
                self.finalize_recording(id);
                // Auto-reconnect: only for shell sessions that were
                // connected and dropped (reason present), bounded by
                // ReconnectPolicy; user-initiated close has no reason.
                let dropped = self
                    .term_sessions
                    .iter()
                    .find(|t| {
                        t.id == id
                            && t.is_shell()
                            && t.state == SessionState::Connected
                            && reason.is_some()
                    })
                    .map(|t| {
                        (
                            t.host_id,
                            t.connected_at.map(|at| at.elapsed()).unwrap_or_default(),
                            t.exit_status == Some(0),
                        )
                    });
                if let Some((host_id, connected_for, clean_exit)) = dropped {
                    // Stability-gated budget (see
                    // resilience::next_reconnect_attempt): brief
                    // connections count toward exhaustion, a clean
                    // shell exit never reopens, and only a stable
                    // connection earns a fresh budget. Queue one
                    // entry per host at most.
                    let policy = veyhost_core::resilience::ReconnectPolicy::default();
                    let previous = self.reconnect_attempts.get(&host_id).copied().unwrap_or(0);
                    match veyhost_core::resilience::next_reconnect_attempt(
                        &policy,
                        previous,
                        connected_for,
                        clean_exit,
                    ) {
                        Some((attempt, delay)) => {
                            self.reconnect_attempts.insert(host_id, attempt);
                            session_log(format_args!(
                                "queue auto-reconnect host={host_id} attempt={attempt}                                  connected_for={connected_for:?} clean_exit={clean_exit}"
                            ));
                            if !self.reconnect_queue.iter().any(|(h, _, _)| *h == host_id) {
                                self.reconnect_queue.push((
                                    host_id,
                                    attempt,
                                    Instant::now() + delay,
                                ));
                            }
                            self.wake_ticker();
                        }
                        None => {
                            // Clean exit or exhausted: no pending
                            // reopen, and the next explicit connect
                            // starts fresh either way.
                            self.reconnect_queue.retain(|(h, _, _)| *h != host_id);
                            if clean_exit
                                || connected_for >= veyhost_core::resilience::RECONNECT_STABLE_AFTER
                            {
                                self.reconnect_attempts.remove(&host_id);
                            }
                        }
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
                    let name = self.host_name(host_id);
                    self.record_incident(
                        &name,
                        veyhost_monitor::fleet::IncidentKind::HostDown,
                        format!("{name}: connection dropped"),
                        "terminal",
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
                session_log(format_args!("failed event session={id}: {message}"));
                self.wake_ticker();
                self.finalize_recording(id);
                if let Some(session) = self
                    .term_sessions
                    .iter_mut()
                    .find(|t| t.id == id && t.is_live())
                {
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
            SessionEvent::EditorStatDone { op, path, result } => {
                self.on_editor_stat(op, path, result);
            }
            SessionEvent::DockerSnapshot {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_docker_snapshot(id, host_id, op, result, cx);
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
                self.on_ops_services(id, host_id, op, result, cx);
            }
            SessionEvent::OpsCenter {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_ops_center(id, host_id, op, result);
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
            SessionEvent::OpsRunDone {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_ops_run_done(id, host_id, op, result);
            }
            SessionEvent::FleetProbeDone {
                id,
                host_id,
                op,
                result,
            } => {
                if self.term_sessions.iter().any(|t| t.id == id) {
                    self.on_fleet_probe(host_id, op, result);
                }
            }
            SessionEvent::SnippetRunDone {
                id,
                host_id,
                op,
                result,
            } => {
                // Runbook steps ride the snippet exec path (#113).
                if self.runbook_owns(op) {
                    self.on_runbook_done(op, result);
                } else if self.batch_owns(op) {
                    self.on_batch_done(op, result);
                } else {
                    self.on_snippet_run_done(id, host_id, op, result);
                }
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
        self.drain_pending_output_budget(id, 256 * 1024);
        self.term_sessions
            .iter()
            .any(|t| t.id == id && !t.pending_output.is_empty())
    }

    /// Feed at most `budget` queued bytes (capped at 256 KiB per
    /// session) and return how many were fed, so callers can
    /// enforce a per-batch/per-tick byte budget across sessions.
    /// `pending_output` is a `VecDeque`: front-draining a `Vec`
    /// memmoved up to 8 MiB per chunk under a flood. The chunk
    /// feeds straight from the deque's contiguous slice — no
    /// intermediate Vec copy per drain.
    pub(crate) fn drain_pending_output_budget(&mut self, id: u64, budget: usize) -> usize {
        let mut replies: Vec<Vec<u8>> = Vec::new();
        let mut fed = 0;
        if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
            let take = session.pending_output.len().min(256 * 1024).min(budget);
            fed = take;
            if take > 0 {
                // Disjoint field borrows: the chunk slice borrows
                // pending_output while the emulator fields mutate.
                let crate::session::TermSession {
                    pending_output,
                    shell_integration,
                    osc133,
                    term,
                    title,
                    ..
                } = session;
                let chunk = &pending_output.make_contiguous()[..take];
                shell_integration.feed_output(chunk);
                for mark in osc133.feed(chunk) {
                    shell_integration.apply(mark);
                }
                for event in term.feed(chunk) {
                    match event {
                        veyhost_terminal::TermEvent::PtyWrite(bytes) => replies.push(bytes),
                        veyhost_terminal::TermEvent::Title(new_title) => {
                            *title = Some(new_title);
                        }
                        veyhost_terminal::TermEvent::ResetTitle => *title = None,
                        veyhost_terminal::TermEvent::ClipboardStore(_) => {
                            // OSC 52 from a remote program must not
                            // silently overwrite the local clipboard.
                        }
                        veyhost_terminal::TermEvent::Bell => {}
                    }
                }
                pending_output.drain(..take);
            }
            for reply in replies {
                session.send_input(reply);
            }
        }
        fed
    }

    /// How long the ticker may sleep before its next check
    /// (issue #38): gather the deadlines that actually exist
    /// and let shell_idle pick the soonest. A live but quiet
    /// session is not a deadline — output arrives on the
    /// session-event channel.
    fn ticker_delay_ms(&self) -> u64 {
        let now = Instant::now();
        let due_in_ms = |at: Instant| {
            u64::try_from(at.saturating_duration_since(now).as_millis()).unwrap_or(u64::MAX)
        };
        // Geometry is only meaningful while the terminal is
        // painted; on another focus view it is stale and must
        // not resize the PTY (returning repaints + resyncs).
        let mut geometry_pending = false;
        if self.terminal_visible()
            && let Some(layout) = &self.term_layout
        {
            crate::shell_idle::for_each_leaf(layout, &mut |id| {
                if let (Some(geometry), Some(session)) = (
                    self.pane_geometry(id),
                    self.term_sessions.iter().find(|s| s.id == id),
                ) && (session.term.cols() != geometry.cols
                    || session.term.rows() != geometry.rows)
                {
                    geometry_pending = true;
                }
            });
        }
        let selected = self.selected_host_id();
        // Age text counts seconds on the Monitor tab; elsewhere
        // the 1 Hz tick only matters while a collector cadence
        // change is settling (stale labels flip on the 5 s cap).
        let monitor_age_tick = !self.monitors.is_empty()
            && (self.tab == Tab::Monitor
                || self.monitors.iter().any(|(host_id, monitor)| {
                    matches!(monitor.state, MonitorState::Live | MonitorState::Starting)
                        && (monitor.pending_interval.is_some()
                            || crate::monitor::desired_cadence(
                                self.window_active,
                                self.tab == Tab::Monitor && selected == Some(*host_id),
                            ) != monitor.interval_secs)
                }));
        crate::shell_idle::ticker_delay_ms(&crate::shell_idle::TickerWork {
            window_active: self.window_active,
            pending_output: self
                .term_sessions
                .iter()
                .any(|t| !t.pending_output.is_empty()),
            reconnect_due_in_ms: self
                .reconnect_queue
                .iter()
                .map(|(_, _, at)| due_in_ms(*at))
                .min(),
            window_save_due_in_ms: self
                .window_state_dirty_at
                .map(|at| due_in_ms(at + Duration::from_millis(600))),
            replay_playing: self
                .replay
                .as_ref()
                .is_some_and(|player| player.is_playing()),
            geometry_pending,
            monitor_flow: !self.reduced_motion
                && self.tab == Tab::Monitor
                && self
                    .monitor_for(selected)
                    .is_some_and(|m| m.state == MonitorState::Live),
            // Connecting-screen progress line (issue #119):
            // 10 fps is plenty for a progress segment.
            // The progress entity animates itself; the ticker
            // only syncs its discrete state (woken on connect /
            // connected / failed), so no 10 fps shell wakeups.
            connecting_animating: false,
            drain_busy: self.sync_pending
                || self.sync_ui.busy
                || self.ai_ui.busy
                || self.update_ui.busy()
                || self.ops_center.ai_busy,
            search_refresh_pending: self.term_search_open
                && self.term_sessions.iter().any(|t| t.is_live()),
            docker_files_tab: matches!(self.tab, Tab::Docker | Tab::Files) && self.vault.is_some(),
            ops_tab: matches!(
                self.tab,
                Tab::Services | Tab::Logs | Tab::Network | Tab::Ops
            ) && self.vault.is_some(),
            monitor_age_tick,
            recording: !self.recordings.is_empty(),
            tunnel_poll_visible: self.nav == 2 && !self.tunnels_ui.running.is_empty(),
            update_autocheck_due_in_ms: (!self.update_ui.auto_checked
                && self.update_ui.settings.auto_check)
                .then(|| due_in_ms(self.update_ui.started + Duration::from_secs(3))),
            #[cfg(debug_assertions)]
            dev_send_due_in_ms: self.dev_send_at.map(due_in_ms),
            #[cfg(not(debug_assertions))]
            dev_send_due_in_ms: None,
        })
    }

    /// The terminal surface is actually painted right now
    /// (not covered by another focus view or the new-tab page).
    pub(crate) fn terminal_visible(&self) -> bool {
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
        // Leaf ids on the stack: this runs every ticker wakeup
        // while the terminal is painted and used to allocate a
        // Vec (one per split level) each time.
        let (leaves, leaf_count) = match &self.term_layout {
            Some(layout) => crate::shell_idle::collect_leaves::<MAX_PANES>(layout),
            None => ([0u64; MAX_PANES], 0),
        };
        let mut changed = false;
        for id in leaves[..leaf_count].iter().copied() {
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

    pub fn ops_form_focused(&self, window: &Window) -> bool {
        self.ops_form_focus_network.is_focused(window)
            || self.ops_form_focus_services.is_focused(window)
    }

    pub fn ops_form2_focused(&self, window: &Window) -> bool {
        self.ops_form2_focus_network.is_focused(window)
            || self.ops_form2_focus_services.is_focused(window)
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
            || self.ops_form_focused(window)
            || self.ops_form2_focused(window)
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
            // Selection never auto-copies; Ctrl+C / Ctrl+Shift+C
            // copies explicitly.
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

    /// Field key of the currently edited input, matching the
    /// `form_field` id, for keyboard text selection.
    fn current_input_key(&self) -> Option<String> {
        if self.gate_visible() {
            let buf = if self.gate_mode_recovery && self.vault_exists {
                0
            } else if self.gate_field == 1 && !self.vault_exists {
                1
            } else {
                0
            };
            return Some(format!("gate-field-{buf}"));
        }
        if let Some(prompt) = &self.connect_prompt {
            return Some(format!("connect-prompt-field-{}", prompt.active.min(1)));
        }
        if let Some(form) = &self.host_form {
            return Some(format!("host-field-{}", form.active));
        }
        if let Some(form) = &self.identity_form {
            return Some(format!("identity-field-{}", form.active));
        }
        if let Some(form) = &self.snippets_ui.form {
            return Some(format!("snippet-form-field-{}", form.active));
        }
        if let Some(run) = &self.snippets_ui.run {
            return Some(format!("snippet-var-field-{}", run.active));
        }
        if let Some(dialog) = &self.ops_center.dialog {
            return Some(format!("ops-dialog-field-{}", dialog.active));
        }
        None
    }

    /// Apply a mouse click/drag caret from an input field to the
    /// owning form, and flush a pending selection copy.
    pub(crate) fn apply_pending_input(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = take_pending_input_copy() {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
        }
        let Some((key, index)) = take_pending_input_caret() else {
            return;
        };
        let (prefix, field) = match key.rsplit_once('-') {
            Some((p, n)) => (p.to_string(), n.parse::<usize>().unwrap_or(0)),
            None => return,
        };
        match prefix.as_str() {
            "host-field" => {
                if let Some(form) = &mut self.host_form {
                    form.active = field;
                    form.cursor = index;
                    form.cursor_field = field;
                }
            }
            "identity-field" => {
                if let Some(form) = &mut self.identity_form {
                    form.active = field;
                    form.cursor = index;
                    form.cursor_field = field;
                }
            }
            "connect-prompt-field" => {
                if let Some(prompt) = &mut self.connect_prompt {
                    prompt.active = field.min(1);
                    prompt.cursor = index;
                    prompt.cursor_field = field;
                }
            }
            "gate-field" => {
                self.gate_field = field.min(1);
                self.gate_cursor = index;
                self.gate_cursor_field = field;
            }
            "snippet-form-field" => {
                if let Some(form) = &mut self.snippets_ui.form {
                    form.active = field;
                    form.cursor = index;
                    form.cursor_field = field;
                }
            }
            "snippet-var-field" => {
                if let Some(run) = &mut self.snippets_ui.run {
                    run.active = field;
                    run.cursor = index;
                    run.cursor_field = field;
                }
            }
            "ops-dialog-field" => {
                if let Some(dialog) = &mut self.ops_center.dialog {
                    dialog.active = field;
                    dialog.cursor = index;
                    dialog.cursor_field = field;
                }
            }
            _ => match key.as_str() {
                "palette-title" | "palette-focus-bar" => self.palette_cursor = index,
                "process-search" => self.process_cursor = index,
                "docker-search-containers" | "docker-search-resources" => {
                    self.docker_cursor = index
                }
                "docker-log-search" => self.docker_log_cursor = index,
                "docker-pull-input" => self.docker_pull_cursor = index,
                _ => {}
            },
        }
    }

    pub(crate) fn on_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.last_activity = Instant::now();
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;
        set_input_modifiers(mods.shift, mods.control || mods.platform);
        set_current_input_key(self.current_input_key());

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

        // Ops-center dialog claims the keyboard (issues #20-#31).
        if self.ops_center.dialog.is_some() {
            let text = if let Some(text) = paste.clone() {
                Some(text)
            } else if !mods.control && !mods.platform {
                event.keystroke.key_char.clone()
            } else {
                None
            };
            if self.ops_dialog_on_key(key, text.as_deref()) {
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
        if !modal_open && mods.control && key == "/" && !self.terminal_capture(window) {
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
                let position = filtered.iter().position(|i| *i == self.host);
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
                            self.host = filtered[next];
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

        // AI form fields (Settings → AI, issue #101): endpoint,
        // model, masked key, prompt. Enter generates from the
        // prompt field and saves from the config fields.
        if self.nav == 3 && !modal_open {
            let ai_field =
                (0..crate::ai_ui::AI_FIELDS).find(|i| self.ai_focus[*i].is_focused(window));
            if let Some(index) = ai_field {
                match key {
                    "escape" => {
                        window.focus(&self.root_focus, cx);
                    }
                    "enter" => {
                        if index == crate::ai_ui::AI_FIELD_PROMPT {
                            self.ai_generate();
                        } else {
                            self.ai_save();
                        }
                    }
                    _ => {
                        let insert = paste.as_deref().or(if !mods.control && !mods.platform {
                            event.keystroke.key_char.as_deref()
                        } else {
                            None
                        });
                        let (buf, cursor) = self.ai_ui.field_mut(index);
                        text_edit(buf, cursor, key, insert);
                    }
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
        let input: Option<(&'static str, &mut String, &mut usize)> = if self.palette_focused(window)
        {
            Some((
                "palette-title",
                &mut self.palette_query,
                &mut self.palette_cursor,
            ))
        } else if self.process_search_focused(window) {
            Some((
                "process-search",
                &mut self.process_query,
                &mut self.process_cursor,
            ))
        } else if self.docker_search_focused(window) {
            Some((
                "docker-search-containers",
                &mut self.docker_query,
                &mut self.docker_cursor,
            ))
        } else if self.docker_log_search_focus.is_focused(window) {
            Some((
                "docker-log-search",
                &mut self.docker_log_query,
                &mut self.docker_log_cursor,
            ))
        } else if self.docker_pull_focus.is_focused(window) {
            Some((
                "docker-pull-input",
                &mut self.docker_pull_query,
                &mut self.docker_pull_cursor,
            ))
        } else if self.git_commit_focus.is_focused(window) {
            git_host.and_then(|id| self.files.get_mut(&id)).map(|f| {
                (
                    "search-input",
                    &mut f.git.commit_message,
                    &mut f.git.commit_cursor,
                )
            })
        } else if self.git_clone_focus.is_focused(window) {
            git_host.and_then(|id| self.files.get_mut(&id)).map(|f| {
                (
                    "search-input",
                    &mut f.git.clone_url,
                    &mut f.git.clone_cursor,
                )
            })
        } else if self.git_clone_dir_focus.is_focused(window) {
            git_host.and_then(|id| self.files.get_mut(&id)).map(|f| {
                (
                    "search-input",
                    &mut f.git.clone_dir,
                    &mut f.git.clone_dir_cursor,
                )
            })
        } else if self.git_branch_focus.is_focused(window) {
            git_host.and_then(|id| self.files.get_mut(&id)).map(|f| {
                (
                    "search-input",
                    &mut f.git.new_branch,
                    &mut f.git.new_branch_cursor,
                )
            })
        } else if self.logs_unit_focus.is_focused(window) {
            Some((
                "search-input",
                &mut self.ops_ui.logs_unit,
                &mut self.ops_ui.logs_unit_cursor,
            ))
        } else if self.logs_search_focus.is_focused(window) {
            Some((
                "search-input",
                &mut self.ops_ui.logs_search,
                &mut self.ops_ui.logs_search_cursor,
            ))
        } else if self.ops_form_focused(window) {
            Some((
                "search-input",
                &mut self.ops_ui.form,
                &mut self.ops_ui.form_cursor,
            ))
        } else if self.ops_form2_focused(window) {
            Some((
                "search-input",
                &mut self.ops_ui.form2,
                &mut self.ops_ui.form2_cursor,
            ))
        } else if self.network_search_focus.is_focused(window) {
            Some((
                "search-input",
                &mut self.ops_ui.network_search,
                &mut self.ops_ui.network_cursor,
            ))
        } else if self.services_search_focus.is_focused(window) {
            Some((
                "search-input",
                &mut self.ops_ui.services_search,
                &mut self.ops_ui.services_cursor,
            ))
        } else if self.snippets_search_focus.is_focused(window) {
            Some((
                "search-input",
                &mut self.snippets_ui.query,
                &mut self.snippets_ui.query_cursor,
            ))
        } else if let Some(i) = self
            .tunnel_focus
            .iter()
            .position(|handle| handle.is_focused(window))
        {
            Some((
                "search-input",
                &mut self.tunnels_ui.fields[i],
                &mut self.tunnels_ui.cursors[i],
            ))
        } else {
            None
        };
        if let Some((input_key, buf, cursor)) = input {
            set_current_input_key(Some(input_key.to_string()));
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
                            .position(|h| contains_ignore_case(&h.name, &q))
                        {
                            self.palette_query.clear();
                            self.palette_cursor = 0;
                            // Quick switching via select_host:
                            // active session follows the host (or
                            // clears), current tab data loads now.
                            // Outside focus, a session lands on
                            // Terminal.
                            let has_session =
                                self.hosts().get(i).and_then(|h| h.id).is_some_and(|id| {
                                    self.term_sessions.iter().any(|t| t.host_id == id)
                                });
                            if !self.focus_active() && has_session {
                                self.tab = Tab::Terminal;
                            }
                            self.select_host(i);
                            self.focus_view_keyboard(window, cx);
                        } else if let Some(command) = veyhost_core::resilience::palette_command(&q)
                        {
                            // No host matched: global command
                            // palette destination (#102).
                            self.palette_query.clear();
                            self.palette_cursor = 0;
                            self.run_palette_command(command, cx);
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
        if self.files_on_key(
            key,
            mods.control,
            mods.shift,
            mods.alt,
            files_insert,
            window,
            cx,
        ) {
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
            if mods.control
                && !mods.shift
                && !mods.alt
                && key == "c"
                && self
                    .active_session()
                    .is_some_and(|s| s.term.selection_text().is_some_and(|t| !t.is_empty()))
            {
                self.term_copy_selection(cx);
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

/// Feed one output chunk to a session's emulator, shell
/// integration and OSC 133 scanner; returns PTY replies to send
/// back. Shared by the direct-feed fast path and the queued
/// drain (which inlines the same steps over disjoint fields).
fn feed_output_chunk(session: &mut crate::session::TermSession, chunk: &[u8]) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    session.shell_integration.feed_output(chunk);
    for mark in session.osc133.feed(chunk) {
        session.shell_integration.apply(mark);
    }
    for event in session.term.feed(chunk) {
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
    replies
}
