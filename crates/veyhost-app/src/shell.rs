//! Shell state, title bar, merged sidebar, dialogs and the root render tree.
//!
//! State lives here, outside the view builders; render functions only read
//! it. Every interactive element is focusable with a visible focus ring and
//! a logical tab order (title bar → sidebar → workspace tabs → content),
//! and every control either works, is disabled with a reason, or is absent.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use futures::channel::{mpsc, oneshot};

use gpui::{
    Context, Div, FocusHandle, FontWeight, KeyDownEvent, Role, SharedString, Task, Window,
    WindowAppearance, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;

use uuid::Uuid;
use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, UnlockedVault, create_vault, generate_ed25519,
    import_private_key_file, unlock_vault, unlock_vault_with_recovery, vault_exists, vault_path,
};
use zeroize::Zeroize;

use crate::components::*;
use crate::demo;
use crate::forms::{
    ConnectPrompt, HostAuthMode, HostForm, HostKeySource, IdentityForm, IdentityKind,
};
use crate::monitor::{HostMonitor, MonitorState, ProcSort};
use crate::session::{SessionEvent, SessionState, TermSession, spawn_session};
use crate::settings::{AppearanceSettings, ThemePref, settings_path};
use crate::terminal_view::TermGeometry;
use crate::theme::*;
use crate::{
    FocusNext, FocusPrev, FocusSearch, FocusSearchAlt, NewTab, Quit, TabDocker, TabFiles, TabLogs,
    TabMonitor, TabNetwork, TabServices, TabTerminal, ToggleTheme,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Terminal,
    Files,
    Monitor,
    Docker,
    Services,
    Logs,
    Network,
}

pub(crate) const TABS: [(Tab, &str, IconName); 7] = [
    (Tab::Terminal, "Terminal", IconName::SquareTerminal),
    (Tab::Files, "Files", IconName::Folder),
    (Tab::Monitor, "Monitor", IconName::Activity),
    (Tab::Docker, "Docker", IconName::Container),
    (Tab::Services, "Services", IconName::Layers),
    (Tab::Logs, "Logs", IconName::ScrollText),
    (Tab::Network, "Network", IconName::Network),
];

/// Left sidebar navigation. Monitor/Docker/Files are workspace
/// sections, not top-level destinations: they live in the
/// workspace sub-tabs and the right sidebar rail (sooz,
/// 2026-12-28), so they are deliberately absent here.
pub(crate) const NAV: [(&str, IconName); 5] = [
    ("Hosts", IconName::Server),
    ("Snippets", IconName::Zap),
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

/// Owned host record shown in the sidebar. Demo hosts are converted into
/// this shape; hosts the user adds through the dialog live here too, so the
/// empty state is a working surface, not a dead end.
#[derive(Clone)]
pub(crate) struct HostInfo {
    /// Vault record id for real hosts; `None` for demo hosts.
    pub id: Option<Uuid>,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub group: String,
    pub tags: Vec<String>,
    pub identity_name: Option<String>,
    pub online: bool,
    pub cpu: f32,
    pub mem: f32,
    pub os: String,
    pub kernel: String,
    pub uptime: String,
    pub latency_ms: u32,
    pub demo: bool,
    /// Last successful connection (real hosts only), for the
    /// new-tab page recents. Demo hosts never carry one.
    pub last_connected_at: Option<chrono::DateTime<chrono::Utc>>,
    /// OS detected from `/etc/os-release` (issue #35): live from
    /// the collector snapshot when connected, else the value
    /// recorded in the vault at the last detection. `None` =
    /// never detected; surfaces show the default tile.
    pub distro: Option<veyhost_core::DistroInfo>,
}

impl From<&demo::DemoHost> for HostInfo {
    fn from(h: &demo::DemoHost) -> Self {
        Self {
            id: None,
            name: h.name.into(),
            address: h.address.into(),
            port: 22,
            username: "deploy".into(),
            group: h.group.into(),
            tags: Vec::new(),
            identity_name: None,
            online: h.online,
            cpu: h.cpu,
            mem: h.mem,
            os: h.os.into(),
            kernel: h.kernel.into(),
            uptime: h.uptime.into(),
            latency_ms: h.latency_ms,
            demo: true,
            last_connected_at: None,
            distro: Some(h.distro()),
        }
    }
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

#[derive(Clone)]
pub(crate) struct ContainerInfo {
    pub name: String,
    pub image: String,
    pub state: String,
    pub health: String,
    pub cpu: f32,
    pub mem: f32,
    pub ports: String,
    pub uptime: String,
}

impl From<&demo::DemoContainer> for ContainerInfo {
    fn from(c: &demo::DemoContainer) -> Self {
        Self {
            name: c.name.into(),
            image: c.image.into(),
            state: c.state.into(),
            health: c.health.into(),
            cpu: c.cpu,
            mem: c.mem,
            ports: c.ports.into(),
            uptime: c.uptime.into(),
        }
    }
}

/// Destructive or disruptive actions always pass through a confirmation
/// dialog that names exactly what will happen.
#[derive(Clone)]
pub(crate) enum Confirm {
    ForgetHostKey(String, u16),
    DeleteHost(Uuid, String),
    DeleteIdentity(Uuid, String),
    DeleteGroup(Uuid, String),
    PowerHost,
    StopContainer(usize),
    RestartContainer(usize),
    RemoveContainer(usize),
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
    RestartService(String),
}

pub(crate) struct Shell {
    pub tab: Tab,
    pub nav: usize,
    pub host: usize,
    pub demo: bool,
    pub theme_pref: ThemePref,
    /// Applied appearance (issues #36/#37), persisted next to the
    /// vault. `preview_*` hold the not-yet-applied Settings choice:
    /// rendering uses the preview so the user sees it live, and only
    /// Apply persists it.
    pub preset: ThemePreset,
    pub terminal_scheme: TerminalScheme,
    pub glass: bool,
    pub preview_preset: Option<ThemePreset>,
    pub preview_terminal: Option<TerminalScheme>,
    /// Last glass value pushed to the window backdrop, so render
    /// only calls `set_background_appearance` on change.
    pub glass_applied: Option<bool>,
    pub appearance_path: PathBuf,
    pub reduced_motion: bool,
    /// Fractional sample phase; charts interpolate between samples so the
    /// curve flows instead of jumping every 480 ms.
    pub phase: f64,
    pub selected_process: usize,
    pub selected_container: usize,
    pub sessions: Vec<usize>,
    pub containers: Vec<ContainerInfo>,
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
    pub host_query: String,
    /// Main-area view + the view Escape returns to from the
    /// new-tab page, its search query/selection and focus.
    pub main_view: MainView,
    pub prev_view: MainView,
    pub new_tab_query: String,
    pub new_tab_selected: usize,
    pub new_tab_focus: FocusHandle,
    /// Hosts page: layout preference (persisted in the vault),
    /// quick-connect field and grid keyboard focus.
    pub hosts_view: veyhost_store::HostsView,
    pub quick_query: String,
    pub quick_error: Option<String>,
    pub quick_focus: FocusHandle,
    pub hosts_grid_focus: FocusHandle,
    pub hosts_grid_focused: bool,
    pub process_query: String,
    pub log_filter: String,
    pub log_unit: Option<String>,
    pub confirm: Option<Confirm>,
    pub notifications_open: bool,
    pub split_terminal: bool,
    /// Terminal focus mode (issue 2): sidebars, workspace header,
    /// sub-tabs and status bar collapse so the terminal fills the
    /// window under one slim session bar. Session-only preference —
    /// never persisted, always starts off (except the dev screenshot
    /// affordance `VEYHOST_FOCUS=1`).
    pub focus_mode: bool,
    /// Last Escape press inside the captured terminal, for the
    /// double-Escape exit gesture (a single Escape always reaches
    /// the remote shell; see `escape_exits_focus`).
    pub last_escape_at: Option<Instant>,
    /// Crash log left by a previous run, shown as a banner until
    /// dismissed (see `crash.rs`). Path of the log file.
    pub crash_notice: Option<PathBuf>,
    pub transfer_progress: f32,
    pub transfer_paused: bool,
    pub status_message: Option<String>,
    pub viewport_w: f32,
    /// Real SSH terminal sessions (never demo). Operation ids are
    /// monotonic; events for removed sessions are ignored.
    pub term_sessions: Vec<TermSession>,
    pub active_session: Option<u64>,
    /// Live monitoring per real host (Stage C). One collector per
    /// host, carried by one session's connection; demo hosts never
    /// appear here.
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
    /// from the right sidebar rail; starts open.
    pub inspector_open: bool,
    pub docker_logs_open: bool,
    /// Set when leaving the Docker tab stopped the log stream,
    /// so returning with the drawer still open resumes it once
    /// (a stream that ended on its own is never restarted).
    pub docker_logs_resume: bool,
    /// Container row under the pointer (real + demo tables):
    /// row actions render only for the hovered or selected row
    /// instead of seven icons on every row.
    pub docker_hover_row: Option<usize>,
    pub docker_pull_query: String,
    pub docker_pull_focus: FocusHandle,
    pub docker_create: Option<crate::docker::DockerCreateDialog>,
    pub docker_prune: Option<crate::docker::DockerPruneDialog>,
    pub transfer_jobs: Vec<crate::files::TransferJob>,
    pub pending_conflict: Option<crate::files::PendingConflict>,
    pub files_dialog: Option<crate::files::FilesDialog>,
    pub next_files_op: u64,
    pub files_focus_local: FocusHandle,
    pub files_focus_remote: FocusHandle,
    pub selected_pid: Option<u32>,
    pub proc_sort: ProcSort,
    pub proc_sort_desc: bool,
    /// Monotonic epoch for chart-history timestamps.
    pub epoch: Instant,
    last_age_notify: Instant,
    pub next_session_id: u64,
    pub session_event_tx: mpsc::UnboundedSender<SessionEvent>,
    /// Host-key decision waiting on the user, if any.
    pub pending_host_key: Option<PendingHostKey>,
    pub term_focus: FocusHandle,
    pub term_focused: bool,
    pub term_geometry: Rc<RefCell<Option<TermGeometry>>>,
    /// Reused terminal snapshot buffer (issue #38): the canvas
    /// closure holds an Rc clone for one frame; next render
    /// refills the same allocation when it is uniquely owned.
    pub term_snapshot: RefCell<Option<Rc<veyhost_terminal::Snapshot>>>,
    pub term_selecting: bool,
    /// Dev/screenshot affordances (see main.rs): auto-trust host keys,
    /// auto-send text after connect. Never set for a real vault.
    pub dev_trust_host_key: bool,
    pub dev_send: Option<String>,
    pub dev_send_at: Option<Instant>,
    // Focus handles, in tab order.
    pub root_focus: FocusHandle,
    pub palette_focus_title: FocusHandle,
    pub palette_focus_focusbar: FocusHandle,
    pub demo_focus: FocusHandle,
    pub theme_focus: FocusHandle,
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
    pub focus_mode_focus_views: FocusHandle,
    pub focus_mode_focus_focusbar: FocusHandle,
    pub term_copy_focus_terminal: FocusHandle,
    pub term_copy_focus_focusbar: FocusHandle,
    pub term_paste_focus_terminal: FocusHandle,
    pub term_paste_focus_focusbar: FocusHandle,
    pub nav_focus: Vec<FocusHandle>,
    /// Right sidebar rail buttons: one handle per workspace
    /// section, plus the inspector toggle's own handle
    /// (issue #33 rule: one render site per handle).
    pub rail_focus: Vec<FocusHandle>,
    pub rail_inspector_focus: FocusHandle,
    pub add_focus: FocusHandle,
    pub host_search_focus: FocusHandle,
    pub host_focus: Vec<FocusHandle>,
    pub tab_focus: Vec<FocusHandle>,
    pub process_search_focus_monitor: FocusHandle,
    pub process_search_focus_demo: FocusHandle,
    pub proc_sort_focus: Vec<FocusHandle>,
    /// False while the window is inactive/minimized: the ticker
    /// stops repainting and chart flow pauses (issue #38).
    pub window_active: bool,
    _ticker: Task<()>,
    _session_events: Task<()>,
    _term_focus_subs: Vec<gpui::Subscription>,
}

/// A host-key prompt awaiting the user's decision in the dialog.
pub(crate) struct PendingHostKey {
    pub session_id: u64,
    pub prompt: veyhost_ssh::HostKeyPrompt,
    pub reply: oneshot::Sender<bool>,
}

impl Shell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let tab = match std::env::var("VEYHOST_TAB").as_deref() {
            Ok("terminal") => Tab::Terminal,
            Ok("docker") => Tab::Docker,
            Ok("files") => Tab::Files,
            Ok("services") => Tab::Services,
            Ok("logs") => Tab::Logs,
            Ok("network") => Tab::Network,
            _ => Tab::Monitor,
        };
        // Sample data is opt-in. First run is a true empty state.
        let demo = std::env::var("VEYHOST_DEMO").as_deref() == Ok("1");
        let reduced_motion = std::env::var("VEYHOST_REDUCED_MOTION").as_deref() == Ok("1");

        // Adaptive ticker (issue #38): frame rate only while
        // something actually animates (demo/monitor chart flow, a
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
                let step = delay as f64 / motion::CHART_SAMPLE_MS as f64;
                cx.background_executor()
                    .timer(Duration::from_millis(delay))
                    .await;
                let alive = this.update_in(cx, |this, _, cx| {
                    this.phase += step;
                    // Auto-lock: idle means no keyboard or mouse-click
                    // activity for the configured span.
                    if let Some(vault) = &this.vault
                        && let Some(minutes) = vault.data.settings.auto_lock_minutes
                        && this.last_activity.elapsed() > Duration::from_secs(minutes as u64 * 60)
                    {
                        this.lock_vault();
                        this.status_message = Some("Vault locked after inactivity".into());
                    }
                    if this.demo && !this.transfer_paused && this.transfer_progress < 1.0 {
                        // 0.004 per 33 ms frame, scaled to the
                        // actual ticker delay (issue #38).
                        this.transfer_progress =
                            (this.transfer_progress + 0.004 * step as f32).min(1.0);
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
                                (!files.local.loaded && !files.local.loading)
                                    || (files.owner_session.is_none()
                                        && this.term_sessions.iter().any(|s| {
                                            s.host_id == host_id
                                                && s.state
                                                    == crate::session::SessionState::Connected
                                        }))
                                    || (files.owner_session.is_some()
                                        && !files.remote.loaded
                                        && !files.remote.loading)
                            }
                        };
                        if needs {
                            this.ensure_files(host_id);
                        }
                    }
                    let docker_changed = this.docker_tick();
                    let resized = this.sync_terminal_size();
                    // Live chart flow (monitor tab) interpolates between
                    // 2 s samples; reduced motion steps. Data-age text
                    // refreshes once a second whenever monitoring exists.
                    let monitor_flow = !this.reduced_motion
                        && !this.demo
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
                    if let (Some(at), Some(text)) = (this.dev_send_at, this.dev_send.clone())
                        && Instant::now() >= at
                    {
                        this.dev_send_at = None;
                        this.dev_send = None;
                        if let Some(session) = this.active_session() {
                            session.send_input(text.into_bytes());
                        }
                    }
                    // Repaint for chart flow (demo) or a terminal resize;
                    // an idle live terminal does not re-render at 30fps,
                    // and nothing repaints while the window is inactive
                    // (activation itself notifies, issue #38).
                    if this.window_active
                        && (this.demo || resized || monitor_flow || age_tick || docker_changed)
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
        let term_focus = cx.focus_handle().tab_index(55).tab_stop(true);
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
        let nav = match std::env::var("VEYHOST_NAV").as_deref() {
            Ok("snippets") => 1,
            Ok("keys") => 2,
            Ok("tunnels") => 3,
            Ok("settings") => 4,
            _ => 0,
        };
        let pending_open = std::env::var("VEYHOST_OPEN").ok();
        let crash_notice = vault_path
            .parent()
            .and_then(crate::crash::pending_crash_log);
        let mut shell = Self {
            tab,
            nav,
            host: 0,
            demo,
            theme_pref: appearance.theme_pref,
            preset: appearance.preset,
            terminal_scheme: appearance.terminal_scheme,
            glass: appearance.glass,
            preview_preset: None,
            preview_terminal: None,
            glass_applied: None,
            appearance_path,
            reduced_motion,
            phase: 90.0,
            selected_process: 1,
            selected_container: 0,
            sessions: vec![0, 1, 2],
            containers: demo::CONTAINERS.iter().map(ContainerInfo::from).collect(),
            palette_query: String::new(),
            host_query: String::new(),
            // Dev/screenshot affordances: VEYHOST_VIEW=new-tab|hosts.
            // Demo lands on the hosts grid unless a tab/focus view
            // was requested; a real vault lands there after unlock.
            main_view: match std::env::var("VEYHOST_VIEW").as_deref() {
                Ok("new-tab") => MainView::NewTab,
                Ok("hosts") => MainView::Hosts,
                _ if demo
                    && std::env::var("VEYHOST_TAB").is_err()
                    && std::env::var("VEYHOST_FOCUS").is_err() =>
                {
                    MainView::Hosts
                }
                _ => MainView::Workspace,
            },
            prev_view: MainView::Workspace,
            new_tab_query: String::new(),
            new_tab_selected: 0,
            new_tab_focus: cx.focus_handle().tab_index(22).tab_stop(true),
            hosts_view: if std::env::var("VEYHOST_HOSTS_VIEW").as_deref() == Ok("list") {
                veyhost_store::HostsView::List
            } else {
                veyhost_store::HostsView::Grid
            },
            // Dev/screenshot affordance: prefill the quick field.
            quick_query: std::env::var("VEYHOST_QUICK").unwrap_or_default(),
            quick_error: None,
            quick_focus: cx.focus_handle().tab_index(23).tab_stop(true),
            hosts_grid_focus: cx.focus_handle().tab_index(24).tab_stop(true),
            hosts_grid_focused: false,
            process_query: String::new(),
            log_filter: "All".into(),
            log_unit: None,
            confirm: None,
            notifications_open: false,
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
            gate_error: None,
            gate_busy: false,
            recovery_to_show: None,
            host_form: None,
            connect_prompt: None,
            identity_form: None,
            last_activity: Instant::now(),
            pending_open,
            split_terminal: false,
            // Dev/screenshot affordance only, like VEYHOST_TAB.
            focus_mode: std::env::var("VEYHOST_FOCUS").as_deref() == Ok("1"),
            last_escape_at: None,
            crash_notice,
            transfer_progress: 0.68,
            transfer_paused: false,
            status_message: None,
            viewport_w: 1460.0,
            root_focus,
            palette_focus_title: cx.focus_handle().tab_index(1).tab_stop(true),
            palette_focus_focusbar: cx.focus_handle().tab_index(1).tab_stop(true),
            demo_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            theme_focus: cx.focus_handle().tab_index(3).tab_stop(true),
            focus_mode_focus_workspace: cx.focus_handle().tab_index(4).tab_stop(true),
            term_copy_focus_terminal: cx.focus_handle().tab_index(5).tab_stop(true),
            term_paste_focus_terminal: cx.focus_handle().tab_index(6).tab_stop(true),
            focus_mode_focus_terminal: cx.focus_handle().tab_index(7).tab_stop(true),
            focus_mode_focus_views: cx.focus_handle().tab_index(8).tab_stop(true),
            term_copy_focus_focusbar: cx.focus_handle().tab_index(5).tab_stop(true),
            term_paste_focus_focusbar: cx.focus_handle().tab_index(6).tab_stop(true),
            focus_mode_focus_focusbar: cx.focus_handle().tab_index(7).tab_stop(true),
            nav_focus: (0..NAV.len())
                .map(|i| cx.focus_handle().tab_index(10 + i as isize).tab_stop(true))
                .collect(),
            rail_focus: (0..TABS.len())
                .map(|i| cx.focus_handle().tab_index(90 + i as isize).tab_stop(true))
                .collect(),
            rail_inspector_focus: cx.focus_handle().tab_index(97).tab_stop(true),
            add_focus: cx.focus_handle().tab_index(20).tab_stop(true),
            host_search_focus: cx.focus_handle().tab_index(21).tab_stop(true),
            // Sidebar host rows: one handle per row from this pool.
            // Rows past the pool render without a focus ring rather
            // than sharing the last handle (issue #33).
            host_focus: (0..64)
                .map(|i| cx.focus_handle().tab_index(30 + i as isize).tab_stop(true))
                .collect(),
            tab_focus: (0..TABS.len())
                .map(|i| cx.focus_handle().tab_index(50 + i as isize).tab_stop(true))
                .collect(),
            process_search_focus_monitor: cx.focus_handle().tab_index(60).tab_stop(true),
            process_search_focus_demo: cx.focus_handle().tab_index(66).tab_stop(true),
            proc_sort_focus: (0..5)
                .map(|i| cx.focus_handle().tab_index(61 + i as isize).tab_stop(true))
                .collect(),
            term_sessions: Vec::new(),
            active_session: None,
            monitors: HashMap::new(),
            files: HashMap::new(),
            docker: HashMap::new(),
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
            inspector_open: std::env::var("VEYHOST_INSPECTOR").as_deref() != Ok("0"),
            docker_logs_open: std::env::var("VEYHOST_DOCKER_LOGS").as_deref() == Ok("1"),
            docker_logs_resume: false,
            docker_hover_row: None,
            docker_pull_query: String::new(),
            docker_pull_focus: cx.focus_handle().tab_index(82).tab_stop(true),
            docker_create: None,
            docker_prune: None,
            transfer_jobs: Vec::new(),
            pending_conflict: None,
            files_dialog: None,
            next_files_op: 1,
            files_focus_local: cx.focus_handle().tab_index(70).tab_stop(true),
            files_focus_remote: cx.focus_handle().tab_index(71).tab_stop(true),
            selected_pid: None,
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            epoch: Instant::now(),
            last_age_notify: Instant::now(),
            next_session_id: 1,
            session_event_tx,
            pending_host_key: None,
            term_focus,
            term_focused: false,
            term_geometry: Rc::new(RefCell::new(None)),
            term_snapshot: RefCell::new(None),
            term_selecting: false,
            dev_trust_host_key: std::env::var("VEYHOST_DEV_TRUST_HOST_KEY").as_deref() == Ok("1"),
            dev_send: std::env::var("VEYHOST_DEV_SEND")
                .ok()
                .map(|text| text.replace("\\n", "\n").replace("\\r", "\r")),
            dev_send_at: None,
            window_active: true,
            _ticker: ticker,
            _session_events: session_events,
            _term_focus_subs: Vec::new(),
        };
        // Track terminal focus for cursor rendering and key routing.
        let focus_handle = shell.term_focus.clone();
        let on_focus = cx.on_focus(&focus_handle, window, |this, _, cx| {
            this.term_focused = true;
            cx.notify();
        });
        let on_blur = cx.on_focus_out(&focus_handle, window, |this, _, _, cx| {
            this.term_focused = false;
            cx.notify();
        });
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
        shell._term_focus_subs = vec![
            on_focus,
            on_blur,
            on_grid_focus,
            on_grid_blur,
            on_activation,
        ];
        // Dev/screenshot affordance only: unlock a throwaway vault without
        // typing. Never set this for a real vault; the password is read
        // from the environment the user themselves launched with.
        if !demo
            && shell.vault_exists
            && let Ok(password) = std::env::var("VEYHOST_DEV_UNLOCK_PASSWORD")
            && !password.is_empty()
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
        };
        if let Err(error) = settings.save(&self.appearance_path) {
            self.status_message = Some(format!("Could not save appearance settings: {error}"));
        }
    }

    /// All hosts currently visible. Demo mode shows only the labelled
    /// sample hosts; otherwise only real records from the unlocked vault.
    /// The two never mix, so sample data can never be mistaken for real.
    pub fn hosts(&self) -> Vec<HostInfo> {
        if self.demo {
            return demo::HOSTS.iter().map(HostInfo::from).collect();
        }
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
                online: self
                    .term_sessions
                    .iter()
                    .any(|t| t.host_id == h.id && t.state == SessionState::Connected),
                // Live values only when a real collector snapshot
                // exists; otherwise zeros that no surface renders as
                // metrics for a disconnected host.
                cpu: self
                    .monitors
                    .get(&h.id)
                    .and_then(|m| m.snapshot.as_ref())
                    .and_then(|snap| snap.cpu_percent)
                    .map(|p| (p / 100.0) as f32)
                    .unwrap_or(0.0),
                mem: self
                    .monitors
                    .get(&h.id)
                    .and_then(|m| m.snapshot.as_ref())
                    .map(|snap| (snap.mem.used_percent() / 100.0) as f32)
                    .unwrap_or(0.0),
                os: match self.monitors.get(&h.id).and_then(|m| m.snapshot.as_ref()) {
                    Some(snap) if !snap.host.os.is_empty() => snap.host.os.clone(),
                    _ if self
                        .term_sessions
                        .iter()
                        .any(|t| t.host_id == h.id && t.state == SessionState::Connected) =>
                    {
                        "Connected".into()
                    }
                    _ => "Not connected".into(),
                },
                kernel: self
                    .monitors
                    .get(&h.id)
                    .and_then(|m| m.snapshot.as_ref())
                    .map(|snap| snap.host.kernel.clone())
                    .unwrap_or_else(|| "—".into()),
                uptime: self
                    .monitors
                    .get(&h.id)
                    .and_then(|m| m.snapshot.as_ref())
                    .map(|snap| crate::monitor::fmt_uptime(snap.uptime_s))
                    .unwrap_or_else(|| "—".into()),
                latency_ms: 0,
                demo: false,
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

    /// The gate replaces the whole shell while locked (demo off), so no
    /// real host name can render on a locked screen.
    pub fn gate_visible(&self) -> bool {
        !self.demo && (self.vault.is_none() || self.recovery_to_show.is_some())
    }

    pub fn host(&self) -> Option<HostInfo> {
        self.hosts().into_iter().nth(self.host)
    }

    /// Focus mode is only meaningful over a terminal surface: the
    /// Terminal tab with a real session, or the demo terminal.
    /// Anything else (no session, another tab, locked gate) renders
    /// the normal shell even if the flag is still set.
    pub fn focus_active(&self) -> bool {
        // The new-tab page replaces the terminal even in focus
        // mode; focus_mode stays armed so Escape returns here.
        self.main_view != MainView::NewTab
            && self.focus_mode
            && !self.gate_visible()
            && self.nav == 0
            && self.tab == Tab::Terminal
            && (self.demo || self.active_session().is_some())
    }

    /// New-tab page opened from focus mode: the slim bar stays,
    /// the page takes the terminal's full-width slot.
    pub fn focus_new_tab(&self) -> bool {
        self.main_view == MainView::NewTab
            && self.focus_mode
            && !self.gate_visible()
            && self.nav == 0
            && self.tab == Tab::Terminal
            && (self.demo || self.active_session().is_some())
    }

    /// Toggle focus mode and hand keyboard focus back to the
    /// terminal, so typing (and F11 again) works immediately.
    /// Keyboard-initiated layout changes never animate.
    pub fn toggle_focus_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_mode = !self.focus_mode;
        self.last_escape_at = None;
        if self.focus_mode {
            self.notifications_open = false;
        }
        let handle = self.term_focus.clone();
        window.focus(&handle, cx);
        cx.notify();
    }

    pub fn set_demo(&mut self, on: bool) {
        self.reset_gate_visibility();
        if on {
            // Demo data never mixes with real sessions.
            self.close_all_sessions();
        }
        self.focus_mode = false;
        self.main_view = MainView::Hosts;
        self.prev_view = MainView::Hosts;
        self.new_tab_query.clear();
        self.quick_query.clear();
        self.quick_error = None;
        self.demo = on;
        self.host = 0;
        self.reset_sessions();
        self.status_message = Some(if on {
            "Demo data on — sample hosts and metrics".into()
        } else {
            "Demo data off".into()
        });
    }

    pub fn activate_nav(&mut self, i: usize) {
        // Leaving the host workspace leaves focus mode with it.
        if i != 0 {
            self.focus_mode = false;
        }
        self.main_view = if i == 0 {
            MainView::Hosts
        } else {
            MainView::Workspace
        };
        self.nav = i;
    }

    /// Open a workspace section from the right sidebar rail or a
    /// keyboard chord: always lands in the host workspace,
    /// whatever page was showing, so no route is dead.
    pub fn open_tab(&mut self, tab: Tab) {
        self.focus_mode = false;
        self.nav = 0;
        self.main_view = MainView::Workspace;
        self.tab = tab;
        if tab == Tab::Files
            && let Some(host_id) = self.files_host_id()
        {
            self.ensure_files(host_id);
        }
    }

    fn apply_confirm(&mut self) {
        match self.confirm.take() {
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
                    vault.data.delete_group(id);
                    self.save_vault();
                    self.status_message =
                        Some(format!("Group {name} deleted; its hosts are ungrouped"));
                }
            }
            Some(Confirm::PowerHost) => {
                if let Some(h) = self.host() {
                    self.status_message = Some(format!("Power action sent to {} (demo)", h.name));
                }
            }
            Some(Confirm::StopContainer(i)) => {
                if let Some(c) = self.containers.get_mut(i) {
                    c.state = "Exited".into();
                    c.health = "—".into();
                    self.status_message = Some(format!("Container {} stopped", c.name));
                }
            }
            Some(Confirm::RestartContainer(i)) => {
                if let Some(c) = self.containers.get_mut(i) {
                    c.state = "Running".into();
                    c.uptime = "0m".into();
                    self.status_message = Some(format!("Container {} restarted", c.name));
                }
            }
            Some(Confirm::RemoveContainer(i)) => {
                if i < self.containers.len() {
                    let c = self.containers.remove(i);
                    self.selected_container = self
                        .selected_container
                        .min(self.containers.len().saturating_sub(1));
                    self.status_message = Some(format!("Container {} removed", c.name));
                }
            }
            Some(Confirm::RestartService(unit)) => {
                self.status_message = Some(format!("Service {unit} restarted (demo)"));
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
        self.close_all_sessions();
        self.vault = None;
        self.host_form = None;
        self.connect_prompt = None;
        self.identity_form = None;
        self.confirm = None;
        self.files.clear();
        self.docker.clear();
        self.docker_query.clear();
        self.docker_log_query.clear();
        self.docker_pull_query.clear();
        self.docker_create = None;
        self.docker_prune = None;
        self.transfer_jobs.clear();
        self.pending_conflict = None;
        self.files_dialog = None;
        self.gate_password.zeroize();
        self.gate_confirm.zeroize();
        self.gate_recovery_input.zeroize();
        self.gate_error = None;
        self.gate_mode_recovery = false;
        self.reset_gate_visibility();
        self.main_view = MainView::Workspace;
        self.prev_view = MainView::Workspace;
        self.new_tab_query.clear();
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
        }
    }

    fn reset_sessions(&mut self) {
        let len = self.hosts().len();
        self.sessions = if self.demo {
            (0..len.min(3)).collect()
        } else if len > 0 {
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
        // Persisted preference wins, except the dev affordance.
        if std::env::var("VEYHOST_HOSTS_VIEW").is_err()
            && let Some(vault) = &self.vault
        {
            self.hosts_view = vault.data.settings.hosts_view;
        }
        // Landing after unlock is the hosts grid, unless the
        // new-tab page was requested or a dev auto-connect is
        // about to take over the workspace.
        if self.main_view != MainView::NewTab && std::env::var("VEYHOST_DEV_CONNECT").is_err() {
            self.main_view = MainView::Hosts;
            self.prev_view = MainView::Hosts;
        }
        if let Some(open) = self.pending_open.take() {
            match open.as_str() {
                "add-host" => self.open_add_host(),
                "add-identity" => self.open_add_identity(),
                _ => {}
            }
        }
        // Dev/screenshot affordance: auto-connect a named host in a
        // throwaway vault (VEYHOST_DEV_CONNECT=<host name>).
        if let Ok(name) = std::env::var("VEYHOST_DEV_CONNECT")
            && let Some(host_id) = self
                .vault
                .as_ref()
                .and_then(|v| v.data.hosts.iter().find(|h| h.name == name).map(|h| h.id))
        {
            self.connect_host(host_id, window, cx);
        }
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
        let password = std::mem::take(&mut self.gate_password);
        let confirm = std::mem::take(&mut self.gate_confirm);
        let recovery_input = std::mem::take(&mut self.gate_recovery_input);
        if creating {
            if password.chars().count() < veyhost_store::MIN_MASTER_PASSWORD_LEN {
                self.gate_error = Some(format!(
                    "Master password must be at least {} characters.",
                    veyhost_store::MIN_MASTER_PASSWORD_LEN
                ));
                return;
            }
            if password != confirm {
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
        if self.demo {
            self.status_message = Some(
                "Demo data is on — turn it off and unlock your vault to add a real host".into(),
            );
            return;
        }
        if self.vault.is_none() {
            self.status_message = Some("Unlock your vault first".into());
            return;
        }
        self.host_form = Some(HostForm::new());
    }

    pub fn open_edit_host(&mut self, id: Uuid) {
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
        // scenes for inline credentials.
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
        if self.demo {
            self.status_message = Some(
                "Demo data is on — turn it off and unlock your vault to add a real identity".into(),
            );
            return;
        }
        if self.vault.is_none() {
            self.status_message = Some("Unlock your vault first".into());
            return;
        }
        self.identity_form = Some(IdentityForm::new());
    }

    pub fn open_edit_identity(&mut self, id: Uuid) {
        if let Some(vault) = &self.vault
            && let Some(identity) = vault.data.identity(Some(id))
        {
            let kind = match &identity.auth {
                veyhost_core::AuthMethod::PrivateKey { .. }
                | veyhost_core::AuthMethod::Certificate { .. } => IdentityKind::KeyFile,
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
        let secret = form.fields[2].clone();
        let editing = form.editing;
        // Resolve key material first; generation/import errors stay inline.
        let mut generated_public = None;
        let auth = match form.kind {
            IdentityKind::Password => IdentityAuthDraft::Password { password: secret },
            IdentityKind::KeyFile => {
                if editing.is_some() && form.fields[3].trim().is_empty() {
                    // Editing name/username only: keep stored key material.
                    match self
                        .vault
                        .as_ref()
                        .and_then(|v| v.data.identity(editing))
                        .map(|i| i.auth.clone())
                    {
                        Some(veyhost_core::AuthMethod::PrivateKey {
                            key_pem,
                            passphrase,
                        }) => IdentityAuthDraft::PrivateKey {
                            key_pem,
                            passphrase,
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
                                Some(secret)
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
                                Some(secret)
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
        self.nav = 0;
        self.tab = Tab::Terminal;
        self.main_view = MainView::Workspace;
        if let Some(session) = self.active_session() {
            let host_id = session.host_id;
            if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                self.host = i;
            }
        }
        let handle = self.term_focus.clone();
        window.focus(&handle, cx);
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
        // Vault lock / demo switch: collectors die with their
        // connections and no stale metrics survive the lock.
        self.monitors.clear();
        self.docker.clear();
        self.selected_pid = None;
        self.active_session = None;
        self.focus_mode = false;
        // Dropping the reply counts as rejection in the worker.
        self.pending_host_key = None;
        self.term_selecting = false;
    }

    /// Connect to a real host from the vault. Builds the hop chain
    /// (jump hosts first, target last) from vault records; every hop's
    /// pinned fingerprint travels with its parameters.
    pub fn connect_host(&mut self, host_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        self.connect_host_with(host_id, window, cx, None);
    }

    /// Connect, optionally with a transient connect-time credential
    /// for one hop (typed in the password prompt, not saved).
    fn connect_host_with(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
        transient: Option<(Uuid, veyhost_core::Identity)>,
    ) {
        if self.demo {
            self.status_message =
                Some("Demo data is on — turn it off to connect to a real host".into());
            return;
        }
        let Some(vault) = &self.vault else {
            self.status_message = Some("Unlock your vault first".into());
            return;
        };
        // Walk the jump chain (nearest first in the record), guarding
        // against cycles and missing records.
        let mut chain: Vec<Uuid> = Vec::new();
        let mut current = Some(host_id);
        while let Some(id) = current {
            if chain.contains(&id) {
                self.status_message = Some("Jump host chain loops back on itself".into());
                return;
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
                return;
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
                            error: None,
                        });
                        return;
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
                    return;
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
        let (cols, rows) = self
            .term_geometry
            .borrow()
            .map(|g| (g.cols as u32, g.rows as u32))
            .unwrap_or((100, 30));
        let id = self.next_session_id;
        self.next_session_id += 1;
        let session = spawn_session(
            id,
            host_id,
            host_name.clone(),
            address_label,
            hops,
            cols,
            rows,
            self.session_event_tx.clone(),
        );
        self.term_sessions.push(session);
        self.active_session = Some(id);
        self.nav = 0;
        self.main_view = MainView::Workspace;
        // Connecting from the Monitor or Files tab stays there:
        // live metrics / the remote pane appear in place. From
        // the hosts page or new-tab page the terminal is the
        // point, whatever tab was last open underneath.
        if self.main_view != MainView::Workspace
            || (self.tab != Tab::Monitor && self.tab != Tab::Files)
        {
            self.tab = Tab::Terminal;
        }
        if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
            self.host = i;
        }
        self.status_message = Some(format!("Connecting to {host_name}…"));
        if self.tab == Tab::Terminal {
            let handle = self.term_focus.clone();
            window.focus(&handle, cx);
        }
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
            if let Some(reuse_id) =
                vault
                    .data
                    .find_reusable_password_identity(&username, &password, host.identity_id)
            {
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
    }

    pub fn close_session(&mut self, id: u64) {
        if let Some(session) = self.term_sessions.iter().find(|t| t.id == id) {
            session.request_close();
        }
        self.release_monitor(id);
        self.release_files(id);
        self.release_docker(id);
        self.term_sessions.retain(|t| t.id != id);
        if self.active_session == Some(id) {
            self.active_session = self.term_sessions.last().map(|t| t.id);
            // Follow the session that took over, so the workspace
            // (and focus mode) shows the host that is now active.
            if let Some(session) = self.active_session() {
                let host_id = session.host_id;
                if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                    self.host = i;
                }
            }
        }
        if self.term_sessions.is_empty() {
            self.focus_mode = false;
        }
        if self
            .pending_host_key
            .as_ref()
            .is_some_and(|p| p.session_id == id)
        {
            self.pending_host_key = None;
        }
    }

    /// Reconnect: replace a dead session in place with a fresh attempt
    /// to the same host, keeping tab order.
    pub fn reconnect_session(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let Some(position) = self.term_sessions.iter().position(|t| t.id == id) else {
            return;
        };
        let host_id = self.term_sessions[position].host_id;
        self.close_session(id);
        self.connect_host(host_id, window, cx);
        // Move the new session back to the old tab position.
        if let Some(new) = self.term_sessions.pop() {
            let at = position.min(self.term_sessions.len());
            self.term_sessions.insert(at, new);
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
                self.pending_host_key = Some(PendingHostKey {
                    session_id: id,
                    prompt,
                    reply,
                });
                if self.dev_trust_host_key {
                    // Dev/screenshot only: same pinning path as a click.
                    self.decide_host_key(true);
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
                        let handle = self.term_focus.clone();
                        window.focus(&handle, cx);
                    }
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
                    if self.tab == Tab::Docker && self.docker_host_id() == Some(host_id) {
                        self.ensure_docker(host_id);
                    }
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
                let mut replies: Vec<Vec<u8>> = Vec::new();
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    for event in session.term.feed(&bytes) {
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
            }
            SessionEvent::ExitStatus { id, code } => {
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.exit_status = Some(code);
                }
            }
            SessionEvent::Closed { id, reason } => {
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
            }
            SessionEvent::Failed { id, message } => {
                if let Some(session) = self.term_sessions.iter_mut().find(|t| t.id == id) {
                    session.state = SessionState::Failed(message.clone());
                    self.status_message = Some(message);
                }
                self.release_monitor(id);
                self.release_files(id);
                self.release_docker(id);
            }
            SessionEvent::FilesList {
                id,
                host_id,
                op,
                path,
                result,
            } => {
                // Ignore listings from a session that no longer
                // carries this host's files.
                if self
                    .files
                    .get(&host_id)
                    .is_some_and(|f| f.owner_session == Some(id))
                {
                    self.on_files_list(host_id, op, path, result, crate::files::PaneSide::Remote);
                }
            }
            SessionEvent::FilesOpDone {
                id,
                host_id,
                message,
            } => {
                if self
                    .files
                    .get(&host_id)
                    .is_some_and(|f| f.owner_session == Some(id))
                {
                    self.on_files_op_done(host_id, message, crate::files::PaneSide::Remote);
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
                if finished && let Some(files) = self.files.get_mut(&host_id) {
                    files.edits.retain(|(id, _)| *id != edit);
                }
                let saved_back = message.starts_with("Saved ");
                self.status_message = Some(message);
                if saved_back {
                    self.files_refresh(host_id, crate::files::PaneSide::Remote);
                }
            }
            SessionEvent::DockerSnapshot {
                id,
                host_id,
                op,
                result,
            } => {
                self.on_docker_snapshot(id, host_id, op, result);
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
        }
    }

    /// Apply the user's host-key decision. Accepting pins the key in
    /// the encrypted vault first, then lets the handshake continue.
    pub fn decide_host_key(&mut self, accept: bool) {
        let Some(pending) = self.pending_host_key.take() else {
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
        let _ = pending.reply.send(accept);
    }

    /// How long the ticker may sleep before its next check
    /// (issue #38). Frame rate only for real animation; a fully
    /// idle shell wakes every 5 s just to check auto-lock.
    fn ticker_delay_ms(&self) -> u64 {
        if !self.window_active {
            return 1_000;
        }
        let geometry_pending = match *self.term_geometry.borrow() {
            Some(geometry) => self.active_session().is_some_and(|session| {
                session.term.cols() != geometry.cols || session.term.rows() != geometry.rows
            }),
            None => false,
        };
        let monitor_flow = !self.reduced_motion
            && !self.demo
            && self.tab == Tab::Monitor
            && self
                .monitor_for(self.host().and_then(|h| h.id))
                .is_some_and(|m| m.state == MonitorState::Live);
        if geometry_pending || monitor_flow || (self.demo && !self.reduced_motion) {
            return motion::CHART_FRAME_MS;
        }
        if self.demo {
            return motion::CHART_SAMPLE_MS;
        }
        if self.term_sessions.iter().any(|t| t.is_live()) {
            return 100;
        }
        if matches!(self.tab, Tab::Docker | Tab::Files) && self.vault.is_some() {
            return 250;
        }
        if !self.monitors.is_empty() || self.dev_send_at.is_some() {
            return 1_000;
        }
        5_000
    }

    /// Resize watcher: when the painted geometry disagrees with the
    /// active session's grid, resize the emulator and tell the PTY.
    fn sync_terminal_size(&mut self) -> bool {
        let Some(geometry) = *self.term_geometry.borrow() else {
            return false;
        };
        if let Some(session) = self.active_session_mut()
            && (session.term.cols() != geometry.cols || session.term.rows() != geometry.rows)
        {
            session.term.resize(geometry.cols, geometry.rows);
            if session.state == SessionState::Connected {
                session.send_resize(geometry.cols as u32, geometry.rows as u32);
            }
            return true;
        }
        false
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
            || self.focus_mode_focus_views.is_focused(window)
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
            || self.process_search_focus_demo.is_focused(window)
    }

    pub fn docker_search_focused(&self, window: &Window) -> bool {
        self.docker_search_focus_containers.is_focused(window)
            || self.docker_search_focus_resources.is_focused(window)
    }

    pub fn terminal_capture(&self, window: &Window) -> bool {
        // Keys belong to the remote shell only while the terminal is
        // actually on screen; on the Monitor tab they sort/select.
        if self.active_session().is_none()
            || self.demo
            || self.tab != Tab::Terminal
            || self.main_view == MainView::NewTab
        {
            return false;
        }
        if self.term_focus.is_focused(window) {
            return true;
        }
        let other_focused = self.palette_focused(window)
            || self.host_search_focus.is_focused(window)
            || self.process_search_focused(window)
            || self.docker_search_focused(window)
            || self.docker_log_search_focus.is_focused(window)
            || self.docker_pull_focus.is_focused(window)
            || self.new_tab_focus.is_focused(window)
            || self.quick_focus.is_focused(window)
            || self.hosts_grid_focus.is_focused(window)
            || self.demo_focus.is_focused(window)
            || self.theme_focus.is_focused(window)
            || self.focus_mode_focused(window)
            || self.term_copy_focused(window)
            || self.term_paste_focused(window)
            || self.add_focus.is_focused(window)
            || self.nav_focus.iter().any(|h| h.is_focused(window))
            || self.tab_focus.iter().any(|h| h.is_focused(window))
            || self.proc_sort_focus.iter().any(|h| h.is_focused(window))
            || self.host_focus.iter().any(|h| h.is_focused(window));
        !other_focused && self.nav == 0
    }

    pub fn term_paste_clipboard(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        if let Some(session) = self.active_session_mut()
            && session.state == SessionState::Connected
        {
            let bytes = veyhost_terminal::encode_paste(&text, session.term.bracketed_paste());
            session.term.scroll_to_bottom();
            session.send_input(bytes);
        }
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

    fn term_cell_at(&self, position: gpui::Point<gpui::Pixels>) -> Option<(usize, usize)> {
        self.term_geometry
            .borrow()
            .map(|g| g.cell_at(position.x.as_f32(), position.y.as_f32()))
    }

    pub fn term_mouse_down(
        &mut self,
        event: &gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.last_activity = Instant::now();
        let handle = self.term_focus.clone();
        window.focus(&handle, cx);
        let Some((col, row)) = self.term_cell_at(event.position) else {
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
                self.term_selecting = true;
            }
        }
        cx.notify();
    }

    pub fn term_mouse_move(&mut self, event: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        let Some((col, row)) = self.term_cell_at(event.position) else {
            return;
        };
        if self.term_selecting {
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

    pub fn term_mouse_up(&mut self, event: &gpui::MouseUpEvent, cx: &mut Context<Self>) {
        let cell = self.term_cell_at(event.position);
        if self.term_selecting {
            self.term_selecting = false;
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

    pub fn term_scroll_wheel(&mut self, event: &gpui::ScrollEvent, cx: &mut Context<Self>) {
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
        let Some((col, row)) = self.term_cell_at(event.position) else {
            return;
        };
        if let Some(session) = self.active_session_mut() {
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
            let buf: &mut String = if self.gate_mode_recovery && self.vault_exists {
                &mut self.gate_recovery_input
            } else if self.gate_field == 1 && !self.vault_exists {
                &mut self.gate_confirm
            } else {
                &mut self.gate_password
            };
            match key {
                "backspace" => {
                    buf.pop();
                }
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
                    if let Some(text) = paste {
                        buf.push_str(&text);
                    } else if !mods.control
                        && !mods.platform
                        && let Some(ch) = &event.keystroke.key_char
                    {
                        buf.push_str(ch);
                    }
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
                "backspace" => {
                    if let Some(prompt) = &mut self.connect_prompt {
                        match prompt.active {
                            0 => {
                                prompt.username.pop();
                            }
                            1 => {
                                prompt.password.pop();
                            }
                            _ => {}
                        }
                    }
                }
                _ => {
                    if let Some(prompt) = &mut self.connect_prompt {
                        let text = if let Some(text) = paste.clone() {
                            Some(text)
                        } else if !mods.control && !mods.platform {
                            event.keystroke.key_char.clone()
                        } else {
                            None
                        };
                        if let Some(text) = text {
                            match prompt.active {
                                0 => prompt.username.push_str(&text),
                                1 => prompt.password.push_str(&text),
                                _ => {}
                            }
                        }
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
                        // Pasted key: Enter is a newline, not advance.
                        form.key_text.push('\n');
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
                "backspace" => {
                    let form = self.host_form.as_mut().expect("checked above");
                    let active = form.active;
                    if let Some(field) = form.field_mut(active) {
                        field.pop();
                    }
                }
                _ => {
                    let form = self.host_form.as_mut().expect("checked above");
                    let active = form.active;
                    // The pasted-key field keeps PEM newlines;
                    // every other field is single-line.
                    let text = if active == 8 {
                        paste_raw.clone()
                    } else {
                        paste.clone()
                    };
                    if let Some(text) = text {
                        if let Some(field) = form.field_mut(active) {
                            field.push_str(&text);
                        }
                    } else if !mods.control
                        && !mods.platform
                        && let Some(ch) = &event.keystroke.key_char
                        && let Some(field) = form.field_mut(active)
                    {
                        field.push_str(ch);
                    }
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
                "backspace" => {
                    let form = self.identity_form.as_mut().expect("checked above");
                    let active = form.active;
                    form.fields[active].pop();
                }
                _ => {
                    if let Some(text) = paste {
                        let form = self.identity_form.as_mut().expect("checked above");
                        let active = form.active;
                        form.fields[active].push_str(&text);
                    } else if !mods.control
                        && !mods.platform
                        && let Some(ch) = &event.keystroke.key_char
                    {
                        let form = self.identity_form.as_mut().expect("checked above");
                        let active = form.active;
                        form.fields[active].push_str(ch);
                    }
                }
            }
            cx.notify();
            return;
        }

        // Focus-mode chords work from everywhere on the terminal
        // surface — inside the captured terminal (where F11 and
        // Ctrl+Shift+F would otherwise go to the remote shell) and
        // from the slim focus bar's search field. Modal dialogs
        // still claim the keyboard first.
        let modal_open = self.confirm.is_some()
            || self.pending_host_key.is_some()
            || self.docker_create.is_some()
            || self.docker_prune.is_some()
            || self.pending_conflict.is_some()
            || self.files_dialog.is_some();
        let focus_eligible = self.tab == Tab::Terminal
            && self.nav == 0
            && (self.demo || self.active_session().is_some());
        if !modal_open
            && focus_eligible
            && ((key == "f11" && !mods.control && !mods.alt && !mods.platform)
                || (mods.control && mods.shift && key == "f"))
        {
            self.toggle_focus_mode(window, cx);
            return;
        }
        // Quick session switching without leaving the terminal.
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
            self.focus_mode = false;
            self.last_escape_at = None;
            let handle = self.term_focus.clone();
            window.focus(&handle, cx);
            cx.notify();
            return;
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
                    "backspace" => {
                        self.new_tab_query.pop();
                        self.new_tab_selected = 0;
                    }
                    _ => {
                        if let Some(text) = paste {
                            self.new_tab_query.push_str(&text);
                            self.new_tab_selected = 0;
                        } else if !mods.control
                            && !mods.platform
                            && let Some(ch) = &event.keystroke.key_char
                        {
                            self.new_tab_query.push_str(ch);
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
                            self.quick_error = None;
                        }
                    }
                    "backspace" => {
                        self.quick_query.pop();
                        self.quick_error = None;
                    }
                    _ => {
                        if let Some(text) = paste {
                            self.quick_query.push_str(&text);
                            self.quick_error = None;
                        } else if !mods.control
                            && !mods.platform
                            && let Some(ch) = &event.keystroke.key_char
                        {
                            self.quick_query.push_str(ch);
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

        // Text inputs: palette, host filter, process search.
        let input: Option<&mut String> = if self.palette_focused(window) {
            Some(&mut self.palette_query)
        } else if self.host_search_focus.is_focused(window) {
            Some(&mut self.host_query)
        } else if self.process_search_focused(window) {
            Some(&mut self.process_query)
        } else if self.docker_search_focused(window) {
            Some(&mut self.docker_query)
        } else if self.docker_log_search_focus.is_focused(window) {
            Some(&mut self.docker_log_query)
        } else if self.docker_pull_focus.is_focused(window) {
            Some(&mut self.docker_pull_query)
        } else {
            None
        };
        if let Some(buf) = input {
            match key {
                "backspace" => {
                    buf.pop();
                }
                "escape" => {
                    buf.clear();
                    window.focus(&self.root_focus, cx);
                }
                "enter" => {
                    if self.docker_pull_focus.is_focused(window) {
                        let reference = self.docker_pull_query.trim().to_string();
                        if !reference.is_empty()
                            && !reference.contains(char::is_whitespace)
                            && let Some(host_id) = self.docker_host_id()
                        {
                            self.docker_pull_query.clear();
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
                            // Quick switching: land on that host's
                            // latest session if it has one; a host
                            // without a session leaves focus mode so
                            // its Connect action is visible.
                            let host_id = self.hosts().get(i).and_then(|h| h.id);
                            let session = host_id.and_then(|id| {
                                self.term_sessions
                                    .iter()
                                    .rev()
                                    .find(|t| t.host_id == id)
                                    .map(|t| t.id)
                            });
                            match session {
                                Some(id) => {
                                    self.active_session = Some(id);
                                    self.nav = 0;
                                    self.tab = Tab::Terminal;
                                    self.main_view = MainView::Workspace;
                                    let handle = self.term_focus.clone();
                                    window.focus(&handle, cx);
                                }
                                None => {
                                    self.focus_mode = false;
                                    self.main_view = MainView::Workspace;
                                    window.focus(&self.root_focus, cx);
                                }
                            }
                        }
                    }
                }
                _ => {
                    if let Some(text) = paste {
                        buf.push_str(&text);
                    } else if !mods.control
                        && !mods.platform
                        && let Some(ch) = &event.keystroke.key_char
                    {
                        buf.push_str(ch);
                    }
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
                "enter" => self.apply_confirm(),
                "escape" => self.confirm = None,
                _ => {}
            }
            cx.notify();
            return;
        }

        // Host-key decision dialog: Enter trusts a *new* key; for a
        // changed key Enter/Escape both disconnect (safe default) and
        // replacing the pin requires the explicit danger button.
        if let Some(pending) = &self.pending_host_key {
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

        // Files tab keyboard navigation (F6/Tab pane switch, arrows,
        // Enter, Backspace, F5/F7, Delete…). Text inputs above
        // already claimed typing when focused; the path entry is
        // handled inside files_on_key.
        if self.files_on_key(key, mods.control, mods.shift, window, cx) {
            return;
        }

        // Monitor tab (real host): sort + process selection keys.
        // Text inputs above already claimed typing when focused.
        if self.tab == Tab::Monitor && !self.demo && !mods.control && !mods.alt && !mods.platform {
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
            && !self.demo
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
                        self.focus_mode = false;
                        self.last_escape_at = None;
                        cx.notify();
                        return;
                    }
                    self.last_escape_at = Some(now);
                }
            } else {
                self.last_escape_at = None;
            }
            if mods.control && mods.shift {
                match key {
                    "c" => self.term_copy_selection(cx),
                    "v" => self.term_paste_clipboard(window, cx),
                    _ => {}
                }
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
            if let Some(session) = self.active_session_mut()
                && session.state == SessionState::Connected
                && let Some(bytes) = veyhost_terminal::encode_key(&input, session.term.app_cursor())
            {
                session.term.scroll_to_bottom();
                session.term.selection_clear();
                session.send_input(bytes);
            }
            cx.notify();
            return;
        }

        if mods.control && key == "l" {
            self.set_demo(false);
            self.lock_vault();
            self.status_message = Some("Vault locked".into());
            cx.notify();
            return;
        }

        match key {
            "enter" | "space" => {
                if self.focus_mode_focused(window) {
                    self.toggle_focus_mode(window, cx);
                    return;
                } else if self.term_copy_focused(window) {
                    self.term_copy_selection(cx);
                } else if self.term_paste_focused(window) {
                    self.term_paste_clipboard(window, cx);
                } else if self.demo_focus.is_focused(window) {
                    let on = !self.demo;
                    self.set_demo(on);
                } else if self.theme_focus.is_focused(window) {
                    self.theme_pref = match self.theme_pref {
                        ThemePref::Dark => ThemePref::Light,
                        _ => ThemePref::Dark,
                    };
                } else if self.add_focus.is_focused(window) {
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
                } else if let Some(i) = self.nav_focus.iter().position(|h| h.is_focused(window)) {
                    self.activate_nav(i);
                } else if let Some(i) = self.tab_focus.iter().position(|h| h.is_focused(window)) {
                    self.tab = TABS[i].0;
                } else if let Some(i) = self.host_focus.iter().position(|h| h.is_focused(window))
                    && i < self.hosts().len()
                {
                    self.host = i;
                }
                cx.notify();
            }
            "down" | "up" => {
                let delta: isize = if key == "down" { 1 } else { -1 };
                if self.host_focus.iter().any(|h| h.is_focused(window)) {
                    let len = self.hosts().len();
                    if len > 0 {
                        self.host =
                            (self.host as isize + delta).clamp(0, len as isize - 1) as usize;
                        if let Some(handle) = self.host_focus.get(self.host).cloned() {
                            window.focus(&handle, cx);
                        }
                    }
                } else if let Some(i) = self.nav_focus.iter().position(|h| h.is_focused(window)) {
                    let next = (i as isize + delta).clamp(0, NAV.len() as isize - 1) as usize;
                    let handle = self.nav_focus[next].clone();
                    window.focus(&handle, cx);
                }
                cx.notify();
            }
            "left" | "right" => {
                if let Some(i) = self.tab_focus.iter().position(|h| h.is_focused(window)) {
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
                    self.focus_mode = false;
                    self.last_escape_at = None;
                    let handle = self.term_focus.clone();
                    window.focus(&handle, cx);
                }
                self.notifications_open = false;
                cx.notify();
            }
            _ => {}
        }
    }
}

impl Shell {
    // ---------- title / tab bar ----------

    /// The ONE session tab strip (Argus/RustyFiles title-bar
    /// pattern). Rendered in the normal title bar or, in focus
    /// mode, in the slim focus bar — never both, and there is no
    /// second strip inside the workspace. The "+" opens the
    /// new-tab page (search + recent connections), which joins
    /// this same strip as a "New tab" pseudo-tab while open;
    /// Add host lives in the sidebar, the hosts page and the
    /// new-tab page itself.
    fn session_tabs(&self, cx: &mut Context<Self>, focus: bool) -> Option<Div> {
        let hosts = self.hosts();
        let new_tab_open = self.main_view == MainView::NewTab;
        let mut sessions = div().flex().items_center().gap_1().ml_2();
        // Session tabs: real SSH sessions, or demo host tabs in demo mode.
        if !self.demo && !self.term_sessions.is_empty() {
            for session in &self.term_sessions {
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
                sessions = sessions.child(
                    div()
                        .id(("term-session", id as usize))
                        .role(Role::Tab)
                        .aria_label(SharedString::from(format!(
                            "Session {} ({})",
                            session.host_name,
                            session.state.label()
                        )))
                        .flex()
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
                            this.active_session = Some(id);
                            this.nav = 0;
                            this.tab = Tab::Terminal;
                            this.main_view = MainView::Workspace;
                            if let Some(i) = this.hosts().iter().position(|h| h.id == Some(host_id))
                            {
                                this.host = i;
                            }
                            let handle = this.term_focus.clone();
                            window.focus(&handle, cx);
                            cx.notify();
                        }))
                        .child(dot(dot_color, 7.))
                        .child(div().max_w(px(180.)).truncate().child(label))
                        .child(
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
                        ),
                );
            }
        } else if !hosts.is_empty() {
            for &i in &self.sessions {
                let Some(host) = hosts.get(i) else { continue };
                let active = !new_tab_open && i == self.host;
                sessions = sessions.child(
                    div()
                        .id(("session", i))
                        .role(Role::Tab)
                        .aria_label(SharedString::from(format!("Session {}", host.name)))
                        .flex()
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
        sessions = sessions.child(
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
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_new_tab(window, cx);
            })),
        );
        Some(sessions)
    }

    /// Slim focus-mode top bar: session tabs, quick host search,
    /// terminal copy/paste and the exit control. Everything else
    /// (sidebar, inspector, workspace header, sub-tabs, status
    /// bar) is collapsed so the terminal fills the window.
    fn focus_bar(&self, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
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
        bar = bar.child(div().flex_1()).child(search_field(
            "palette-focus-bar",
            &self.palette_focus_focusbar,
            &self.palette_query,
            "Search hosts\u{2026}",
            if self.viewport_w < 1180.0 { 200. } else { 280. },
            false,
        ));
        if !self.demo {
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
        bar.child(focus_ring(
            tool_button("focus-bar-exit", IconName::Minimize, "Exit focus (F11)").on_click(
                cx.listener(|this, _, window, cx| {
                    this.toggle_focus_mode(window, cx);
                }),
            ),
            &self.focus_mode_focus_focusbar,
        ))
    }

    fn title_bar(&self, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .items_center()
            .gap_3()
            .h(px(48.))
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
                "Search hosts, run a command…",
                if self.viewport_w < 1180.0 { 220. } else { 360. },
                self.viewport_w >= 1180.0,
            ))
            .child(div().flex_1())
            // Demo badge / toggle — sample data is never silent.
            .child(focus_ring(
                div()
                    .id("demo-toggle")
                    .role(Role::Switch)
                    .aria_label("Demo data")
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded_full()
                    .cursor_pointer()
                    .border_1()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(self.demo, |el| {
                        el.bg(tint(warning(), 0.16))
                            .border_color(tint(warning(), 0.45))
                            .text_color(rgb(warning()))
                    })
                    .when(!self.demo, |el| {
                        el.border_color(stroke()).text_color(rgb(text_muted()))
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        let on = !this.demo;
                        this.set_demo(on);
                        cx.notify();
                    }))
                    .child(dot(if self.demo { warning() } else { text_faint() }, 7.))
                    .child(if self.demo { "Demo data" } else { "Demo off" }),
                &self.demo_focus,
            ))
            .child(focus_ring(
                icon_button(
                    "title-theme",
                    match self.theme_pref {
                        ThemePref::Light => IconName::Moon,
                        _ => IconName::Sun,
                    },
                    "Toggle light and dark theme (Ctrl+Shift+L)",
                    30.,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.theme_pref = match this.theme_pref {
                        ThemePref::Dark => ThemePref::Light,
                        _ => ThemePref::Dark,
                    };
                    cx.notify();
                })),
                &self.theme_focus,
            ))
            .child(
                icon_button("title-notifications", IconName::Bell, "Notifications", 30.).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.notifications_open = !this.notifications_open;
                        cx.notify();
                    }),
                ),
            )
            .child(
                icon_button("title-lock", IconName::Lock, "Lock vault (Ctrl+L)", 30.).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.set_demo(false);
                        this.lock_vault();
                        this.status_message = Some("Vault locked".into());
                        cx.notify();
                    }),
                ),
            )
    }

    // ---------- merged sidebar ----------

    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        let mut side = div()
            .flex()
            .flex_col()
            .w(px(264.))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .border_r_1()
            .border_color(stroke())
            .p_2()
            .gap_1();

        for (i, (label, ic)) in NAV.iter().enumerate() {
            let active = i == self.nav;
            side = side.child(focus_ring(
                div()
                    .id(("nav", i))
                    .role(Role::Button)
                    .aria_label(*label)
                    .relative()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py(px(7.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(type_scale::BODY))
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
                    .child(*label),
                &self.nav_focus[i],
            ));
        }

        side = side.child(div().h(px(1.)).my_2().bg(stroke()));

        side = side.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px_2()
                .child(caption("Hosts"))
                .child(focus_ring(
                    div()
                        .id("add-host")
                        .role(Role::Button)
                        .aria_label("Add host")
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
                        .child("Add host"),
                    &self.add_focus,
                )),
        );

        side = side.child(div().mx_1().mt_1().mb_2().child(search_field(
            "host-filter",
            &self.host_search_focus,
            &self.host_query,
            "Filter hosts",
            240.,
            false,
        )));

        let hosts = self.hosts();
        let query = self.host_query.to_lowercase();
        let visible: Vec<(usize, &HostInfo)> = hosts
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                query.is_empty()
                    || h.name.to_lowercase().contains(&query)
                    || h.address.to_lowercase().contains(&query)
                    || h.group.to_lowercase().contains(&query)
                    || h.username.to_lowercase().contains(&query)
                    || h.tags.iter().any(|t| t.to_lowercase().contains(&query))
            })
            .collect();

        if visible.is_empty() {
            return side.child(
                div()
                    .px_3()
                    .py_4()
                    .text_size(px(type_scale::META))
                    .text_color(rgb(text_muted()))
                    .child(if hosts.is_empty() {
                        "No hosts yet. Add one to get started."
                    } else {
                        "No hosts match the filter."
                    }),
            );
        }

        let mut list = div()
            .id("host-list")
            .role(Role::List)
            .aria_label("Hosts")
            .flex()
            .flex_col()
            .gap_1()
            .overflow_y_scroll();
        let mut last_group = String::new();
        for (i, host) in visible {
            if host.group != last_group {
                last_group = host.group.clone();
                let group_id = if self.demo {
                    None
                } else {
                    self.vault.as_ref().and_then(|v| {
                        v.data
                            .groups
                            .iter()
                            .find(|g| g.name == host.group)
                            .map(|g| g.id)
                    })
                };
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
                                .text_size(px(type_scale::BODY_STRONG))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(if host.online || !host.demo {
                                    text()
                                } else {
                                    text_muted()
                                }))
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
                        })
                        .when(host.online && host.demo, |el| {
                            el.child(
                                div()
                                    .text_size(px(type_scale::CAPTION))
                                    .text_color(rgb(text_faint()))
                                    .child(format!("{} ms", host.latency_ms)),
                            )
                        }),
                )
                .child(
                    div()
                        .pl(px(28.))
                        .text_size(px(11.5))
                        .text_color(rgb(text_muted()))
                        .truncate()
                        .child(if host.demo {
                            host.address.clone()
                        } else if host.username.is_empty() {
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
                .when(host.online && host.demo, |el| {
                    el.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .pl(px(16.))
                            .pt(px(2.))
                            .child(meter(host.cpu, cpu(), px(64.)))
                            .child(meter(host.mem, memory(), px(64.)))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(rgb(text_faint()))
                                    .child(format!(
                                        "{:.0}% · {:.0}%",
                                        host.cpu * 100.0,
                                        host.mem * 100.0
                                    )),
                            ),
                    )
                })
                .when_some(
                    // Live mini-bars for a connected real host,
                    // from the agentless collector snapshot.
                    if host.online && !host.demo {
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
        side.child(list)
    }

    // ---------- right sidebar rail ----------

    /// Deliberate right sidebar (sooz, 2026-12-28): a real
    /// layout region matching the left sidebar's surface, not a
    /// faint strip floating at the window edge. Workspace
    /// section icons (Terminal/Files/Monitor/Docker/…) with an
    /// active state, and the inspector toggle pinned at the
    /// bottom; the inspector panel opens beside the rail.
    /// Glass-aware through `sidebar_bg()`, like the left side.
    fn right_sidebar(&self, cx: &mut Context<Self>, inspector_visible: bool) -> Div {
        let in_workspace = self.nav == 0 && self.main_view == MainView::Workspace;
        let mut rail = div()
            .flex()
            .flex_col()
            .items_center()
            .w(px(52.))
            .flex_shrink_0()
            .h_full()
            .bg(sidebar_bg())
            .border_l_1()
            .border_color(stroke())
            .py_2()
            .gap_1();

        for (i, (tab, label, ic)) in TABS.iter().enumerate() {
            let active = in_workspace && *tab == self.tab;
            let tab = *tab;
            rail = rail.child(focus_ring(
                div()
                    .id(("rail-tab", i))
                    .role(Role::Button)
                    .aria_label(*label)
                    .tooltip(tooltip_view(SharedString::from(*label)))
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
                        this.open_tab(tab);
                        cx.notify();
                    }))
                    .when(active, |el| {
                        el.child(
                            div()
                                .absolute()
                                .right(px(0.))
                                .top(px(10.))
                                .w(px(3.))
                                .h(px(18.))
                                .rounded_full()
                                .bg(rgb(accent())),
                        )
                    })
                    .child(icon(*ic, 18., if active { accent() } else { text_muted() })),
                &self.rail_focus[i],
            ));
        }

        rail.child(div().flex_1()).child(focus_ring(
            div()
                .id("rail-inspector")
                .role(Role::Button)
                .aria_label(if inspector_visible {
                    "Hide inspector"
                } else {
                    "Show inspector"
                })
                .tooltip(tooltip_view(SharedString::from(if inspector_visible {
                    "Hide inspector"
                } else {
                    "Show inspector"
                })))
                .relative()
                .flex()
                .items_center()
                .justify_center()
                .size(px(38.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .when(inspector_visible, |el| el.bg(selection()))
                .hover(|el| el.bg(hover()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.tab == Tab::Docker && !this.demo && this.nav == 0 {
                        this.docker_inspector_open = !this.docker_inspector_open;
                        if this.docker_inspector_open {
                            this.main_view = MainView::Workspace;
                        }
                    } else {
                        this.inspector_open = !this.inspector_open;
                        if this.inspector_open {
                            // The panel lives beside the rail in
                            // the workspace; go there to show it.
                            this.nav = 0;
                            this.main_view = MainView::Workspace;
                        }
                    }
                    cx.notify();
                }))
                .when(inspector_visible, |el| {
                    el.child(
                        div()
                            .absolute()
                            .right(px(0.))
                            .top(px(10.))
                            .w(px(3.))
                            .h(px(18.))
                            .rounded_full()
                            .bg(rgb(accent())),
                    )
                })
                .child(icon(
                    IconName::PanelRight,
                    18.,
                    if inspector_visible {
                        accent()
                    } else {
                        text_muted()
                    },
                )),
            &self.rail_inspector_focus,
        ))
    }

    // ---------- placeholder pages (Snippets / Keys / Tunnels / Settings) ----------

    pub fn placeholder_page(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        if self.nav == 4 {
            return self.settings_page(cx).into_any_element();
        }
        if self.nav == 2 {
            return self.keys_page(cx).into_any_element();
        }
        let (title, body, issue) = match self.nav {
            1 => (
                "Snippets",
                "Saved commands with variables, runnable on one host or many.",
                "Arrives with issue #8",
            ),
            _ => (
                "Tunnels",
                "Local, remote and dynamic port forwarding with live state.",
                "Arrives with issue #7",
            ),
        };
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
                    .text_size(px(type_scale::BODY))
                    .text_color(rgb(text_muted()))
                    .child(body),
            )
            .child(chip(issue, info()))
            .into_any_element()
    }

    fn settings_page(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let theme_btn = |label: &'static str, pref: ThemePref, cx: &mut Context<Self>| {
            let active = self.theme_pref == pref;
            div()
                .id(("settings-theme", pref as usize))
                .role(Role::Button)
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
                })
                .hover(|el| el.bg(rgb(raised())))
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
                .child(div().text_size(px(type_scale::BODY)).child(label))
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
                                    .text_size(px(type_scale::BODY))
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
                            .text_size(px(type_scale::BODY))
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
        // preview footer. Vault/demo stay separate cards below.
        let row = |label: &'static str, hint: &'static str| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .w(px(220.))
                .flex_shrink_0()
                .child(
                    div()
                        .text_size(px(type_scale::BODY))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(type_scale::META))
                        .text_color(rgb(text_muted()))
                        .child(hint),
                )
        };
        let divider = || div().h(px(1.)).bg(stroke());

        div()
            .id("settings-scroll")
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .overflow_y_scroll()
            .bg(canvas_bg())
            .child(
                div()
                    .text_size(px(type_scale::TITLE))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Settings"),
            )
            .child(
                card()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_5()
                    .max_w(px(820.))
                    .child(caption("Appearance"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                "Mode",
                                "Fluent preset follows this. Ctrl+Shift+L toggles.",
                            ))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(theme_btn("Dark", ThemePref::Dark, cx))
                                    .child(theme_btn("Light", ThemePref::Light, cx))
                                    .child(theme_btn("System", ThemePref::System, cx)),
                            ),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(caption("Theme"))
                            .child(preset_cards),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(caption("Terminal colors"))
                            .child(scheme_rows),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                "Glass",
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
                                "Reduce motion",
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
                            .justify_between()
                            .gap_4()
                            .child(
                                div()
                                    .text_size(px(type_scale::META))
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
            .child(self.vault_settings_card(cx))
            .child(
                card()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .p_4()
                    .max_w(px(820.))
                    .child(caption("Demo data"))
                    .child(switch(
                        "settings-demo-data",
                        "Preview with demo data",
                        self.demo,
                        |s| {
                            let on = !s.demo;
                            s.set_demo(on);
                        },
                        cx,
                    ))
                    .child(
                        div()
                            .text_size(px(type_scale::META))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Sample hosts and metrics for design evaluation. Off by default.",
                            ),
                    ),
            )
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
                    .text_size(px(type_scale::META))
                    .text_color(rgb(text_muted()))
                    .child(if self.demo {
                        "Demo data is on. Turn it off and unlock your vault to change vault settings."
                    } else {
                        "Vault is locked."
                    }),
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
                    })
                    .hover(|el| el.bg(rgb(raised())))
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
                    .text_size(px(type_scale::BODY))
                    .child("Auto-lock after inactivity"),
            )
            .child(chips)
            .child(
                div()
                    .text_size(px(type_scale::META))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "Encrypted vault file: {}. Ctrl+L locks immediately. Sync with other devices arrives with issue #10.",
                        self.vault_path.display()
                    )),
            )
            .child(
                div().flex().child(
                    action_button("settings-lock-vault", IconName::Lock, "Lock vault now", ButtonVariant::Secondary)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_demo(false);
                            this.lock_vault();
                            this.status_message = Some("Vault locked".into());
                            cx.notify();
                        })),
                ),
            );
        card
    }

    // ---------- overlays: confirm, notifications ----------

    /// TOFU prompt / changed-key hard warning. A changed key blocks the
    /// connection: disconnect is the safe default, replacing the pin is
    /// an explicit danger action naming the consequence.
    fn host_key_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let pending = self.pending_host_key.as_ref()?;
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
                    .text_size(px(type_scale::BODY))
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
                    .child(chip(prompt.key_type.clone(), text_muted())),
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
            Some(Confirm::PowerHost) => (
                "Power action".to_string(),
                format!(
                    "Send a power action to {}? Running sessions will be interrupted.",
                    self.host().map(|h| h.name).unwrap_or_default()
                ),
                "Send power action",
            ),
            Some(Confirm::StopContainer(i)) => (
                "Stop container".into(),
                format!(
                    "Stop {}? It will stop serving traffic until started again.",
                    self.containers
                        .get(*i)
                        .map(|c| c.name.as_str())
                        .unwrap_or("")
                ),
                "Stop container",
            ),
            Some(Confirm::RestartContainer(i)) => (
                "Restart container".into(),
                format!(
                    "Restart {}? Connections to it will drop briefly.",
                    self.containers
                        .get(*i)
                        .map(|c| c.name.as_str())
                        .unwrap_or("")
                ),
                "Restart container",
            ),
            Some(Confirm::RemoveContainer(i)) => (
                "Remove container".into(),
                format!(
                    "Remove {} permanently? Its writable layer will be lost.",
                    self.containers
                        .get(*i)
                        .map(|c| c.name.as_str())
                        .unwrap_or("")
                ),
                "Remove container",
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
            Some(Confirm::RestartService(unit)) => (
                "Restart service".into(),
                format!("Restart {unit}? Active connections to it will drop."),
                "Restart service",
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
                                .text_size(px(type_scale::BODY))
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
                                            this.apply_confirm();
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
                        .text_size(px(type_scale::META))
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

    fn notifications_popover(&self) -> Option<Div> {
        if !self.notifications_open {
            return None;
        }
        Some(
            div()
                .absolute()
                .top(px(54.))
                .right(px(12.))
                .flex()
                .flex_col()
                .gap_2()
                .w(px(320.))
                .p_4()
                .rounded(px(radius::PANEL))
                .bg(rgb(popover()))
                .border_1()
                .border_color(stroke_strong())
                .child(caption("Notifications"))
                .child(
                    div()
                        .text_size(px(type_scale::BODY))
                        .text_color(rgb(text_muted()))
                        .child("No notifications. Threshold alerts will appear here."),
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
        if self.glass_applied != Some(self.glass) {
            window.set_background_appearance(glass_background_appearance(self.glass));
            self.glass_applied = Some(self.glass);
        }
        self.term_focused = self.terminal_capture(window);
        let width = window.viewport_size().width.as_f32();
        self.viewport_w = width;
        // Inspector collapses below the width where it would crush the
        // workspace; it also hides when there is nothing to inspect.
        // On the real Docker tab it additionally starts closed
        // (issue 3): the container table is the focal point and
        // details open from the toolbar "Details" toggle or key I.
        // Monitor/Files/Terminal/demo keep the always-on inspector.
        let focus = self.focus_active();
        // An explicit Docker "Details" open wins over the
        // narrow auto-collapse (the toggle must never be a
        // dead control); the default-closed state still gives
        // the table the full width.
        let docker_details = !self.demo && self.tab == Tab::Docker && self.docker_inspector_open;
        let show_inspector = !focus
            && self.main_view == MainView::Workspace
            && self.host().is_some()
            && self.nav == 0
            && ((width >= 1180.0
                && (self.inspector_open || docker_details)
                && (self.demo || self.tab != Tab::Docker || self.docker_inspector_open))
                || (docker_details && width >= 900.0));
        let gate = self.gate_visible();

        div()
            .id("root")
            .track_focus(&self.root_focus)
            .on_action(cx.listener(|this, _: &FocusNext, window, cx| {
                // Tab belongs to the remote shell while terminal focused.
                if !this.term_focused {
                    window.focus_next(cx);
                }
            }))
            .on_action(cx.listener(|this, _: &FocusPrev, window, cx| {
                if !this.term_focused {
                    window.focus_prev(cx);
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
            .on_action(cx.listener(|this, _: &ToggleTheme, _, cx| {
                this.theme_pref = match this.theme_pref {
                    ThemePref::Dark => ThemePref::Light,
                    _ => ThemePref::Dark,
                };
                this.preset = ThemePreset::Fluent;
                this.preview_preset = None;
                this.save_appearance();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Quit, _, cx| {
                // Ctrl+Q is XON in the terminal.
                if !this.term_focused {
                    cx.quit();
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
            .font_family(UI_FONT)
            .when(gate, |el| el.child(self.vault_gate(cx)))
            .when(!gate && (focus || self.focus_new_tab()), |el| {
                // Focus mode: slim session bar + terminal workspace
                // only. No sidebar, inspector or status bar — the
                // terminal grid (and PTY size) follows the freed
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
                el.child(self.title_bar(cx))
                    .child(
                        div()
                            .flex()
                            .flex_row()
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
                            .when(show_inspector, |el| el.child(self.inspector(cx)))
                            .child(self.right_sidebar(cx, show_inspector)),
                    )
                    .child(self.status_bar())
            })
            .children(self.crash_banner(cx))
            .children(self.notifications_popover())
            .children(self.host_key_dialog(cx))
            .children(self.confirm_dialog(cx))
            .children(self.host_form_dialog(cx))
            .children(self.connect_prompt_dialog(cx))
            .children(self.identity_form_dialog(cx))
            .children(self.files_dialog_view(cx))
            .children(self.docker_dialogs(cx))
    }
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
fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::{DOUBLE_ESCAPE_WINDOW, cycle_index, escape_exits_focus};
    use std::time::{Duration, Instant};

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
