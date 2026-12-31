//! Veyhost desktop shell (GPUI).
#![windows_subsystem = "windows"]
//!
//! The UI follows the Argus / RustyFiles design language documented in
//! `docs/design.md`: Windows 11 Fluent layering over a Mica-like backdrop,
//! one merged sidebar (navigation + grouped hosts), an overview band with
//! large numerals over flowing semantic-color charts, dense readable
//! tables, a rich inspector pane, and a slim status bar. All I/O will live
//! on Tokio tasks outside the UI thread; the UI renders snapshots.
//!
//! There is no demo/sample mode: first run shows true empty states, and
//! every host and metric on screen comes from the user's own vault and
//! servers.
//!
//! Real hosts, groups, tags and identities persist in an encrypted local
//! vault (`veyhost-store`): create/unlock gate on launch, auto-lock.
//! Connected hosts get
//! live agentless monitoring (overview band, per-core/filesystem/
//! network details, real process table) from a collector on a separate
//! exec channel over the same SSH connection; nothing is installed on
//! the server and disconnected hosts show no invented numbers.
//!
//! Dev affordances for screenshot evaluation: `VEYHOST_TAB=monitor|
//! terminal|docker|files|services|logs|network|ops`,
//! `VEYHOST_DOCKER_VIEW=containers|images|volumes|networks|compose`,
//! `VEYHOST_FILES_VIEW=sftp|git|editor` (issue #124 sub-tabs),
//! `VEYHOST_THEME=dark|light|system`,
//! `VEYHOST_PRESET=fluent|midnight|sepia|contrast`,
//! `VEYHOST_TERMINAL_SCHEME=one-dark|solarized-dark|gruvbox-dark|tokyo-night`,
//! `VEYHOST_GLASS=1|0`, `VEYHOST_LANG=en|fa` (Persian = RTL chrome),
//! `VEYHOST_SIZE=1460x900`,
//! `VEYHOST_REDUCED_MOTION=1`, `VEYHOST_DATA_DIR=<dir>` (vault location),
//! `VEYHOST_DEV_UNLOCK_PASSWORD=<pw>` (unlock a throwaway vault),
//! `VEYHOST_NAV=keys|settings|snippets|tunnels` (snippets opens the
//! Snippets panel — Zap button in the top bar and the focus bar; it
//! is not a sidebar page),
//! `VEYHOST_SIDEBAR=collapsed|expanded` (override the persisted
//! left-sidebar state),
//! `VEYHOST_OPEN=add-host|add-identity|add-identity-certificate|add-identity-security-key`,
//! `VEYHOST_DEV_CONNECT=<host name>` (auto-connect after unlock),
//! `VEYHOST_DEV_TRUST_HOST_KEY=1` (auto-trust + pin the host key),
//! `VEYHOST_DEV_SEND=<text>` (send after connect; `\n` = Enter),
//! `VEYHOST_FOCUS=1` (start in focus mode; combine with
//! `VEYHOST_TAB=terminal|monitor|files|docker` to pick the
//! focus view, default terminal),
//! `VEYHOST_VIEW=new-tab|hosts|workspace` (start on that page),
//! `VEYHOST_HOSTS_VIEW=grid|list`, `VEYHOST_QUICK=<text>` (prefill
//! the hosts quick-connect field),
//! `VEYHOST_DOCKER_INSPECTOR=1` / `VEYHOST_DOCKER_LOGS=1` (start
//! the Docker details pane / logs drawer open; both start
//! closed for a calm table, issue 3),
//! `VEYHOST_DEV_LOCAL=1` (open a local terminal after unlock),
//! `VEYHOST_DEV_SPLIT=right|down`, `VEYHOST_DEV_BROADCAST=1`,
//! `VEYHOST_DEV_SEARCH=<query>`, `VEYHOST_DEV_RECORD=1`,
//! `VEYHOST_DEV_REPLAY=<cast path>` (Stage 4 terminal setup),
//! `VEYHOST_PORTABLE=1` (data dir beside the exe),
//! `VEYHOST_UPDATE_MANIFEST_URL` (self-hosted update channel;
//! Stage 5). The update verification key is compile-time pinned
//! only (`VEYHOST_UPDATE_PUBKEY` at build time); no runtime env,
//! settings file or UI field can override it (audit #46 item 4).
//! All `VEYHOST_DEV_*` hooks are compiled only into
//! debug-assertions builds (audit #46 item 3); a release binary
//! ignores them entirely.
//! A panic writes `crash.log` next to the vault file (message,
//! location, backtrace); the next launch shows a banner naming it
//! until dismissed. The DEV_* affordances are for screenshot
//! verification against
//! throwaway vaults/servers only — never set them for a real vault.

mod ai_ui;
mod biometric;
mod charts;
mod components;
mod connect_progress;
mod crash;
mod distro;
mod docker;
mod docker_logs;
mod docker_resources;
mod editor;
mod editor_chrome;
mod editor_keys;
mod files;
mod files_dialogs;
mod fleet_ui;
mod form_fields;
mod forms;
mod git_ui;
mod hosts_page;
mod i18n;
mod inspector;
mod keys_page;
mod monitor;
mod ops;
mod ops_actions;
mod ops_center;
mod ops_center_sections;
mod ops_logs;
mod parity_ui;
mod session;
mod session_docker;
mod session_local;
mod session_protocols;
mod session_transfer;
mod settings;
mod settings_page;
mod shell;
mod shell_dialogs;
mod shell_hosts;
mod shell_idle;
mod shell_render;
mod shell_types;
mod shortcuts;
mod snippets;
mod sync_ui;
mod team_ui;
mod terminal_view;
mod terminal_workspace;
mod theme;
mod tunnels_page;
mod update_ui;
mod workspace;
mod workspace_ui;

use gpui::{
    App, Bounds, KeyBinding, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions,
    actions, point, prelude::*, px, size,
};
use gpui_platform::application;

gpui_kit_assets::icon_assets!(
    AppAssets,
    [
        Activity,
        Archive,
        ArrowDown,
        ArrowUp,
        Box,
        Boxes,
        Check,
        ChevronDown,
        ChevronUp,
        ChevronRight,
        CircleAlert,
        Circle,
        ClipboardPaste,
        Clock,
        Columns2,
        Command,
        Container,
        Copy,
        Cpu,
        Database,
        Download,
        EthernetPort,
        File,
        FileCode,
        FileText,
        Folder,
        Gauge,
        Globe,
        HardDrive,
        Image,
        Info,
        KeyRound,
        Layers,
        List,
        Lock,
        LockOpen,
        Maximize,
        Minimize,
        MemoryStick,
        Minus,
        Moon,
        Network,
        PanelLeft,
        PanelRight,
        Pencil,
        Pause,
        Play,
        Plus,
        Power,
        Radio,
        RefreshCw,
        Rewind,
        RotateCw,
        Rows2,
        Save,
        ScrollText,
        Search,
        Server,
        Settings,
        ShieldCheck,
        Split,
        Square,
        SquareTerminal,
        Sun,
        Timer,
        Trash,
        TrendingUp,
        TriangleAlert,
        Upload,
        Users,
        Waypoints,
        Wifi,
        X,
        ArrowLeft,
        ArrowRight,
        CornerUpLeft,
        EllipsisVertical,
        ExternalLink,
        Eye,
        EyeOff,
        FileArchive,
        FileCog,
        FileDown,
        FileImage,
        FileMusic,
        FileSpreadsheet,
        FileSymlink,
        FileTerminal,
        FileUp,
        FolderOpen,
        FolderPlus,
        FolderSymlink,
        HardDriveDownload,
        HardDriveUpload,
        House,
        Laptop,
        ListChecks,
        PencilLine,
        Zap
    ]
);

actions!(
    veyhost,
    [
        FocusNext,
        FocusPrev,
        FocusSearch,
        FocusSearchAlt,
        NewTab,
        TabTerminal,
        TabFiles,
        TabMonitor,
        TabDocker,
        TabServices,
        TabLogs,
        TabNetwork,
        TabOps,
        ToggleTheme,
        Quit
    ]
);

fn window_size() -> (f32, f32) {
    if let Ok(spec) = std::env::var("VEYHOST_SIZE")
        && let Some((w, h)) = spec.split_once('x')
        && let (Ok(w), Ok(h)) = (w.parse::<f32>(), h.parse::<f32>())
    {
        return (w.clamp(880.0, 3840.0), h.clamp(560.0, 2160.0));
    }
    (1460.0, 900.0)
}

fn main() {
    // `--version` / `--help` before any GUI or vault work: the
    // release pipeline smoke-tests every packaged binary with it
    // (issue #68), and it must work headless. On Windows the GUI
    // subsystem has no console, so only the exit code is visible.
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("veyhost {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => {
                println!(
                    "veyhost {} — SSH client with agentless server operations\n\
                     Usage: veyhost [--version|--help]\n\
                     Without arguments, opens the desktop app.",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            _ => {}
        }
    }
    // The data dir is resolved exactly once and handed to the
    // shell: resolving it probes the environment and the exe
    // directory (portable mode), and startup used to repeat that
    // for the crash hook, appearance, vault, fleet and update
    // settings separately.
    let data_dir = veyhost_store::data_dir();
    // Crash log next to the vault file, installed before anything
    // can panic: a double-clicked GUI app has no terminal, so the
    // log file (and the next-launch banner) is the only evidence.
    crash::install_panic_hook(data_dir.clone());
    // This build runs, so the previous version's rollback copy
    // from the last update can go (Stage 5).
    if let Ok(exe) = veyhost_update::update_target_exe() {
        veyhost_update::cleanup_backup(&exe);
    }
    application()
        .with_assets(AppAssets)
        .run(move |cx: &mut App| {
            // Keyboard is a first-class citizen: Tab order is explicit on every
            // interactive element, Ctrl+1..8 switch workspace tabs (Argus uses
            // Ctrl+1..9 for pages), Ctrl+K focuses search. Keyboard-initiated
            // actions never animate. Tab/Shift-Tab are bound unconditionally;
            // while the terminal captures the keyboard their handlers
            // propagate instead of traversing, so the shell gets completion
            // (issue #118, see `tab_key_action`).
            cx.bind_keys([
                KeyBinding::new("tab", FocusNext, None),
                KeyBinding::new("shift-tab", FocusPrev, None),
                KeyBinding::new("ctrl-k", FocusSearch, None),
                // Search chord that also works from inside the terminal,
                // where Ctrl+K belongs to the remote shell.
                KeyBinding::new("ctrl-shift-k", FocusSearchAlt, None),
                // New-tab page (search + recent connections). Ctrl+T
                // is transpose-chars inside the terminal, so the
                // handler ignores it there; Ctrl+Shift+K opens the
                // page from inside the terminal instead.
                KeyBinding::new("ctrl-t", NewTab, None),
                KeyBinding::new("ctrl-1", TabTerminal, None),
                KeyBinding::new("ctrl-2", TabFiles, None),
                KeyBinding::new("ctrl-3", TabMonitor, None),
                KeyBinding::new("ctrl-4", TabDocker, None),
                KeyBinding::new("ctrl-5", TabServices, None),
                KeyBinding::new("ctrl-6", TabLogs, None),
                KeyBinding::new("ctrl-7", TabNetwork, None),
                KeyBinding::new("ctrl-8", TabOps, None),
                KeyBinding::new("ctrl-shift-l", ToggleTheme, None),
                KeyBinding::new("ctrl-q", Quit, None),
            ]);

            // Persisted appearance, loaded once: glass must be set at
            // window creation for the backdrop to exist from the
            // first frame (issue #37), and the window geometry is
            // restored from the last run (issue #74).
            // `VEYHOST_SIZE` (screenshot affordance) wins over the
            // saved geometry and centers as before.
            // Loaded once here and handed to the shell, which used to
            // read and parse the same file a second time.
            let appearance =
                settings::AppearanceSettings::load(&settings::settings_path(&data_dir));
            let glass = match std::env::var("VEYHOST_GLASS").as_deref() {
                Ok("1") => true,
                Ok("0") => false,
                _ => appearance.glass,
            };
            let window_bounds = if std::env::var("VEYHOST_SIZE").is_ok() {
                let (w, h) = window_size();
                WindowBounds::Windowed(Bounds::centered(None, size(px(w), px(h)), cx))
            } else if let Some(saved) = appearance.window {
                let bounds = Bounds::new(
                    point(px(saved.x), px(saved.y)),
                    size(px(saved.width), px(saved.height)),
                );
                if saved.maximized {
                    WindowBounds::Maximized(bounds)
                } else {
                    WindowBounds::Windowed(bounds)
                }
            } else {
                let (w, h) = window_size();
                WindowBounds::Windowed(Bounds::centered(None, size(px(w), px(h)), cx))
            };
            cx.open_window(
                WindowOptions {
                    titlebar: Some(TitlebarOptions {
                        title: Some("Veyhost".into()),
                        ..Default::default()
                    }),
                    // Linux: ask the compositor/WM for server-side
                    // decorations (header + close/min/max). Where the
                    // platform forces client decorations (GNOME
                    // Wayland), the shell draws its own controls.
                    window_decorations: Some(WindowDecorations::Server),
                    window_background: theme::glass_background_appearance(glass),
                    window_bounds: Some(window_bounds),
                    // Regions have minimums; below ~960px the inspector
                    // collapses instead of crushing the workspace.
                    window_min_size: Some(size(px(880.), px(560.))),
                    ..Default::default()
                },
                move |window, cx| {
                    cx.new(move |cx| shell::Shell::new(window, cx, data_dir.clone(), appearance))
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
