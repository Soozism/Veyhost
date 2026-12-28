//! Veyhost desktop shell (GPUI).
//!
//! The UI follows the Argus / RustyFiles design language documented in
//! `docs/design.md`: Windows 11 Fluent layering over a Mica-like backdrop,
//! one merged sidebar (navigation + grouped hosts), an overview band with
//! large numerals over flowing semantic-color charts, dense readable
//! tables, a rich inspector pane, and a slim status bar. All I/O will live
//! on Tokio tasks outside the UI thread; the UI renders snapshots.
//!
//! Sample hosts/metrics are opt-in: first run shows true empty states with
//! a "Preview with demo data" action, and while demo data is on a visible
//! badge says so. Nothing in `demo.rs` is a real server.
//!
//! Dev affordances for screenshot evaluation: `VEYHOST_TAB=monitor|
//! terminal|docker|files|services|logs|network`, `VEYHOST_DEMO=1`,
//! `VEYHOST_THEME=dark|light|system`, `VEYHOST_SIZE=1460x900`,
//! `VEYHOST_REDUCED_MOTION=1`.

mod charts;
mod components;
mod demo;
mod inspector;
mod shell;
mod theme;
mod views;
mod workspace;

use gpui::{App, Bounds, KeyBinding, WindowBounds, WindowOptions, actions, prelude::*, px, size};
use gpui_platform::application;

gpui_kit_assets::icon_assets!(
    AppAssets,
    [
        Activity,
        Archive,
        ArrowDown,
        ArrowUp,
        Bell,
        Box,
        Boxes,
        Check,
        ChevronDown,
        ChevronRight,
        CircleAlert,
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
        MemoryStick,
        Minus,
        Moon,
        Network,
        PanelRight,
        Pause,
        Play,
        Plus,
        Power,
        RefreshCw,
        RotateCw,
        Rows2,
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
        Zap
    ]
);

actions!(
    veyhost,
    [
        FocusNext,
        FocusPrev,
        FocusSearch,
        TabTerminal,
        TabFiles,
        TabMonitor,
        TabDocker,
        TabServices,
        TabLogs,
        TabNetwork,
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
    application().with_assets(AppAssets).run(|cx: &mut App| {
        // Keyboard is a first-class citizen: Tab order is explicit on every
        // interactive element, Ctrl+1..7 switch workspace tabs (Argus uses
        // Ctrl+1..9 for pages), Ctrl+K focuses search. Keyboard-initiated
        // actions never animate.
        cx.bind_keys([
            KeyBinding::new("tab", FocusNext, None),
            KeyBinding::new("shift-tab", FocusPrev, None),
            KeyBinding::new("ctrl-k", FocusSearch, None),
            KeyBinding::new("ctrl-1", TabTerminal, None),
            KeyBinding::new("ctrl-2", TabFiles, None),
            KeyBinding::new("ctrl-3", TabMonitor, None),
            KeyBinding::new("ctrl-4", TabDocker, None),
            KeyBinding::new("ctrl-5", TabServices, None),
            KeyBinding::new("ctrl-6", TabLogs, None),
            KeyBinding::new("ctrl-7", TabNetwork, None),
            KeyBinding::new("ctrl-shift-l", ToggleTheme, None),
            KeyBinding::new("ctrl-q", Quit, None),
        ]);

        let (w, h) = window_size();
        let bounds = Bounds::centered(None, size(px(w), px(h)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                // Regions have minimums; below ~960px the inspector
                // collapses instead of crushing the workspace.
                window_min_size: Some(size(px(880.), px(560.))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| shell::Shell::new(window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
