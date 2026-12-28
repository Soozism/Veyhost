//! Shell state, title bar, merged sidebar, dialogs and the root render tree.
//!
//! State lives here, outside the view builders; render functions only read
//! it. Every interactive element is focusable with a visible focus ring and
//! a logical tab order (title bar → sidebar → workspace tabs → content),
//! and every control either works, is disabled with a reason, or is absent.

use std::time::Duration;

use gpui::{
    Context, Div, FocusHandle, FontWeight, KeyDownEvent, Role, SharedString, Task, Window,
    WindowAppearance, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::demo;
use crate::theme::*;
use crate::{
    FocusNext, FocusPrev, FocusSearch, Quit, TabDocker, TabFiles, TabLogs, TabMonitor, TabNetwork,
    TabServices, TabTerminal, ToggleTheme,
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

pub(crate) const NAV: [(&str, IconName); 8] = [
    ("Hosts", IconName::Server),
    ("Monitor", IconName::Gauge),
    ("Docker", IconName::Container),
    ("Files", IconName::Folder),
    ("Snippets", IconName::Zap),
    ("Keys", IconName::KeyRound),
    ("Tunnels", IconName::Waypoints),
    ("Settings", IconName::Settings),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThemePref {
    Dark,
    Light,
    System,
}

/// Owned host record shown in the sidebar. Demo hosts are converted into
/// this shape; hosts the user adds through the dialog live here too, so the
/// empty state is a working surface, not a dead end.
#[derive(Clone)]
pub(crate) struct HostInfo {
    pub name: String,
    pub address: String,
    pub group: String,
    pub online: bool,
    pub cpu: f32,
    pub mem: f32,
    pub os: String,
    pub kernel: String,
    pub uptime: String,
    pub latency_ms: u32,
    pub demo: bool,
}

impl From<&demo::DemoHost> for HostInfo {
    fn from(h: &demo::DemoHost) -> Self {
        Self {
            name: h.name.into(),
            address: h.address.into(),
            group: h.group.into(),
            online: h.online,
            cpu: h.cpu,
            mem: h.mem,
            os: h.os.into(),
            kernel: h.kernel.into(),
            uptime: h.uptime.into(),
            latency_ms: h.latency_ms,
            demo: true,
        }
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
    PowerHost,
    StopContainer(usize),
    RestartContainer(usize),
    RemoveContainer(usize),
    RestartService(String),
}

pub(crate) struct Shell {
    pub tab: Tab,
    pub nav: usize,
    pub host: usize,
    pub demo: bool,
    pub theme_pref: ThemePref,
    pub reduced_motion: bool,
    /// Fractional sample phase; charts interpolate between samples so the
    /// curve flows instead of jumping every 480 ms.
    pub phase: f64,
    pub selected_process: usize,
    pub selected_container: usize,
    pub sessions: Vec<usize>,
    pub extra_hosts: Vec<HostInfo>,
    pub containers: Vec<ContainerInfo>,
    pub palette_query: String,
    pub host_query: String,
    pub process_query: String,
    pub log_filter: String,
    pub log_unit: Option<String>,
    pub confirm: Option<Confirm>,
    pub locked: bool,
    pub notifications_open: bool,
    pub add_host_open: bool,
    pub add_name: String,
    pub add_address: String,
    pub add_field: usize,
    pub split_terminal: bool,
    pub transfer_progress: f32,
    pub transfer_paused: bool,
    pub status_message: Option<String>,
    pub viewport_w: f32,
    // Focus handles, in tab order.
    pub root_focus: FocusHandle,
    pub palette_focus: FocusHandle,
    pub demo_focus: FocusHandle,
    pub theme_focus: FocusHandle,
    pub nav_focus: Vec<FocusHandle>,
    pub add_focus: FocusHandle,
    pub host_search_focus: FocusHandle,
    pub host_focus: Vec<FocusHandle>,
    pub tab_focus: Vec<FocusHandle>,
    pub process_search_focus: FocusHandle,
    _ticker: Task<()>,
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
        let theme_pref = match std::env::var("VEYHOST_THEME").as_deref() {
            Ok("light") => ThemePref::Light,
            Ok("system") => ThemePref::System,
            _ => ThemePref::Dark,
        };
        let reduced_motion = std::env::var("VEYHOST_REDUCED_MOTION").as_deref() == Ok("1");

        // Chart flow: repaint on interpolation frames between 480 ms data
        // samples. Reduced motion steps sample-to-sample with no flow.
        let ticker = cx.spawn_in(window, async move |this, cx| {
            loop {
                let (delay, step) = match this.read_with(cx, |s, _| s.reduced_motion) {
                    Ok(true) => (motion::CHART_SAMPLE_MS, 1.0),
                    Ok(false) => (
                        motion::CHART_FRAME_MS,
                        motion::CHART_FRAME_MS as f64 / motion::CHART_SAMPLE_MS as f64,
                    ),
                    Err(_) => return,
                };
                cx.background_executor()
                    .timer(Duration::from_millis(delay))
                    .await;
                let alive = this.update_in(cx, |this, _, cx| {
                    this.phase += step;
                    if this.demo && !this.transfer_paused && this.transfer_progress < 1.0 {
                        this.transfer_progress = (this.transfer_progress + 0.004).min(1.0);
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
        Self {
            tab,
            nav: 0,
            host: 0,
            demo,
            theme_pref,
            reduced_motion,
            phase: 90.0,
            selected_process: 1,
            selected_container: 0,
            sessions: vec![0, 1, 2],
            extra_hosts: Vec::new(),
            containers: demo::CONTAINERS.iter().map(ContainerInfo::from).collect(),
            palette_query: String::new(),
            host_query: String::new(),
            process_query: String::new(),
            log_filter: "All".into(),
            log_unit: None,
            confirm: None,
            locked: false,
            notifications_open: false,
            add_host_open: false,
            add_name: String::new(),
            add_address: String::new(),
            add_field: 0,
            split_terminal: false,
            transfer_progress: 0.68,
            transfer_paused: false,
            status_message: None,
            viewport_w: 1460.0,
            root_focus,
            palette_focus: cx.focus_handle().tab_index(1).tab_stop(true),
            demo_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            theme_focus: cx.focus_handle().tab_index(3).tab_stop(true),
            nav_focus: (0..NAV.len())
                .map(|i| cx.focus_handle().tab_index(10 + i as isize).tab_stop(true))
                .collect(),
            add_focus: cx.focus_handle().tab_index(20).tab_stop(true),
            host_search_focus: cx.focus_handle().tab_index(21).tab_stop(true),
            host_focus: (0..16)
                .map(|i| cx.focus_handle().tab_index(30 + i as isize).tab_stop(true))
                .collect(),
            tab_focus: (0..TABS.len())
                .map(|i| cx.focus_handle().tab_index(50 + i as isize).tab_stop(true))
                .collect(),
            process_search_focus: cx.focus_handle().tab_index(60).tab_stop(true),
            _ticker: ticker,
        }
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

    /// All hosts currently visible: demo hosts only while demo is on, plus
    /// hosts the user added (those are real records, kept either way).
    pub fn hosts(&self) -> Vec<HostInfo> {
        let mut out: Vec<HostInfo> = if self.demo {
            demo::HOSTS.iter().map(HostInfo::from).collect()
        } else {
            Vec::new()
        };
        out.extend(self.extra_hosts.iter().cloned());
        out
    }

    pub fn host(&self) -> Option<HostInfo> {
        self.hosts().into_iter().nth(self.host)
    }

    pub fn set_demo(&mut self, on: bool) {
        self.demo = on;
        self.host = 0;
        self.sessions = vec![0, 1, 2];
        self.status_message = Some(if on {
            "Demo data on — sample hosts and metrics".into()
        } else {
            "Demo data off".into()
        });
    }

    pub fn activate_nav(&mut self, i: usize) {
        self.nav = i;
        match i {
            1 => self.tab = Tab::Monitor,
            2 => self.tab = Tab::Docker,
            3 => self.tab = Tab::Files,
            _ => {}
        }
    }

    fn apply_confirm(&mut self) {
        match self.confirm.take() {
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
            None => {}
        }
    }

    fn save_new_host(&mut self) {
        let name = self.add_name.trim().to_string();
        let address = self.add_address.trim().to_string();
        if name.is_empty() || address.is_empty() {
            self.status_message = Some("Name and address are required".into());
            return;
        }
        self.extra_hosts.push(HostInfo {
            name: name.clone(),
            address,
            group: "My hosts".into(),
            online: false,
            cpu: 0.0,
            mem: 0.0,
            os: "Unknown until first connection".into(),
            kernel: "—".into(),
            uptime: "—".into(),
            latency_ms: 0,
            demo: false,
        });
        self.host = self.hosts().len() - 1;
        if !self.sessions.contains(&self.host) {
            self.sessions.push(self.host);
        }
        self.add_host_open = false;
        self.add_name.clear();
        self.add_address.clear();
        self.status_message = Some(format!("Host {name} added"));
    }

    // ---------- keyboard ----------

    fn on_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        // Text inputs first: palette, host filter, process search, dialog.
        let input: Option<&mut String> = if self.palette_focus.is_focused(window) {
            Some(&mut self.palette_query)
        } else if self.host_search_focus.is_focused(window) {
            Some(&mut self.host_query)
        } else if self.process_search_focus.is_focused(window) {
            Some(&mut self.process_query)
        } else if self.add_host_open {
            Some(if self.add_field == 0 {
                &mut self.add_name
            } else {
                &mut self.add_address
            })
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
                    if self.add_host_open {
                        if self.add_field == 0 {
                            self.add_field = 1;
                        } else {
                            self.save_new_host();
                        }
                    } else if self.palette_focus.is_focused(window) {
                        let q = self.palette_query.to_lowercase();
                        if let Some(i) = self
                            .hosts()
                            .iter()
                            .position(|h| h.name.to_lowercase().contains(&q))
                        {
                            self.host = i;
                            self.palette_query.clear();
                            window.focus(&self.root_focus, cx);
                        }
                    }
                }
                _ => {
                    if !mods.control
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

        if self.confirm.is_some() {
            match key {
                "enter" => self.apply_confirm(),
                "escape" => self.confirm = None,
                _ => {}
            }
            cx.notify();
            return;
        }
        if self.locked {
            if key == "enter" || key == "space" {
                self.locked = false;
                cx.notify();
            }
            return;
        }

        match key {
            "enter" | "space" => {
                if self.demo_focus.is_focused(window) {
                    let on = !self.demo;
                    self.set_demo(on);
                } else if self.theme_focus.is_focused(window) {
                    self.theme_pref = match self.theme_pref {
                        ThemePref::Dark => ThemePref::Light,
                        _ => ThemePref::Dark,
                    };
                } else if self.add_focus.is_focused(window) {
                    self.add_host_open = true;
                    self.add_field = 0;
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
                        let handle = self.host_focus[self.host.min(15)].clone();
                        window.focus(&handle, cx);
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
                self.notifications_open = false;
                self.add_host_open = false;
                cx.notify();
            }
            _ => {}
        }
    }
}

impl Shell {
    // ---------- title / tab bar ----------

    fn title_bar(&self, cx: &mut Context<Self>) -> Div {
        let hosts = self.hosts();
        let mut bar = div()
            .flex()
            .items_center()
            .gap_3()
            .h(px(48.))
            .px_3()
            .bg(rgb(sidebar()))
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

        // Session tabs for open hosts; close removes the session.
        if !hosts.is_empty() {
            let mut sessions = div().flex().items_center().gap_1().ml_2();
            for &i in &self.sessions {
                let Some(host) = hosts.get(i) else { continue };
                let active = i == self.host;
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
            sessions = sessions.child(icon_button(IconName::Plus, "New session", 26.).on_click(
                cx.listener(|this, _, _, cx| {
                    this.add_host_open = true;
                    this.add_field = 0;
                    cx.notify();
                }),
            ));
            bar = bar.child(sessions);
        }

        bar.child(div().flex_1())
            .child(search_field(
                "palette",
                &self.palette_focus,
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
                icon_button(IconName::Bell, "Notifications", 30.).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.notifications_open = !this.notifications_open;
                        cx.notify();
                    },
                )),
            )
            .child(
                icon_button(IconName::Lock, "Lock vault", 30.).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.locked = true;
                        cx.notify();
                    },
                )),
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
            .bg(rgb(sidebar()))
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
                            this.add_host_open = true;
                            this.add_field = 0;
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
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .pt_2()
                        .pb_1()
                        .child(icon(IconName::ChevronDown, 12., text_faint()))
                        .child(caption(&host.group)),
                );
            }
            let active = i == self.host;
            let handle = self.host_focus[i.min(15)].clone();
            list = list.child(focus_ring(
                div()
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
                            .child(dot(if host.online { success() } else { text_faint() }, 8.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(type_scale::BODY_STRONG))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if host.online {
                                        text()
                                    } else {
                                        text_muted()
                                    }))
                                    .child(host.name.clone()),
                            )
                            .when(host.online, |el| {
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
                            .pl(px(16.))
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(host.address.clone()),
                    )
                    .when(host.online, |el| {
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
                    }),
                &handle,
            ));
        }
        side.child(list)
    }

    // ---------- placeholder pages (Snippets / Keys / Tunnels / Settings) ----------

    pub fn placeholder_page(&self, cx: &mut Context<Self>) -> Div {
        if self.nav == 7 {
            return self.settings_page(cx);
        }
        let (title, body, issue) = match self.nav {
            4 => (
                "Snippets",
                "Saved commands with variables, runnable on one host or many.",
                "Arrives with issue #8",
            ),
            5 => (
                "Keys",
                "SSH identities and certificates, stored in the encrypted vault.",
                "Arrives with issue #3",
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
            .bg(rgb(canvas()))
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
    }

    fn settings_page(&self, cx: &mut Context<Self>) -> Div {
        let theme_btn = |label: &'static str, pref: ThemePref, cx: &mut Context<Self>| {
            let active = self.theme_pref == pref;
            div()
                .id(label)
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
                    cx.notify();
                }))
                .child(label)
        };
        let switch =
            |label: &'static str, on: bool, on_click: fn(&mut Shell), cx: &mut Context<Self>| {
                div()
                    .id(label)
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

        div()
            .flex_1()
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .bg(rgb(canvas()))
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
                    .gap_3()
                    .p_4()
                    .child(caption("Appearance"))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(theme_btn("Dark", ThemePref::Dark, cx))
                            .child(theme_btn("Light", ThemePref::Light, cx))
                            .child(theme_btn("System", ThemePref::System, cx)),
                    )
                    .child(
                        div()
                            .text_size(px(type_scale::META))
                            .text_color(rgb(text_muted()))
                            .child("System follows the OS appearance. Ctrl+Shift+L toggles dark and light."),
                    ),
            )
            .child(
                card()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .p_4()
                    .child(caption("Motion"))
                    .child(switch(
                        "Reduce motion",
                        self.reduced_motion,
                        |s| s.reduced_motion = !s.reduced_motion,
                        cx,
                    ))
                    .child(
                        div()
                            .text_size(px(type_scale::META))
                            .text_color(rgb(text_muted()))
                            .child("Stops chart flow interpolation; values still update."),
                    ),
            )
            .child(
                card()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .p_4()
                    .child(caption("Demo data"))
                    .child(switch(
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
                            .child("Sample hosts and metrics for design evaluation. Off by default."),
                    ),
            )
    }

    // ---------- overlays: confirm, add host, lock, notifications ----------

    fn confirm_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let (title, body, action_label) = match &self.confirm {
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
                                    action_button(IconName::X, "Cancel", ButtonVariant::Secondary)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.confirm = None;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    action_button(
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

    fn add_host_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.add_host_open {
            return None;
        }
        let field = |label: &'static str,
                     value: &str,
                     placeholder_text: &'static str,
                     index: usize,
                     cx: &mut Context<Self>| {
            let active = self.add_field == index;
            div().flex().flex_col().gap_1().child(caption(label)).child(
                div()
                    .id(("add-field", index))
                    .role(Role::TextInput)
                    .aria_label(label)
                    .flex()
                    .items_center()
                    .px_3()
                    .py(px(8.))
                    .rounded(px(radius::CONTROL))
                    .bg(rgb(inset()))
                    .border_1()
                    .border_color(if active {
                        rgb(focus_ring_color())
                    } else {
                        stroke()
                    })
                    .text_size(px(type_scale::BODY))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.add_field = index;
                        cx.notify();
                    }))
                    .child(if value.is_empty() {
                        div().text_color(rgb(placeholder())).child(placeholder_text)
                    } else {
                        div().child(value.to_string())
                    })
                    .when(active, |el| {
                        el.child(div().w(px(2.)).h(px(16.)).ml_1().bg(rgb(accent())))
                    }),
            )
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
                        .w(px(440.))
                        .p_5()
                        .rounded(px(radius::PANEL))
                        .bg(rgb(popover()))
                        .border_1()
                        .border_color(stroke_strong())
                        .child(
                            div()
                                .text_size(px(15.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Add host"),
                        )
                        .child(field("Name", &self.add_name, "api-prod-01", 0, cx))
                        .child(field(
                            "Address",
                            &self.add_address,
                            "deploy@example.com",
                            1,
                            cx,
                        ))
                        .child(
                            div()
                                .text_size(px(type_scale::META))
                                .text_color(rgb(text_muted()))
                                .child("Stored in your vault. Credentials are added when you first connect."),
                        )
                        .child(
                            div()
                                .flex()
                                .justify_end()
                                .gap_2()
                                .pt_2()
                                .child(
                                    action_button(
                                        IconName::X,
                                        "Cancel",
                                        ButtonVariant::Secondary,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.add_host_open = false;
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    action_button(
                                        IconName::Plus,
                                        "Add host",
                                        ButtonVariant::Primary,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_new_host();
                                        cx.notify();
                                    })),
                                ),
                        ),
                ),
        )
    }

    fn lock_overlay(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.locked {
            return None;
        }
        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_3()
                .bg(scrim())
                .child(icon(IconName::Lock, 40., text_secondary()))
                .child(
                    div()
                        .text_size(px(17.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Vault locked"),
                )
                .child(
                    div()
                        .text_size(px(type_scale::BODY))
                        .text_color(rgb(text_muted()))
                        .child("Your hosts and keys stay encrypted until you unlock."),
                )
                .child(
                    action_button(IconName::Lock, "Unlock", ButtonVariant::Primary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.locked = false;
                            cx.notify();
                        }),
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
        set_current(self.theme_kind(window));
        let width = window.viewport_size().width.as_f32();
        self.viewport_w = width;
        // Inspector collapses below the width where it would crush the
        // workspace; it also hides when there is nothing to inspect.
        let show_inspector = width >= 1180.0 && self.host().is_some() && self.nav < 4;

        div()
            .id("root")
            .track_focus(&self.root_focus)
            .on_action(cx.listener(|_, _: &FocusNext, window, cx| window.focus_next(cx)))
            .on_action(cx.listener(|_, _: &FocusPrev, window, cx| window.focus_prev(cx)))
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                let handle = this.palette_focus.clone();
                window.focus(&handle, cx);
            }))
            .on_action(cx.listener(|this, _: &TabTerminal, _, cx| {
                this.tab = Tab::Terminal;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabFiles, _, cx| {
                this.tab = Tab::Files;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabMonitor, _, cx| {
                this.tab = Tab::Monitor;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabDocker, _, cx| {
                this.tab = Tab::Docker;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabServices, _, cx| {
                this.tab = Tab::Services;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabLogs, _, cx| {
                this.tab = Tab::Logs;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabNetwork, _, cx| {
                this.tab = Tab::Network;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleTheme, _, cx| {
                this.theme_pref = match this.theme_pref {
                    ThemePref::Dark => ThemePref::Light,
                    _ => ThemePref::Dark,
                };
                cx.notify();
            }))
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.quit()))
            .on_key_down(cx.listener(Self::on_key))
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(canvas()))
            .text_color(rgb(text()))
            .font_family(UI_FONT)
            .child(self.title_bar(cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h(px(0.))
                    .child(self.sidebar(cx))
                    .child(if self.nav >= 4 {
                        self.placeholder_page(cx)
                    } else {
                        self.workspace(cx)
                    })
                    .when(show_inspector, |el| el.child(self.inspector(cx))),
            )
            .child(self.status_bar())
            .children(self.notifications_popover())
            .children(self.confirm_dialog(cx))
            .children(self.add_host_dialog(cx))
            .children(self.lock_overlay(cx))
    }
}
