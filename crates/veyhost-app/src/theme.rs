//! Semantic design tokens for the Veyhost shell.
//!
//! One token contract, two complete themes (dark and light), following the
//! design-system skill: feature code references roles (`canvas`, `surface`,
//! `text_muted`, `accent`, `danger`, …) and never raw hex. Raw values live
//! only in this file; `scripts/check-tokens.sh` fails review when a raw hex
//! color appears anywhere else in the app crate.
//!
//! The visual language is Windows 11 Fluent as practised by Argus and
//! RustyFiles (see `docs/design.md`): layered surfaces over a Mica-like
//! backdrop, one system accent spent on selection / primary action / focus
//! ring, semantic metric colors, hairline strokes, sentence-case labels and
//! a clear type scale with large tabular numerals for live readings.
//!
//! Contrast (WCAG relative luminance, computed 2026-12-28): body text,
//! secondary, muted and faint all clear 4.5:1 on canvas/sidebar/surface in
//! both themes; status and metric colors clear 4.5:1 as chip text on their
//! own 14% tint; the focus ring clears 3:1 everywhere. Ratios are recorded
//! in `docs/design.md`.

use std::cell::Cell;

use gpui::{Div, Pixels, Rgba, div, prelude::*, px, rgb, rgba, svg};
use gpui_kit_assets::IconName;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeKind {
    Dark,
    Light,
}

impl ThemeKind {
    #[allow(dead_code)]
    pub fn toggled(self) -> Self {
        match self {
            ThemeKind::Dark => ThemeKind::Light,
            ThemeKind::Light => ThemeKind::Dark,
        }
    }
}

/// The semantic token set. Every field is a role, not an appearance.
pub struct Theme {
    #[allow(dead_code)]
    pub kind: ThemeKind,
    // Surfaces, back to front.
    pub canvas: u32,
    pub sidebar: u32,
    pub surface: u32,
    pub raised: u32,
    pub inset: u32,
    pub popover: u32,
    /// Terminal stays dark in both themes (like Windows Terminal).
    pub terminal: u32,
    pub terminal_text: u32,
    pub terminal_muted: u32,
    // Text.
    pub text: u32,
    pub text_secondary: u32,
    pub text_muted: u32,
    /// Captions/placeholders. Still ≥4.5:1 — faint is not an excuse.
    pub text_faint: u32,
    pub placeholder: u32,
    #[allow(dead_code)]
    pub disabled: u32,
    // Accent: selection, primary action, focus ring. Nowhere else.
    pub accent: u32,
    pub accent_deep: u32,
    pub on_accent: u32,
    pub focus_ring: u32,
    // Status (each also used at 14% alpha as its subtle background).
    pub success: u32,
    pub warning: u32,
    pub danger: u32,
    pub info: u32,
    // Semantic metric colors, after Argus: one hue per resource.
    pub cpu: u32,
    pub memory: u32,
    pub disk: u32,
    pub network: u32,
    pub gpu: u32,
    // Overlays (alpha colors that flip with the theme).
    stroke: u32,
    stroke_strong: u32,
    hover: u32,
    pressed: u32,
    meter_track: u32,
    scrim: u32,
    terminal_accent: u32,
    /// ANSI 16-color terminal palette (normal + bright). The terminal
    /// surface is dark in both themes, so both themes carry the same
    /// palette, tuned for contrast on `terminal` (#0c0c0c): every color
    /// except black/bright-black clears 4.5:1 there.
    pub terminal_ansi: [u32; 16],
    pub terminal_cursor: u32,
    terminal_selection: u32,
}

/// Shared ANSI palette for the always-dark terminal surface.
const TERMINAL_ANSI: [u32; 16] = [
    0x3a3a3a, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xd7dae0, 0x5c6370,
    0xff7b86, 0xb5e48c, 0xffd479, 0x82b4ff, 0xe39bff, 0x7ee0e8, 0xffffff,
];

pub static DARK: Theme = Theme {
    kind: ThemeKind::Dark,
    canvas: 0x1c1c1c,
    sidebar: 0x242424,
    surface: 0x2b2b2b,
    raised: 0x323232,
    inset: 0x1f1f1f,
    popover: 0x2c2c2c,
    terminal: 0x0c0c0c,
    terminal_text: 0xf3f3f3,
    terminal_muted: 0x9a9a9a,
    text: 0xf3f3f3,
    text_secondary: 0xc9c9c9,
    text_muted: 0x9a9a9a,
    text_faint: 0x969696,
    placeholder: 0x969696,
    disabled: 0x6e6e6e,
    accent: 0x4cc2ff,
    accent_deep: 0x1f6fb8,
    on_accent: 0xffffff,
    focus_ring: 0x4cc2ff,
    success: 0x6ccb5f,
    warning: 0xffc83d,
    danger: 0xff8a75,
    info: 0x4cc2ff,
    cpu: 0x4cc9f0,
    memory: 0xb79cff,
    disk: 0xffb454,
    network: 0x5fd68a,
    gpu: 0xfb7185,
    stroke: 0xffffff14,
    stroke_strong: 0xffffff24,
    hover: 0xffffff0d,
    pressed: 0xffffff1a,
    meter_track: 0xffffff1a,
    scrim: 0x00000080,
    terminal_accent: 0x6ccb5f,
    terminal_ansi: TERMINAL_ANSI,
    terminal_cursor: 0x6ccb5f,
    terminal_selection: 0x4cc2ff59,
};

pub static LIGHT: Theme = Theme {
    kind: ThemeKind::Light,
    canvas: 0xf3f3f3,
    sidebar: 0xececec,
    surface: 0xffffff,
    raised: 0xf9f9f9,
    inset: 0xe6e6e6,
    popover: 0xffffff,
    terminal: 0x0c0c0c,
    terminal_text: 0xf3f3f3,
    terminal_muted: 0x9a9a9a,
    text: 0x1b1b1b,
    text_secondary: 0x3f3f3f,
    text_muted: 0x5c5c5c,
    text_faint: 0x666666,
    placeholder: 0x666666,
    disabled: 0xa3a3a3,
    accent: 0x0067c0,
    accent_deep: 0x0067c0,
    on_accent: 0xffffff,
    focus_ring: 0x0067c0,
    success: 0x0e6b0e,
    warning: 0x8a5200,
    danger: 0xb3261e,
    info: 0x0067c0,
    cpu: 0x026aa3,
    memory: 0x6d28d9,
    disk: 0x9a5b00,
    network: 0x14713c,
    gpu: 0xbe123c,
    stroke: 0x0000001a,
    stroke_strong: 0x00000033,
    hover: 0x0000000d,
    pressed: 0x0000001a,
    meter_track: 0x0000001a,
    scrim: 0x00000059,
    terminal_accent: 0x6ccb5f,
    terminal_ansi: TERMINAL_ANSI,
    terminal_cursor: 0x6ccb5f,
    terminal_selection: 0x4cc2ff59,
};

thread_local! {
    /// The UI thread is thread-affine in GPUI; the active theme lives here
    /// so component builders can read tokens without threading `cx` through
    /// every helper. `Shell::render` sets it before building the tree.
    static CURRENT: Cell<ThemeKind> = const { Cell::new(ThemeKind::Dark) };
}

pub fn set_current(kind: ThemeKind) {
    CURRENT.with(|c| c.set(kind));
}

pub fn current() -> &'static Theme {
    match CURRENT.with(|c| c.get()) {
        ThemeKind::Dark => &DARK,
        ThemeKind::Light => &LIGHT,
    }
}

// Token accessors used across feature code. Roles, never raw values.
pub fn canvas() -> u32 {
    current().canvas
}
pub fn sidebar() -> u32 {
    current().sidebar
}
pub fn surface() -> u32 {
    current().surface
}
pub fn raised() -> u32 {
    current().raised
}
pub fn inset() -> u32 {
    current().inset
}
pub fn popover() -> u32 {
    current().popover
}
pub fn terminal() -> u32 {
    current().terminal
}
pub fn terminal_text() -> u32 {
    current().terminal_text
}
pub fn terminal_muted() -> u32 {
    current().terminal_muted
}
pub fn text() -> u32 {
    current().text
}
pub fn text_secondary() -> u32 {
    current().text_secondary
}
pub fn text_muted() -> u32 {
    current().text_muted
}
pub fn text_faint() -> u32 {
    current().text_faint
}
pub fn placeholder() -> u32 {
    current().placeholder
}
pub fn accent() -> u32 {
    current().accent
}
pub fn accent_deep() -> u32 {
    current().accent_deep
}
pub fn on_accent() -> u32 {
    current().on_accent
}
pub fn focus_ring_color() -> u32 {
    current().focus_ring
}
pub fn success() -> u32 {
    current().success
}
pub fn warning() -> u32 {
    current().warning
}
pub fn danger() -> u32 {
    current().danger
}
pub fn info() -> u32 {
    current().info
}
pub fn cpu() -> u32 {
    current().cpu
}
pub fn memory() -> u32 {
    current().memory
}
pub fn disk() -> u32 {
    current().disk
}
pub fn network() -> u32 {
    current().network
}
pub fn gpu() -> u32 {
    current().gpu
}

pub fn stroke() -> Rgba {
    rgba(current().stroke)
}

pub fn stroke_strong() -> Rgba {
    rgba(current().stroke_strong)
}

/// Hover overlay; flips alpha direction with the theme.
pub fn hover() -> Rgba {
    rgba(current().hover)
}

pub fn scrim() -> Rgba {
    rgba(current().scrim)
}

pub fn terminal_accent() -> u32 {
    current().terminal_accent
}

/// ANSI palette color by index 0..=15.
pub fn terminal_ansi(index: u8) -> u32 {
    current().terminal_ansi[(index % 16) as usize]
}

pub fn terminal_cursor() -> u32 {
    current().terminal_cursor
}

pub fn terminal_selection() -> Rgba {
    rgba(current().terminal_selection)
}

pub fn pressed() -> Rgba {
    rgba(current().pressed)
}

/// Selection tint (accent at low alpha) for selected rows and chips.
pub fn selection() -> Rgba {
    rgb(accent()).opacity(0.14)
}

pub fn tint(color: u32, alpha: f32) -> Rgba {
    rgb(color).opacity(alpha)
}

/// Spacing scale (px). Gaps express relationship: related < group < section.
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod space {
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 12.0;
    pub const LG: f32 = 16.0;
    pub const XL: f32 = 24.0;
    pub const XXL: f32 = 32.0;
}

/// Radius scale by role.
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod radius {
    pub const CONTROL: f32 = 8.0;
    pub const CARD: f32 = 10.0;
    pub const PANEL: f32 = 12.0;
}

/// Type scale by role (px).
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod type_scale {
    pub const CAPTION: f32 = 11.0;
    pub const META: f32 = 12.0;
    pub const BODY: f32 = 13.0;
    pub const BODY_STRONG: f32 = 13.5;
    pub const SECTION: f32 = 14.0;
    pub const TITLE: f32 = 19.0;
    pub const DISPLAY: f32 = 30.0;
}

/// Motion durations (ms). Keyboard-initiated actions never animate.
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod motion {
    pub const FAST: u64 = 120;
    pub const BASE: u64 = 200;
    pub const SLOW: u64 = 320;
    /// Live-chart sample cadence; frames interpolate between samples.
    pub const CHART_SAMPLE_MS: u64 = 480;
    /// Chart repaint cadence while flowing (interpolation frames).
    pub const CHART_FRAME_MS: u64 = 33;
}

#[cfg(target_os = "windows")]
pub const UI_FONT: &str = "Segoe UI Variable Text";
#[cfg(not(target_os = "windows"))]
pub const UI_FONT: &str = "Noto Sans";

#[cfg(target_os = "windows")]
pub const MONO_FONT: &str = "Cascadia Code";
#[cfg(not(target_os = "windows"))]
pub const MONO_FONT: &str = "DejaVu Sans Mono";

/// A Lucide icon from the GPUI Kit bundle, tinted and sized.
pub fn icon(name: IconName, size: f32, color: u32) -> impl IntoElement {
    svg()
        .path(name.path())
        .size(px(size))
        .flex_shrink_0()
        .text_color(rgb(color))
}

/// Rounded card with hairline stroke — the basic Fluent container.
pub fn card() -> Div {
    div()
        .bg(rgb(surface()))
        .border_1()
        .border_color(stroke())
        .rounded(px(radius::CARD))
}

/// Small pill chip with tinted background. Color is never the only signal:
/// chips always carry a text label.
pub fn chip(label: impl Into<gpui::SharedString>, color: u32) -> Div {
    div()
        .flex()
        .items_center()
        .flex_shrink_0()
        .gap_1()
        .px(px(8.))
        .py(px(2.))
        .rounded_full()
        .bg(tint(color, 0.14))
        .text_size(px(type_scale::CAPTION))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(rgb(color))
        .child(label.into())
}

/// Status dot.
pub fn dot(color: u32, size: f32) -> Div {
    div()
        .size(px(size))
        .rounded_full()
        .flex_shrink_0()
        .bg(rgb(color))
}

/// Thin progress bar (host rows, container rows).
pub fn meter(fraction: f32, color: u32, width: Pixels) -> Div {
    div()
        .w(width)
        .h(px(4.))
        .rounded_full()
        .bg(rgba(current().meter_track))
        .child(
            div()
                .h_full()
                .w(px(width.as_f32() * fraction.clamp(0.0, 1.0)))
                .rounded_full()
                .bg(rgb(color)),
        )
}

/// Section caption. Sentence case — all-caps labels are a generated-look
/// tell and Fluent/Argus do not use them.
pub fn caption(label: &str) -> Div {
    div()
        .text_size(px(type_scale::CAPTION))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(rgb(text_faint()))
        .child(label.to_string())
}
