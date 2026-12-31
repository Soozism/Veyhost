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

use gpui::{Div, Pixels, Rgba, WindowBackgroundAppearance, div, prelude::*, px, rgb, rgba, svg};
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

/// A named app-theme preset (issue #36). `Fluent` is the original
/// dark/light pair and follows the dark/light/system preference;
/// the other presets are complete fixed token sets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemePreset {
    Fluent,
    Midnight,
    Sepia,
    Contrast,
}

impl ThemePreset {
    pub const ALL: [ThemePreset; 4] = [
        ThemePreset::Fluent,
        ThemePreset::Midnight,
        ThemePreset::Sepia,
        ThemePreset::Contrast,
    ];

    pub fn id(self) -> &'static str {
        match self {
            ThemePreset::Fluent => "fluent",
            ThemePreset::Midnight => "midnight",
            ThemePreset::Sepia => "sepia",
            ThemePreset::Contrast => "contrast",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|preset| preset.id() == id)
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemePreset::Fluent => "Fluent",
            ThemePreset::Midnight => "Midnight",
            ThemePreset::Sepia => "Sepia",
            ThemePreset::Contrast => "High contrast",
        }
    }

    /// The token set for this preset. `fluent_kind` resolves the
    /// dark/light/system preference and only matters for `Fluent`.
    pub fn theme(self, fluent_kind: ThemeKind) -> &'static Theme {
        match self {
            ThemePreset::Fluent => match fluent_kind {
                ThemeKind::Dark => &DARK,
                ThemeKind::Light => &LIGHT,
            },
            ThemePreset::Midnight => &MIDNIGHT,
            ThemePreset::Sepia => &SEPIA,
            ThemePreset::Contrast => &CONTRAST,
        }
    }
}

/// A named terminal color scheme (issue #36), independent of the
/// app preset: background, text and the ANSI 16-color palette.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TerminalScheme {
    OneDark,
    SolarizedDark,
    GruvboxDark,
    TokyoNight,
    SolarizedLight,
    OneLight,
}

pub struct TerminalPalette {
    pub background: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub ansi: [u32; 16],
    pub cursor: u32,
    pub selection: u32,
    /// Scrollback-search highlights (issue #5), RGBA like
    /// `selection`: every match, and the current match stronger.
    /// Amber/orange in every scheme — the one hue family no ANSI
    /// syntax theme uses for plain text, so matches read at a glance.
    pub search_match: u32,
    pub search_current: u32,
}

impl TerminalScheme {
    pub const ALL: [TerminalScheme; 6] = [
        TerminalScheme::OneDark,
        TerminalScheme::SolarizedDark,
        TerminalScheme::GruvboxDark,
        TerminalScheme::TokyoNight,
        TerminalScheme::SolarizedLight,
        TerminalScheme::OneLight,
    ];

    pub fn is_light(self) -> bool {
        matches!(
            self,
            TerminalScheme::SolarizedLight | TerminalScheme::OneLight
        )
    }

    pub fn id(self) -> &'static str {
        match self {
            TerminalScheme::OneDark => "one-dark",
            TerminalScheme::SolarizedDark => "solarized-dark",
            TerminalScheme::GruvboxDark => "gruvbox-dark",
            TerminalScheme::TokyoNight => "tokyo-night",
            TerminalScheme::SolarizedLight => "solarized-light",
            TerminalScheme::OneLight => "one-light",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.id() == id)
    }

    pub fn label(self) -> &'static str {
        match self {
            TerminalScheme::OneDark => "One Dark",
            TerminalScheme::SolarizedDark => "Solarized Dark",
            TerminalScheme::GruvboxDark => "Gruvbox Dark",
            TerminalScheme::TokyoNight => "Tokyo Night",
            TerminalScheme::SolarizedLight => "Solarized Light",
            TerminalScheme::OneLight => "One Light",
        }
    }

    pub fn palette(self) -> &'static TerminalPalette {
        match self {
            TerminalScheme::OneDark => &ONE_DARK,
            TerminalScheme::SolarizedDark => &SOLARIZED_DARK,
            TerminalScheme::GruvboxDark => &GRUVBOX_DARK,
            TerminalScheme::TokyoNight => &TOKYO_NIGHT,
            TerminalScheme::SolarizedLight => &SOLARIZED_LIGHT,
            TerminalScheme::OneLight => &ONE_LIGHT,
        }
    }
}

/// The semantic token set. Every field is a role, not an appearance.
#[derive(Clone, Copy)]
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
    /// Primary-button hover/pressed fills (issue #76): the
    /// generic `raised` hover used to replace the accent fill
    /// and strand white label text on a light surface.
    /// `on_accent` clears 4.5:1 on all three (tested).
    pub accent_hover: u32,
    pub accent_pressed: u32,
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
}

/// Shared ANSI palette for the always-dark terminal surface.
const TERMINAL_ANSI: [u32; 16] = [
    0x3a3a3a, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xd7dae0, 0x5c6370,
    0xff7b86, 0xb5e48c, 0xffd479, 0x82b4ff, 0xe39bff, 0x7ee0e8, 0xffffff,
];

const BASE_DARK: Theme = Theme {
    kind: ThemeKind::Dark,
    canvas: 0x1c1c1c,
    sidebar: 0x242424,
    surface: 0x2b2b2b,
    raised: 0x323232,
    inset: 0x1f1f1f,
    popover: 0x2c2c2c,
    text: 0xf3f3f3,
    text_secondary: 0xc9c9c9,
    text_muted: 0x9a9a9a,
    text_faint: 0x969696,
    placeholder: 0x969696,
    disabled: 0x6e6e6e,
    accent: 0x4cc2ff,
    accent_deep: 0x1f6fb8,
    accent_hover: 0x2473b5,
    accent_pressed: 0x1a5f9e,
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
    gpu: 0xfd8a9b,
    stroke: 0xffffff14,
    stroke_strong: 0xffffff24,
    hover: 0xffffff0d,
    pressed: 0xffffff1a,
    meter_track: 0xffffff1a,
    scrim: 0x00000080,
};

const BASE_LIGHT: Theme = Theme {
    kind: ThemeKind::Light,
    canvas: 0xf3f3f3,
    sidebar: 0xececec,
    surface: 0xffffff,
    raised: 0xf9f9f9,
    inset: 0xe6e6e6,
    popover: 0xffffff,
    text: 0x1b1b1b,
    text_secondary: 0x3f3f3f,
    text_muted: 0x5c5c5c,
    text_faint: 0x666666,
    placeholder: 0x666666,
    disabled: 0xa3a3a3,
    accent: 0x0067c0,
    accent_deep: 0x0067c0,
    accent_hover: 0x005a9e,
    accent_pressed: 0x004e8a,
    on_accent: 0xffffff,
    focus_ring: 0x0067c0,
    success: 0x0e6b0e,
    warning: 0x8a5200,
    danger: 0xb3261e,
    info: 0x0067c0,
    cpu: 0x026aa3,
    memory: 0x6d28d9,
    disk: 0x8a4f00,
    network: 0x14713c,
    gpu: 0xbe123c,
    stroke: 0x0000001a,
    stroke_strong: 0x00000033,
    hover: 0x0000000d,
    pressed: 0x0000001a,
    meter_track: 0x0000001a,
    scrim: 0x00000059,
};

pub static DARK: Theme = BASE_DARK;
pub static LIGHT: Theme = BASE_LIGHT;

/// Midnight: deep-navy dark preset (issue #36).
pub static MIDNIGHT: Theme = Theme {
    canvas: 0x0f172a,
    sidebar: 0x111c33,
    surface: 0x16233d,
    raised: 0x1d2c4d,
    inset: 0x0b1220,
    popover: 0x16233d,
    text: 0xe6edf7,
    text_secondary: 0xc3cede,
    text_muted: 0x9fb0c9,
    text_faint: 0x93a5c0,
    placeholder: 0x93a5c0,
    accent: 0x38bdf8,
    accent_deep: 0x0369a1,
    accent_hover: 0x0470ad,
    accent_pressed: 0x075985,
    focus_ring: 0x38bdf8,
    info: 0x38bdf8,
    ..BASE_DARK
};

/// Sepia: warm-paper light preset (issue #36).
pub static SEPIA: Theme = Theme {
    kind: ThemeKind::Light,
    canvas: 0xf5efe4,
    sidebar: 0xeee4d3,
    surface: 0xfffaf0,
    raised: 0xfbf5e9,
    inset: 0xe9dfcd,
    popover: 0xfffaf0,
    text: 0x2b2118,
    text_secondary: 0x4a3a2c,
    text_muted: 0x6b5744,
    text_faint: 0x75604c,
    placeholder: 0x75604c,
    accent: 0x9a3412,
    accent_deep: 0x9a3412,
    accent_hover: 0x84300f,
    accent_pressed: 0x6d280d,
    focus_ring: 0x9a3412,
    success: 0x166534,
    warning: 0x92400e,
    info: 0x1d4ed8,
    cpu: 0x075985,
    disk: 0x7c3f00,
    ..BASE_LIGHT
};

/// High contrast: near-black surfaces, maximum-luminance text and a
/// yellow accent (issue #36).
pub static CONTRAST: Theme = Theme {
    canvas: 0x000000,
    sidebar: 0x0a0a0a,
    surface: 0x111111,
    raised: 0x1a1a1a,
    inset: 0x000000,
    popover: 0x111111,
    text: 0xffffff,
    text_secondary: 0xe8e8e8,
    text_muted: 0xc8c8c8,
    text_faint: 0xbdbdbd,
    placeholder: 0xbdbdbd,
    accent: 0xffd60a,
    accent_deep: 0xffd60a,
    accent_hover: 0xf5c400,
    accent_pressed: 0xd9ae00,
    on_accent: 0x000000,
    focus_ring: 0xffd60a,
    success: 0x00e676,
    warning: 0xffd60a,
    danger: 0xff6b6b,
    info: 0x40c4ff,
    ..BASE_DARK
};

/// Terminal palettes (issue #36). Text and muted clear 4.5:1 on the
/// scheme background; chromatic ANSI colors clear 3:1 (terminal text
/// is large/bold relative to UI captions). Black and bright-black are
/// background-adjacent by design in every scheme. Verified by tests.
pub static ONE_DARK: TerminalPalette = TerminalPalette {
    background: 0x0c0c0c,
    text: 0xf3f3f3,
    muted: 0x9a9a9a,
    accent: 0x6ccb5f,
    ansi: TERMINAL_ANSI,
    cursor: 0x6ccb5f,
    selection: 0x4cc2ff59,
    search_match: 0xe5c07b66,
    search_current: 0xff9f438c,
};

pub static SOLARIZED_DARK: TerminalPalette = TerminalPalette {
    background: 0x002b36,
    text: 0x93a1a1,
    muted: 0x839496,
    accent: 0x859900,
    ansi: [
        0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198, 0xeee8d5, 0x586e75,
        0xcb4b16, 0x859900, 0xb58900, 0x268bd2, 0x6c71c4, 0x2aa198, 0xfdf6e3,
    ],
    cursor: 0x93a1a1,
    selection: 0x268bd259,
    search_match: 0xb5890066,
    search_current: 0xcb4b168c,
};

pub static GRUVBOX_DARK: TerminalPalette = TerminalPalette {
    background: 0x282828,
    text: 0xebdbb2,
    muted: 0xa89984,
    accent: 0xb8bb26,
    ansi: [
        // Normal red uses the bright value: the canonical #cc241d is
        // only 2.7:1 on this background.
        0x3c3836, 0xfb4934, 0x98971a, 0xd79921, 0x458588, 0xb16286, 0x689d6a, 0xa89984, 0x928374,
        0xfb4934, 0xb8bb26, 0xfabd2f, 0x83a598, 0xd3869b, 0x8ec07c, 0xebdbb2,
    ],
    cursor: 0xebdbb2,
    selection: 0x83a59859,
    search_match: 0xfabd2f66,
    search_current: 0xfe80198c,
};

pub static TOKYO_NIGHT: TerminalPalette = TerminalPalette {
    background: 0x1a1b26,
    text: 0xc0caf5,
    muted: 0x9aa5ce,
    accent: 0x9ece6a,
    ansi: [
        0x15161e, 0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xa9b1d6, 0x414868,
        0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xc0caf5,
    ],
    cursor: 0xc0caf5,
    selection: 0x7aa2f759,
    search_match: 0xe0af6866,
    search_current: 0xff9e648c,
};

/// Light terminal schemes (issue #77): the terminal no longer
/// has to stay dark. Text/muted clear 4.5:1; chromatic ANSI
/// clears 3:1 except the background-adjacent white slots.
pub static SOLARIZED_LIGHT: TerminalPalette = TerminalPalette {
    background: 0xfdf6e3,
    text: 0x586e75,
    muted: 0x586e75,
    accent: 0x718500,
    ansi: [
        0x073642, 0xdc322f, 0x718500, 0xa67c00, 0x268bd2, 0xd33682, 0x207a70, 0x93a1a1, 0x586e75,
        0xcb4b16, 0x718500, 0xa67c00, 0x268bd2, 0x6c71c4, 0x207a70, 0x002b36,
    ],
    cursor: 0x586e75,
    selection: 0x268bd259,
    search_match: 0xa67c0066,
    search_current: 0xcb4b168c,
};

pub static ONE_LIGHT: TerminalPalette = TerminalPalette {
    background: 0xfafafa,
    text: 0x383a42,
    muted: 0x696c77,
    accent: 0x50a14f,
    ansi: [
        0x383a42, 0xe45649, 0x50a14f, 0xc18401, 0x4078f2, 0xa626a4, 0x0184bc, 0xa0a1a7, 0x4f525e,
        0xe45649, 0x50a14f, 0xc18401, 0x4078f2, 0xa626a4, 0x0184bc, 0xffffff,
    ],
    cursor: 0x4078f2,
    selection: 0x4078f259,
    search_match: 0xc1840166,
    search_current: 0xe456498c,
};

/// Terminal font choice (issue #77). `Default` is the platform
/// mono font; named families fall back through GPUI font
/// matching when not installed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TerminalFont {
    #[default]
    Default,
    CascadiaCode,
    Consolas,
    JetBrainsMono,
    FiraCode,
    DejaVuSansMono,
}

impl TerminalFont {
    pub const ALL: [TerminalFont; 6] = [
        TerminalFont::Default,
        TerminalFont::CascadiaCode,
        TerminalFont::Consolas,
        TerminalFont::JetBrainsMono,
        TerminalFont::FiraCode,
        TerminalFont::DejaVuSansMono,
    ];

    pub fn id(self) -> &'static str {
        match self {
            TerminalFont::Default => "default",
            TerminalFont::CascadiaCode => "cascadia-code",
            TerminalFont::Consolas => "consolas",
            TerminalFont::JetBrainsMono => "jetbrains-mono",
            TerminalFont::FiraCode => "fira-code",
            TerminalFont::DejaVuSansMono => "dejavu-sans-mono",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|font| font.id() == id)
    }

    pub fn label(self) -> &'static str {
        match self {
            TerminalFont::Default => "Default",
            TerminalFont::CascadiaCode => "Cascadia Code",
            TerminalFont::Consolas => "Consolas",
            TerminalFont::JetBrainsMono => "JetBrains Mono",
            TerminalFont::FiraCode => "Fira Code",
            TerminalFont::DejaVuSansMono => "DejaVu Sans Mono",
        }
    }

    pub fn family(self) -> &'static str {
        match self {
            TerminalFont::Default => MONO_FONT,
            _ => self.label(),
        }
    }
}

/// Terminal cursor shape override (issue #77). `Auto` follows
/// the remote program's DECSCUSR shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TerminalCursor {
    #[default]
    Auto,
    Block,
    Beam,
    Underline,
    HollowBlock,
}

impl TerminalCursor {
    pub const ALL: [TerminalCursor; 5] = [
        TerminalCursor::Auto,
        TerminalCursor::Block,
        TerminalCursor::Beam,
        TerminalCursor::Underline,
        TerminalCursor::HollowBlock,
    ];

    pub fn id(self) -> &'static str {
        match self {
            TerminalCursor::Auto => "auto",
            TerminalCursor::Block => "block",
            TerminalCursor::Beam => "beam",
            TerminalCursor::Underline => "underline",
            TerminalCursor::HollowBlock => "hollow-block",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|cursor| cursor.id() == id)
    }

    pub fn label(self) -> &'static str {
        match self {
            TerminalCursor::Auto => "Auto",
            TerminalCursor::Block => "Block",
            TerminalCursor::Beam => "Beam",
            TerminalCursor::Underline => "Underline",
            TerminalCursor::HollowBlock => "Hollow",
        }
    }
}

thread_local! {
    /// The UI thread is thread-affine in GPUI; the active appearance
    /// lives here so component builders can read tokens without
    /// threading `cx` through every helper. `Shell::render` sets it
    /// before building the tree (applied values, or the preview
    /// values while the user is previewing in Settings).
    static CURRENT: Cell<ThemeKind> = const { Cell::new(ThemeKind::Dark) };
    static CURRENT_PRESET: Cell<ThemePreset> = const { Cell::new(ThemePreset::Fluent) };
    static CURRENT_TERMINAL: Cell<TerminalScheme> =
        const { Cell::new(TerminalScheme::OneDark) };
    static GLASS: Cell<bool> = const { Cell::new(false) };
    static TERM_FONT: Cell<TerminalFont> = const { Cell::new(TerminalFont::Default) };
    static TERM_FONT_SIZE: Cell<f32> = const { Cell::new(13.0) };
    static TERM_CURSOR: Cell<TerminalCursor> = const { Cell::new(TerminalCursor::Auto) };
    static UI_SCALE: Cell<f32> = const { Cell::new(1.0) };
}

/// UI scale (issue #78): 0.9 / 1.0 / 1.1 / 1.25 from Settings.
/// Applied through `scaled()` on type sizes and key chrome
/// dimensions — deliberately not `window.set_scale_factor`,
/// which fights platform DPI handling.
pub fn set_ui_scale(scale: f32) {
    UI_SCALE.with(|c| c.set(scale.clamp(0.8, 1.5)));
}

pub fn ui_scale() -> f32 {
    UI_SCALE.with(|c| c.get())
}

pub fn scaled(value: f32) -> f32 {
    value * ui_scale()
}

/// Terminal customization for this frame (issue #77), set by
/// `Shell::render` alongside `set_appearance`.
pub fn set_terminal_prefs(font: TerminalFont, font_size: f32, cursor: TerminalCursor) {
    TERM_FONT.with(|c| c.set(font));
    TERM_FONT_SIZE.with(|c| c.set(font_size.clamp(10.0, 20.0)));
    TERM_CURSOR.with(|c| c.set(cursor));
}

pub fn terminal_font_family() -> &'static str {
    TERM_FONT.with(|c| c.get()).family()
}

pub fn terminal_font_size() -> f32 {
    TERM_FONT_SIZE.with(|c| c.get())
}

pub fn terminal_cursor_pref() -> TerminalCursor {
    TERM_CURSOR.with(|c| c.get())
}

/// Set the full active appearance for this frame (issues #36/#37).
pub fn set_appearance(kind: ThemeKind, preset: ThemePreset, scheme: TerminalScheme, glass: bool) {
    CURRENT.with(|c| c.set(kind));
    CURRENT_PRESET.with(|c| c.set(preset));
    CURRENT_TERMINAL.with(|c| c.set(scheme));
    GLASS.with(|c| c.set(glass));
}

pub fn current() -> &'static Theme {
    let kind = CURRENT.with(|c| c.get());
    CURRENT_PRESET.with(|c| c.get()).theme(kind)
}

pub fn current_terminal() -> &'static TerminalPalette {
    CURRENT_TERMINAL.with(|c| c.get()).palette()
}

/// Glass material mode (issue #37): translucent chrome surfaces over
/// the platform backdrop (Mica on Windows 11, blurred where the
/// platform supports it, plain translucency otherwise).
pub fn glass() -> bool {
    GLASS.with(|c| c.get())
}

/// The window backdrop that matches the glass setting. Honest
/// fallback: platforms without Mica/blur get `Blurred`, which GPUI
/// documents as "not always supported" — the translucent surfaces
/// still render, just over an opaque window.
pub fn glass_background_appearance(glass_on: bool) -> WindowBackgroundAppearance {
    if !glass_on {
        return WindowBackgroundAppearance::Opaque;
    }
    // Blurred = acrylic blur-behind on Windows (GPUI composition
    // attribute state 4) and blurred backdrop elsewhere. Mica was
    // tried first and was invisible in practice: it is a subtle
    // wallpaper tint, and stacked translucent surfaces hid it
    // entirely (sooz, Windows, 2026-12-28).
    WindowBackgroundAppearance::Blurred
}

/// Chrome surface backgrounds. In glass mode they carry alpha so the
/// backdrop shows through. Alpha is single-layer by contract: the
/// root paints nothing in glass mode, so each region's effective
/// alpha is exactly the value here (stacking 0.78 over 0.72 gave
/// ~0.94 effective and glass looked opaque). Content surfaces
/// (cards 0.82, popovers/terminal opaque) stay readable.
/// Glass alphas (issue #76): high enough that body and
/// secondary text clear 4.5:1 over ANY backdrop — pure white
/// and pure black wallpaper included (tested below). The old
/// 0.55/0.45 chrome fell to ~1.7:1 on a bright wallpaper.
/// The high-contrast preset never goes translucent.
fn glass_alpha(alpha: f32) -> Option<f32> {
    (glass() && CURRENT_PRESET.with(|c| c.get()) != ThemePreset::Contrast).then_some(alpha)
}

pub fn canvas_bg() -> Rgba {
    match glass_alpha(0.85) {
        Some(alpha) => rgb(canvas()).opacity(alpha),
        None => rgb(canvas()),
    }
}

pub fn sidebar_bg() -> Rgba {
    match glass_alpha(0.80) {
        Some(alpha) => rgb(sidebar()).opacity(alpha),
        None => rgb(sidebar()),
    }
}

pub fn surface_bg() -> Rgba {
    match glass_alpha(0.92) {
        Some(alpha) => rgb(surface()).opacity(alpha),
        None => rgb(surface()),
    }
}

/// WCAG 2.x contrast ratio between two opaque sRGB colors.
#[cfg(test)]
pub fn contrast_ratio(a: u32, b: u32) -> f64 {
    fn luminance(color: u32) -> f64 {
        fn channel(value: u32) -> f64 {
            let v = value as f64 / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel((color >> 16) & 0xff)
            + 0.7152 * channel((color >> 8) & 0xff)
            + 0.0722 * channel(color & 0xff)
    }
    let (hi, lo) = {
        let (x, y) = (luminance(a), luminance(b));
        if x >= y { (x, y) } else { (y, x) }
    };
    (hi + 0.05) / (lo + 0.05)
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
    current_terminal().background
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
pub fn accent_hover() -> u32 {
    current().accent_hover
}
pub fn accent_pressed() -> u32 {
    current().accent_pressed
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

/// ANSI palette color by index 0..=15.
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

/// Layout breakpoints (px, issue #74): one scale instead of
/// scattered literals. NARROW: dual panes stack. COMPACT:
/// inspector/search tighten. MEDIUM: full table columns and
/// workspace tab labels. WIDE/XL: extra columns appear.
pub mod breakpoints {
    pub const NARROW: f32 = 1100.0;
    pub const COMPACT: f32 = 1180.0;
    pub const MEDIUM: f32 = 1320.0;
    pub const WIDE: f32 = 1400.0;
    pub const XL: f32 = 1560.0;
    /// Explicitly-opened inspector may show down to here.
    pub const INSPECTOR_MIN: f32 = 900.0;
}

/// Spacing scale (px). Gaps express relationship: related < group < section.
/// `PAGE` is the one workspace page inset every section shares
/// (header, tab row, toolbars, tables and state pages align on
/// it); it is a named role, not a stray 20px step in the scale.
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod space {
    /// Micro gap inside one control/label pair.
    pub const HAIR: f32 = 2.0;
    pub const XS: f32 = 4.0;
    /// Half-step for dense row/control vertical padding.
    pub const TIGHT: f32 = 6.0;
    /// Control horizontal inset (chips, compact buttons).
    pub const INSET: f32 = 10.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 12.0;
    pub const LG: f32 = 16.0;
    pub const PAGE: f32 = 20.0;
    pub const XL: f32 = 24.0;
    pub const XXL: f32 = 32.0;
}

/// Radius scale by role. `SMALL` is for inline marks (code spans,
/// row-action wells, mini badges) that would look inflated at
/// control radius; `HERO` only for the empty-state icon tile.
pub mod radius {
    pub const SMALL: f32 = 6.0;
    pub const CONTROL: f32 = 8.0;
    pub const CARD: f32 = 10.0;
    pub const PANEL: f32 = 12.0;
    pub const HERO: f32 = 18.0;
}

/// Type scale by role (px). Every workspace text size is one of
/// these, always through `scaled()` so the UI-scale setting
/// reaches all of it; the old 11.5/12.5/15/17 literals that
/// ignored the scale are `CAPTION`/`BODY`/`HEADING`/`SUBTITLE`.
pub mod type_scale {
    /// Dense inline marks only (badges, minimap labels) — never
    /// running text.
    pub const MICRO: f32 = 10.5;
    pub const CAPTION: f32 = 11.0;
    pub const META: f32 = 12.0;
    pub const BODY: f32 = 13.0;
    pub const BODY_STRONG: f32 = 13.5;
    pub const SECTION: f32 = 14.0;
    pub const HEADING: f32 = 15.0;
    pub const SUBTITLE: f32 = 17.0;
    pub const TITLE: f32 = 19.0;
    pub const DISPLAY: f32 = 30.0;
    /// Overview-band numeral on compact windows.
    pub const DISPLAY_COMPACT: f32 = 24.0;
}

/// Density contract (px): one row/toolbar rhythm for every
/// workspace table and toolbar, so Terminal, Files, Monitor,
/// Docker and Ops read as one product. Rows are dense desktop
/// rows (Argus/RustyFiles), never touch-inflated; the pointer
/// target of a row action stays `ROW_ACTION`.
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod density {
    /// Table/data row minimum height.
    pub const ROW: f32 = 32.0;
    /// Secondary list row (sidebar-like lists inside a section).
    pub const ROW_COMPACT: f32 = 28.0;
    /// Icon-button well inside a row / toolbar.
    pub const ROW_ACTION: f32 = 28.0;
    /// Toolbar control height (search, tool buttons, sub-tabs).
    pub const TOOLBAR: f32 = 32.0;
    /// Empty/loading/error state icon tile.
    pub const STATE_TILE: f32 = 64.0;
    /// Reading measure for state-page body copy.
    pub const STATE_MEASURE: f32 = 540.0;
}

/// Icon sizes by role (px).
#[allow(dead_code)] // documented scale contract; not every step is used yet
pub mod icon_size {
    pub const INLINE: f32 = 13.0;
    pub const SMALL: f32 = 14.0;
    pub const MEDIUM: f32 = 15.0;
    pub const LARGE: f32 = 16.0;
    pub const STATE: f32 = 30.0;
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
    /// Data samples arrive every 2 s, so 10 fps interpolation is
    /// smooth while repainting the shell 3x less than 30 fps did
    /// (audit section 2.1, biggest CPU win).
    pub const CHART_FRAME_MS: u64 = 100;
}

#[cfg(target_os = "windows")]
pub const UI_FONT: &str = "Segoe UI Variable Text";
#[cfg(not(target_os = "windows"))]
pub const UI_FONT: &str = "Noto Sans";

/// Persian UI font (issue #73): Segoe UI carries Arabic script
/// on Windows; Noto Naskh Arabic is the Linux counterpart.
#[cfg(target_os = "windows")]
pub const FA_FONT: &str = "Segoe UI";
#[cfg(not(target_os = "windows"))]
pub const FA_FONT: &str = "Noto Naskh Arabic";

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
        .bg(surface_bg())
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
        .text_size(px(scaled(type_scale::CAPTION)))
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
        .text_size(px(scaled(type_scale::CAPTION)))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(rgb(text_faint()))
        .child(label.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_preset_themes() -> Vec<(&'static str, &'static Theme)> {
        vec![
            ("fluent-dark", &DARK),
            ("fluent-light", &LIGHT),
            ("midnight", &MIDNIGHT),
            ("sepia", &SEPIA),
            ("contrast", &CONTRAST),
        ]
    }

    #[test]
    fn preset_and_scheme_ids_round_trip() {
        for preset in ThemePreset::ALL {
            assert_eq!(ThemePreset::from_id(preset.id()), Some(preset));
        }
        for scheme in TerminalScheme::ALL {
            assert_eq!(TerminalScheme::from_id(scheme.id()), Some(scheme));
        }
        assert_eq!(ThemePreset::from_id("nope"), None);
        assert_eq!(TerminalScheme::from_id("nope"), None);
    }

    #[test]
    fn every_preset_text_clears_wcag_aa_on_chrome_surfaces() {
        for (name, theme) in all_preset_themes() {
            for surface in [theme.canvas, theme.sidebar, theme.surface] {
                for text in [
                    theme.text,
                    theme.text_secondary,
                    theme.text_muted,
                    theme.text_faint,
                ] {
                    assert!(
                        contrast_ratio(text, surface) >= 4.5,
                        "{name}: text {text:#08x} on {surface:#08x} is {:.2}:1",
                        contrast_ratio(text, surface)
                    );
                }
            }
            // Focus ring is a non-text indicator: 3:1.
            assert!(
                contrast_ratio(theme.focus_ring, theme.canvas) >= 3.0,
                "{name} focus"
            );
            assert!(
                contrast_ratio(theme.focus_ring, theme.surface) >= 3.0,
                "{name} focus"
            );
            // Primary-button label on the deep accent.
            assert!(
                contrast_ratio(theme.on_accent, theme.accent_deep) >= 4.5,
                "{name}: on_accent on accent_deep is {:.2}:1",
                contrast_ratio(theme.on_accent, theme.accent_deep)
            );
        }
    }

    #[test]
    fn every_preset_status_and_metric_clears_aa() {
        // Status/metric colors render as text and chip labels, so
        // they owe the same 4.5:1 as body text on every surface,
        // including their own 14% chip tint over `surface`.
        fn blend(fg: u32, bg: u32, alpha: f64) -> u32 {
            let mix = |shift: u32| {
                let f = ((fg >> shift) & 0xff) as f64;
                let b = ((bg >> shift) & 0xff) as f64;
                (f * alpha + b * (1.0 - alpha)).round() as u32
            };
            (mix(16) << 16) | (mix(8) << 8) | mix(0)
        }
        for (name, theme) in all_preset_themes() {
            let roles = [
                theme.accent,
                theme.success,
                theme.warning,
                theme.danger,
                theme.info,
                theme.cpu,
                theme.memory,
                theme.disk,
                theme.network,
                theme.gpu,
            ];
            for role in roles {
                for surface in [
                    theme.canvas,
                    theme.sidebar,
                    theme.surface,
                    theme.raised,
                    theme.inset,
                ] {
                    assert!(
                        contrast_ratio(role, surface) >= 4.5,
                        "{name}: role {role:#08x} on {surface:#08x} is {:.2}:1",
                        contrast_ratio(role, surface)
                    );
                }
                let chip_bg = blend(role, theme.surface, 0.14);
                assert!(
                    contrast_ratio(role, chip_bg) >= 4.5,
                    "{name}: chip {role:#08x} is {:.2}:1",
                    contrast_ratio(role, chip_bg)
                );
            }
        }
    }

    #[test]
    fn every_terminal_scheme_is_readable() {
        for scheme in TerminalScheme::ALL {
            let palette = scheme.palette();
            assert!(
                contrast_ratio(palette.text, palette.background) >= 4.5,
                "{} text",
                scheme.label()
            );
            assert!(
                contrast_ratio(palette.muted, palette.background) >= 4.5,
                "{} muted",
                scheme.label()
            );
            // Chromatic ANSI colors (skip black/bright-black, which are
            // background-adjacent by design; light schemes also
            // skip the white slots 7/15): 3:1 for terminal glyphs.
            for index in (1..=7).chain(9..=15) {
                if scheme.is_light() && matches!(index, 7 | 15) {
                    continue;
                }
                assert!(
                    contrast_ratio(palette.ansi[index], palette.background) >= 3.0,
                    "{} ansi[{index}] is {:.2}:1",
                    scheme.label(),
                    contrast_ratio(palette.ansi[index], palette.background)
                );
            }
        }
    }

    #[test]
    fn ui_scale_multiplies_and_clamps() {
        set_ui_scale(1.25);
        assert_eq!(scaled(16.0), 20.0);
        set_ui_scale(9.0);
        assert_eq!(ui_scale(), 1.5);
        set_ui_scale(1.0);
        assert_eq!(scaled(16.0), 16.0);
    }

    #[test]
    fn primary_hover_and_pressed_keep_label_contrast() {
        for (name, theme) in all_preset_themes() {
            for fill in [theme.accent_deep, theme.accent_hover, theme.accent_pressed] {
                assert!(
                    contrast_ratio(theme.on_accent, fill) >= 4.5,
                    "{name}: on_accent on {fill:#08x} is {:.2}:1",
                    contrast_ratio(theme.on_accent, fill)
                );
            }
        }
    }

    #[test]
    fn glass_text_clears_aa_over_any_wallpaper() {
        // Issue #76: glass chrome over a pure-white or
        // pure-black backdrop is the worst case; body and
        // secondary text must still clear 4.5:1.
        fn blend(fg: u32, bg: u32, alpha: f64) -> u32 {
            let mix = |shift: u32| {
                let f = ((fg >> shift) & 0xff) as f64;
                let b = ((bg >> shift) & 0xff) as f64;
                (f * alpha + b * (1.0 - alpha)).round() as u32
            };
            (mix(16) << 16) | (mix(8) << 8) | mix(0)
        }
        for (name, theme) in all_preset_themes() {
            if name == "contrast" {
                continue; // never translucent
            }
            for (surface, alpha) in [
                (theme.canvas, 0.85),
                (theme.sidebar, 0.80),
                (theme.surface, 0.92),
            ] {
                for backdrop in [0xffffff, 0x000000] {
                    let bg = blend(surface, backdrop, alpha);
                    for text in [theme.text, theme.text_secondary] {
                        assert!(
                            contrast_ratio(text, bg) >= 4.5,
                            "{name}: glass text {text:#08x} on {bg:#08x} is {:.2}:1",
                            contrast_ratio(text, bg)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn glass_background_appearance_maps_honestly() {
        assert_eq!(
            glass_background_appearance(false),
            WindowBackgroundAppearance::Opaque
        );
        #[cfg(target_os = "windows")]
        assert_eq!(
            glass_background_appearance(true),
            WindowBackgroundAppearance::Blurred
        );
    }
}
