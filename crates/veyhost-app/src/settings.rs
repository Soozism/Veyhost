//! Persisted appearance settings (issues #36/#37).
//!
//! Appearance is not a secret, so it lives in a plain `key=value`
//! file next to the encrypted vault instead of inside it: the theme
//! must apply on the unlock gate too, before any password is typed.
//! Parsing is tolerant — unknown keys and malformed lines are
//! ignored, missing keys keep their defaults — so a hand-edited or
//! future-version file never breaks startup.

use std::path::{Path, PathBuf};

use crate::i18n::Language;
use crate::theme::{TerminalCursor, TerminalFont, TerminalScheme, ThemePreset};

/// Dark/light/system preference for the Fluent preset. Kept as its
/// own type so this module does not depend on the shell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemePref {
    Dark,
    Light,
    System,
}

impl ThemePref {
    pub fn id(self) -> &'static str {
        match self {
            ThemePref::Dark => "dark",
            ThemePref::Light => "light",
            ThemePref::System => "system",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "dark" => Some(ThemePref::Dark),
            "light" => Some(ThemePref::Light),
            "system" => Some(ThemePref::System),
            _ => None,
        }
    }
}

/// Persisted window geometry (issue #74). Position may be
/// negative (multi-monitor); size is clamped on restore.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct WindowState {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub maximized: bool,
}

impl WindowState {
    pub fn clamped(self) -> Self {
        Self {
            width: self.width.clamp(880.0, 3840.0),
            height: self.height.clamp(560.0, 2160.0),
            ..self
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct AppearanceSettings {
    pub theme_pref: ThemePref,
    pub preset: ThemePreset,
    pub terminal_scheme: TerminalScheme,
    pub glass: bool,
    pub language: Language,
    pub window: Option<WindowState>,
    pub terminal_font: TerminalFont,
    pub terminal_font_size: u8,
    pub terminal_cursor: TerminalCursor,
    pub ui_scale: u8,
    /// Fleet alert thresholds, percent (issue #13).
    pub alert_cpu_percent: u8,
    pub alert_memory_percent: u8,
    pub alert_disk_percent: u8,
    /// Stay signed in across restarts (device-local preference;
    /// the secret itself lives in the OS credential store).
    pub stay_signed_in: bool,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_pref: ThemePref::Dark,
            preset: ThemePreset::Fluent,
            terminal_scheme: TerminalScheme::OneDark,
            glass: false,
            language: Language::English,
            window: None,
            terminal_font: TerminalFont::Default,
            terminal_font_size: 13,
            terminal_cursor: TerminalCursor::Auto,
            ui_scale: 100,
            alert_cpu_percent: 90,
            alert_memory_percent: 90,
            alert_disk_percent: 85,
            stay_signed_in: true,
        }
    }
}

impl AppearanceSettings {
    pub fn parse(text: &str) -> Self {
        let mut settings = Self::default();
        let (mut wx, mut wy, mut ww, mut wh, mut wmax) = (None, None, None, None, false);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "theme_pref" => {
                    if let Some(pref) = ThemePref::from_id(value) {
                        settings.theme_pref = pref;
                    }
                }
                "preset" => {
                    if let Some(preset) = ThemePreset::from_id(value) {
                        settings.preset = preset;
                    }
                }
                "terminal_scheme" => {
                    if let Some(scheme) = TerminalScheme::from_id(value) {
                        settings.terminal_scheme = scheme;
                    }
                }
                "language" => {
                    if let Some(language) = Language::from_id(value) {
                        settings.language = language;
                    }
                }
                "glass" => match value {
                    "on" | "true" | "1" => settings.glass = true,
                    "off" | "false" | "0" => settings.glass = false,
                    _ => {}
                },
                "terminal_font" => {
                    if let Some(font) = TerminalFont::from_id(value) {
                        settings.terminal_font = font;
                    }
                }
                "terminal_font_size" => {
                    if let Ok(size) = value.parse::<u8>() {
                        settings.terminal_font_size = size.clamp(10, 20);
                    }
                }
                "terminal_cursor" => {
                    if let Some(cursor) = TerminalCursor::from_id(value) {
                        settings.terminal_cursor = cursor;
                    }
                }
                "ui_scale" => {
                    if let Ok(scale) = value.parse::<u8>()
                        && [90, 100, 110, 125].contains(&scale)
                    {
                        settings.ui_scale = scale;
                    }
                }
                "alert_cpu_percent" => {
                    if let Ok(v) = value.parse::<u8>() {
                        settings.alert_cpu_percent = v.clamp(50, 100);
                    }
                }
                "alert_memory_percent" => {
                    if let Ok(v) = value.parse::<u8>() {
                        settings.alert_memory_percent = v.clamp(50, 100);
                    }
                }
                "alert_disk_percent" => {
                    if let Ok(v) = value.parse::<u8>() {
                        settings.alert_disk_percent = v.clamp(50, 100);
                    }
                }
                "stay_signed_in" => match value {
                    "on" | "true" | "1" => settings.stay_signed_in = true,
                    "off" | "false" | "0" => settings.stay_signed_in = false,
                    _ => {}
                },
                "window_x" => wx = value.parse().ok(),
                "window_y" => wy = value.parse().ok(),
                "window_w" => ww = value.parse().ok(),
                "window_h" => wh = value.parse().ok(),
                "window_maximized" => wmax = matches!(value, "on" | "true" | "1"),
                _ => {}
            }
        }
        if let (Some(x), Some(y), Some(width), Some(height)) = (wx, wy, ww, wh) {
            settings.window = Some(
                WindowState {
                    x,
                    y,
                    width,
                    height,
                    maximized: wmax,
                }
                .clamped(),
            );
        }
        settings
    }

    pub fn serialize(&self) -> String {
        let window = match self.window {
            Some(w) => format!(
                "window_x={}\nwindow_y={}\nwindow_w={}\nwindow_h={}\nwindow_maximized={}\n",
                w.x,
                w.y,
                w.width,
                w.height,
                if w.maximized { "on" } else { "off" }
            ),
            None => String::new(),
        };
        format!(
            "# Veyhost appearance settings (issues #36/#37). Safe to hand-edit;\n\
             # unknown keys are ignored.\n\
             theme_pref={}\n\
             preset={}\n\
             terminal_scheme={}\n\
             glass={}\n\
             language={}\n\
             terminal_font={}\n\
             terminal_font_size={}\n\
             terminal_cursor={}\n\
             ui_scale={}\n\
             alert_cpu_percent={}\n\
             alert_memory_percent={}\n\
             alert_disk_percent={}\n\
             stay_signed_in={}\n{window}",
            self.theme_pref.id(),
            self.preset.id(),
            self.terminal_scheme.id(),
            if self.glass { "on" } else { "off" },
            self.language.id(),
            self.terminal_font.id(),
            self.terminal_font_size,
            self.terminal_cursor.id(),
            self.ui_scale,
            self.alert_cpu_percent,
            self.alert_memory_percent,
            self.alert_disk_percent,
            if self.stay_signed_in { "on" } else { "off" },
        )
    }

    /// Alert thresholds for the fleet engine (issue #13).
    pub fn alert_thresholds(&self) -> veyhost_monitor::fleet::AlertThresholds {
        veyhost_monitor::fleet::AlertThresholds {
            cpu_percent: f64::from(self.alert_cpu_percent),
            memory_percent: f64::from(self.alert_memory_percent),
            disk_percent: f64::from(self.alert_disk_percent),
            hysteresis_percent: 5.0,
        }
    }

    /// Load from `path`; any error (missing file included) yields
    /// the defaults rather than blocking startup.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    /// Save via a sibling temp file + rename so a crash mid-write
    /// cannot truncate the previous settings.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("settings.tmp");
        std::fs::write(&tmp, self.serialize())?;
        std::fs::rename(&tmp, path)
    }
}

/// `appearance.settings` next to the vault file in `data_dir`.
pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("appearance.settings")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_field() {
        let settings = AppearanceSettings {
            theme_pref: ThemePref::System,
            preset: ThemePreset::Midnight,
            terminal_scheme: TerminalScheme::TokyoNight,
            glass: true,
            language: Language::Persian,
            terminal_font: TerminalFont::JetBrainsMono,
            terminal_font_size: 15,
            terminal_cursor: TerminalCursor::Beam,
            ui_scale: 125,
            alert_cpu_percent: 80,
            alert_memory_percent: 75,
            alert_disk_percent: 70,
            stay_signed_in: false,
            window: Some(WindowState {
                x: -100.0,
                y: 50.0,
                width: 1600.0,
                height: 1000.0,
                maximized: true,
            }),
        };
        assert_eq!(AppearanceSettings::parse(&settings.serialize()), settings);
    }

    #[test]
    fn alert_thresholds_clamp_and_default() {
        let settings = AppearanceSettings::parse(
            "alert_cpu_percent=10\nalert_memory_percent=95\nalert_disk_percent=banana\n",
        );
        assert_eq!(settings.alert_cpu_percent, 50);
        assert_eq!(settings.alert_memory_percent, 95);
        assert_eq!(settings.alert_disk_percent, 85);
        assert_eq!(settings.alert_thresholds().cpu_percent, 50.0);
    }

    #[test]
    fn defaults_match_the_original_look() {
        let settings = AppearanceSettings::parse("");
        assert_eq!(settings, AppearanceSettings::default());
        assert_eq!(settings.preset, ThemePreset::Fluent);
        assert!(!settings.glass);
    }

    #[test]
    fn tolerant_of_garbage_and_unknown_keys() {
        let settings = AppearanceSettings::parse(
            "# comment\nnonsense line\npreset=sepia\nfuture_key=whatever\nglass=maybe\n\
             terminal_scheme=gruvbox-dark\ntheme_pref=light\n",
        );
        assert_eq!(settings.preset, ThemePreset::Sepia);
        assert_eq!(settings.terminal_scheme, TerminalScheme::GruvboxDark);
        assert_eq!(settings.theme_pref, ThemePref::Light);
        assert!(!settings.glass, "invalid glass value keeps the default");
    }

    #[test]
    fn save_and_load_through_disk() {
        let dir =
            std::env::temp_dir().join(format!("veyhost-appearance-test-{}", std::process::id()));
        let path = settings_path(&dir);
        let settings = AppearanceSettings {
            glass: true,
            preset: ThemePreset::Contrast,
            ..AppearanceSettings::default()
        };
        settings.save(&path).expect("save");
        assert_eq!(AppearanceSettings::load(&path), settings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_loads_defaults() {
        let path = Path::new("/nonexistent/veyhost/appearance.settings");
        assert_eq!(
            AppearanceSettings::load(path),
            AppearanceSettings::default()
        );
    }
}
