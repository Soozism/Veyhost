//! Persisted appearance settings (issues #36/#37).
//!
//! Appearance is not a secret, so it lives in a plain `key=value`
//! file next to the encrypted vault instead of inside it: the theme
//! must apply on the unlock gate too, before any password is typed.
//! Parsing is tolerant — unknown keys and malformed lines are
//! ignored, missing keys keep their defaults — so a hand-edited or
//! future-version file never breaks startup.

use std::path::{Path, PathBuf};

use crate::theme::{TerminalScheme, ThemePreset};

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AppearanceSettings {
    pub theme_pref: ThemePref,
    pub preset: ThemePreset,
    pub terminal_scheme: TerminalScheme,
    pub glass: bool,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_pref: ThemePref::Dark,
            preset: ThemePreset::Fluent,
            terminal_scheme: TerminalScheme::OneDark,
            glass: false,
        }
    }
}

impl AppearanceSettings {
    pub fn parse(text: &str) -> Self {
        let mut settings = Self::default();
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
                "glass" => match value {
                    "on" | "true" | "1" => settings.glass = true,
                    "off" | "false" | "0" => settings.glass = false,
                    _ => {}
                },
                _ => {}
            }
        }
        settings
    }

    pub fn serialize(&self) -> String {
        format!(
            "# Veyhost appearance settings (issues #36/#37). Safe to hand-edit;\n\
             # unknown keys are ignored.\n\
             theme_pref={}\n\
             preset={}\n\
             terminal_scheme={}\n\
             glass={}\n",
            self.theme_pref.id(),
            self.preset.id(),
            self.terminal_scheme.id(),
            if self.glass { "on" } else { "off" },
        )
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
        };
        assert_eq!(AppearanceSettings::parse(&settings.serialize()), settings);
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
