//! Distro tiles (issue #35): a drawn letter tile in the distro's
//! brand colour, shown on host grid/list cards, sidebar rows and
//! the inspector. No trademarked logo assets are bundled — the
//! tile is a monogram on a brand-coloured rounded square, drawn
//! with the same tokens/radii as every other tile in the shell.
//!
//! The hex values below are the one documented exception to
//! "raw colours live in theme.rs": distro brand colours are
//! external facts, not theme roles, and they must not shift with
//! the light/dark theme. `scripts/check-tokens.sh` allowlists
//! this file by name; every other colour here still comes from
//! theme tokens.

use gpui::{Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use veyhost_core::{DistroFamily, DistroInfo};

use crate::theme::*;

/// Brand colour + monogram per family. Colours are the distros'
/// published brand colours, darkened where the published value
/// would not carry white text (Fedora/SUSE light variants).
fn brand(family: DistroFamily) -> Option<(u32, &'static str)> {
    Some(match family {
        DistroFamily::Ubuntu => (0xe95420, "U"),  // Ubuntu orange
        DistroFamily::Debian => (0xa80030, "D"),  // Debian red
        DistroFamily::CentOs => (0x932279, "Ce"), // CentOS purple
        DistroFamily::Rhel => (0xcc0000, "RH"),   // Red Hat red
        DistroFamily::Rocky => (0x10b981, "Ro"),  // Rocky green
        DistroFamily::Alma => (0x0f4266, "Al"),   // AlmaLinux blue
        DistroFamily::Fedora => (0x294172, "F"),  // Fedora dark blue
        DistroFamily::Arch => (0x1793d1, "Ar"),   // Arch blue
        DistroFamily::Alpine => (0x0d597f, "Ap"), // Alpine blue
        DistroFamily::Suse => (0x0c7a5c, "S"),    // SUSE green, darkened
        DistroFamily::Windows => (0x0078d4, "W"), // Windows blue
        DistroFamily::Unknown => return None,
    })
}

/// Human label for a detected distro: the pretty name as reported,
/// else the id. `None` when nothing was detected — surfaces say
/// "not detected" honestly instead of inventing an OS.
pub(crate) fn distro_label(distro: Option<&DistroInfo>) -> Option<String> {
    let distro = distro?;
    if !distro.pretty_name.trim().is_empty() {
        Some(distro.pretty_name.clone())
    } else if !distro.id.trim().is_empty() {
        Some(distro.id.clone())
    } else {
        None
    }
}

/// The tile itself, `size` px square. Unknown/undetected hosts get
/// the default server-icon tile the shell always had.
pub(crate) fn distro_tile(distro: Option<&DistroInfo>, size: f32) -> Div {
    let base = div()
        .flex()
        .items_center()
        .justify_center()
        .size(px(size))
        .flex_shrink_0()
        .rounded(px(radius::CONTROL))
        .border_1();
    match distro.and_then(|d| brand(d.family())) {
        Some((color, monogram)) => base
            .bg(rgb(color))
            .border_color(tint(color, 0.55))
            .text_size(px(size * 0.42))
            .font_weight(FontWeight::BOLD)
            .text_color(rgb(on_accent()))
            .child(monogram),
        None => base
            .bg(tint(accent(), 0.14))
            .border_color(tint(accent(), 0.3))
            .child(icon(IconName::Server, size * 0.5, accent())),
    }
}
