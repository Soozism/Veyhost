//! Distro tiles (issue #35): a minimal redraw of the distro's
//! logo — white glyph on the brand-coloured rounded square —
//! shown on host grid/list cards, sidebar rows and the
//! inspector, so a server's OS is recognisable at a glance the
//! way Termius shows it. The glyphs are simplified paths drawn
//! for this app (Debian swirl, Ubuntu circle of friends, Arch A,
//! Fedora f, …), used nominatively to identify the detected OS;
//! see docs/design.md. Unknown hosts keep the default
//! server-icon tile.
//!
//! GPUI paints SVG as a monochrome alpha mask tinted by
//! `text_color`, so each glyph is a single-colour shape; the
//! tile supplies the brand colour behind it.
//!
//! The hex values below are the one documented exception to
//! "raw colours live in theme.rs": distro brand colours are
//! external facts, not theme roles, and they must not shift with
//! the light/dark theme. `scripts/check-tokens.sh` allowlists
//! this file by name; every other colour here still comes from
//! theme tokens.

use gpui::{Div, div, prelude::*, px, rgb, svg};
use gpui_kit_assets::IconName;
use veyhost_core::{DistroFamily, DistroInfo};

use crate::theme::*;

/// Brand colour + minimal logo glyph (24×24 viewBox, white
/// shapes; GPUI tints the alpha mask) per family. Colours are
/// the distros' published brand colours, darkened where the
/// published value would not carry a white glyph.
fn brand(family: DistroFamily) -> Option<(u32, &'static str)> {
    Some(match family {
        // Circle of friends: ring with three friends around it.
        DistroFamily::Ubuntu => (
            0xe95420,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#fff" fill-rule="evenodd" d="M12 4.4a7.6 7.6 0 1 0 0 15.2 7.6 7.6 0 0 0 0-15.2Zm0 2.7a4.9 4.9 0 1 1 0 9.8 4.9 4.9 0 0 1 0-9.8Z"/><circle cx="17" cy="4.8" r="2.1" fill="#fff"/><circle cx="3.2" cy="12.8" r="2.1" fill="#fff"/><circle cx="15.7" cy="20" r="2.1" fill="#fff"/></svg>"##,
        ),
        // The swirl: a spiral winding in from the top right.
        DistroFamily::Debian => (
            0xa80030,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" d="M20.6 3.6c-1.2.6-2.3 1.2-3.1 2L19.2 7.8 19.9 10.4 19.9 13 19 15.4 17.4 17.3 15.4 18.6 13.1 19.1 10.9 18.9 8.9 18 7.4 16.5 6.5 14.7 6.2 12.8 6.5 11 7.4 9.4 8.7 8.2 10.2 7.6 11.8 7.5 13.2 7.9 14.4 8.7 15.3 9.8 15.7 11 15.6 12.2 15.2 13.3 14.5 14.1 13.6 14.7 12.7 14.8 11.8 14.7 11.1 14.3 10.7 13.7"/></svg>"##,
        ),
        // Four interlocking segments around a diamond centre.
        DistroFamily::CentOs => (
            0x932279,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="#fff"><path d="M12 2.6 15.2 7 12 10.2 8.8 7Z"/><path d="M21.4 12 17 15.2 13.8 12 17 8.8Z"/><path d="M12 21.4 8.8 17 12 13.8 15.2 17Z"/><path d="M2.6 12 7 8.8 10.2 12 7 15.2Z"/></g></svg>"##,
        ),
        // The red hat: crown over a wide brim.
        DistroFamily::Rhel => (
            0xcc0000,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="#fff"><path d="M7 15.2C7 9.8 9 5.8 12 5.8s5 4 5 9.4Z"/><path d="M2.6 16.4c4.4-1.7 14.4-1.7 18.8 0-3.8 2.5-15 2.5-18.8 0Z"/></g></svg>"##,
        ),
        // Mountain peaks inside a ring.
        DistroFamily::Rocky => (
            0x0a7a5c,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9.3" fill="none" stroke="#fff" stroke-width="1.9"/><path fill="#fff" d="M5.6 17.4 10 9.6l2.6 4 1.9-2.6 3.9 6.4Z"/></svg>"##,
        ),
        // Stylised A with the dot between its legs.
        DistroFamily::Alma => (
            0x0f4266,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#fff" d="M12 3.4 20.6 20.4h-3.7L12 10.4l-4.9 10H3.4Z"/><circle cx="12" cy="16.8" r="1.9" fill="#fff"/></svg>"##,
        ),
        // The f with its crossbar and lower loop.
        DistroFamily::Fedora => (
            0x3c6eb4,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="2.7" stroke-linecap="round"><path d="M16.8 5.4C14.2 3.7 10.8 5 10.8 8.2v12.4"/><path d="M7.6 11h7.2"/><path d="M10.8 15.8c2.2 2.4 5.8 2.1 7.4-.4"/></g></svg>"##,
        ),
        // The A, legs apart, arch cut out of the middle.
        DistroFamily::Arch => (
            0x1793d1,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#fff" fill-rule="evenodd" d="M12 2.6 21.2 20.8h-4.3L12 10.6l-4.9 10.2H2.8Zm0 11.8 2.3 6.4H9.7Z"/></svg>"##,
        ),
        // Twin peaks, the taller one snow-notched.
        DistroFamily::Alpine => (
            0x0d597f,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#fff" fill-rule="evenodd" d="M2.4 19.6 10 6.2l4.4 7.6 2-3.2 5.2 9Zm7.6-9.2 1.5 2.6-1.5.9-1.4-.9Z"/></svg>"##,
        ),
        // Geeko in miniature: arched back, curled tail.
        DistroFamily::Suse => (
            0x0c7a5c,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="2.5" stroke-linecap="round"><path d="M6.4 12.6C9 7.8 15.4 5.6 20.2 7.6"/><path d="M14.6 11.4c1.9 2.4 1.4 5.8-1 7.6-2.2 1.7-5.6 1.2-7.4-1-1.6-2-1.2-5 .8-6.6 1.8-1.5 4.6-1.1 6.2.7"/></g><circle cx="18.6" cy="6.4" r="1.7" fill="#fff"/></svg>"##,
        ),
        // Four window panes.
        DistroFamily::Windows => (
            0x0078d4,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="#fff"><rect x="3.6" y="4.4" width="7.6" height="7.2"/><rect x="12.8" y="4.4" width="7.6" height="7.2"/><rect x="3.6" y="12.4" width="7.6" height="7.2"/><rect x="12.8" y="12.4" width="7.6" height="7.2"/></g></svg>"##,
        ),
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
        Some((color, glyph)) => base.bg(rgb(color)).border_color(tint(color, 0.55)).child(
            svg()
                .data(glyph.as_bytes())
                .size(px(size * 0.78))
                .flex_shrink_0()
                .text_color(rgb(on_accent())),
        ),
        None => base
            .bg(tint(accent(), 0.14))
            .border_color(tint(accent(), 0.3))
            .child(icon(IconName::Server, size * 0.5, accent())),
    }
}
