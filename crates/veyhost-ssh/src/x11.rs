//! X11 forwarding for interactive shells (issue #104), split
//! out of the `lib.rs` god object (issue #79): display parsing
//! and the `xauth` cookie lookup. The crate root re-exports the
//! public names, so `veyhost_ssh::{X11Params, …}` is unchanged.

use crate::{Result, SshError};

/// X11 forwarding for interactive shells (issue #104). The
/// local display comes from `$DISPLAY` (default `:0`; on Windows
/// that means a local X server such as VcXsrv on localhost:6000).
/// `trusted` mirrors `ssh -Y` (real cookie, full access);
/// untrusted (`-X`) asks `xauth generate` for a SECURITY-
/// extension cookie and refuses if that is unavailable rather
/// than silently upgrading to trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Params {
    pub trusted: bool,
    /// Local display to forward (issue #31 host setting); falls
    /// back to `$DISPLAY` / `:0` when the host setting is empty
    /// or unparseable.
    pub display: X11Display,
}

/// Parsed local X display: host (empty = local) + display number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Display {
    pub host: String,
    pub display: u32,
    pub screen: u32,
}

pub fn parse_x11_display(text: &str) -> Option<X11Display> {
    let text = text.trim();
    let (host, rest) = text.rsplit_once(':')?;
    let mut parts = rest.split('.');
    let display: u32 = parts.next()?.parse().ok()?;
    let screen: u32 = match parts.next() {
        Some(screen) => screen.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        return None;
    }
    Some(X11Display {
        host: host.to_string(),
        display,
        screen,
    })
}

pub fn local_x11_display() -> X11Display {
    std::env::var("DISPLAY")
        .ok()
        .and_then(|d| parse_x11_display(&d))
        .unwrap_or(X11Display {
            host: String::new(),
            display: 0,
            screen: 0,
        })
}

/// Extract the MIT-MAGIC-COOKIE-1 value from `xauth list` output.
pub fn parse_xauth_cookie(output: &str) -> Option<String> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3
            && fields[1] == "MIT-MAGIC-COOKIE-1"
            && fields[2].len() == 32
            && fields[2].chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(fields[2].to_string());
        }
    }
    None
}

fn xauth_display_name(display: &X11Display) -> String {
    if display.host.is_empty() {
        format!(":{}", display.display)
    } else {
        format!("{}:{}", display.host, display.display)
    }
}

/// The app is a GUI-subsystem process with no console of its own:
/// spawning a console program without `CREATE_NO_WINDOW` makes
/// Windows allocate a brand-new visible cmd window for the child,
/// which flashes open and shut on every call.
fn no_console_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

fn xauth_list_cookie(display: &X11Display) -> Option<String> {
    let mut cmd = std::process::Command::new("xauth");
    no_console_window(&mut cmd);
    let output = cmd
        .args(["list", &xauth_display_name(display)])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_xauth_cookie(&String::from_utf8_lossy(&output.stdout))
}

/// Cookie to present in the x11-req. Trusted: the real cookie
/// when xauth knows one, else a placeholder for auth-less local
/// servers (VcXsrv default). Untrusted: `xauth generate …
/// untrusted` must succeed, else refuse.
pub(crate) fn x11_cookie(display: &X11Display, trusted: bool) -> Result<String> {
    if trusted {
        if let Some(cookie) = xauth_list_cookie(display) {
            return Ok(cookie);
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mixed = nanos ^ ((std::process::id() as u128) << 64) ^ nanos.rotate_left(37);
        return Ok(format!("{mixed:032x}"));
    }
    let mut cmd = std::process::Command::new("xauth");
    no_console_window(&mut cmd);
    let generated = cmd
        .args([
            "generate",
            &xauth_display_name(display),
            ".",
            "untrusted",
            "timeout",
            "0",
        ])
        .output();
    match generated {
        Ok(output) if output.status.success() => xauth_list_cookie(display).ok_or_else(|| {
            SshError::InvalidConfig(
                "xauth generated an untrusted cookie but listing it failed; \
                 enable trusted X11 for this host or fix xauth"
                    .into(),
            )
        }),
        _ => Err(SshError::InvalidConfig(
            "untrusted X11 needs `xauth generate` (xauth not found or refused); \
             install xauth or enable trusted X11 for this host"
                .into(),
        )),
    }
}
