//! Agentless operations backend: snippets, Git, journal logs, network /
//! firewall state and systemd services, all over an SSH exec channel.
//!
//! Nothing is installed on the server and nothing is written there.
//! Every page works the same way:
//!
//! 1. Build a command string ([`logs::build_log_command`],
//!    [`services::build_service_action_command`]) or take a script
//!    ([`network::network_script_bytes`],
//!    [`services::services_script_bytes`]) and run it over an exec
//!    channel — scripts via [`SH_EXEC_COMMAND`] with the script bytes on
//!    stdin, exactly like the monitor collector, so the script text
//!    never appears in the server's process list.
//! 2. Feed stdout (plus stderr / exit code where a `classify_*`
//!    function asks for them) to the matching pure parser. Parsers are
//!    plain functions over `&str`, unit-tested against realistic
//!    fixtures, and they never invent data: a tool that is missing, a
//!    permission the login does not have, or a host without systemd
//!    comes back as an explicit state the UI can show honestly.
//!
//! # Injection safety
//!
//! Every value that reaches a remote shell — unit names, time filters,
//! snippet variable values are *not* shell-escaped (see
//! [`snippets::expand`]: a snippet is the user's own command) — is
//! either validated against a strict grammar
//! ([`validate_unit_name`], priority `0..=7`, line counts) or passed
//! through [`shell_escape`]. Command builders return `Result` and
//! refuse anything outside the grammar instead of trying to quote
//! their way out of it.
//!
//! # CRLF safety
//!
//! Scripts are embedded with `include_str!`; a Windows checkout with
//! `core.autocrlf` would embed CRLF and dash on the server chokes on
//! the `\r`. Always send the `*_script_bytes()` form, which strips
//! every `\r` ([`normalize_script_line_endings`]), never the raw
//! `*_SCRIPT` constant. (`.gitattributes` pins `*.sh` to LF as the
//! checkout-side half of the defense.)
//!
//! # Dependency direction
//!
//! `veyhost-ops` depends on `veyhost-core` (the [`Snippet`] type lives
//! there, beside hosts/identities, so the store and sync layers share
//! one definition) and on nothing else in the workspace — in
//! particular not on `veyhost-store` or `veyhost-ssh`. The app owns
//! the connection; this crate only builds strings and parses text.

use std::borrow::Cow;

pub mod ai;
pub mod certs;
pub mod file_tools;
pub mod git;
pub mod health;
pub mod logs;
pub mod mcp;
pub mod network;
pub mod packages;
pub mod protocols;
pub mod runbooks;
pub mod services;
pub mod snippets;
pub mod users;
pub mod web_k8s;

pub use snippets::{Snippet, SnippetVariable};

/// Exec command that runs a script fed on stdin: the login shell only
/// has to parse `exec sh` (works in sh/bash/zsh/fish/csh), then the
/// POSIX sh script arrives on stdin and EOF marks its end.
pub const SH_EXEC_COMMAND: &str = "exec sh";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpsError {
    #[error("invalid systemd unit name: {0:?}")]
    InvalidUnit(String),
    #[error("invalid value for {field}: {value:?} ({reason})")]
    InvalidValue {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
    #[error("could not parse {what}: {message}")]
    Parse { what: &'static str, message: String },
}

pub type Result<T> = std::result::Result<T, OpsError>;

/// Quote one argument for a POSIX shell: wrap in single quotes and
/// turn each embedded `'` into `'\''` (close, escaped quote, reopen).
/// Inside single quotes the shell performs no expansion at all, so
/// `$()`, backticks, `;`, `|`, newlines and globs in the value are
/// inert. Always quotes, even values that would not need it, so call
/// sites never have to decide.
pub fn shell_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Strip every carriage return from a script about to run under a
/// POSIX shell on a remote server, so CRLF (or stray CR) line endings
/// from the build machine's checkout can never reach `sh`. Borrows
/// when the script is already LF-only, the normal case.
pub fn normalize_script_line_endings(script: &str) -> Cow<'_, [u8]> {
    if script.as_bytes().contains(&b'\r') {
        Cow::Owned(script.bytes().filter(|byte| *byte != b'\r').collect())
    } else {
        Cow::Borrowed(script.as_bytes())
    }
}

/// Validate a systemd unit name (`nginx.service`, `getty@tty1.service`,
/// `dev-sda1.device`, template `foo@.service`, escaped
/// `mnt-my\x2ddata.mount`, bare `nginx`).
///
/// Allowed: ASCII letters/digits and `: - _ . @ \` — the characters
/// systemd itself allows (plus `\` for `\xNN` escapes). Rejected:
/// empty, over 255 bytes, leading `-` (would read as a flag) or `.`,
/// `..`, and anything else, which excludes every shell metacharacter
/// by construction. Builders still [`shell_escape`] the result; this
/// is defense in depth, and it also catches typos before a round trip.
pub fn validate_unit_name(unit: &str) -> Result<&str> {
    let invalid = || OpsError::InvalidUnit(unit.to_string());
    if unit.is_empty() || unit.len() > 255 {
        return Err(invalid());
    }
    if unit.starts_with('-') || unit.starts_with('.') || unit.contains("..") {
        return Err(invalid());
    }
    if !unit
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.' | '@' | '\\'))
    {
        return Err(invalid());
    }
    Ok(unit)
}

/// One `@@veyhost:<name>@@` section of a script's output. The network
/// and services scripts print a marker line before each tool's output
/// and an `@@veyhost:exit:<name>:<code>@@` marker after it, so one
/// exec round trip carries several tools and each section's failure
/// stays attributable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    /// Output lines between this marker and the next, `\r` stripped.
    pub body: String,
    /// Exit code from the section's exit marker, when the script
    /// emitted one.
    pub exit_code: Option<i32>,
}

/// Split script output into its `@@veyhost:…@@` sections. Text before
/// the first marker (login banners, MOTD noise on some setups) is
/// dropped. A section with no exit marker keeps `exit_code: None` —
/// the parser for that section decides what that means.
pub fn split_sections(output: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(marker) = line
            .strip_prefix("@@veyhost:")
            .and_then(|rest| rest.strip_suffix("@@"))
        {
            if let Some(exit) = marker.strip_prefix("exit:") {
                if let Some((name, code)) = exit.rsplit_once(':')
                    && let Ok(code) = code.parse::<i32>()
                    && let Some(section) = sections.iter_mut().rev().find(|s| s.name == name)
                {
                    section.exit_code = Some(code);
                }
                continue;
            }
            sections.push(Section {
                name: marker.to_string(),
                body: String::new(),
                exit_code: None,
            });
            continue;
        }
        if let Some(section) = sections.last_mut() {
            section.body.push_str(line);
            section.body.push('\n');
        }
    }
    sections
}

/// Look up one section by name.
pub fn section<'a>(sections: &'a [Section], name: &str) -> Option<&'a Section> {
    sections.iter().find(|s| s.name == name)
}

/// True when stderr/stdout text says the login lacked permission —
/// shared by the log, network and service classifiers. Matches the
/// phrasings systemd, journalctl, ufw, nft and iptables actually use.
pub(crate) fn looks_like_permission_denied(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "permission denied",
        "operation not permitted",
        "access denied",
        "interactive authentication required",
        "authentication is required",
        "you need to be root",
        "must be root",
        "not seeing messages from other users",
        "failed to open files",
        "authorization failed",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// True when the text says systemd is not running / not present.
pub(crate) fn looks_like_no_systemd(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "has not been booted with systemd",
        "failed to connect to bus",
        "no such file or directory", // /run/systemd/system, journal socket
        "command not found",
        "no journal files were found",
        "systemd is not running",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_escape_neutralizes_metacharacters() {
        assert_eq!(shell_escape("nginx.service"), "'nginx.service'");
        assert_eq!(shell_escape(""), "''");
        assert_eq!(shell_escape("a'b"), "'a'\\''b'");
        assert_eq!(
            shell_escape("$(reboot); `id` | cat /etc/passwd"),
            "'$(reboot); `id` | cat /etc/passwd'"
        );
        assert_eq!(shell_escape("line1\nline2"), "'line1\nline2'");
    }

    #[test]
    fn unit_name_validation() {
        for ok in [
            "nginx",
            "nginx.service",
            "getty@tty1.service",
            "foo@.service",
            "dev-sda1.device",
            "mnt-my\\x2ddata.mount",
            "systemd-journald.service",
            "a:b.service",
        ] {
            assert_eq!(validate_unit_name(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "-rf",
            "--help",
            ".hidden.service",
            "a..b",
            "nginx; reboot",
            "nginx$(reboot)",
            "nginx service",
            "nginx|cat",
            "nginx\nreboot",
            "nginx'quote",
            "nginx\"quote",
            "/etc/passwd",
        ] {
            assert!(validate_unit_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_unit_name(&"a".repeat(256)).is_err());
    }

    #[test]
    fn script_line_endings_strip_every_cr() {
        assert_eq!(
            normalize_script_line_endings("echo hi\n").as_ref(),
            b"echo hi\n"
        );
        assert_eq!(
            normalize_script_line_endings("echo hi\r\nls\rcat\r\n").as_ref(),
            b"echo hi\nlscat\n"
        );
    }

    #[test]
    fn sections_split_with_exit_codes_and_crlf() {
        let output = "banner noise\r\n@@veyhost:one@@\r\nfirst\r\nsecond\n@@veyhost:exit:one:0@@\n@@veyhost:two@@\nonly\n";
        let sections = split_sections(output);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].name, "one");
        assert_eq!(sections[0].body, "first\nsecond\n");
        assert_eq!(sections[0].exit_code, Some(0));
        assert_eq!(sections[1].body, "only\n");
        assert_eq!(sections[1].exit_code, None);
        assert!(split_sections("no markers\n").is_empty());
    }
}
