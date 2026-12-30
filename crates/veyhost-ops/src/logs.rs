//! Journal logs via `journalctl -o json`.
//!
//! [`build_log_command`] turns a [`LogQuery`] into one command string
//! for an exec channel; [`parse_log_line`] / [`parse_log_lines`] turn
//! its stdout into [`LogEntry`]s. With `follow: true` the command
//! streams (`-f`): feed each complete line to [`parse_log_line`] as it
//! arrives and buffer a trailing partial line yourself — a partial
//! line parses as `None`, never as a half entry.
//!
//! Failure is classified, not hidden: a host without systemd, a login
//! that may not read the system journal, and a filter that matched
//! nothing are three different UI states ([`LogFailure`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{OpsError, Result, looks_like_no_systemd, looks_like_permission_denied, shell_escape};

/// What to ask journalctl for. `Default` = last 200 entries, all
/// units, all priorities, not following.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQuery {
    /// Unit filter (`-u`); validated by [`crate::validate_unit_name`].
    pub unit: Option<String>,
    /// Minimum severity kept, syslog priority `0` (emerg) ..= `7`
    /// (debug): `Some(3)` = err and worse. Passed as `-p <n>`, which
    /// journalctl reads as "this priority and above".
    pub priority: Option<u8>,
    /// `--since` value in journalctl's own syntax (`"today"`,
    /// `"-1h"`, `"2026-12-28 09:00:00"`). Free-form because
    /// journalctl's grammar is the spec; shell-escaped, control
    /// characters rejected.
    pub since: Option<String>,
    /// `--until` value, same syntax as `since`.
    pub until: Option<String>,
    /// `-n`: how many of the most recent matching entries. `1..=100_000`.
    pub lines: u32,
    /// `-f`: keep streaming new entries after the backlog. The caller
    /// owns stopping it (close the exec channel).
    pub follow: bool,
}

impl Default for LogQuery {
    fn default() -> Self {
        Self {
            unit: None,
            priority: None,
            since: None,
            until: None,
            lines: 200,
            follow: false,
        }
    }
}

fn validate_time_filter(field: &'static str, value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 64 || value.chars().any(|c| c.is_control()) {
        return Err(OpsError::InvalidValue {
            field,
            value: value.to_string(),
            reason: "must be a journalctl time like \"today\", \"-1h\" or \"2026-12-28 09:00\"",
        });
    }
    Ok(())
}

/// Build the journalctl command for `query`.
///
/// Always `-o json --no-pager` (machine-readable, never a pager on an
/// exec channel). Every interpolated value is validated and/or
/// [`shell_escape`]d, so a unit named `x; reboot` is an `Err` here,
/// not a second command on the server.
pub fn build_log_command(query: &LogQuery) -> Result<String> {
    if query.lines == 0 || query.lines > 100_000 {
        return Err(OpsError::InvalidValue {
            field: "lines",
            value: query.lines.to_string(),
            reason: "must be between 1 and 100000",
        });
    }
    let mut cmd = String::from("journalctl -o json --no-pager");
    cmd.push_str(&format!(" -n {}", query.lines));
    if let Some(unit) = &query.unit {
        cmd.push_str(&format!(
            " -u {}",
            shell_escape(crate::validate_unit_name(unit)?)
        ));
    }
    if let Some(priority) = query.priority {
        if priority > 7 {
            return Err(OpsError::InvalidValue {
                field: "priority",
                value: priority.to_string(),
                reason: "syslog priority must be 0 (emerg) to 7 (debug)",
            });
        }
        cmd.push_str(&format!(" -p {priority}"));
    }
    if let Some(since) = &query.since {
        validate_time_filter("since", since)?;
        cmd.push_str(&format!(" --since {}", shell_escape(since)));
    }
    if let Some(until) = &query.until {
        validate_time_filter("until", until)?;
        cmd.push_str(&format!(" --until {}", shell_escape(until)));
    }
    if query.follow {
        cmd.push_str(" -f");
    }
    Ok(cmd)
}

/// Common log files offered beside the journal (issue #15).
/// Hosts without systemd still have these; opening one rides the
/// same exec channel (`tail`), which is the SFTP-equivalent read
/// without transferring the whole file.
pub const COMMON_LOG_FILES: [&str; 8] = [
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/kern.log",
    "/var/log/dmesg",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
];

/// Build a `tail` command for one log file. The path must be an
/// absolute `/var/log/…` path with no traversal or shell
/// metacharacters; `follow` streams with `tail -F` (survives
/// log rotation). Compressed rotations (`.gz`) are read with
/// `zcat | tail` and cannot follow.
pub fn build_log_file_command(path: &str, lines: u32, follow: bool) -> Result<String> {
    if lines == 0 || lines > 100_000 {
        return Err(OpsError::InvalidValue {
            field: "lines",
            value: lines.to_string(),
            reason: "must be between 1 and 100000",
        });
    }
    let ok = path.starts_with("/var/log/")
        && path.len() <= 255
        && !path.contains("..")
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'));
    if !ok {
        return Err(OpsError::InvalidValue {
            field: "log file",
            value: path.to_string(),
            reason: "expected an absolute /var/log/ path",
        });
    }
    if let Some(stripped) = path.strip_suffix(".gz") {
        let _ = stripped;
        if follow {
            return Err(OpsError::InvalidValue {
                field: "log file",
                value: path.to_string(),
                reason: "compressed rotations cannot be followed",
            });
        }
        return Ok(format!(
            "zcat {} 2>&1 | tail -n {lines}",
            shell_escape(path)
        ));
    }
    Ok(format!(
        "tail -n {lines}{} {} 2>&1",
        if follow { " -F" } else { "" },
        shell_escape(path)
    ))
}

/// One journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    /// Syslog priority `0` (emerg) ..= `7` (debug); `6` (info) when
    /// the entry carried none.
    pub priority: u8,
    /// `_SYSTEMD_UNIT`, falling back to `UNIT`, then
    /// `SYSLOG_IDENTIFIER` (kernel / non-unit messages).
    pub unit: Option<String>,
    pub message: String,
    pub pid: Option<u32>,
    /// `__CURSOR`, for de-duplicating a follow stream against the
    /// backlog. Opaque; never parse it.
    pub cursor: Option<String>,
}

impl LogEntry {
    /// `emerg`/`alert`/`crit`/`err`/`warning`/`notice`/`info`/`debug`.
    pub fn priority_label(&self) -> &'static str {
        priority_label(self.priority)
    }
}

pub fn priority_label(priority: u8) -> &'static str {
    match priority {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        _ => "debug",
    }
}

fn field_str<'a>(value: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

/// `MESSAGE` is a string normally, but journalctl emits an array of
/// byte values when the message is not valid UTF-8. Decode lossily
/// rather than dropping the entry.
fn message_text(value: &serde_json::Value) -> String {
    match value.get("MESSAGE") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(bytes)) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    }
}

/// Parse one `journalctl -o json` line. `None` for blank, malformed
/// or partial (truncated mid-stream) lines and for lines without a
/// usable `__REALTIME_TIMESTAMP` — callers streaming with `-f` buffer
/// until the newline, then retry.
pub fn parse_log_line(line: &str) -> Option<LogEntry> {
    let line = line.trim().strip_suffix('\r').unwrap_or(line.trim());
    if line.is_empty() || !line.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let micros: i64 = field_str(&value, "__REALTIME_TIMESTAMP")?.parse().ok()?;
    let timestamp = DateTime::from_timestamp_micros(micros)?;
    let priority = field_str(&value, "PRIORITY")
        .and_then(|p| p.parse::<u8>().ok())
        .filter(|p| *p <= 7)
        .unwrap_or(6);
    let unit = field_str(&value, "_SYSTEMD_UNIT")
        .or_else(|| field_str(&value, "UNIT"))
        .or_else(|| field_str(&value, "SYSLOG_IDENTIFIER"))
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    Some(LogEntry {
        timestamp,
        priority,
        unit,
        message: message_text(&value),
        pid: field_str(&value, "_PID").and_then(|p| p.parse().ok()),
        cursor: field_str(&value, "__CURSOR").map(str::to_string),
    })
}

/// Result of parsing a whole (non-follow) response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogParse {
    pub entries: Vec<LogEntry>,
    /// Non-blank lines that were not usable journal JSON (partial
    /// final line, interleaved warnings). Counted, never silently
    /// merged into entries.
    pub skipped: usize,
}

pub fn parse_log_lines(output: &str) -> LogParse {
    let mut parse = LogParse::default();
    for line in output.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_log_line(line) {
            Some(entry) => parse.entries.push(entry),
            None => parse.skipped += 1,
        }
    }
    parse
}

/// Why a log query produced no entries. `NoEntries` is a successful
/// query with an empty result, not an error — the UI should say "no
/// entries match", not show a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFailure {
    /// No systemd/journal on the host (container, non-systemd distro,
    /// journalctl missing).
    NoSystemd,
    /// The login may not read the (system) journal; entries from
    /// other users/units are hidden. Usually fixed by the
    /// `systemd-journal` group or root — the UI says so, we never
    /// silently sudo.
    NoPermission,
    NoEntries,
    Unknown(String),
}

/// Classify a finished (non-follow) journalctl run. Returns `None`
/// when entries were produced. `stdout`/`stderr` are the exec
/// channel's captured streams; `exit_code` is `None` when the channel
/// closed without one.
pub fn classify_log_result(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> Option<LogFailure> {
    if !parse_log_lines(stdout).entries.is_empty() {
        // Entries arrived. journalctl also prints "not seeing
        // messages from other users" to stderr in that case; the
        // entries are real but partial — still a success here, the
        // caller can surface stderr as a hint if it wants.
        return None;
    }
    let combined = format!("{stdout}\n{stderr}");
    if combined.contains("-- No entries --") {
        return Some(LogFailure::NoEntries);
    }
    if looks_like_permission_denied(&combined) {
        return Some(LogFailure::NoPermission);
    }
    if looks_like_no_systemd(&combined) {
        return Some(LogFailure::NoSystemd);
    }
    match exit_code {
        Some(0) | None if stderr.trim().is_empty() => Some(LogFailure::NoEntries),
        _ => Some(LogFailure::Unknown(
            stderr
                .trim()
                .lines()
                .next()
                .unwrap_or("journalctl failed")
                .to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: &str = r#"{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1798469548934069","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"6","MESSAGE":"Started nginx.","_PID":"1234","SYSLOG_IDENTIFIER":"systemd"}"#;

    #[test]
    fn log_file_command_validates_path() {
        assert_eq!(
            build_log_file_command("/var/log/auth.log", 200, false).unwrap(),
            "tail -n 200 '/var/log/auth.log' 2>&1"
        );
        assert_eq!(
            build_log_file_command("/var/log/nginx/error.log", 50, true).unwrap(),
            "tail -n 50 -F '/var/log/nginx/error.log' 2>&1"
        );
        assert!(
            build_log_file_command("/var/log/syslog.1.gz", 10, false)
                .unwrap()
                .starts_with("zcat ")
        );
        for bad in [
            "/etc/passwd",
            "/var/log/../etc/passwd",
            "/var/log/x; reboot",
            "relative.log",
            "/var/log/$(reboot)",
        ] {
            assert!(build_log_file_command(bad, 10, false).is_err(), "{bad}");
        }
        assert!(build_log_file_command("/var/log/syslog.gz", 10, true).is_err());
    }

    #[test]
    fn command_building_escapes_and_validates() {
        assert_eq!(
            build_log_command(&LogQuery::default()).unwrap(),
            "journalctl -o json --no-pager -n 200"
        );
        let query = LogQuery {
            unit: Some("nginx.service".into()),
            priority: Some(3),
            since: Some("2026-12-28 09:00:00".into()),
            until: Some("-5min".into()),
            lines: 50,
            follow: true,
        };
        assert_eq!(
            build_log_command(&query).unwrap(),
            "journalctl -o json --no-pager -n 50 -u 'nginx.service' -p 3 \
             --since '2026-12-28 09:00:00' --until '-5min' -f"
        );
        // Injection attempts are errors, not quoted commands.
        for bad in [
            LogQuery {
                unit: Some("x; reboot".into()),
                ..Default::default()
            },
            LogQuery {
                unit: Some("$(reboot)".into()),
                ..Default::default()
            },
            LogQuery {
                priority: Some(8),
                ..Default::default()
            },
            LogQuery {
                lines: 0,
                ..Default::default()
            },
            LogQuery {
                lines: 100_001,
                ..Default::default()
            },
            LogQuery {
                since: Some("today\nreboot".into()),
                ..Default::default()
            },
            LogQuery {
                since: Some("  ".into()),
                ..Default::default()
            },
        ] {
            assert!(build_log_command(&bad).is_err(), "{bad:?}");
        }
        // A quote in a time filter is escaped inert, not rejected:
        // journalctl will reject the time, the shell never sees it raw.
        let query = LogQuery {
            since: Some("'; reboot; echo '".into()),
            ..Default::default()
        };
        assert_eq!(
            build_log_command(&query).unwrap(),
            "journalctl -o json --no-pager -n 200 --since ''\\''; reboot; echo '\\'''"
        );
    }

    #[test]
    fn parses_entries_with_fallbacks() {
        let entry = parse_log_line(ENTRY).unwrap();
        assert_eq!(entry.unit.as_deref(), Some("nginx.service"));
        assert_eq!(entry.priority, 6);
        assert_eq!(entry.priority_label(), "info");
        assert_eq!(entry.message, "Started nginx.");
        assert_eq!(entry.pid, Some(1234));
        assert_eq!(entry.cursor.as_deref(), Some("s=abc;i=1"));
        assert_eq!(entry.timestamp.timestamp_micros(), 1_798_469_548_934_069);

        // Kernel message: no unit, identifier fallback, no pid/priority.
        let kernel = parse_log_line(
            r#"{"__REALTIME_TIMESTAMP":"1700000000000000","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"usb 1-1: new device"}"#,
        )
        .unwrap();
        assert_eq!(kernel.unit.as_deref(), Some("kernel"));
        assert_eq!(kernel.priority, 6);
        assert_eq!(kernel.pid, None);

        // Non-UTF8 message arrives as a byte array.
        let binary = parse_log_line(
            r#"{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"3","MESSAGE":[104,105,255]}"#,
        )
        .unwrap();
        assert_eq!(binary.priority_label(), "err");
        assert!(binary.message.starts_with("hi"));

        // Out-of-range priority falls back to info, entry kept.
        let odd = parse_log_line(
            r#"{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"99","MESSAGE":"x"}"#,
        )
        .unwrap();
        assert_eq!(odd.priority, 6);
    }

    #[test]
    fn malformed_and_partial_lines_are_skipped_not_fatal() {
        let output = format!("{ENTRY}\nnot json\n{{\"__REALTIME_TIMESTAMP\":\"1700\n\n{ENTRY}\r\n");
        let parse = parse_log_lines(&output);
        assert_eq!(parse.entries.len(), 2);
        assert_eq!(parse.skipped, 2);
        assert_eq!(parse_log_line(""), None);
        assert_eq!(parse_log_line("-- No entries --"), None);
        assert_eq!(parse_log_line(r#"{"MESSAGE":"no timestamp"}"#), None);
    }

    #[test]
    fn failure_classification() {
        assert_eq!(classify_log_result(ENTRY, "", Some(0)), None);
        assert_eq!(
            classify_log_result("", "", Some(0)),
            Some(LogFailure::NoEntries)
        );
        assert_eq!(
            classify_log_result("-- No entries --\n", "", Some(0)),
            Some(LogFailure::NoEntries)
        );
        assert_eq!(
            classify_log_result("", "Failed to open files: Permission denied\n", Some(1)),
            Some(LogFailure::NoPermission)
        );
        assert_eq!(
            classify_log_result(
                "",
                "System has not been booted with systemd as init system (PID 1). Can't operate.\n",
                Some(1)
            ),
            Some(LogFailure::NoSystemd)
        );
        assert_eq!(
            classify_log_result("", "bash: journalctl: command not found\n", Some(127)),
            Some(LogFailure::NoSystemd)
        );
        assert_eq!(
            classify_log_result("", "No journal files were found.\n", Some(1)),
            Some(LogFailure::NoSystemd)
        );
        assert!(matches!(
            classify_log_result("", "something else broke\n", Some(1)),
            Some(LogFailure::Unknown(_))
        ));
    }
}
