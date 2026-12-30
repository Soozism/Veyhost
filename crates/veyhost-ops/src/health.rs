//! Health checks, inventory helpers and config backup/restore
//! (issue #27). Checks run client-side (TCP connect / plain HTTP
//! GET) so a down SSH service is still observable; the state
//! machine here decides when a transition is worth an alert so a
//! flapping port does not spam notifications.

use crate::{OpsError, Result, shell_escape};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthCheckKind {
    Tcp {
        host: String,
        port: u16,
    },
    /// Plain HTTP only; HTTPS checks need a TLS stack and are
    /// reported as such instead of faked.
    Http {
        host: String,
        port: u16,
        path: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Unknown,
    Up,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthEvent {
    None,
    WentDown,
    Recovered,
}

/// Consecutive failures required before alerting (flap damping).
pub const FAILURES_BEFORE_ALERT: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthTracker {
    pub state: HealthState,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
}

impl Default for HealthTracker {
    fn default() -> Self {
        Self {
            state: HealthState::Unknown,
            consecutive_failures: 0,
            last_error: None,
        }
    }
}

impl HealthTracker {
    /// Feed one probe result; returns the alert-worthy transition.
    pub fn record(&mut self, ok: bool, error: Option<String>) -> HealthEvent {
        if ok {
            let recovered = self.state == HealthState::Down;
            self.state = HealthState::Up;
            self.consecutive_failures = 0;
            self.last_error = None;
            if recovered {
                HealthEvent::Recovered
            } else {
                HealthEvent::None
            }
        } else {
            self.consecutive_failures += 1;
            self.last_error = error;
            if self.consecutive_failures >= FAILURES_BEFORE_ALERT && self.state != HealthState::Down
            {
                self.state = HealthState::Down;
                HealthEvent::WentDown
            } else {
                HealthEvent::None
            }
        }
    }
}

/// Minimal HTTP/1.1 request for a health probe. Host header is
/// validated so it cannot smuggle extra headers.
pub fn build_http_probe(host: &str, path: &str) -> Result<String> {
    let host_ok = !host.is_empty()
        && host.len() <= 255
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':' | '[' | ']'));
    if !host_ok {
        return Err(OpsError::InvalidValue {
            field: "host",
            value: host.to_string(),
            reason: "invalid host for HTTP probe",
        });
    }
    let path = if path.is_empty() { "/" } else { path };
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return Err(OpsError::InvalidValue {
            field: "path",
            value: path.to_string(),
            reason: "must be an absolute URL path without spaces",
        });
    }
    Ok(format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Veyhost-health\r\nConnection: close\r\n\r\n"
    ))
}

/// Status code from an HTTP response head; 2xx/3xx counts as up.
pub fn http_probe_ok(response_head: &str) -> Option<bool> {
    let mut parts = response_head.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code: u16 = parts.next()?.parse().ok()?;
    Some((200..400).contains(&code))
}

/// Days until an inventory renewal date (negative = overdue).
pub fn renewal_days_left(renewal_unix: i64, now_unix: i64) -> i64 {
    (renewal_unix - now_unix).div_euclid(86_400)
}

fn require_absolute(path: &str) -> Result<()> {
    if path.starts_with('/') && !path.contains('\0') && path != "/" {
        Ok(())
    } else {
        Err(OpsError::InvalidValue {
            field: "path",
            value: path.to_string(),
            reason: "must be an absolute path other than /",
        })
    }
}

/// Back up selected paths into one tar.gz on the server (the app
/// then downloads it over SFTP). Paths are stored relative to `/`
/// so restore reproduces them byte-for-byte at the same location.
pub fn build_backup_command(paths: &[String], archive_path: &str) -> Result<String> {
    if paths.is_empty() || paths.len() > 100 {
        return Err(OpsError::InvalidValue {
            field: "paths",
            value: paths.len().to_string(),
            reason: "select 1..=100 paths",
        });
    }
    require_absolute(archive_path)?;
    let mut members = Vec::new();
    for path in paths {
        require_absolute(path)?;
        members.push(shell_escape(path.trim_start_matches('/')));
    }
    Ok(format!(
        "tar -czf {} -C / {}",
        shell_escape(archive_path),
        members.join(" ")
    ))
}

/// Restore a backup archive created by [`build_backup_command`].
/// The UI confirms first and names the paths being overwritten.
pub fn build_restore_command(archive_path: &str) -> Result<String> {
    require_absolute(archive_path)?;
    if !(archive_path.ends_with(".tar.gz") || archive_path.ends_with(".tgz")) {
        return Err(OpsError::InvalidValue {
            field: "archive_path",
            value: archive_path.to_string(),
            reason: "only .tar.gz/.tgz backups can be restored",
        });
    }
    Ok(format!("tar -xzf {} -C /", shell_escape(archive_path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_alerts_once_and_recovers() {
        let mut t = HealthTracker::default();
        assert_eq!(t.record(false, Some("refused".into())), HealthEvent::None);
        assert_eq!(
            t.record(false, Some("refused".into())),
            HealthEvent::WentDown
        );
        assert_eq!(t.record(false, None), HealthEvent::None);
        assert_eq!(t.record(true, None), HealthEvent::Recovered);
        assert_eq!(t.record(true, None), HealthEvent::None);
    }

    #[test]
    fn http_probe_build_and_parse() {
        let req = build_http_probe("example.com", "/healthz").unwrap();
        assert!(req.starts_with("GET /healthz HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(build_http_probe("a\r\nX-Evil: 1", "/").is_err());
        assert_eq!(http_probe_ok("HTTP/1.1 200 OK\r\n"), Some(true));
        assert_eq!(http_probe_ok("HTTP/1.1 503 Nope\r\n"), Some(false));
        assert_eq!(http_probe_ok("garbage"), None);
    }

    #[test]
    fn backup_restore_commands() {
        let cmd = build_backup_command(
            &["/etc/nginx".into(), "/etc/app.conf".into()],
            "/tmp/backup.tar.gz",
        )
        .unwrap();
        assert_eq!(
            cmd,
            "tar -czf '/tmp/backup.tar.gz' -C / 'etc/nginx' 'etc/app.conf'"
        );
        assert!(build_backup_command(&["/".into()], "/tmp/b.tar.gz").is_err());
        assert!(build_restore_command("/tmp/b.zip").is_err());
        assert_eq!(renewal_days_left(86_400 * 10, 0), 10);
    }
}
