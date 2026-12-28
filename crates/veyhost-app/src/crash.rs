//! Crash diagnosability: a panic hook that writes `crash.log` next
//! to the vault file, and a visible notice on the next launch.
//!
//! Why: the first Windows run crashed on "Add host" (duplicate
//! accessibility node id, since fixed) and left nothing to inspect —
//! a GUI app launched by double-click has no terminal. Now any
//! panic appends timestamp, message, location and backtrace to
//! `<data dir>/crash.log` before the process dies, and the next
//! launch shows a banner naming the file until the user dismisses
//! it (dismissing renames it to `crash-<timestamp>.log.seen`, kept
//! for inspection, never shown again).
//!
//! The hook must never panic itself and never block exit: all I/O
//! errors are ignored, and the previous hook still runs so terminal
//! output is unchanged for developers.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const CRASH_LOG_NAME: &str = "crash.log";

/// Install the panic hook writing into `data_dir` (the vault's
/// directory, so the log sits next to `vault.json` on every
/// platform: `%APPDATA%\Veyhost` on Windows).
pub(crate) fn install_panic_hook(data_dir: PathBuf) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = panic_message(info);
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".into());
        let backtrace = std::backtrace::Backtrace::force_capture();
        let _ = append_crash_log(&data_dir, &message, &location, &format!("{backtrace}"));
        previous(info);
    }));
}

fn panic_message(info: &std::panic::PanicHookInfo<'_>) -> String {
    if let Some(message) = info.payload().downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = info.payload().downcast_ref::<String>() {
        message.clone()
    } else {
        "panic with non-string payload".into()
    }
}

/// Append one crash record. Separated from the hook so it is
/// testable without panicking the test process.
pub(crate) fn append_crash_log(
    data_dir: &Path,
    message: &str,
    location: &str,
    backtrace: &str,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(CRASH_LOG_NAME);
    let record = format!(
        "=== Veyhost crash {} UTC ===\nversion: {}\nlocation: {location}\nmessage: {message}\nbacktrace:\n{backtrace}\n",
        format_utc(unix_now()),
        env!("CARGO_PKG_VERSION"),
    );
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    file.write_all(record.as_bytes())?;
    Ok(path)
}

/// The crash log waiting to be shown, if a previous run left one.
pub(crate) fn pending_crash_log(data_dir: &Path) -> Option<PathBuf> {
    let path = data_dir.join(CRASH_LOG_NAME);
    path.is_file().then_some(path)
}

/// Dismiss the notice: rename `crash.log` aside with a timestamp
/// so it is kept for inspection but not shown again. Returns the
/// new path; on rename failure the log is left in place and the
/// notice will reappear next launch (honest, not silently lost).
pub(crate) fn dismiss_crash_log(data_dir: &Path) -> std::io::Result<PathBuf> {
    let path = data_dir.join(CRASH_LOG_NAME);
    let renamed = data_dir.join(format!("crash-{}.log.seen", unix_now()));
    std::fs::rename(&path, &renamed)?;
    Ok(renamed)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `YYYY-MM-DD HH:MM:SS` in UTC from Unix seconds (civil-from-days
/// algorithm; no date dependency for one timestamp).
pub(crate) fn format_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Howard Hinnant's civil_from_days, epoch shifted to 0000-03-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("veyhost-crash-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn crash_log_is_written_found_and_dismissed() {
        let dir = temp_dir("roundtrip");
        assert!(pending_crash_log(&dir).is_none());
        let path = append_crash_log(
            &dir,
            "Duplicate a11y node id",
            "a11y.rs:417:13",
            "stack frames",
        )
        .expect("write crash log");
        assert_eq!(path, dir.join("crash.log"));
        let text = std::fs::read_to_string(&path).expect("read crash log");
        assert!(text.contains("Duplicate a11y node id"));
        assert!(text.contains("a11y.rs:417:13"));
        assert!(text.contains("stack frames"));
        assert_eq!(pending_crash_log(&dir), Some(path));
        // A second crash appends instead of overwriting the first.
        append_crash_log(&dir, "second crash", "x.rs:1:1", "frames").expect("append");
        let text = std::fs::read_to_string(dir.join("crash.log")).expect("read again");
        assert!(text.contains("Duplicate a11y node id") && text.contains("second crash"));
        // Dismiss renames aside; nothing pending afterwards.
        let renamed = dismiss_crash_log(&dir).expect("dismiss");
        assert!(renamed.is_file());
        assert!(pending_crash_log(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn utc_formatting_is_exact() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_767_225_600), "2026-01-01 00:00:00");
        assert_eq!(format_utc(1_735_689_599), "2024-12-31 23:59:59");
    }
}
