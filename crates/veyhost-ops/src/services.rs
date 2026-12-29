//! systemd services and timers.
//!
//! Snapshot: run [`services_script_bytes`] over an exec channel via
//! [`crate::SH_EXEC_COMMAND`], parse stdout with
//! [`parse_services_output`]. The script merges
//! `systemctl list-units --type=service --all` (loaded/active/sub
//! state) with `list-unit-files --type=service` (enabled/disabled/…)
//! and adds `list-timers --all`, in one round trip, read-only.
//!
//! Actions: [`build_service_action_command`] builds one
//! `systemctl --no-ask-password <verb> '<unit>'` command for an exec
//! channel. `--no-ask-password` matters: without a tty a polkit
//! prompt would hang the channel; with it, an unauthorized action
//! fails immediately and [`classify_service_result`] reports
//! [`ServiceFailure::NoPermission`]. We never wrap in sudo silently —
//! if the login cannot manage services, the UI says so.
//!
//! A host without systemd (container, OpenRC, …) is
//! [`ServiceFailure::NotSystemd`], an explicit state, not an empty
//! service list pretending everything is fine.

use std::borrow::Cow;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{
    Result, looks_like_no_systemd, looks_like_permission_denied, normalize_script_line_endings,
    section, shell_escape, split_sections, validate_unit_name,
};

/// The services script as embedded at compile time. Do not send this
/// verbatim (CRLF checkouts); send [`services_script_bytes`].
pub const SERVICES_SCRIPT: &str = include_str!("services.sh");

/// Script bytes to write to the exec channel's stdin, `\r` stripped.
pub fn services_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(SERVICES_SCRIPT)
}

/// One service, merged from list-units and list-unit-files. A service
/// that exists as a unit file but is not loaded has empty
/// `load`/`active`/`sub`/`description` — check [`ServiceInfo::is_loaded`]
/// instead of treating empty as a state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    /// `loaded`, `not-found`, `masked`, `error`, …; empty if not loaded.
    pub load: String,
    /// `active`, `inactive`, `failed`, `activating`, …; empty if not loaded.
    pub active: String,
    /// `running`, `exited`, `dead`, `failed`, …; empty if not loaded.
    pub sub: String,
    pub description: String,
    /// Unit-file state: `enabled`, `disabled`, `static`, `masked`,
    /// `alias`, `generated`, `transient`, `indirect`, … `None` when
    /// the unit has no unit file entry (e.g. a transient unit).
    pub enabled_state: Option<String>,
    /// Vendor preset (`enabled`/`disabled`), `None` for `-`/absent.
    pub preset: Option<String>,
}

impl ServiceInfo {
    pub fn is_loaded(&self) -> bool {
        !self.load.is_empty()
    }

    pub fn is_running(&self) -> bool {
        self.active == "active" && self.sub == "running"
    }

    pub fn is_failed(&self) -> bool {
        self.active == "failed" || self.sub == "failed"
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled_state.as_deref() == Some("enabled")
    }
}

/// Parse `systemctl list-units --type=service --all --no-legend
/// --plain` output. Description is everything after the fourth
/// column; a leading `●` (failed-unit bullet, present without
/// `--plain`) is tolerated.
pub fn parse_systemctl_units(output: &str) -> Vec<ServiceInfo> {
    let mut services = Vec::new();
    for line in output.lines() {
        let line = line
            .trim()
            .strip_prefix('●')
            .unwrap_or(line.trim())
            .trim_start();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].contains('.') {
            continue;
        }
        services.push(ServiceInfo {
            name: parts[0].to_string(),
            load: parts[1].to_string(),
            active: parts[2].to_string(),
            sub: parts[3].to_string(),
            description: parts[4..].join(" "),
            enabled_state: None,
            preset: None,
        });
    }
    services
}

/// One `list-unit-files` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitFileInfo {
    pub name: String,
    pub state: String,
    pub preset: Option<String>,
}

/// Parse `systemctl list-unit-files --type=service --no-legend
/// --plain` output (`UNIT FILE STATE [PRESET]`, preset `-` = none;
/// older systemd prints no preset column).
pub fn parse_unit_files(output: &str) -> Vec<UnitFileInfo> {
    let mut files = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || !parts[0].contains('.') {
            continue;
        }
        files.push(UnitFileInfo {
            name: parts[0].to_string(),
            state: parts[1].to_string(),
            preset: parts
                .get(2)
                .filter(|preset| **preset != "-")
                .map(|preset| preset.to_string()),
        });
    }
    files
}

/// Merge loaded units with unit-file enablement, sorted by name.
/// Unit files with no loaded unit (disabled, never started) are
/// included with empty load/active/sub so the UI can still offer
/// enable/start for them.
pub fn merge_services(units: Vec<ServiceInfo>, files: Vec<UnitFileInfo>) -> Vec<ServiceInfo> {
    let mut by_name: HashMap<String, ServiceInfo> = HashMap::new();
    for unit in units {
        by_name.insert(unit.name.clone(), unit);
    }
    for file in files {
        let entry = by_name
            .entry(file.name.clone())
            .or_insert_with(|| ServiceInfo {
                name: file.name.clone(),
                ..Default::default()
            });
        entry.enabled_state = Some(file.state);
        entry.preset = file.preset;
    }
    let mut services: Vec<ServiceInfo> = by_name.into_values().collect();
    services.sort_by(|a, b| a.name.cmp(&b.name));
    services
}

/// One `systemctl list-timers` row. Times are kept as systemd prints
/// them (`Mon 2026-12-28 14:56:49 UTC`, left/passed as `10s`,
/// `50s ago`): they are in the *server's* timezone and systemd's
/// relative format, so the UI displays them verbatim rather than
/// re-interpreting them in the wrong zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerInfo {
    pub unit: String,
    /// The service the timer activates.
    pub activates: String,
    /// Next elapse, `None` for `-` (inactive timer).
    pub next: Option<String>,
    /// Time until next elapse (`10s`, `1h 5min`), as printed.
    pub left: Option<String>,
    /// Last elapse, `None` for `-` (never ran).
    pub last: Option<String>,
    /// Time since last elapse (`50s ago`), as printed.
    pub passed: Option<String>,
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Parse `systemctl list-timers --all --no-legend --plain` output:
/// `NEXT LEFT LAST PASSED UNIT ACTIVATES`, where NEXT/LAST are either
/// `-` or `Www YYYY-MM-DD HH:MM:SS TZ` and LEFT/PASSED are timespans
/// that may span two tokens (`1h 5min`). Anchored from the right
/// (UNIT/ACTIVATES are the last two tokens) and on the weekday
/// tokens, which timespans never equal.
pub fn parse_timers(output: &str) -> Vec<TimerInfo> {
    let mut timers = Vec::new();
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 {
            continue;
        }
        let (body, tail) = tokens.split_at(tokens.len() - 2);
        let (unit, activates) = (tail[0], tail[1]);
        if !unit.ends_with(".timer") {
            continue;
        }
        // NEXT (+LEFT), then LAST (+PASSED).
        let mut index = 0;
        let take_when = |body: &[&str], index: &mut usize| -> (Option<String>, Option<String>) {
            if body.get(*index) == Some(&"-") {
                *index += 1;
                // The matching LEFT/PASSED column is "-" too.
                if body.get(*index) == Some(&"-") {
                    *index += 1;
                }
                return (None, None);
            }
            if body.len() >= *index + 4 && WEEKDAYS.contains(&body[*index]) {
                let when = body[*index..*index + 4].join(" ");
                *index += 4;
                let start = *index;
                while *index < body.len()
                    && !WEEKDAYS.contains(&body[*index])
                    && body[*index] != "-"
                {
                    *index += 1;
                }
                let span = if *index > start {
                    Some(body[start..*index].join(" "))
                } else {
                    None
                };
                return (Some(when), span);
            }
            (None, None)
        };
        let (next, left) = take_when(body, &mut index);
        let (last, passed) = take_when(body, &mut index);
        timers.push(TimerInfo {
            unit: unit.to_string(),
            activates: activates.to_string(),
            next,
            left,
            last,
            passed,
        });
    }
    timers
}

/// Why a services snapshot or action failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceFailure {
    /// systemctl missing or systemd not PID 1 (container, other init).
    NotSystemd,
    /// Polkit/permission refusal for this login.
    NoPermission,
    /// The named unit does not exist.
    UnitNotFound(String),
    Unknown(String),
}

/// Classify a systemctl run's stderr/exit code. `None` on success
/// (exit 0). For actions, also check the unit state afterwards by
/// re-running the snapshot — exit 0 from `systemctl start` means the
/// job was accepted, and a unit can still fail right after.
pub fn classify_service_result(stderr: &str, exit_code: Option<i32>) -> Option<ServiceFailure> {
    if exit_code == Some(0) {
        return None;
    }
    if looks_like_no_systemd(stderr) {
        return Some(ServiceFailure::NotSystemd);
    }
    if looks_like_permission_denied(stderr) {
        return Some(ServiceFailure::NoPermission);
    }
    let lower = stderr.to_lowercase();
    if lower.contains("not found") {
        // "Failed to start foo.service: Unit foo.service not found."
        let unit = stderr
            .split_whitespace()
            .find(|token| token.contains(".service") || token.contains(".timer"))
            .unwrap_or_default()
            .trim_matches(|c| c == ':' || c == '.')
            .to_string();
        return Some(ServiceFailure::UnitNotFound(unit));
    }
    Some(ServiceFailure::Unknown(
        stderr
            .trim()
            .lines()
            .next()
            .unwrap_or("systemctl failed")
            .to_string(),
    ))
}

/// Everything the services page shows, from one script run.
/// `failure` is set (and the lists empty) when systemd is absent or
/// unreachable; partial section failures keep the sections that did
/// arrive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicesSnapshot {
    pub services: Vec<ServiceInfo>,
    pub timers: Vec<TimerInfo>,
    #[serde(skip)]
    pub failure: Option<ServiceFailure>,
}

/// Parse the services script's full stdout.
pub fn parse_services_output(output: &str) -> ServicesSnapshot {
    let sections = split_sections(output);
    if let Some(missing) = section(&sections, "systemctl-missing") {
        let _ = missing;
        return ServicesSnapshot {
            services: Vec::new(),
            timers: Vec::new(),
            failure: Some(ServiceFailure::NotSystemd),
        };
    }
    let units = section(&sections, "units");
    let files = section(&sections, "unit-files");
    let timers = section(&sections, "timers");

    // list-units failing is the snapshot failing: classify from its
    // merged stderr. (list-unit-files/timers failing alone degrades
    // to missing enablement/timers, still shown honestly as empty.)
    if let Some(units) = units
        && units.exit_code.is_some_and(|code| code != 0)
        && parse_systemctl_units(&units.body).is_empty()
    {
        return ServicesSnapshot {
            services: Vec::new(),
            timers: Vec::new(),
            failure: classify_service_result(&units.body, units.exit_code).or(Some(
                ServiceFailure::Unknown("systemctl list-units failed".into()),
            )),
        };
    }
    if units.is_none() && files.is_none() && timers.is_none() {
        return ServicesSnapshot {
            services: Vec::new(),
            timers: Vec::new(),
            failure: Some(ServiceFailure::Unknown(
                "services sections missing from script output".into(),
            )),
        };
    }

    ServicesSnapshot {
        services: merge_services(
            units
                .map(|s| parse_systemctl_units(&s.body))
                .unwrap_or_default(),
            files.map(|s| parse_unit_files(&s.body)).unwrap_or_default(),
        ),
        timers: timers.map(|s| parse_timers(&s.body)).unwrap_or_default(),
        failure: None,
    }
}

/// A service action the UI can offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

impl ServiceAction {
    pub fn verb(&self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Enable => "enable",
            ServiceAction::Disable => "disable",
        }
    }

    /// Enable/disable change boot behaviour, not the running state;
    /// the UI labels them differently from start/stop/restart.
    pub fn is_enablement(&self) -> bool {
        matches!(self, ServiceAction::Enable | ServiceAction::Disable)
    }
}

/// Build the systemctl command for one action on one unit. The unit
/// is validated ([`validate_unit_name`]) and shell-escaped; an
/// injection attempt is an `Err`, never a second command.
pub fn build_service_action_command(action: ServiceAction, unit: &str) -> Result<String> {
    Ok(format!(
        "systemctl --no-ask-password {} {}",
        action.verb(),
        shell_escape(validate_unit_name(unit)?)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNITS: &str = "\
apt-daily.service                        loaded    inactive dead    Daily apt download activities
dbus.service                             loaded    active   running D-Bus System Message Bus
nginx.service                            loaded    active   running A high performance web server
broken.service                           loaded    failed   failed  Broken thing
auditd.service                           not-found inactive dead    auditd.service
getty@tty1.service                       loaded    inactive dead    Getty on tty1
";

    const UNIT_FILES: &str = "\
apt-daily.service                    static          -
dbus.service                         static          -
nginx.service                        enabled         enabled
broken.service                       disabled        enabled
never-loaded.service                 disabled        enabled
autovt@.service                      alias           -
old-style.service                    enabled
";

    const TIMERS: &str = "\
Mon 2026-12-28 14:56:49 UTC 10s Mon 2026-12-28 14:55:48 UTC 50s ago home-assistant-ensure.timer  home-assistant-ensure.service
-                             - -                                 - apt-daily-upgrade.timer      apt-daily-upgrade.service
Tue 2026-12-29 03:00:00 UTC 12h 3min -                              - logrotate.timer              logrotate.service
";

    #[test]
    fn parses_and_merges_services() {
        let services = merge_services(parse_systemctl_units(UNITS), parse_unit_files(UNIT_FILES));
        // Sorted by name; unit-file-only services included.
        let names: Vec<&str> = services.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "apt-daily.service",
                "auditd.service",
                "autovt@.service",
                "broken.service",
                "dbus.service",
                "getty@tty1.service",
                "never-loaded.service",
                "nginx.service",
                "old-style.service",
            ]
        );
        let nginx = services.iter().find(|s| s.name == "nginx.service").unwrap();
        assert!(nginx.is_loaded() && nginx.is_running() && nginx.is_enabled());
        assert_eq!(nginx.description, "A high performance web server");
        assert_eq!(nginx.preset.as_deref(), Some("enabled"));

        let broken = services
            .iter()
            .find(|s| s.name == "broken.service")
            .unwrap();
        assert!(broken.is_failed());
        assert_eq!(broken.enabled_state.as_deref(), Some("disabled"));

        let never = services
            .iter()
            .find(|s| s.name == "never-loaded.service")
            .unwrap();
        assert!(!never.is_loaded());
        assert_eq!(never.active, "");
        assert_eq!(never.enabled_state.as_deref(), Some("disabled"));

        // Transient/not-found unit without a unit file: no enablement.
        let auditd = services
            .iter()
            .find(|s| s.name == "auditd.service")
            .unwrap();
        assert_eq!(auditd.load, "not-found");
        assert_eq!(auditd.enabled_state, None);

        // Older systemd: no preset column.
        let old = services
            .iter()
            .find(|s| s.name == "old-style.service")
            .unwrap();
        assert_eq!(old.enabled_state.as_deref(), Some("enabled"));
        assert_eq!(old.preset, None);

        // Failed-unit bullet without --plain is tolerated.
        let bulleted = parse_systemctl_units("● broken.service loaded failed failed Broken\n");
        assert_eq!(bulleted.len(), 1);
        assert_eq!(bulleted[0].name, "broken.service");
    }

    #[test]
    fn parses_timers() {
        let timers = parse_timers(TIMERS);
        assert_eq!(timers.len(), 3);
        assert_eq!(timers[0].unit, "home-assistant-ensure.timer");
        assert_eq!(timers[0].activates, "home-assistant-ensure.service");
        assert_eq!(
            timers[0].next.as_deref(),
            Some("Mon 2026-12-28 14:56:49 UTC")
        );
        assert_eq!(timers[0].left.as_deref(), Some("10s"));
        assert_eq!(
            timers[0].last.as_deref(),
            Some("Mon 2026-12-28 14:55:48 UTC")
        );
        assert_eq!(timers[0].passed.as_deref(), Some("50s ago"));

        assert_eq!(timers[1].next, None);
        assert_eq!(timers[1].last, None);
        assert_eq!(timers[1].unit, "apt-daily-upgrade.timer");

        // Two-token timespan, never ran.
        assert_eq!(timers[2].left.as_deref(), Some("12h 3min"));
        assert_eq!(timers[2].last, None);
        assert_eq!(timers[2].passed, None);
    }

    #[test]
    fn action_commands_are_injection_safe() {
        assert_eq!(
            build_service_action_command(ServiceAction::Restart, "nginx.service").unwrap(),
            "systemctl --no-ask-password restart 'nginx.service'"
        );
        assert_eq!(
            build_service_action_command(ServiceAction::Enable, "getty@tty1.service").unwrap(),
            "systemctl --no-ask-password enable 'getty@tty1.service'"
        );
        assert!(ServiceAction::Enable.is_enablement());
        assert!(!ServiceAction::Start.is_enablement());
        for bad in [
            "nginx; reboot",
            "$(reboot).service",
            "--all",
            "nginx service",
            "nginx\nreboot",
            "",
        ] {
            assert!(
                build_service_action_command(ServiceAction::Start, bad).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn failure_classification() {
        assert_eq!(classify_service_result("", Some(0)), None);
        assert_eq!(
            classify_service_result(
                "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n",
                Some(1),
            ),
            Some(ServiceFailure::NotSystemd)
        );
        assert_eq!(
            classify_service_result(
                "Failed to start nginx.service: Interactive authentication required.\n",
                Some(1),
            ),
            Some(ServiceFailure::NoPermission)
        );
        assert_eq!(
            classify_service_result(
                "Failed to start nope.service: Unit nope.service not found.\n",
                Some(5),
            ),
            Some(ServiceFailure::UnitNotFound("nope.service".into()))
        );
        assert!(matches!(
            classify_service_result(
                "Job for nginx.service failed because the control process exited.\n",
                Some(1)
            ),
            Some(ServiceFailure::Unknown(_))
        ));
    }

    #[test]
    fn full_script_output_and_no_systemd() {
        let output = format!(
            "@@veyhost:units@@\n{UNITS}@@veyhost:exit:units:0@@\n\
             @@veyhost:unit-files@@\n{UNIT_FILES}@@veyhost:exit:unit-files:0@@\n\
             @@veyhost:timers@@\n{TIMERS}@@veyhost:exit:timers:0@@\n"
        );
        let snapshot = parse_services_output(&output);
        assert_eq!(snapshot.failure, None);
        assert_eq!(snapshot.services.len(), 9);
        assert_eq!(snapshot.timers.len(), 3);

        let missing = parse_services_output(
            "@@veyhost:systemctl-missing@@\nsystemctl: command not found (systemd is not installed)\n@@veyhost:exit:systemctl-missing:127@@\n",
        );
        assert_eq!(missing.failure, Some(ServiceFailure::NotSystemd));
        assert!(missing.services.is_empty());

        // systemctl exists but systemd is not PID 1 (container).
        let container = parse_services_output(
            "@@veyhost:units@@\nSystem has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n@@veyhost:exit:units:1@@\n@@veyhost:unit-files@@\n@@veyhost:exit:unit-files:0@@\n@@veyhost:timers@@\n@@veyhost:exit:timers:1@@\n",
        );
        assert_eq!(container.failure, Some(ServiceFailure::NotSystemd));

        let empty = parse_services_output("");
        assert!(matches!(empty.failure, Some(ServiceFailure::Unknown(_))));
    }

    #[test]
    fn script_is_read_only_and_crlf_safe() {
        assert!(!SERVICES_SCRIPT.contains('\r'));
        let crlf = SERVICES_SCRIPT.replace('\n', "\r\n");
        assert_eq!(
            normalize_script_line_endings(&crlf).as_ref(),
            SERVICES_SCRIPT.as_bytes()
        );
        for forbidden in [
            "systemctl start",
            "systemctl stop",
            "systemctl enable",
            "systemctl disable",
            "systemctl restart",
        ] {
            assert!(!SERVICES_SCRIPT.contains(forbidden), "{forbidden}");
        }
    }
}
