//! Package updates for apt, dnf and pacman (issue #22).
//! Listing is read-only and never refreshes metadata silently
//! (no `apt update` behind the user's back); applying updates is
//! one explicit command the UI confirms, streamed by the caller.

use crate::{normalize_script_line_endings, section, split_sections};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Apt,
    Dnf,
    Pacman,
}

impl PackageManager {
    pub fn label(self) -> &'static str {
        match self {
            PackageManager::Apt => "apt",
            PackageManager::Dnf => "dnf",
            PackageManager::Pacman => "pacman",
        }
    }
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "apt" => Some(PackageManager::Apt),
            "dnf" => Some(PackageManager::Dnf),
            "pacman" => Some(PackageManager::Pacman),
            _ => None,
        }
    }
}

pub const PACKAGES_SCRIPT: &str = r#"echo '@@veyhost:manager@@'
if command -v apt-get >/dev/null 2>&1; then echo apt;
elif command -v dnf >/dev/null 2>&1; then echo dnf;
elif command -v pacman >/dev/null 2>&1; then echo pacman;
else echo none; fi
echo "@@veyhost:exit:manager:$?@@"
echo '@@veyhost:updates@@'
if command -v apt-get >/dev/null 2>&1; then
  apt list --upgradable 2>/dev/null | tail -n +2
elif command -v dnf >/dev/null 2>&1; then
  dnf -q check-update 2>/dev/null; test $? -eq 100 -o $? -eq 0
elif command -v pacman >/dev/null 2>&1; then
  pacman -Qu 2>/dev/null
fi
echo "@@veyhost:exit:updates:$?@@"
echo '@@veyhost:reboot@@'
if [ -f /var/run/reboot-required ]; then echo required; cat /var/run/reboot-required.pkgs 2>/dev/null;
elif command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 && echo not-required || echo required;
else echo unknown; fi
echo "@@veyhost:exit:reboot:$?@@"
"#;

pub fn packages_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(PACKAGES_SCRIPT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageUpdate {
    pub name: String,
    pub current: Option<String>,
    pub candidate: Option<String>,
    /// apt marks security updates in the suite name.
    pub security: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackagesSnapshot {
    pub manager: Option<PackageManager>,
    pub updates: Vec<PackageUpdate>,
    /// `Some(true)` reboot required, `Some(false)` not, `None` unknown.
    pub reboot_required: Option<bool>,
    pub reboot_packages: Vec<String>,
}

pub fn parse_packages_output(output: &str) -> PackagesSnapshot {
    let sections = split_sections(output);
    let mut snap = PackagesSnapshot::default();
    if let Some(s) = section(&sections, "manager") {
        snap.manager = s.body.lines().next().and_then(PackageManager::parse);
    }
    if let (Some(manager), Some(s)) = (snap.manager, section(&sections, "updates")) {
        snap.updates = parse_updates(manager, &s.body);
    }
    if let Some(s) = section(&sections, "reboot") {
        let mut lines = s.body.lines();
        snap.reboot_required = match lines.next().map(str::trim) {
            Some("required") => Some(true),
            Some("not-required") => Some(false),
            _ => None,
        };
        snap.reboot_packages = lines
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
    }
    snap
}

pub fn parse_updates(manager: PackageManager, text: &str) -> Vec<PackageUpdate> {
    match manager {
        PackageManager::Apt => text
            .lines()
            .filter_map(|line| {
                // name/suite candidate arch [upgradable from: current]
                let (name_suite, rest) = line.split_once(' ')?;
                let (name, suite) = name_suite.split_once('/')?;
                let candidate = rest.split_whitespace().next().map(str::to_string);
                let current = line
                    .split("upgradable from: ")
                    .nth(1)
                    .map(|s| s.trim_end_matches(']').trim().to_string());
                Some(PackageUpdate {
                    name: name.to_string(),
                    current,
                    candidate,
                    security: suite.contains("security"),
                })
            })
            .collect(),
        PackageManager::Dnf => text
            .lines()
            .filter_map(|line| {
                // name.arch  version  repo   (blank lines separate
                // obsoleting packages; stop being clever there)
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 3 || !f[0].contains('.') {
                    return None;
                }
                let name = f[0].rsplit_once('.').map(|(n, _)| n).unwrap_or(f[0]);
                Some(PackageUpdate {
                    name: name.to_string(),
                    current: None,
                    candidate: Some(f[1].to_string()),
                    security: false,
                })
            })
            .collect(),
        PackageManager::Pacman => text
            .lines()
            .filter_map(|line| {
                // name current -> candidate
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 4 || f[2] != "->" {
                    return None;
                }
                Some(PackageUpdate {
                    name: f[0].to_string(),
                    current: Some(f[1].to_string()),
                    candidate: Some(f[3].to_string()),
                    security: false,
                })
            })
            .collect(),
    }
}

/// The apply command. `sudo -n` (non-interactive): if the login
/// cannot sudo without a password this fails immediately and
/// honestly instead of hanging on a prompt nobody can see.
/// The caller streams output and reports the exit code as-is.
pub fn build_upgrade_command(manager: PackageManager, use_sudo: bool) -> String {
    let prefix = if use_sudo { "sudo -n " } else { "" };
    match manager {
        // `env` after sudo: a plain VAR=val prefix is stripped
        // by sudo's env reset, so apt could prompt/hang (#22).
        PackageManager::Apt => format!(
            "{prefix}apt-get update && {prefix}env DEBIAN_FRONTEND=noninteractive apt-get -y upgrade"
        ),
        PackageManager::Dnf => format!("{prefix}dnf -y upgrade"),
        PackageManager::Pacman => format!("{prefix}pacman -Syu --noconfirm"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_updates_parse_with_security_flag() {
        let out = "@@veyhost:manager@@\napt\n@@veyhost:exit:manager:0@@\n@@veyhost:updates@@\nopenssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\ncurl/noble-updates 8.5.0-2ubuntu10.4 amd64 [upgradable from: 8.5.0-2ubuntu10.3]\n@@veyhost:exit:updates:0@@\n@@veyhost:reboot@@\nrequired\nlinux-image-6.8\n@@veyhost:exit:reboot:0@@\n";
        let snap = parse_packages_output(out);
        assert_eq!(snap.manager, Some(PackageManager::Apt));
        assert_eq!(snap.updates.len(), 2);
        assert!(snap.updates[0].security);
        assert!(!snap.updates[1].security);
        assert_eq!(
            snap.updates[0].current.as_deref(),
            Some("3.0.13-0ubuntu3.1")
        );
        assert_eq!(snap.reboot_required, Some(true));
        assert_eq!(snap.reboot_packages, ["linux-image-6.8"]);
    }

    #[test]
    fn dnf_and_pacman_parse() {
        let dnf = parse_updates(
            PackageManager::Dnf,
            "openssl.x86_64  1:3.2.2-6.fc40  updates\n\nObsoleting Packages\nfoo.noarch 1.0 updates\n",
        );
        assert_eq!(dnf[0].name, "openssl");
        assert_eq!(dnf[0].candidate.as_deref(), Some("1:3.2.2-6.fc40"));
        let pac = parse_updates(
            PackageManager::Pacman,
            "linux 6.9.1.arch1-1 -> 6.9.2.arch1-1\n",
        );
        assert_eq!(pac[0].current.as_deref(), Some("6.9.1.arch1-1"));
        assert_eq!(pac[0].candidate.as_deref(), Some("6.9.2.arch1-1"));
    }

    #[test]
    fn upgrade_commands_are_noninteractive() {
        assert!(build_upgrade_command(PackageManager::Apt, true).starts_with("sudo -n apt-get"));
        assert!(
            build_upgrade_command(PackageManager::Apt, true)
                .contains("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get")
        );
        assert!(build_upgrade_command(PackageManager::Pacman, false).contains("--noconfirm"));
    }
}
