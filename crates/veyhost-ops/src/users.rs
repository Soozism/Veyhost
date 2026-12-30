//! Users, `authorized_keys` and fail2ban (issue #21), agentless
//! over SSH exec. Read paths are one sectioned script; writes are
//! single validated commands the UI confirms first. Nothing here
//! creates or deletes system users (out of scope for #21).

use crate::{
    OpsError, Result, normalize_script_line_endings, section, shell_escape, split_sections,
};
use std::borrow::Cow;

pub const USERS_SCRIPT: &str = r#"echo '@@veyhost:passwd@@'
cat /etc/passwd 2>/dev/null
echo "@@veyhost:exit:passwd:$?@@"
echo '@@veyhost:groups@@'
cat /etc/group 2>/dev/null
echo "@@veyhost:exit:groups:$?@@"
echo '@@veyhost:last@@'
last -n 20 -w 2>/dev/null || last -n 20 2>/dev/null
echo "@@veyhost:exit:last:$?@@"
echo '@@veyhost:fail2ban@@'
if command -v fail2ban-client >/dev/null 2>&1; then
  fail2ban-client status 2>&1
  for jail in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    echo "JAIL $jail"
    fail2ban-client status "$jail" 2>&1
  done
else
  echo 'VEYHOST_NO_FAIL2BAN'
fi
echo "@@veyhost:exit:fail2ban:$?@@"
"#;

pub fn users_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(USERS_SCRIPT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    /// Login shell is a real shell (not nologin/false).
    pub can_login: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginInfo {
    pub user: String,
    pub tty: String,
    pub from: String,
    pub when: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fail2banStatus {
    pub installed: bool,
    pub jails: Vec<JailStatus>,
    /// Permission/other error text from fail2ban-client, if any.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailStatus {
    pub name: String,
    pub currently_failed: Option<u64>,
    pub total_failed: Option<u64>,
    pub banned: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsersSnapshot {
    pub users: Vec<UserInfo>,
    pub groups: Vec<GroupInfo>,
    pub recent_logins: Vec<LoginInfo>,
    pub fail2ban: Fail2banStatus,
}

pub fn parse_users_output(output: &str) -> UsersSnapshot {
    let sections = split_sections(output);
    let mut snap = UsersSnapshot::default();
    if let Some(s) = section(&sections, "passwd") {
        snap.users = parse_passwd(&s.body);
    }
    if let Some(s) = section(&sections, "groups") {
        snap.groups = parse_group(&s.body);
    }
    if let Some(s) = section(&sections, "last") {
        snap.recent_logins = parse_last(&s.body);
    }
    if let Some(s) = section(&sections, "fail2ban") {
        snap.fail2ban = parse_fail2ban(&s.body);
    }
    snap
}

pub fn parse_passwd(text: &str) -> Vec<UserInfo> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            let shell = f[6].trim().to_string();
            Some(UserInfo {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].to_string(),
                can_login: !shell.ends_with("nologin") && !shell.ends_with("/false"),
                shell,
            })
        })
        .collect()
}

pub fn parse_group(text: &str) -> Vec<GroupInfo> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 {
                return None;
            }
            Some(GroupInfo {
                name: f[0].to_string(),
                gid: f[2].parse().ok()?,
                members: f[3]
                    .split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string)
                    .collect(),
            })
        })
        .collect()
}

pub fn parse_last(text: &str) -> Vec<LoginInfo> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with("wtmp begins"))
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            // user tty from  Mon Jan  1 10:00 ...
            Some(LoginInfo {
                user: f[0].to_string(),
                tty: f[1].to_string(),
                from: f[2].to_string(),
                when: f[3..].join(" "),
            })
        })
        .collect()
}

pub fn parse_fail2ban(text: &str) -> Fail2banStatus {
    if text.contains("VEYHOST_NO_FAIL2BAN") {
        return Fail2banStatus::default();
    }
    let mut status = Fail2banStatus {
        installed: true,
        ..Default::default()
    };
    let mut current: Option<JailStatus> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("JAIL ") {
            if let Some(jail) = current.take() {
                status.jails.push(jail);
            }
            current = Some(JailStatus {
                name: name.trim().to_string(),
                currently_failed: None,
                total_failed: None,
                banned: Vec::new(),
            });
            continue;
        }
        let lower = line.to_lowercase();
        if lower.contains("permission denied")
            || lower.contains("failed to access socket")
            || lower.contains("you must be root")
        {
            status.error = Some(line.to_string());
            continue;
        }
        let Some(jail) = current.as_mut() else {
            continue;
        };
        // Lines look like: |- Currently failed: 2 / |- Banned IP list: 1.2.3.4
        let cleaned = line.trim_start_matches(['|', '`', '-', ' ']);
        if let Some((key, value)) = cleaned.split_once(':') {
            match key.trim() {
                "Currently failed" => jail.currently_failed = value.trim().parse().ok(),
                "Total failed" => jail.total_failed = value.trim().parse().ok(),
                "Banned IP list" => {
                    jail.banned = value.split_whitespace().map(str::to_string).collect();
                }
                _ => {}
            }
        }
    }
    if let Some(jail) = current.take() {
        status.jails.push(jail);
    }
    status
}

/// Validate a unix username for command building.
pub fn validate_username(name: &str) -> Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if ok {
        Ok(name)
    } else {
        Err(OpsError::InvalidValue {
            field: "username",
            value: name.to_string(),
            reason: "letters, digits, _ - . only",
        })
    }
}

/// Validate one OpenSSH public-key line (`type base64 [comment]`).
/// Options prefixes (`command=...`) are refused: the UI adds plain
/// login keys only, never restricted/forced-command entries.
pub fn validate_public_key_line(key: &str) -> Result<String> {
    let key = key.trim();
    let mut parts = key.split_whitespace();
    let (Some(kind), Some(blob)) = (parts.next(), parts.next()) else {
        return Err(invalid_key(key));
    };
    const KINDS: [&str; 8] = [
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-dss",
    ];
    let blob_ok = blob.len() >= 40
        && blob
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
    let comment_ok = parts.all(|p| !p.contains(['\n', '\r', '\0']));
    if !KINDS.contains(&kind) || !blob_ok || !comment_ok || key.contains('\n') {
        return Err(invalid_key(key));
    }
    Ok(key.to_string())
}

fn invalid_key(key: &str) -> OpsError {
    OpsError::InvalidValue {
        field: "public_key",
        value: key.chars().take(80).collect(),
        reason: "expected one OpenSSH public-key line (type base64 [comment])",
    }
}

fn authorized_keys_path(home: &str) -> Result<String> {
    if home.starts_with('/') && !home.contains('\0') && home != "/" {
        Ok(format!(
            "{}/.ssh/authorized_keys",
            home.trim_end_matches('/')
        ))
    } else {
        Err(OpsError::InvalidValue {
            field: "home",
            value: home.to_string(),
            reason: "must be an absolute home directory",
        })
    }
}

pub fn build_list_authorized_keys_command(home: &str) -> Result<String> {
    let path = authorized_keys_path(home)?;
    Ok(format!(
        "cat -- {} 2>/dev/null || true",
        shell_escape(&path)
    ))
}

/// Append a key if not already present (idempotent), creating
/// `~/.ssh` with correct modes. Runs as the login user; editing
/// another user's file needs that user's rights and fails honestly.
pub fn build_add_authorized_key_command(home: &str, key: &str) -> Result<String> {
    let path = authorized_keys_path(home)?;
    let key = validate_public_key_line(key)?;
    let dir = format!("{}/.ssh", home.trim_end_matches('/'));
    Ok(format!(
        "mkdir -p -- {dir} && chmod 700 -- {dir} && touch -- {path} && chmod 600 -- {path} && {{ grep -qxF -- {key} {path} || printf '%s\\n' {key} >> {path}; }}",
        dir = shell_escape(&dir),
        path = shell_escape(&path),
        key = shell_escape(&key),
    ))
}

/// Remove exactly one key line (fixed-string whole-line match),
/// via a temp file in the same directory.
pub fn build_remove_authorized_key_command(home: &str, key: &str) -> Result<String> {
    let path = authorized_keys_path(home)?;
    let key = validate_public_key_line(key)?;
    Ok(format!(
        "tmp=$(mktemp {dir}/.authorized_keys.XXXXXX) && {{ grep -vxF -- {key} {path} > \"$tmp\" || test $? -eq 1; }} && chmod 600 \"$tmp\" && mv -- \"$tmp\" {path}",
        dir = shell_escape(&format!("{}/.ssh", home.trim_end_matches('/'))),
        path = shell_escape(&path),
        key = shell_escape(&key),
    ))
}

/// Parse authorized_keys content into key lines (comments/blanks
/// dropped; option-prefixed lines kept verbatim for display).
pub fn parse_authorized_keys(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub fn build_unban_command(jail: &str, address: &str) -> Result<String> {
    validate_username(jail)?;
    let addr_ok = !address.is_empty()
        && address.len() <= 64
        && address
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'));
    if !addr_ok {
        return Err(OpsError::InvalidValue {
            field: "address",
            value: address.to_string(),
            reason: "expected an IP address or CIDR",
        });
    }
    Ok(format!(
        "fail2ban-client set {} unbanip {}",
        shell_escape(jail),
        shell_escape(address)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "@@veyhost:passwd@@\nroot:x:0:0:root:/root:/bin/bash\nsooz:x:1000:1000:sooz:/home/sooz:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n@@veyhost:exit:passwd:0@@\n@@veyhost:groups@@\nsudo:x:27:sooz\n@@veyhost:exit:groups:0@@\n@@veyhost:last@@\nsooz pts/0 192.168.1.5 Wed Dec 30 10:00 still logged in\nwtmp begins Wed Dec 30 09:00:00 2026\n@@veyhost:exit:last:0@@\n@@veyhost:fail2ban@@\nStatus\n|- Number of jail: 1\n`- Jail list: sshd\nJAIL sshd\nStatus for the jail: sshd\n|- Filter\n|  |- Currently failed: 2\n|  `- Total failed: 9\n`- Actions\n   |- Currently banned: 1\n   `- Banned IP list: 203.0.113.7 2001:db8::1\n@@veyhost:exit:fail2ban:0@@\n";

    #[test]
    fn snapshot_parses() {
        let snap = parse_users_output(SAMPLE);
        assert_eq!(snap.users.len(), 3);
        assert!(snap.users[1].can_login);
        assert!(!snap.users[2].can_login);
        assert_eq!(snap.groups[0].members, ["sooz"]);
        assert_eq!(snap.recent_logins[0].from, "192.168.1.5");
        assert!(snap.fail2ban.installed);
        assert_eq!(snap.fail2ban.jails[0].banned.len(), 2);
        assert_eq!(snap.fail2ban.jails[0].total_failed, Some(9));
    }

    #[test]
    fn fail2ban_absent_is_honest() {
        let s = parse_fail2ban("VEYHOST_NO_FAIL2BAN\n");
        assert!(!s.installed && s.jails.is_empty());
    }

    #[test]
    fn key_validation_and_commands() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl sooz@pc";
        assert!(validate_public_key_line(key).is_ok());
        assert!(validate_public_key_line("command=\"reboot\" ssh-ed25519 AAAA").is_err());
        assert!(validate_public_key_line("ssh-ed25519 short").is_err());
        let add = build_add_authorized_key_command("/home/sooz", key).unwrap();
        assert!(add.contains("grep -qxF"), "{add}");
        // Setup failure must not fall through to the append (#21).
        assert!(add.contains("&& { grep -qxF"), "{add}");
        assert!(build_add_authorized_key_command("/", key).is_err());
        let rm = build_remove_authorized_key_command("/home/sooz", key).unwrap();
        assert!(rm.contains("grep -vxF"), "{rm}");
        // A grep error must not replace authorized_keys (#21).
        assert!(rm.contains("} && chmod 600"), "{rm}");
    }

    #[test]
    fn unban_validates() {
        assert_eq!(
            build_unban_command("sshd", "203.0.113.7").unwrap(),
            "fail2ban-client set 'sshd' unbanip '203.0.113.7'"
        );
        assert!(build_unban_command("sshd; reboot", "1.2.3.4").is_err());
        assert!(build_unban_command("sshd", "$(reboot)").is_err());
    }
}
