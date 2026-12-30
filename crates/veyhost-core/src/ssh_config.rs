//! `~/.ssh/config` import/export and PuTTY session import
//! (audit section 3, Termius parity item 4).
//!
//! Pure parsing/formatting, no I/O: the app reads the file, shows a
//! preview of [`SshConfigImport`], and only then creates vault
//! records. Nothing here invents values — unknown options are
//! reported as warnings, wildcard/`Match` blocks are skipped with a
//! warning, and secrets are never part of the format (identity
//! *paths* only; the key itself is imported separately by the user).

use serde::{Deserialize, Serialize};

use crate::{Host, TunnelKind, TunnelRule};

/// One port-forwarding directive from a host block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedForward {
    pub kind: TunnelKind,
    pub listen_host: String,
    pub listen_port: u16,
    pub destination_host: String,
    pub destination_port: u16,
}

/// One importable host from an ssh_config / PuTTY export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedHost {
    /// The `Host` alias (or PuTTY session name).
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    /// Path as written in the config; not read by this crate.
    pub identity_file: Option<String>,
    /// ProxyJump aliases, outermost last as written (`a,b` = via a then b
    /// in OpenSSH order: first hop first). Stored first-hop-first.
    pub proxy_jump: Vec<String>,
    pub forwards: Vec<ImportedForward>,
    pub forward_agent: bool,
    pub keepalive_secs: Option<u32>,
}

/// Result of parsing an import source: hosts plus honest warnings
/// for everything skipped or unrecognized.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfigImport {
    pub hosts: Vec<ImportedHost>,
    pub warnings: Vec<String>,
}

#[derive(Default, Clone)]
struct Block {
    aliases: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_file: Option<String>,
    proxy_jump: Vec<String>,
    forwards: Vec<ImportedForward>,
    forward_agent: Option<bool>,
    keepalive: Option<u32>,
}

fn parse_forward(kind: TunnelKind, value: &str) -> Option<ImportedForward> {
    // Forms: [bind:]port host:hostport  |  port host:hostport (dynamic: [bind:]port)
    let mut parts = value.split_whitespace();
    let listen = parts.next()?;
    let (listen_host, listen_port) = match listen.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse().ok()?,
        ),
        _ => ("127.0.0.1".to_string(), listen.parse().ok()?),
    };
    if kind == TunnelKind::Dynamic {
        return Some(ImportedForward {
            kind,
            listen_host,
            listen_port,
            destination_host: String::new(),
            destination_port: 0,
        });
    }
    let dest = parts.next()?;
    let (destination_host, destination_port) = dest.rsplit_once(':')?;
    Some(ImportedForward {
        kind,
        listen_host,
        listen_port,
        destination_host: destination_host.trim_matches(['[', ']']).to_string(),
        destination_port: destination_port.parse().ok()?,
    })
}

/// Parse OpenSSH client config text. `Host *` defaults apply to
/// later hosts for port/user/identity/keepalive/agent-forwarding
/// (first-obtained-value wins, like OpenSSH, for host blocks).
pub fn parse_ssh_config(text: &str) -> SshConfigImport {
    let mut out = SshConfigImport::default();
    let mut blocks: Vec<Block> = Vec::new();
    let mut current: Option<Block> = None;
    let mut in_match = false;

    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Keyword value | Keyword=value
        let (keyword, value) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (
                k.to_ascii_lowercase(),
                v.trim().trim_start_matches('=').trim(),
            ),
            None => continue,
        };
        match keyword.as_str() {
            "host" => {
                in_match = false;
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                current = Some(Block {
                    aliases: value.split_whitespace().map(str::to_string).collect(),
                    ..Block::default()
                });
            }
            "match" => {
                in_match = true;
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                out.warnings.push(format!(
                    "line {}: Match blocks are not imported",
                    lineno + 1
                ));
            }
            _ if in_match => {}
            _ => {
                let Some(block) = current.as_mut() else {
                    // Global option before any Host: treat as Host * defaults.
                    current = Some(Block {
                        aliases: vec!["*".into()],
                        ..Block::default()
                    });
                    // fallthrough via re-borrow below
                    let block = current.as_mut().unwrap();
                    apply(block, &keyword, value, lineno, &mut out.warnings);
                    continue;
                };
                apply(block, &keyword, value, lineno, &mut out.warnings);
            }
        }
    }
    if let Some(block) = current.take() {
        blocks.push(block);
    }

    let defaults = blocks
        .iter()
        .find(|b| b.aliases.iter().any(|a| a == "*"))
        .cloned()
        .unwrap_or_default();

    for block in blocks {
        for alias in &block.aliases {
            if alias.contains(['*', '?', '!']) {
                if alias != "*" {
                    out.warnings
                        .push(format!("wildcard host '{alias}' skipped"));
                }
                continue;
            }
            out.hosts.push(ImportedHost {
                name: alias.clone(),
                hostname: block.hostname.clone().unwrap_or_else(|| alias.clone()),
                port: block.port.or(defaults.port).unwrap_or(22),
                username: block.user.clone().or_else(|| defaults.user.clone()),
                identity_file: block
                    .identity_file
                    .clone()
                    .or_else(|| defaults.identity_file.clone()),
                proxy_jump: block.proxy_jump.clone(),
                forwards: block.forwards.clone(),
                forward_agent: block
                    .forward_agent
                    .or(defaults.forward_agent)
                    .unwrap_or(false),
                keepalive_secs: block.keepalive.or(defaults.keepalive),
            });
        }
    }
    out
}

fn apply(block: &mut Block, keyword: &str, value: &str, lineno: usize, warnings: &mut Vec<String>) {
    match keyword {
        "hostname" => block.hostname = Some(value.to_string()),
        "port" => match value.parse() {
            Ok(port) => block.port = Some(port),
            Err(_) => warnings.push(format!("line {}: invalid Port '{value}'", lineno + 1)),
        },
        "user" => block.user = Some(value.to_string()),
        "identityfile" => block.identity_file = Some(value.trim_matches('"').to_string()),
        "proxyjump" => {
            if value.eq_ignore_ascii_case("none") {
                block.proxy_jump.clear();
            } else {
                // Strip optional user@ and :port per hop; keep alias.
                block.proxy_jump = value
                    .split(',')
                    .map(|hop| {
                        let hop = hop.trim();
                        let hop = hop.rsplit('@').next().unwrap_or(hop);
                        hop.split(':').next().unwrap_or(hop).to_string()
                    })
                    .filter(|h| !h.is_empty())
                    .collect();
            }
        }
        "localforward" => push_forward(block, TunnelKind::Local, value, lineno, warnings),
        "remoteforward" => push_forward(block, TunnelKind::Remote, value, lineno, warnings),
        "dynamicforward" => push_forward(block, TunnelKind::Dynamic, value, lineno, warnings),
        "forwardagent" => {
            block.forward_agent = Some(value.eq_ignore_ascii_case("yes"));
        }
        "serveraliveinterval" => block.keepalive = value.parse().ok(),
        // Recognized but intentionally not imported (no vault field /
        // unsafe to carry over silently).
        "proxycommand" => warnings.push(format!(
            "line {}: ProxyCommand is not imported (set a proxy/jump host instead)",
            lineno + 1
        )),
        "stricthostkeychecking" | "userknownhostsfile" | "globalknownhostsfile" => {
            warnings.push(format!(
                "line {}: {keyword} ignored — Veyhost pins host keys in the vault",
                lineno + 1
            ))
        }
        _ => {}
    }
}

fn push_forward(
    block: &mut Block,
    kind: TunnelKind,
    value: &str,
    lineno: usize,
    warnings: &mut Vec<String>,
) {
    match parse_forward(kind, value) {
        Some(forward) => block.forwards.push(forward),
        None => warnings.push(format!(
            "line {}: could not parse forwarding '{value}'",
            lineno + 1
        )),
    }
}

/// Export hosts (+ their tunnel rules) as ssh_config text. Jump hosts
/// are referenced by name; identity files are not exported (keys live
/// in the vault, not on disk) — a comment says so.
pub fn export_ssh_config(hosts: &[Host], tunnels: &[TunnelRule]) -> String {
    let mut out = String::from(
        "# Exported by Veyhost. Identity files are not exported:\n\
         # keys stay in the encrypted vault.\n",
    );
    for host in hosts {
        out.push_str(&format!("\nHost {}\n", sanitize_alias(&host.name)));
        out.push_str(&format!("    HostName {}\n", host.hostname));
        out.push_str(&format!("    Port {}\n", host.port));
        if let Some(user) = &host.username {
            out.push_str(&format!("    User {user}\n"));
        }
        if !host.jump_host_ids.is_empty() {
            // jump_host_ids is nearest-first; ProxyJump is first-hop-first.
            let names: Vec<String> = host
                .jump_host_ids
                .iter()
                .rev()
                .filter_map(|id| hosts.iter().find(|h| h.id == *id))
                .map(|h| sanitize_alias(&h.name))
                .collect();
            if !names.is_empty() {
                out.push_str(&format!("    ProxyJump {}\n", names.join(",")));
            }
        }
        if host.agent_forwarding {
            out.push_str("    ForwardAgent yes\n");
        }
        if let Some(keepalive) = host.keepalive_secs {
            out.push_str(&format!("    ServerAliveInterval {keepalive}\n"));
        }
        for tunnel in tunnels.iter().filter(|t| t.host_id == host.id) {
            match tunnel.kind {
                TunnelKind::Local => out.push_str(&format!(
                    "    LocalForward {}:{} {}:{}\n",
                    tunnel.listen_host,
                    tunnel.listen_port,
                    tunnel.destination_host,
                    tunnel.destination_port
                )),
                TunnelKind::Remote => out.push_str(&format!(
                    "    RemoteForward {}:{} {}:{}\n",
                    tunnel.listen_host,
                    tunnel.listen_port,
                    tunnel.destination_host,
                    tunnel.destination_port
                )),
                TunnelKind::Dynamic => out.push_str(&format!(
                    "    DynamicForward {}:{}\n",
                    tunnel.listen_host, tunnel.listen_port
                )),
            }
        }
    }
    out
}

fn sanitize_alias(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Parse a PuTTY registry export (`.reg` text) of saved sessions:
/// `[HKEY_CURRENT_USER\...\PuTTY\Sessions\<name>]` with
/// `"HostName"="..."`, `"PortNumber"=dword:...`, `"UserName"`,
/// `"PublicKeyFile"`. Only SSH sessions (Protocol=ssh or absent with
/// a hostname) are imported.
pub fn parse_putty_reg(text: &str) -> SshConfigImport {
    let mut out = SshConfigImport::default();
    let mut current: Option<ImportedHost> = None;
    let mut protocol_ok = true;

    let flush = |current: &mut Option<ImportedHost>, ok: bool, out: &mut SshConfigImport| {
        if let Some(host) = current.take() {
            if ok && !host.hostname.is_empty() {
                out.hosts.push(host);
            } else if !ok {
                out.warnings
                    .push(format!("PuTTY session '{}' is not SSH, skipped", host.name));
            }
        }
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.contains("PuTTY\\Sessions\\") {
            flush(&mut current, protocol_ok, &mut out);
            protocol_ok = true;
            let name = line
                .rsplit('\\')
                .next()
                .unwrap_or_default()
                .trim_end_matches(']')
                .replace("%20", " ");
            current = Some(ImportedHost {
                name,
                hostname: String::new(),
                port: 22,
                username: None,
                identity_file: None,
                proxy_jump: Vec::new(),
                forwards: Vec::new(),
                forward_agent: false,
                keepalive_secs: None,
            });
            continue;
        }
        let Some(host) = current.as_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let value = value.trim();
        let string_value = value.trim_matches('"').replace("\\\\", "\\");
        match key {
            "HostName" => host.hostname = string_value,
            "UserName" if !string_value.is_empty() => host.username = Some(string_value),
            "PublicKeyFile" if !string_value.is_empty() => host.identity_file = Some(string_value),
            "PortNumber" => {
                if let Some(hex) = value.strip_prefix("dword:") {
                    if let Ok(port) = u32::from_str_radix(hex, 16) {
                        host.port = port as u16;
                    }
                } else if let Ok(port) = string_value.parse() {
                    host.port = port;
                }
            }
            "Protocol" => protocol_ok = string_value.eq_ignore_ascii_case("ssh"),
            "AgentFwd" => {
                host.forward_agent = value.ends_with(":00000001") || string_value == "1";
            }
            _ => {}
        }
    }
    flush(&mut current, protocol_ok, &mut out);
    out
}

/// Export hosts as a PuTTY `.reg` session file (issue #98),
/// the inverse of [`parse_putty_reg`]. Names are `%20`-escaped
/// for spaces like PuTTY itself; backslashes in values are
/// doubled per .reg string rules. Secrets are never exported
/// (PuTTY sessions hold none either).
pub fn export_putty_reg(hosts: &[Host]) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\n");
    for host in hosts {
        let name = host.name.replace(' ', "%20").replace('\\', "%5C");
        out.push_str(&format!(
            "\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\{name}]\n"
        ));
        out.push_str(&format!(
            "\"HostName\"=\"{}\"\n",
            host.hostname.replace('\\', "\\\\").replace('"', "\\\"")
        ));
        out.push_str(&format!("\"PortNumber\"=dword:{:08x}\n", host.port));
        out.push_str("\"Protocol\"=\"ssh\"\n");
        if let Some(user) = &host.username {
            out.push_str(&format!(
                "\"UserName\"=\"{}\"\n",
                user.replace('\\', "\\\\").replace('"', "\\\"")
            ));
        }
        if host.agent_forwarding {
            out.push_str("\"AgentFwd\"=dword:00000001\n");
        }
    }
    out
}

/// Parse either import format, detected by content (#98): a
/// PuTTY `.reg` export mentions `PuTTY\\Sessions`, anything else
/// is treated as OpenSSH config text.
pub fn parse_any_import(text: &str) -> SshConfigImport {
    if text.contains("PuTTY\\Sessions") {
        parse_putty_reg(text)
    } else {
        parse_ssh_config(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn parses_hosts_defaults_jumps_and_forwards() {
        let text = "\
Host *
    User defaultuser
    ServerAliveInterval 30
Host web prod-web
    HostName 10.0.0.5
    Port 2222
    User deploy
    IdentityFile ~/.ssh/web_ed25519
    ProxyJump bastion,edge
    LocalForward 8080 localhost:80
    DynamicForward 127.0.0.1:1080
    ForwardAgent yes
Host bastion
    HostName bastion.example.com
Host *.internal
    User nobody
Match user bob
    HostName ignored.example.com
";
        let import = parse_ssh_config(text);
        assert_eq!(import.hosts.len(), 3);
        let web = &import.hosts[0];
        assert_eq!(web.name, "web");
        assert_eq!(web.hostname, "10.0.0.5");
        assert_eq!(web.port, 2222);
        assert_eq!(web.username.as_deref(), Some("deploy"));
        assert_eq!(web.proxy_jump, vec!["bastion", "edge"]);
        assert_eq!(web.forwards.len(), 2);
        assert_eq!(web.forwards[0].kind, TunnelKind::Local);
        assert_eq!(web.forwards[0].listen_port, 8080);
        assert_eq!(web.forwards[1].kind, TunnelKind::Dynamic);
        assert!(web.forward_agent);
        assert_eq!(web.keepalive_secs, Some(30));
        let bastion = import.hosts.iter().find(|h| h.name == "bastion").unwrap();
        assert_eq!(bastion.username.as_deref(), Some("defaultuser"));
        assert_eq!(bastion.port, 22);
        assert!(import.warnings.iter().any(|w| w.contains("wildcard")));
        assert!(import.warnings.iter().any(|w| w.contains("Match")));
    }

    #[test]
    fn export_round_trips_through_parser() {
        let vault = Uuid::new_v4();
        let mut bastion = Host::new(vault, "bastion", "b.example.com", 22).unwrap();
        bastion.username = Some("ops".into());
        let mut web = Host::new(vault, "web server", "10.0.0.5", 2222).unwrap();
        web.username = Some("deploy".into());
        web.jump_host_ids = vec![bastion.id];
        let tunnel = TunnelRule {
            id: Uuid::new_v4(),
            vault_id: vault,
            host_id: web.id,
            name: "http".into(),
            kind: TunnelKind::Local,
            listen_host: "127.0.0.1".into(),
            listen_port: 8080,
            destination_host: "localhost".into(),
            destination_port: 80,
            auto_start: true,
        };
        let text = export_ssh_config(&[bastion, web], &[tunnel]);
        let import = parse_ssh_config(&text);
        let web = import
            .hosts
            .iter()
            .find(|h| h.name == "web-server")
            .unwrap();
        assert_eq!(web.hostname, "10.0.0.5");
        assert_eq!(web.port, 2222);
        assert_eq!(web.proxy_jump, vec!["bastion"]);
        assert_eq!(web.forwards.len(), 1);
        assert_eq!(web.forwards[0].destination_port, 80);
    }

    #[test]
    fn putty_export_round_trips() {
        let vault = Uuid::new_v4();
        let mut web = Host::new(vault, "prod web", "10.0.0.5", 2222).unwrap();
        web.username = Some("deploy".into());
        web.agent_forwarding = true;
        let text = export_putty_reg(&[web]);
        let import = parse_any_import(&text);
        assert_eq!(import.hosts.len(), 1);
        assert_eq!(import.hosts[0].name, "prod web");
        assert_eq!(import.hosts[0].hostname, "10.0.0.5");
        assert_eq!(import.hosts[0].port, 2222);
        assert_eq!(import.hosts[0].username.as_deref(), Some("deploy"));
        assert!(import.hosts[0].forward_agent);
        // ssh_config text still routes to the ssh_config parser.
        assert_eq!(parse_any_import("Host a\n HostName b\n").hosts.len(), 1);
    }

    #[test]
    fn parses_putty_reg() {
        let text = "Windows Registry Editor Version 5.00\n\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\prod%20web]\n\
\"HostName\"=\"10.0.0.5\"\n\"PortNumber\"=dword:000008ae\n\"UserName\"=\"deploy\"\n\"Protocol\"=\"ssh\"\n\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\serial]\n\
\"HostName\"=\"COM3\"\n\"Protocol\"=\"serial\"\n";
        let import = parse_putty_reg(text);
        assert_eq!(import.hosts.len(), 1);
        assert_eq!(import.hosts[0].name, "prod web");
        assert_eq!(import.hosts[0].port, 2222);
        assert_eq!(import.hosts[0].username.as_deref(), Some("deploy"));
        assert_eq!(import.warnings.len(), 1);
    }
}
