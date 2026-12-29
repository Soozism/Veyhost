//! Network snapshot: sockets, interfaces, firewall state.
//!
//! Run [`network_script_bytes`] over an exec channel via
//! [`crate::SH_EXEC_COMMAND`] and parse stdout with
//! [`parse_network_output`]. The script only reads (`ss`, `ip`,
//! `ufw status`, `firewall-cmd --state`, `nft list ruleset`,
//! `iptables -S` — the last two summarized to counts by awk so a huge
//! ruleset never crosses SSH). Every section that could not be read
//! lands in [`NetworkSnapshot::errors`] with the tool's own message;
//! the rest of the snapshot is still returned.
//!
//! The individual parsers ([`parse_ss`], [`parse_ip_json`],
//! [`parse_ip_addr`], [`parse_ufw_status`], …) are pure and public so
//! the UI/tests can use them on captured output directly.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::{
    OpsError, Result, looks_like_permission_denied, normalize_script_line_endings, section,
    split_sections,
};

/// The network script as embedded at compile time. Do not send this
/// verbatim (CRLF checkouts); send [`network_script_bytes`].
pub const NETWORK_SCRIPT: &str = include_str!("network.sh");

/// Script bytes to write to the exec channel's stdin, `\r` stripped.
pub fn network_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(NETWORK_SCRIPT)
}

/// A process holding a socket, from ss's `users:((…))` column. Absent
/// for other users' sockets when the login is not root — that is a
/// permission fact, not a parse failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketProcess {
    pub name: String,
    pub pid: Option<u32>,
    pub fd: Option<u32>,
}

/// One `ss` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEntry {
    /// `tcp` or `udp` (ss's Netid; family is in the addresses).
    pub protocol: String,
    /// `LISTEN`, `ESTAB`, `TIME-WAIT`, `UNCONN`, …
    pub state: String,
    pub recv_q: u32,
    pub send_q: u32,
    /// `address:port` as ss prints it (`0.0.0.0:22`, `[::]:22`,
    /// `*:53`, `127.0.0.53%lo:53`).
    pub local: String,
    pub peer: String,
    /// Every process ss reported for this socket (usually one,
    /// several for SO_REUSEPORT / forked workers, none without
    /// permission).
    pub processes: Vec<SocketProcess>,
}

impl SocketEntry {
    pub fn is_listening(&self) -> bool {
        self.state == "LISTEN" || (self.protocol == "udp" && self.state == "UNCONN")
    }

    pub fn primary_process(&self) -> Option<&SocketProcess> {
        self.processes.first()
    }

    pub fn local_port(&self) -> Option<u16> {
        socket_port(&self.local)
    }

    pub fn peer_port(&self) -> Option<u16> {
        socket_port(&self.peer)
    }
}

/// Port part of an ss `address:port`; `None` for `*` / `*:*` forms
/// without a numeric port.
pub fn socket_port(address_port: &str) -> Option<u16> {
    address_port.rsplit_once(':')?.1.parse().ok()
}

fn parse_ss_processes(column: &str) -> Vec<SocketProcess> {
    // users:(("sshd",pid=123,fd=3),("sshd",pid=124,fd=3))
    let mut processes = Vec::new();
    let mut rest = column;
    while let Some(start) = rest.find("(\"") {
        let after = &rest[start + 2..];
        let Some(name_end) = after.find('"') else {
            break;
        };
        let name = after[..name_end].to_string();
        let tail = &after[name_end..];
        let field = |key: &str| -> Option<u32> {
            let at = tail.find(key)? + key.len();
            let digits: String = tail[at..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse().ok()
        };
        processes.push(SocketProcess {
            name,
            pid: field("pid="),
            fd: field("fd="),
        });
        rest = &after[name_end + 1..];
    }
    processes
}

/// Parse `ss -tulnp` / `ss -tunp` output. Header and unrecognized
/// lines (including merged stderr) are skipped; a row needs at least
/// the six fixed columns.
pub fn parse_ss(output: &str) -> Vec<SocketEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let line = line
            .trim_end()
            .strip_suffix('\r')
            .unwrap_or(line.trim_end());
        let mut fields = line.split_whitespace();
        let (Some(protocol), Some(state), Some(recv), Some(send), Some(local), Some(peer)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if protocol != "tcp" && protocol != "udp" {
            continue; // header ("Netid …") or stderr noise
        }
        let (Ok(recv_q), Ok(send_q)) = (recv.parse(), send.parse()) else {
            continue;
        };
        let process_column = fields.collect::<Vec<_>>().join(" ");
        entries.push(SocketEntry {
            protocol: protocol.to_string(),
            state: state.to_string(),
            recv_q,
            send_q,
            local: local.to_string(),
            peer: peer.to_string(),
            processes: parse_ss_processes(&process_column),
        });
    }
    entries
}

/// One address on an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    /// `inet` or `inet6`.
    pub family: String,
    pub address: String,
    pub prefix_len: Option<u8>,
    /// `global`, `link`, `host`, …
    pub scope: Option<String>,
}

/// One network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    /// Operstate as `ip` reports it: `UP`, `DOWN`, `UNKNOWN` (lo), …
    pub state: String,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    pub flags: Vec<String>,
    pub addresses: Vec<InterfaceAddress>,
}

impl Interface {
    pub fn is_up(&self) -> bool {
        self.state == "UP" || self.flags.iter().any(|f| f == "UP")
    }
}

/// Parse `ip -j addr` JSON.
pub fn parse_ip_json(output: &str) -> Result<Vec<Interface>> {
    let value: serde_json::Value =
        serde_json::from_str(output.trim()).map_err(|e| OpsError::Parse {
            what: "ip -j addr",
            message: e.to_string(),
        })?;
    let array = value.as_array().ok_or_else(|| OpsError::Parse {
        what: "ip -j addr",
        message: "top level is not an array".into(),
    })?;
    let mut interfaces = Vec::new();
    for item in array {
        let Some(name) = item.get("ifname").and_then(|v| v.as_str()) else {
            continue;
        };
        let addresses = item
            .get("addr_info")
            .and_then(|v| v.as_array())
            .map(|addrs| {
                addrs
                    .iter()
                    .filter_map(|addr| {
                        Some(InterfaceAddress {
                            family: addr.get("family")?.as_str()?.to_string(),
                            address: addr.get("local")?.as_str()?.to_string(),
                            prefix_len: addr
                                .get("prefixlen")
                                .and_then(|v| v.as_u64())
                                .and_then(|n| u8::try_from(n).ok()),
                            scope: addr
                                .get("scope")
                                .and_then(|v| v.as_str())
                                .map(str::to_string),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        interfaces.push(Interface {
            name: name.to_string(),
            state: item
                .get("operstate")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_string(),
            mac: item
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|mac| !mac.is_empty())
                .map(str::to_string),
            mtu: item
                .get("mtu")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok()),
            flags: item
                .get("flags")
                .and_then(|v| v.as_array())
                .map(|flags| {
                    flags
                        .iter()
                        .filter_map(|f| f.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            addresses,
        });
    }
    Ok(interfaces)
}

/// Parse plain `ip addr` text (older iproute2 without `-j`).
pub fn parse_ip_addr(output: &str) -> Vec<Interface> {
    let mut interfaces: Vec<Interface> = Vec::new();
    for line in output.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.starts_with(char::is_whitespace) {
            // "2: eth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 … state UP …"
            let mut parts = line.splitn(3, ':');
            let (Some(_index), Some(name), Some(rest)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let name = name
                .trim()
                .split('@')
                .next()
                .unwrap_or_default()
                .to_string();
            if name.is_empty() {
                continue;
            }
            let flags = rest
                .split_once('<')
                .and_then(|(_, tail)| tail.split_once('>'))
                .map(|(flags, _)| {
                    flags
                        .split(',')
                        .filter(|f| !f.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let after = |key: &str| {
                tokens
                    .windows(2)
                    .find(|pair| pair[0] == key)
                    .map(|pair| pair[1].to_string())
            };
            interfaces.push(Interface {
                name,
                state: after("state").unwrap_or_else(|| "UNKNOWN".into()),
                mac: None,
                mtu: after("mtu").and_then(|v| v.parse().ok()),
                flags,
                addresses: Vec::new(),
            });
            continue;
        }
        let Some(interface) = interfaces.last_mut() else {
            continue;
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.first().copied() {
            Some(kind) if kind.starts_with("link/") => {
                if let Some(mac) = fields.get(1) {
                    interface.mac = Some(mac.to_string());
                }
            }
            Some(family @ ("inet" | "inet6")) => {
                if let Some(cidr) = fields.get(1) {
                    let (address, prefix_len) = match cidr.split_once('/') {
                        Some((address, prefix)) => (address.to_string(), prefix.parse::<u8>().ok()),
                        None => (cidr.to_string(), None),
                    };
                    let scope = fields
                        .windows(2)
                        .find(|pair| pair[0] == "scope")
                        .map(|pair| pair[1].to_string());
                    interface.addresses.push(InterfaceAddress {
                        family: family.to_string(),
                        address,
                        prefix_len,
                        scope,
                    });
                }
            }
            _ => {}
        }
    }
    interfaces
}

/// Read-only firewall state for one detected backend. Several may be
/// reported at once (ufw/firewalld are front-ends; nft/iptables are
/// the layer under them) — the UI shows all of them rather than
/// picking a winner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FirewallStatus {
    Ufw {
        active: bool,
        /// Rule lines as `ufw status` prints them (`22/tcp ALLOW Anywhere`).
        rules: Vec<String>,
    },
    Firewalld {
        running: bool,
    },
    Nftables {
        tables: usize,
        chains: usize,
        rules: usize,
    },
    Iptables {
        rules: usize,
        /// Chain policies (`-P INPUT DROP`, …).
        policies: Vec<String>,
    },
    /// No firewall tool exists on the host.
    NoneDetected,
    /// The tool exists but this login may not read its state.
    NoPermission {
        backend: String,
        message: String,
    },
    /// The section was missing or unrecognizable; `message` says what
    /// was actually seen. Never a guessed state.
    Unknown {
        message: String,
    },
}

fn first_line(text: &str) -> String {
    text.trim()
        .lines()
        .next()
        .unwrap_or("no output")
        .trim()
        .to_string()
}

/// Parse `ufw status` output.
pub fn parse_ufw_status(output: &str) -> FirewallStatus {
    if looks_like_permission_denied(output) {
        return FirewallStatus::NoPermission {
            backend: "ufw".into(),
            message: first_line(output),
        };
    }
    let mut active = None;
    let mut rules = Vec::new();
    let mut in_rules = false;
    for line in output.lines() {
        let line = line.trim_end();
        if let Some(status) = line.strip_prefix("Status:") {
            active = Some(status.trim() == "active");
        } else if line.starts_with("--") && line.chars().all(|c| c == '-' || c == ' ') {
            // The "To / Action / From" header separator row.
            in_rules = true;
        } else if in_rules && !line.trim().is_empty() {
            rules.push(line.trim().to_string());
        }
    }
    match active {
        Some(active) => FirewallStatus::Ufw { active, rules },
        None => FirewallStatus::Unknown {
            message: first_line(output),
        },
    }
}

/// Parse `firewall-cmd --state` output (`running` / `not running`;
/// exit 252 for the latter is a state, not a failure).
pub fn parse_firewalld_state(output: &str, exit_code: Option<i32>) -> FirewallStatus {
    let text = output.trim();
    if text == "running" {
        return FirewallStatus::Firewalld { running: true };
    }
    if text == "not running" || exit_code == Some(252) {
        return FirewallStatus::Firewalld { running: false };
    }
    if looks_like_permission_denied(output) {
        return FirewallStatus::NoPermission {
            backend: "firewalld".into(),
            message: first_line(output),
        };
    }
    FirewallStatus::Unknown {
        message: first_line(output),
    }
}

fn summary_count(output: &str, key: &str) -> Option<usize> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix(key)?
            .strip_prefix('=')?
            .trim()
            .parse()
            .ok()
    })
}

/// Parse the script's nft summary (`tables=N`/`chains=N`/`rules=N`,
/// or the tool's error line).
pub fn parse_nft_summary(output: &str) -> FirewallStatus {
    if looks_like_permission_denied(output) {
        return FirewallStatus::NoPermission {
            backend: "nftables".into(),
            message: first_line(output),
        };
    }
    match (
        summary_count(output, "tables"),
        summary_count(output, "chains"),
        summary_count(output, "rules"),
    ) {
        (Some(tables), Some(chains), Some(rules)) => FirewallStatus::Nftables {
            tables,
            chains,
            rules,
        },
        _ => FirewallStatus::Unknown {
            message: first_line(output),
        },
    }
}

/// Count tables/chains/rules in raw `nft list ruleset` output. The
/// script summarizes on the server; this is the same count for
/// captured output and tests.
pub fn parse_nft_ruleset(output: &str) -> FirewallStatus {
    if looks_like_permission_denied(output) {
        return FirewallStatus::NoPermission {
            backend: "nftables".into(),
            message: first_line(output),
        };
    }
    let (mut tables, mut chains, mut rules) = (0, 0, 0);
    let mut in_chain = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if line.starts_with("table ") {
            tables += 1;
        } else if trimmed.starts_with("chain ") {
            chains += 1;
            in_chain = true;
        } else if trimmed == "}" {
            in_chain = false;
        } else if in_chain
            && !trimmed.is_empty()
            && !trimmed.starts_with("type ")
            && !trimmed.starts_with("policy ")
            && !trimmed.starts_with("comment ")
        {
            rules += 1;
        }
    }
    FirewallStatus::Nftables {
        tables,
        chains,
        rules,
    }
}

/// Parse the script's iptables summary (`-P …` policy lines plus
/// `rules=N`, or the tool's error line).
pub fn parse_iptables_summary(output: &str) -> FirewallStatus {
    if looks_like_permission_denied(output) {
        return FirewallStatus::NoPermission {
            backend: "iptables".into(),
            message: first_line(output),
        };
    }
    let policies: Vec<String> = output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("-P "))
        .map(str::to_string)
        .collect();
    match summary_count(output, "rules") {
        Some(rules) => FirewallStatus::Iptables { rules, policies },
        None => FirewallStatus::Unknown {
            message: first_line(output),
        },
    }
}

/// Count rules/policies in raw `iptables -S` output.
pub fn parse_iptables_s(output: &str) -> FirewallStatus {
    if looks_like_permission_denied(output) {
        return FirewallStatus::NoPermission {
            backend: "iptables".into(),
            message: first_line(output),
        };
    }
    let rules = output
        .lines()
        .filter(|l| l.trim_start().starts_with("-A "))
        .count();
    let policies = output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("-P "))
        .map(str::to_string)
        .collect();
    FirewallStatus::Iptables { rules, policies }
}

/// A section of the snapshot that could not be read, with the tool's
/// own message (missing binary, permission, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionError {
    pub section: String,
    pub message: String,
}

/// Everything the network page shows, from one script run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub listening: Vec<SocketEntry>,
    pub connections: Vec<SocketEntry>,
    pub interfaces: Vec<Interface>,
    /// One entry per detected firewall backend; `[NoneDetected]` when
    /// no tool exists, `[Unknown]` when the firewall section never
    /// arrived. Never empty.
    pub firewalls: Vec<FirewallStatus>,
    pub errors: Vec<SectionError>,
}

fn note_tool_error(errors: &mut Vec<SectionError>, name: &str, body: &str, exit_code: Option<i32>) {
    if exit_code.is_some_and(|code| code != 0) {
        errors.push(SectionError {
            section: name.to_string(),
            message: first_line(body),
        });
    }
}

/// Parse the network script's full stdout.
pub fn parse_network_output(output: &str) -> NetworkSnapshot {
    let sections = split_sections(output);
    let mut snapshot = NetworkSnapshot::default();

    for name in ["ss-listening", "ss-connections"] {
        match section(&sections, name) {
            Some(found) => {
                note_tool_error(&mut snapshot.errors, name, &found.body, found.exit_code);
                let entries = parse_ss(&found.body);
                if name == "ss-listening" {
                    snapshot.listening = entries;
                } else {
                    snapshot.connections = entries;
                }
            }
            None => snapshot.errors.push(SectionError {
                section: name.to_string(),
                message: "section missing from script output".into(),
            }),
        }
    }

    if let Some(found) = section(&sections, "ip-json") {
        note_tool_error(&mut snapshot.errors, "ip", &found.body, found.exit_code);
        match parse_ip_json(&found.body) {
            Ok(interfaces) => snapshot.interfaces = interfaces,
            Err(e) => snapshot.errors.push(SectionError {
                section: "ip".into(),
                message: e.to_string(),
            }),
        }
    } else if let Some(found) = section(&sections, "ip-text") {
        note_tool_error(&mut snapshot.errors, "ip", &found.body, found.exit_code);
        snapshot.interfaces = parse_ip_addr(&found.body);
    } else {
        snapshot.errors.push(SectionError {
            section: "ip".into(),
            message: "section missing from script output".into(),
        });
    }

    let mut firewalls = Vec::new();
    if let Some(found) = section(&sections, "fw-ufw") {
        firewalls.push(parse_ufw_status(&found.body));
    }
    if let Some(found) = section(&sections, "fw-firewalld") {
        firewalls.push(parse_firewalld_state(&found.body, found.exit_code));
    }
    if let Some(found) = section(&sections, "fw-nft") {
        firewalls.push(parse_nft_summary(&found.body));
    }
    if let Some(found) = section(&sections, "fw-iptables") {
        firewalls.push(parse_iptables_summary(&found.body));
    }
    if firewalls.is_empty() {
        firewalls.push(if section(&sections, "fw-none").is_some() {
            FirewallStatus::NoneDetected
        } else {
            FirewallStatus::Unknown {
                message: "firewall section missing from script output".into(),
            }
        });
    }
    snapshot.firewalls = firewalls;
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS_LISTENING: &str = "\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*    users:((\"systemd-resolve\",pid=812,fd=13))
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*    users:((\"sshd\",pid=1024,fd=3),(\"sshd\",pid=1025,fd=3))
tcp   LISTEN 0      511    [::]:443            [::]:*       users:((\"nginx\",pid=2048,fd=6))
tcp   LISTEN 0      128    127.0.0.1:5432      0.0.0.0:*
";

    const SS_CONNECTIONS: &str = "\
Netid State      Recv-Q Send-Q Local Address:Port    Peer Address:Port   Process
tcp   ESTAB      0      0      192.168.1.10:51022    140.82.121.4:443    users:((\"curl\",pid=777,fd=5))
tcp   TIME-WAIT  0      0      192.168.1.10:51023    140.82.121.4:443
udp   ESTAB      0      0      192.168.1.10:5353     224.0.0.251:5353    users:((\"avahi-daemon\",pid=900,fd=12))
";

    #[test]
    fn parses_ss_listening_and_connections() {
        let listening = parse_ss(SS_LISTENING);
        assert_eq!(listening.len(), 4);
        assert!(listening.iter().all(SocketEntry::is_listening));
        assert_eq!(listening[0].protocol, "udp");
        assert_eq!(listening[0].local_port(), Some(53));
        assert_eq!(
            listening[0].primary_process().unwrap().name,
            "systemd-resolve"
        );
        // Two processes share the sshd socket (reuseport/forked).
        assert_eq!(listening[1].processes.len(), 2);
        assert_eq!(listening[1].processes[1].pid, Some(1025));
        assert_eq!(listening[2].local, "[::]:443");
        assert_eq!(listening[2].local_port(), Some(443));
        // No process column (other user's socket): empty, not invented.
        assert!(listening[3].processes.is_empty());
        assert_eq!(listening[3].primary_process(), None);

        let connections = parse_ss(SS_CONNECTIONS);
        assert_eq!(connections.len(), 3);
        assert_eq!(connections[0].state, "ESTAB");
        assert_eq!(connections[0].peer_port(), Some(443));
        assert!(!connections[0].is_listening());
        assert_eq!(connections[1].state, "TIME-WAIT");
        // Header-only output (no sockets) is an empty list.
        assert!(
            parse_ss("Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n")
                .is_empty()
        );
        assert_eq!(socket_port("*:*"), None);
    }

    #[test]
    fn parses_ip_json() {
        let json = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"},{"family":"inet6","local":"::1","prefixlen":128,"scope":"host"}]},{"ifindex":2,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"52:54:00:12:34:56","addr_info":[{"family":"inet","local":"192.168.1.10","prefixlen":24,"scope":"global"}]},{"ifindex":3,"ifname":"wlan0","flags":["BROADCAST","MULTICAST"],"mtu":1500,"operstate":"DOWN","link_type":"ether","address":"52:54:00:aa:bb:cc"}]"#;
        let interfaces = parse_ip_json(json).unwrap();
        assert_eq!(interfaces.len(), 3);
        assert_eq!(interfaces[1].name, "eth0");
        assert!(interfaces[1].is_up());
        assert_eq!(interfaces[1].mac.as_deref(), Some("52:54:00:12:34:56"));
        assert_eq!(interfaces[1].addresses[0].address, "192.168.1.10");
        assert_eq!(interfaces[1].addresses[0].prefix_len, Some(24));
        assert_eq!(interfaces[0].addresses.len(), 2);
        assert!(!interfaces[2].is_up());
        assert!(interfaces[2].addresses.is_empty());
        assert!(parse_ip_json("not json").is_err());
    }

    #[test]
    fn parses_ip_addr_text() {
        let text = "\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host noprefixroute
       valid_lft forever preferred_lft forever
2: eth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff link-netnsid 0
    inet 192.168.1.10/24 brd 192.168.1.255 scope global dynamic eth0
       valid_lft 86399sec preferred_lft 86399sec
3: wlan0: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN group default qlen 1000
    link/ether 52:54:00:aa:bb:cc brd ff:ff:ff:ff:ff:ff
";
        let interfaces = parse_ip_addr(text);
        assert_eq!(interfaces.len(), 3);
        assert_eq!(interfaces[1].name, "eth0"); // @if3 peer suffix stripped
        assert_eq!(interfaces[1].state, "UP");
        assert_eq!(interfaces[1].mtu, Some(1500));
        assert_eq!(interfaces[1].mac.as_deref(), Some("52:54:00:12:34:56"));
        assert_eq!(interfaces[1].addresses[0].scope.as_deref(), Some("global"));
        assert_eq!(interfaces[0].addresses[1].family, "inet6");
        assert_eq!(interfaces[2].state, "DOWN");
    }

    #[test]
    fn firewall_parsers_cover_honest_states() {
        let ufw = parse_ufw_status(
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n443/tcp                    ALLOW       Anywhere\n",
        );
        assert_eq!(
            ufw,
            FirewallStatus::Ufw {
                active: true,
                rules: vec![
                    "22/tcp                     ALLOW       Anywhere".into(),
                    "443/tcp                    ALLOW       Anywhere".into(),
                ],
            }
        );
        assert_eq!(
            parse_ufw_status("Status: inactive\n"),
            FirewallStatus::Ufw {
                active: false,
                rules: vec![]
            }
        );
        assert!(matches!(
            parse_ufw_status("ERROR: You need to be root to run this script\n"),
            FirewallStatus::NoPermission { .. }
        ));

        assert_eq!(
            parse_firewalld_state("running\n", Some(0)),
            FirewallStatus::Firewalld { running: true }
        );
        assert_eq!(
            parse_firewalld_state("not running\n", Some(252)),
            FirewallStatus::Firewalld { running: false }
        );

        assert_eq!(
            parse_nft_summary("tables=2\nchains=5\nrules=17\n"),
            FirewallStatus::Nftables {
                tables: 2,
                chains: 5,
                rules: 17
            }
        );
        assert!(matches!(
            parse_nft_summary(
                "mnl.c:61: Unable to initialize Netlink socket: Operation not permitted\n"
            ),
            FirewallStatus::NoPermission { .. }
        ));
        let ruleset = "\
table inet filter {
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tct state established,related accept
\t\ttcp dport 22 accept
\t}
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t}
}
";
        assert_eq!(
            parse_nft_ruleset(ruleset),
            FirewallStatus::Nftables {
                tables: 1,
                chains: 2,
                rules: 2
            }
        );

        assert_eq!(
            parse_iptables_summary("-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\nrules=9\n"),
            FirewallStatus::Iptables {
                rules: 9,
                policies: vec![
                    "-P INPUT DROP".into(),
                    "-P FORWARD DROP".into(),
                    "-P OUTPUT ACCEPT".into(),
                ],
            }
        );
        assert_eq!(
            parse_iptables_s(
                "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j DROP\n"
            ),
            FirewallStatus::Iptables {
                rules: 2,
                policies: vec!["-P INPUT DROP".into()],
            }
        );
        assert!(matches!(
            parse_iptables_s("iptables: Failed to initialize nft: Operation not permitted\n"),
            FirewallStatus::NoPermission { .. }
        ));
        assert!(matches!(
            parse_ufw_status("garbage\n"),
            FirewallStatus::Unknown { .. }
        ));
    }

    #[test]
    fn full_script_output_parses_with_section_errors() {
        let output = format!(
            "@@veyhost:ss-listening@@\n{SS_LISTENING}@@veyhost:exit:ss-listening:0@@\n\
             @@veyhost:ss-connections@@\n{SS_CONNECTIONS}@@veyhost:exit:ss-connections:0@@\n\
             @@veyhost:ip-text@@\n1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n@@veyhost:exit:ip-text:0@@\n\
             @@veyhost:firewall@@\n@@veyhost:fw-ufw@@\nStatus: active\n@@veyhost:exit:fw-ufw:0@@\n\
             @@veyhost:fw-nft@@\ntables=1\nchains=3\nrules=4\n@@veyhost:exit:fw-nft:0@@\n"
        );
        let snapshot = parse_network_output(&output);
        assert_eq!(snapshot.listening.len(), 4);
        assert_eq!(snapshot.connections.len(), 3);
        assert_eq!(snapshot.interfaces.len(), 1);
        assert_eq!(snapshot.firewalls.len(), 2);
        assert!(snapshot.errors.is_empty());

        // Missing tools / missing sections are reported, not hidden.
        let bare = parse_network_output(
            "@@veyhost:ss-listening@@\nss: command not found (iproute2 is not installed)\n@@veyhost:exit:ss-listening:127@@\n@@veyhost:fw-none@@\nno firewall tool found\n@@veyhost:exit:fw-none:0@@\n",
        );
        assert!(bare.listening.is_empty());
        assert_eq!(bare.firewalls, vec![FirewallStatus::NoneDetected]);
        assert!(bare.errors.iter().any(|e| e.section == "ss-listening"));
        assert!(bare.errors.iter().any(|e| e.section == "ip"));

        let empty = parse_network_output("");
        assert!(matches!(
            empty.firewalls.as_slice(),
            [FirewallStatus::Unknown { .. }]
        ));
        assert_eq!(empty.errors.len(), 3);
    }

    #[test]
    fn script_is_posix_and_crlf_safe() {
        assert!(!NETWORK_SCRIPT.contains('\r'));
        let crlf = NETWORK_SCRIPT.replace('\n', "\r\n");
        assert_eq!(
            normalize_script_line_endings(&crlf).as_ref(),
            NETWORK_SCRIPT.as_bytes()
        );
        assert_eq!(network_script_bytes().as_ref(), NETWORK_SCRIPT.as_bytes());
        // Read-only guarantee: no mutating firewall/ss/ip verbs.
        for forbidden in [
            "ufw allow",
            "ufw enable",
            "iptables -A",
            "nft add",
            "ip addr add",
            "ip link set",
        ] {
            assert!(!NETWORK_SCRIPT.contains(forbidden), "{forbidden}");
        }
    }
}
