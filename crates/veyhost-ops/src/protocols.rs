//! Mosh, Telnet, serial and X11 forwarding (issue #31).
//!
//! Lightweight, dependency-free pieces:
//! - Telnet: IAC negotiation filter (pure) for a plain TCP session.
//! - Serial: port/baud configuration validation; the actual
//!   device open is platform code in the app.
//! - Mosh: bootstrap command + `MOSH CONNECT` parsing. The UDP
//!   state-sync protocol itself is not reimplemented here; a
//!   session needs the `mosh-client` binary or a future native
//!   implementation, and the UI must say so honestly.
//! - X11: per-host forwarding settings + the `xauth` cookie
//!   handling the SSH layer needs to request the channel.

use crate::{OpsError, Result, shell_escape};

// ---------- Telnet ----------

pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const SE: u8 = 240;

/// Filter Telnet IAC sequences out of a byte stream, producing
/// displayable data plus the negotiation replies to send back.
/// Policy: refuse every option (`WONT`/`DONT`) except
/// Suppress-Go-Ahead and Echo handling the server drives — a
/// minimal client that never agrees to binary/Linemode tricks it
/// does not implement. Escaped `IAC IAC` becomes one 0xFF byte.
pub fn telnet_filter(input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut data = Vec::new();
    let mut replies = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if input[i] != IAC {
            data.push(input[i]);
            i += 1;
            continue;
        }
        match input.get(i + 1) {
            None => break, // incomplete; caller keeps tail
            Some(&IAC) => {
                data.push(IAC);
                i += 2;
            }
            Some(&SB) => {
                // Skip to IAC SE.
                let mut j = i + 2;
                while j + 1 < input.len() && !(input[j] == IAC && input[j + 1] == SE) {
                    j += 1;
                }
                i = (j + 2).min(input.len());
            }
            Some(&verb @ (DO | DONT | WILL | WONT)) => {
                let Some(&option) = input.get(i + 2) else {
                    break;
                };
                // Accept only SGA (3); refuse the rest.
                let reply_verb = match (verb, option) {
                    (DO, 3) => Some(WILL),
                    (WILL, 3) => Some(DO),
                    (DO, _) => Some(WONT),
                    (WILL, _) => Some(DONT),
                    _ => None, // DONT/WONT need no reply
                };
                if let Some(reply) = reply_verb {
                    replies.extend_from_slice(&[IAC, reply, option]);
                }
                i += 3;
            }
            Some(_) => {
                i += 2; // two-byte command (NOP, GA, ...)
            }
        }
    }
    (data, replies)
}

/// Escape outgoing data for Telnet (0xFF doubled).
pub fn telnet_escape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        out.push(byte);
        if byte == IAC {
            out.push(IAC);
        }
    }
    out
}

// ---------- Serial ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialConfig {
    pub device: String,
    pub baud: u32,
    pub data_bits: u8,
    pub stop_bits: u8,
    pub parity: char, // 'N' | 'E' | 'O'
}

impl SerialConfig {
    pub fn validate(&self) -> Result<()> {
        let device_ok = (self.device.starts_with("/dev/tty")
            || self.device.starts_with("/dev/cu.")
            || (self.device.starts_with("COM")
                && self.device[3..].chars().all(|c| c.is_ascii_digit())
                && self.device.len() > 3))
            // No traversal: /dev/tty../../etc/passwd is not a
            // serial device however it starts (#31).
            && !self.device.contains("..")
            && self
                .device
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'));
        if !device_ok {
            return Err(OpsError::InvalidValue {
                field: "device",
                value: self.device.clone(),
                reason: "expected /dev/tty*, /dev/cu.* or COM<n>",
            });
        }
        const BAUDS: [u32; 13] = [
            300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600,
            1500000,
        ];
        if !BAUDS.contains(&self.baud) {
            return Err(OpsError::InvalidValue {
                field: "baud",
                value: self.baud.to_string(),
                reason: "unsupported baud rate",
            });
        }
        if !(5..=8).contains(&self.data_bits)
            || !(1..=2).contains(&self.stop_bits)
            || !matches!(self.parity, 'N' | 'E' | 'O')
        {
            return Err(OpsError::InvalidValue {
                field: "serial framing",
                value: format!("{}{}{}", self.data_bits, self.parity, self.stop_bits),
                reason: "expected e.g. 8N1",
            });
        }
        Ok(())
    }

    pub fn framing_label(&self) -> String {
        format!(
            "{} {}{}{}",
            self.baud, self.data_bits, self.parity, self.stop_bits
        )
    }
}

// ---------- Mosh ----------

/// Command run over SSH to start mosh-server. The server prints
/// `MOSH CONNECT <udp-port> <key>`; the key is a session secret
/// and must never be logged or stored.
pub fn build_mosh_bootstrap_command() -> &'static str {
    "mosh-server new -s -c 256 -l LANG=en_US.UTF-8"
}

#[derive(Clone, PartialEq, Eq)]
pub struct MoshConnect {
    pub udp_port: u16,
    /// Session key (base64-ish, 22 chars). Secret: Debug redacts it.
    pub key: String,
}

impl std::fmt::Debug for MoshConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoshConnect")
            .field("udp_port", &self.udp_port)
            .field("key", &"[redacted]")
            .finish()
    }
}

pub fn parse_mosh_connect(output: &str) -> Option<MoshConnect> {
    for line in output.lines() {
        let mut parts = line.trim().split_whitespace();
        if parts.next() == Some("MOSH") && parts.next() == Some("CONNECT") {
            let port: u16 = parts.next()?.parse().ok()?;
            let key = parts.next()?;
            if port == 0 || key.len() < 16 {
                return None;
            }
            return Some(MoshConnect {
                udp_port: port,
                key: key.to_string(),
            });
        }
    }
    None
}

// ---------- X11 ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Forwarding {
    pub enabled: bool,
    /// Trusted (`-Y`, full access) vs untrusted (`-X`, SECURITY
    /// extension restrictions). Default untrusted.
    pub trusted: bool,
    pub display: String,
}

impl Default for X11Forwarding {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted: false,
            display: ":0".into(),
        }
    }
}

impl X11Forwarding {
    pub fn validate(&self) -> Result<()> {
        // :N or host:N[.M]
        let display = self.display.trim();
        let ok = display.rsplit_once(':').is_some_and(|(host, rest)| {
            host.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
                && rest
                    .split('.')
                    .all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        });
        if ok {
            Ok(())
        } else {
            Err(OpsError::InvalidValue {
                field: "display",
                value: self.display.clone(),
                reason: "expected :N or host:N",
            })
        }
    }

    /// `xauth list` command for the cookie the SSH X11 channel
    /// request carries. The cookie itself is a secret.
    pub fn build_xauth_list_command(&self) -> Result<String> {
        self.validate()?;
        Ok(format!(
            "xauth list {} 2>/dev/null",
            shell_escape(&self.display)
        ))
    }
}

/// Parse `xauth list` output: `host/unix:0  MIT-MAGIC-COOKIE-1  hex`.
pub fn parse_xauth_cookie(output: &str) -> Option<String> {
    for line in output.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3
            && f[1] == "MIT-MAGIC-COOKIE-1"
            && f[2].len() == 32
            && f[2].chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(f[2].to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telnet_negotiation_is_filtered_and_refused() {
        // WILL ECHO, DO SGA, "hi", IAC IAC, SB ... SE, "!"
        let input = [
            IAC, WILL, 1, IAC, DO, 3, b'h', b'i', IAC, IAC, IAC, SB, 24, 1, b'x', IAC, SE, b'!',
        ];
        let (data, replies) = telnet_filter(&input);
        assert_eq!(data, [b'h', b'i', 0xFF, b'!']);
        assert_eq!(replies, [IAC, DONT, 1, IAC, WILL, 3]);
        assert_eq!(telnet_escape(&[0xFF, b'a']), [0xFF, 0xFF, b'a']);
    }

    #[test]
    fn serial_config_validates() {
        let ok = SerialConfig {
            device: "/dev/ttyUSB0".into(),
            baud: 115200,
            data_bits: 8,
            stop_bits: 1,
            parity: 'N',
        };
        assert!(ok.validate().is_ok());
        assert_eq!(ok.framing_label(), "115200 8N1");
        let bad = SerialConfig {
            device: "/etc/passwd".into(),
            ..ok.clone()
        };
        assert!(bad.validate().is_err());
        let traversal = SerialConfig {
            device: "/dev/tty../../etc/passwd".into(),
            ..ok.clone()
        };
        assert!(traversal.validate().is_err());
        let com = SerialConfig {
            device: "COM3".into(),
            ..ok
        };
        assert!(com.validate().is_ok());
    }

    #[test]
    fn mosh_connect_parses_and_redacts() {
        let parsed = parse_mosh_connect("MOSH CONNECT 60001 abcdefghijklmnopqrstuv\n").unwrap();
        assert_eq!(parsed.udp_port, 60001);
        assert!(!format!("{parsed:?}").contains("abcdefghij"));
        assert!(parse_mosh_connect("mosh-server: command not found").is_none());
    }

    #[test]
    fn x11_settings_and_cookie() {
        let x11 = X11Forwarding::default();
        assert!(!x11.enabled && !x11.trusted);
        assert!(x11.validate().is_ok());
        assert!(
            parse_xauth_cookie(
                "host/unix:0  MIT-MAGIC-COOKIE-1  0123456789abcdef0123456789abcdef\n"
            )
            .is_some()
        );
        assert!(parse_xauth_cookie("nothing here").is_none());
    }
}
