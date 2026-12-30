//! Quick-connect target parsing, split out of `data.rs`
//! (issue #79 god-object ratchet). Pure parsing, no vault state.

/// A parsed quick-connect target from the hosts page field:
/// `user@host`, `user@host:port`, `host`, `host:port`,
/// `ssh user@host`, `ssh -p 2222 user@host`, `ssh://user@host:port`
/// and bracketed IPv6 (`user@[::1]:2222`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickConnect {
    pub username: Option<String>,
    pub hostname: String,
    pub port: u16,
    /// True when the input unambiguously names a target (ssh
    /// prefix, `@`, explicit port). A bare word is ambiguous —
    /// the hosts page treats it as a filter first and only
    /// quick-connects when nothing matches.
    pub explicit: bool,
}

impl QuickConnect {
    /// `user@host:port` label (user omitted when unknown).
    pub fn label(&self) -> String {
        match &self.username {
            Some(user) => format!("{user}@{}:{}", self.hostname, self.port),
            None => format!("{}:{}", self.hostname, self.port),
        }
    }
}

/// Parse a quick-connect string. Errors are user-facing and
/// specific; nothing is guessed silently (an unsupported ssh
/// option points at the full Add host form instead).
pub fn parse_quick_connect(input: &str) -> std::result::Result<QuickConnect, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Type a host name or ssh user@hostname.".into());
    }
    let mut explicit = false;
    let mut port_override: Option<u16> = None;
    let mut user_override: Option<String> = None;
    let target: &str = if let Some(rest) = input.strip_prefix("ssh://") {
        explicit = true;
        rest.trim_end_matches('/')
    } else if input == "ssh" || input.starts_with("ssh ") || input.starts_with("ssh\t") {
        explicit = true;
        let mut tokens = input[3..].split_whitespace();
        let mut found = None;
        while let Some(token) = tokens.next() {
            match token {
                "-p" => {
                    let value = tokens
                        .next()
                        .ok_or("ssh -p needs a port number, e.g. ssh -p 2222 user@host.")?;
                    port_override = Some(parse_port(value)?);
                }
                "-l" => {
                    let value = tokens
                        .next()
                        .ok_or("ssh -l needs a user name, e.g. ssh -l deploy host.")?;
                    user_override = Some(validate_user(value)?);
                }
                other if other.starts_with('-') => {
                    return Err(format!(
                        "ssh option {other} is not supported here — use Add host for full options."
                    ));
                }
                other => {
                    if found.is_some() {
                        return Err(
                            "Quick connect takes one target, e.g. ssh user@hostname.".into()
                        );
                    }
                    found = Some(other);
                }
            }
        }
        found.ok_or("Type a target after ssh, e.g. ssh user@hostname.")?
    } else {
        input
    };
    if target.contains(char::is_whitespace) {
        return Err("Quick connect takes one target without spaces, e.g. user@hostname.".into());
    }

    let (username, host_port) = match target.split_once('@') {
        Some((user, rest)) => {
            explicit = true;
            if rest.contains('@') {
                return Err("Use one @, e.g. user@hostname.".into());
            }
            (Some(validate_user(user)?), rest)
        }
        None => (user_override, target),
    };

    let (hostname, port) = if let Some(rest) = host_port.strip_prefix('[') {
        // Bracketed IPv6, optionally with :port after the bracket.
        let (addr, after) = rest
            .split_once(']')
            .ok_or("Close the IPv6 bracket, e.g. user@[::1]:2222.")?;
        if !addr.contains(':')
            || !addr
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        {
            return Err(format!("“{addr}” is not a valid IPv6 address."));
        }
        let port = match after {
            "" => port_override.unwrap_or(22),
            _ => {
                explicit = true;
                let value = after
                    .strip_prefix(':')
                    .ok_or("After ] only :port may follow, e.g. user@[::1]:2222.")?;
                parse_port(value)?
            }
        };
        (addr.to_string(), port)
    } else if host_port.matches(':').count() >= 2 {
        // Bare IPv6 without a port.
        if !host_port
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        {
            return Err(format!("“{host_port}” is not a valid address."));
        }
        (host_port.to_string(), port_override.unwrap_or(22))
    } else {
        match host_port.split_once(':') {
            Some((host, value)) => {
                explicit = true;
                (validate_host(host)?, parse_port(value)?)
            }
            None => (validate_host(host_port)?, port_override.unwrap_or(22)),
        }
    };
    if port_override.is_some() {
        explicit = true;
    }
    Ok(QuickConnect {
        username,
        hostname,
        port,
        explicit,
    })
}

fn parse_port(value: &str) -> std::result::Result<u16, String> {
    match value.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(format!(
            "Port “{value}” is not valid — use a number from 1 to 65535."
        )),
    }
}

fn validate_user(user: &str) -> std::result::Result<String, String> {
    if user.is_empty() {
        return Err("Type the user before @, e.g. deploy@hostname.".into());
    }
    if !user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "User “{user}” has characters SSH logins do not use (letters, digits, . _ -)."
        ));
    }
    Ok(user.to_string())
}

fn validate_host(host: &str) -> std::result::Result<String, String> {
    if host.is_empty() {
        return Err("Type the hostname after @, e.g. deploy@hostname.".into());
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
        || host.contains("..")
    {
        return Err(format!("“{host}” is not a valid hostname or IP address."));
    }
    Ok(host.to_string())
}
