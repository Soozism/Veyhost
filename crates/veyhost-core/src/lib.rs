//! Veyhost domain model.
//!
//! Everything the user manages — hosts, groups, identities, snippets,
//! tunnels, vaults, workspaces — is modelled here as plain serde types with
//! validation. This crate has no I/O: storage, sync, SSH and UI live in
//! sibling crates and depend on these types.
//!
//! Secret material (passwords, private keys) is part of [`Identity`] because
//! identities are only ever persisted inside an encrypted vault record; see
//! `veyhost-vault`. Nothing in this crate writes to disk or the network.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

pub mod resilience;
pub mod ssh_config;

pub type Id = Uuid;

fn new_id() -> Id {
    Uuid::new_v4()
}

fn now() -> DateTime<Utc> {
    Utc::now()
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("name must not be empty")]
    EmptyName,
    #[error("hostname must not be empty")]
    EmptyHostname,
    #[error("port must be between 1 and 65535")]
    InvalidPort,
    #[error("username must not be empty")]
    EmptyUsername,
    #[error("snippet command must not be empty")]
    EmptyCommand,
    #[error("invalid snippet placeholder: {0}")]
    InvalidPlaceholder(String),
    #[error("snippet variable {0} has conflicting defaults")]
    ConflictingDefault(String),
    #[error("tunnel destination host must not be empty")]
    EmptyDestination,
    #[error("a host cannot be its own jump host")]
    SelfJumpHost,
    #[error("invalid proxy configuration: {0}")]
    InvalidProxy(String),
    #[error("invalid environment variable: {0}")]
    InvalidEnvironment(String),
    #[error("startup command must not be empty when set")]
    EmptyStartupCommand,
    #[error("invalid connection protocol configuration: {0}")]
    InvalidProtocol(String),
}

pub type Result<T> = std::result::Result<T, ValidationError>;

fn require_non_empty(value: &str, err: ValidationError) -> Result<()> {
    if value.trim().is_empty() {
        Err(err)
    } else {
        Ok(())
    }
}

/// A vault: the unit of encryption and sharing. Every record belongs to
/// exactly one vault and is encrypted with that vault's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    pub id: Id,
    pub name: String,
    pub kind: VaultKind,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKind {
    Personal,
    Team,
}

impl Vault {
    pub fn new(name: impl Into<String>, kind: VaultKind) -> Result<Self> {
        let name = name.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        Ok(Self {
            id: new_id(),
            name,
            kind,
            created_at: now(),
        })
    }
}

/// A folder of hosts inside a vault. Groups may nest via `parent_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: Id,
    pub vault_id: Id,
    pub parent_id: Option<Id>,
    pub name: String,
}

impl Group {
    pub fn new(vault_id: Id, parent_id: Option<Id>, name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        Ok(Self {
            id: new_id(),
            vault_id,
            parent_id,
            name,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub id: Id,
    pub vault_id: Id,
    pub name: String,
    /// Hex colour like `#4f8cff`, optional.
    pub color: Option<String>,
}

impl Tag {
    pub fn new(vault_id: Id, name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        Ok(Self {
            id: new_id(),
            vault_id,
            name,
            color: None,
        })
    }
}

/// How to authenticate to a host. Secret fields are only ever stored inside
/// an encrypted vault record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMethod {
    Password {
        password: String,
    },
    PrivateKey {
        /// PEM/OpenSSH encoded private key.
        key_pem: String,
        passphrase: Option<String>,
    },
    Certificate {
        key_pem: String,
        certificate: String,
        passphrase: Option<String>,
    },
    /// FIDO2 security key (`sk-ecdsa-sha2-nistp256@openssh.com` or
    /// `sk-ssh-ed25519@openssh.com`, issue #3). `key_pem` is the
    /// OpenSSH security-key handle file (`id_ed25519_sk`): it holds
    /// only the public key, application string and key handle — the
    /// private key never leaves the authenticator. Signing is
    /// delegated to the local ssh-agent (which drives the device and
    /// its touch/PIN prompt); see `veyhost-ssh`. `certificate` is the
    /// optional OpenSSH user certificate for the security key.
    SecurityKey {
        key_pem: String,
        passphrase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<String>,
    },
    /// Use the local ssh-agent / Pageant; no secret stored.
    /// `key_fingerprint` optionally pins the one agent identity
    /// (SHA256 fingerprint) that may be offered to a server —
    /// OpenSSH `IdentitiesOnly` semantics (issue #61). Without a
    /// pin the client offers agent identities in order, capped;
    /// with one, no other identity is ever presented. Serde
    /// default keeps pre-#61 `{"type":"agent"}` records readable.
    Agent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_fingerprint: Option<String>,
    },
    /// Ask the user at connect time; nothing stored.
    Interactive,
}

// Secret-bearing types never derive Debug (issue #58): a stray
// `{:?}` in a log/panic must not print passwords or private keys.
// They also zeroize their secret fields on drop, so locking the
// vault (dropping VaultData) scrubs the plaintext copies it held.
impl std::fmt::Debug for AuthMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthMethod::Password { .. } => f
                .debug_struct("Password")
                .field("password", &"[redacted]")
                .finish(),
            AuthMethod::PrivateKey { passphrase, .. } => f
                .debug_struct("PrivateKey")
                .field("key_pem", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .finish(),
            AuthMethod::Certificate { passphrase, .. } => f
                .debug_struct("Certificate")
                .field("key_pem", &"[redacted]")
                .field("certificate", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .finish(),
            AuthMethod::SecurityKey {
                passphrase,
                certificate,
                ..
            } => f
                .debug_struct("SecurityKey")
                .field("key_pem", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .field("certificate", &certificate.as_ref().map(|_| "[redacted]"))
                .finish(),
            AuthMethod::Agent { key_fingerprint } => f
                .debug_struct("Agent")
                .field("key_fingerprint", key_fingerprint)
                .finish(),
            AuthMethod::Interactive => f.write_str("Interactive"),
        }
    }
}

impl Zeroize for AuthMethod {
    fn zeroize(&mut self) {
        match self {
            AuthMethod::Password { password } => password.zeroize(),
            AuthMethod::PrivateKey {
                key_pem,
                passphrase,
            }
            | AuthMethod::Certificate {
                key_pem,
                passphrase,
                ..
            }
            | AuthMethod::SecurityKey {
                key_pem,
                passphrase,
                ..
            } => {
                key_pem.zeroize();
                if let Some(passphrase) = passphrase {
                    passphrase.zeroize();
                }
            }
            AuthMethod::Agent { .. } | AuthMethod::Interactive => {}
        }
        if let AuthMethod::Certificate { certificate, .. } = self {
            certificate.zeroize();
        }
        if let AuthMethod::SecurityKey { certificate, .. } = self
            && let Some(certificate) = certificate
        {
            certificate.zeroize();
        }
    }
}

impl Drop for AuthMethod {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// A reusable login identity shared by many hosts.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: Id,
    pub vault_id: Id,
    pub name: String,
    pub username: String,
    pub auth: AuthMethod,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id)
            .field("vault_id", &self.vault_id)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .finish()
    }
}

impl Identity {
    pub fn new(
        vault_id: Id,
        name: impl Into<String>,
        username: impl Into<String>,
        auth: AuthMethod,
    ) -> Result<Self> {
        let name = name.into();
        let username = username.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        require_non_empty(&username, ValidationError::EmptyUsername)?;
        Ok(Self {
            id: new_id(),
            vault_id,
            name,
            username,
            auth,
        })
    }
}

/// Proxy used to reach a host.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Proxy {
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    HttpConnect {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
}

impl Proxy {
    /// Short protocol name for logs/UI ("SOCKS5" / "HTTP CONNECT").
    /// Never includes credentials.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Proxy::Socks5 { .. } => "SOCKS5",
            Proxy::HttpConnect { .. } => "HTTP CONNECT",
        }
    }

    /// `(host, port, username, password)` shared by both variants —
    /// one accessor instead of per-variant field plumbing at every
    /// call site (issue #79 duplication).
    /// Shape check before the proxy is dialled (issue #80). A host
    /// record can arrive via sync, so the endpoint is never trusted
    /// unchecked: non-empty host without whitespace/control
    /// characters (nothing that could smuggle a second token into
    /// an HTTP CONNECT request line or a log), a real port, and
    /// credentials that are either both present or both absent.
    pub fn validate(&self) -> Result<()> {
        let (host, port, username, password) = self.endpoint();
        if host.trim().is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ValidationError::InvalidProxy(
                "proxy host is empty or contains whitespace".into(),
            ));
        }
        if port == 0 {
            return Err(ValidationError::InvalidProxy(
                "proxy port must be between 1 and 65535".into(),
            ));
        }
        match (username, password) {
            (Some(user), Some(pass)) => {
                if user.is_empty() || pass.is_empty() {
                    return Err(ValidationError::InvalidProxy(
                        "proxy username and password must not be empty".into(),
                    ));
                }
                // SOCKS5 username/password auth (RFC 1929) length-
                // prefixes each field with one byte.
                if matches!(self, Proxy::Socks5 { .. }) && (user.len() > 255 || pass.len() > 255) {
                    return Err(ValidationError::InvalidProxy(
                        "SOCKS5 username/password must be at most 255 bytes".into(),
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(ValidationError::InvalidProxy(
                    "proxy username and password must be set together".into(),
                ));
            }
        }
        Ok(())
    }

    /// Parse `socks5://[user:pass@]host:port` or
    /// `http://[user:pass@]host:port` (the host-form field,
    /// issue #97). Empty input is `Ok(None)` (no proxy). The
    /// result is validated; a malformed proxy is an error, never
    /// a silent direct connection.
    pub fn parse_url(text: &str) -> Result<Option<Self>> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let (scheme, rest) = text
            .split_once("://")
            .ok_or_else(|| ValidationError::InvalidProxy("expected socks5:// or http://".into()))?;
        let socks = match scheme.to_ascii_lowercase().as_str() {
            "socks5" | "socks" => true,
            "http" => false,
            _ => {
                return Err(ValidationError::InvalidProxy(format!(
                    "unsupported proxy scheme {scheme:?} (use socks5:// or http://)"
                )));
            }
        };
        let (credentials, hostport) = match rest.rsplit_once('@') {
            Some((creds, hostport)) => (Some(creds), hostport),
            None => (None, rest),
        };
        let (username, password) = match credentials {
            Some(creds) => {
                let (user, pass) = creds.split_once(':').ok_or_else(|| {
                    ValidationError::InvalidProxy("proxy credentials must be user:password".into())
                })?;
                (Some(user.to_string()), Some(pass.to_string()))
            }
            None => (None, None),
        };
        let (host, port) = hostport
            .rsplit_once(':')
            .ok_or_else(|| ValidationError::InvalidProxy("proxy must be host:port".into()))?;
        let host = host.trim_matches(['[', ']']).to_string();
        let port: u16 = port
            .parse()
            .map_err(|_| ValidationError::InvalidProxy("proxy port must be 1-65535".into()))?;
        let proxy = if socks {
            Proxy::Socks5 {
                host,
                port,
                username,
                password,
            }
        } else {
            Proxy::HttpConnect {
                host,
                port,
                username,
                password,
            }
        };
        proxy.validate()?;
        Ok(Some(proxy))
    }

    /// Inverse of [`Proxy::parse_url`], for prefilling the host
    /// form. Includes the password: only ever put this in the
    /// form field (zeroized on drop), never in logs/status.
    pub fn to_url(&self) -> String {
        let (host, port, username, password) = self.endpoint();
        let scheme = match self {
            Proxy::Socks5 { .. } => "socks5",
            Proxy::HttpConnect { .. } => "http",
        };
        match (username, password) {
            (Some(user), Some(pass)) => format!("{scheme}://{user}:{pass}@{host}:{port}"),
            _ => format!("{scheme}://{host}:{port}"),
        }
    }

    pub fn endpoint(&self) -> (&str, u16, Option<&str>, Option<&str>) {
        match self {
            Proxy::Socks5 {
                host,
                port,
                username,
                password,
            }
            | Proxy::HttpConnect {
                host,
                port,
                username,
                password,
            } => (host, *port, username.as_deref(), password.as_deref()),
        }
    }
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (host, port, username, password) = self.endpoint();
        let name = match self {
            Proxy::Socks5 { .. } => "Socks5",
            Proxy::HttpConnect { .. } => "HttpConnect",
        };
        f.debug_struct(name)
            .field("host", &host)
            .field("port", &port)
            .field("username", &username)
            .field("password", &password.map(|_| "[redacted]"))
            .finish()
    }
}

impl Zeroize for Proxy {
    fn zeroize(&mut self) {
        let password = match self {
            Proxy::Socks5 { password, .. } | Proxy::HttpConnect { password, .. } => password,
        };
        if let Some(password) = password {
            password.zeroize();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Operating system detected on a host from `/etc/os-release`
/// (issue #35), recorded in the encrypted vault on each successful
/// connection/monitor sample so host lists can show a distro tile
/// while offline. Detection is agentless: the monitoring collector
/// already reads os-release on its exec channel; nothing is
/// installed on the server. Fields are exactly as reported —
/// `id` is the os-release `ID` (lowercase, e.g. `ubuntu`),
/// `id_like` the `ID_LIKE` tokens, `pretty_name` the
/// `PRETTY_NAME`, `version_id` the `VERSION_ID` when present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub id_like: Vec<String>,
    #[serde(default)]
    pub pretty_name: String,
    #[serde(default)]
    pub version_id: Option<String>,
}

/// Distro family for display (tile colour/letter). Classification
/// is by `ID` first, then `ID_LIKE`, then the pretty name — a
/// derivative (e.g. Rocky, `ID_LIKE="rhel centos fedora"`) keeps
/// its own family when known and falls back to its parent family
/// when not. Unknown is honest: the UI shows the default server
/// tile, never a guessed logo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistroFamily {
    Ubuntu,
    Debian,
    CentOs,
    Rhel,
    Rocky,
    Alma,
    Fedora,
    Arch,
    Alpine,
    Suse,
    Windows,
    Unknown,
}

impl DistroInfo {
    pub fn family(&self) -> DistroFamily {
        fn by_id(id: &str) -> Option<DistroFamily> {
            Some(match id {
                "ubuntu" | "kubuntu" | "xubuntu" | "lubuntu" | "linuxmint" | "pop" => {
                    DistroFamily::Ubuntu
                }
                "debian" | "raspbian" => DistroFamily::Debian,
                "centos" => DistroFamily::CentOs,
                "rhel" => DistroFamily::Rhel,
                "rocky" => DistroFamily::Rocky,
                "almalinux" | "alma" => DistroFamily::Alma,
                "fedora" => DistroFamily::Fedora,
                "arch" | "archlinux" | "manjaro" | "endeavouros" => DistroFamily::Arch,
                "alpine" => DistroFamily::Alpine,
                "sles" | "sled" | "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "suse" => {
                    DistroFamily::Suse
                }
                "windows" => DistroFamily::Windows,
                _ => return None,
            })
        }
        if let Some(family) = by_id(&self.id.to_lowercase()) {
            return family;
        }
        for like in &self.id_like {
            if let Some(family) = by_id(&like.to_lowercase()) {
                return family;
            }
        }
        // Pretty-name fallback for collectors that only reported
        // PRETTY_NAME (older samples) — first word decides.
        let pretty = self.pretty_name.to_lowercase();
        for (needle, family) in [
            ("ubuntu", DistroFamily::Ubuntu),
            ("debian", DistroFamily::Debian),
            ("centos", DistroFamily::CentOs),
            ("red hat", DistroFamily::Rhel),
            ("rocky", DistroFamily::Rocky),
            ("alma", DistroFamily::Alma),
            ("fedora", DistroFamily::Fedora),
            ("arch", DistroFamily::Arch),
            ("alpine", DistroFamily::Alpine),
            ("suse", DistroFamily::Suse),
            ("windows", DistroFamily::Windows),
        ] {
            if pretty.starts_with(needle) {
                return family;
            }
        }
        DistroFamily::Unknown
    }

    /// True when nothing was actually detected (empty id and
    /// pretty name) — callers must not store or display a guess.
    pub fn is_empty(&self) -> bool {
        self.id.trim().is_empty() && self.pretty_name.trim().is_empty()
    }
}

/// Parse `/etc/os-release` content into [`DistroInfo`]. Tolerates
/// quoted/unquoted values, CRLF line endings (a Windows-side
/// capture must not poison values with `\r`), comments and
/// malformed lines (skipped). Returns `None` when neither `ID`
/// nor `PRETTY_NAME` is present — no detection, no invention.
pub fn parse_os_release(input: &str) -> Option<DistroInfo> {
    let mut info = DistroInfo::default();
    for line in input.lines() {
        let line = line.trim().trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value
            .trim()
            .trim_end_matches('\r')
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        match key.trim() {
            "ID" => info.id = value.to_lowercase(),
            "ID_LIKE" => {
                info.id_like = value
                    .split_whitespace()
                    .map(|token| token.to_lowercase())
                    .collect()
            }
            "PRETTY_NAME" => info.pretty_name = value,
            "VERSION_ID" => {
                info.version_id = if value.is_empty() { None } else { Some(value) };
            }
            _ => {}
        }
    }
    if info.is_empty() { None } else { Some(info) }
}

/// Inventory metadata for a host (provider, renewal, cost notes).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInventory {
    pub provider: Option<String>,
    pub location: Option<String>,
    pub renewal_date: Option<DateTime<Utc>>,
    /// Free-form cost note (e.g. "€9.99/mo"); issue #27 scope.
    /// Serde-defaulted so vaults written before it existed open.
    #[serde(default)]
    pub cost: Option<String>,
    pub notes: Option<String>,
}

/// How a host session is transported (issue #104). SSH is the
/// full operations path (monitor/files/docker); Telnet and
/// Serial are plain terminal transports with no encryption and
/// no agentless ops; Mosh rides the system `mosh` client over
/// SSH bootstrap + UDP state sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostProtocol {
    #[default]
    Ssh,
    Telnet,
    Serial,
    Mosh,
}

impl HostProtocol {
    pub const ALL: [HostProtocol; 4] = [
        HostProtocol::Ssh,
        HostProtocol::Telnet,
        HostProtocol::Serial,
        HostProtocol::Mosh,
    ];
    pub fn label(self) -> &'static str {
        match self {
            HostProtocol::Ssh => "SSH",
            HostProtocol::Telnet => "Telnet",
            HostProtocol::Serial => "Serial",
            HostProtocol::Mosh => "Mosh",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            HostProtocol::Telnet => 23,
            _ => 22,
        }
    }
    pub fn is_ssh(self) -> bool {
        matches!(self, HostProtocol::Ssh)
    }
}

/// Serial line settings for `HostProtocol::Serial` (issue #104):
/// 8N1 framing, the console default everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialSettings {
    /// `/dev/ttyUSB0`, `/dev/cu.usbserial…` or `COM3`.
    pub device: String,
    pub baud: u32,
}

impl SerialSettings {
    pub const BAUDS: [u32; 10] = [
        9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600, 1500000, 3000000,
    ];
    pub fn validate(&self) -> Result<()> {
        let device = self.device.trim();
        let device_ok = (device.starts_with("/dev/tty")
            || device.starts_with("/dev/cu.")
            || (device.starts_with("COM")
                && device.len() > 3
                && device[3..].chars().all(|c| c.is_ascii_digit())))
            && !device.contains("..")
            && device
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'));
        if !device_ok {
            return Err(ValidationError::InvalidProtocol(format!(
                "serial device {device:?} is not /dev/tty*, /dev/cu.* or COM<n>"
            )));
        }
        if !Self::BAUDS.contains(&self.baud) {
            return Err(ValidationError::InvalidProtocol(format!(
                "unsupported serial baud rate {}",
                self.baud
            )));
        }
        Ok(())
    }
}

fn default_x11_display() -> String {
    ":0".into()
}

/// A server the user connects to.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub id: Id,
    pub vault_id: Id,
    pub group_id: Option<Id>,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub identity_id: Option<Id>,
    /// Username override when no identity is attached.
    pub username: Option<String>,
    pub tag_ids: Vec<Id>,
    /// Jump host chain, nearest first. Empty means direct.
    pub jump_host_ids: Vec<Id>,
    pub proxy: Option<Proxy>,
    pub startup_command: Option<String>,
    pub environment: Vec<(String, String)>,
    pub keepalive_secs: Option<u32>,
    pub agent_forwarding: bool,
    /// Session transport (issue #104). Serde-defaulted so hosts
    /// written before it existed stay SSH.
    #[serde(default)]
    pub protocol: HostProtocol,
    /// Serial line settings; required for `Serial`, ignored otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialSettings>,
    /// X11 forwarding for SSH shells (issue #104). Off by default.
    #[serde(default)]
    pub x11_forwarding: bool,
    /// Trusted X11 (`-Y`) vs untrusted (`-X`, the default).
    #[serde(default)]
    pub x11_trusted: bool,
    /// Local X display to forward, e.g. ":0" or "host:0".
    #[serde(default = "default_x11_display")]
    pub x11_display: String,
    /// When true, destructive operations are refused for this host.
    pub read_only: bool,
    pub inventory: HostInventory,
    /// Last successful SSH connection (shell session), recorded by
    /// the app for the new-tab page's recent connections. Inside
    /// the encrypted vault like everything else. `serde(default)`
    /// so vaults written before this field existed still open —
    /// their hosts simply have no recents yet.
    #[serde(default)]
    pub last_connected_at: Option<DateTime<Utc>>,
    /// OS detected from `/etc/os-release` on connect (issue #35).
    /// `serde(default)` so vaults written before detection existed
    /// still open — their hosts show the default tile until the
    /// next successful connection detects the distro.
    #[serde(default)]
    pub distro: Option<DistroInfo>,
    /// Docker/Podman socket path that last answered on this host
    /// (issue #120), cached in the encrypted vault so a reconnect
    /// can go straight to it instead of re-running the discovery
    /// probe (an exec channel plus a candidate walk) every time.
    /// It is only a hint: the app verifies it with `GET /version`
    /// on each reconnect and re-discovers — updating or clearing
    /// this — when it no longer answers. `serde(default)` so
    /// vaults written before the cache existed still open; their
    /// hosts simply discover once and then cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_socket_path: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Environment values and the startup command can embed
        // secrets; the proxy password is redacted by Proxy itself.
        f.debug_struct("Host")
            .field("id", &self.id)
            .field("vault_id", &self.vault_id)
            .field("group_id", &self.group_id)
            .field("name", &self.name)
            .field("hostname", &self.hostname)
            .field("port", &self.port)
            .field("identity_id", &self.identity_id)
            .field("username", &self.username)
            .field("tag_ids", &self.tag_ids)
            .field("jump_host_ids", &self.jump_host_ids)
            .field("proxy", &self.proxy)
            .field(
                "startup_command",
                &self.startup_command.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "environment",
                &self
                    .environment
                    .iter()
                    .map(|(k, _)| (k, "[redacted]"))
                    .collect::<Vec<_>>(),
            )
            .field("keepalive_secs", &self.keepalive_secs)
            .field("agent_forwarding", &self.agent_forwarding)
            .field("protocol", &self.protocol)
            .field("serial", &self.serial)
            .field("x11_forwarding", &self.x11_forwarding)
            .field("x11_trusted", &self.x11_trusted)
            .field("x11_display", &self.x11_display)
            .field("read_only", &self.read_only)
            .field("inventory", &self.inventory)
            .field("last_connected_at", &self.last_connected_at)
            .field("distro", &self.distro)
            .field("docker_socket_path", &self.docker_socket_path)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(command) = &mut self.startup_command {
            command.zeroize();
        }
        for (_, value) in &mut self.environment {
            value.zeroize();
        }
        // `proxy` zeroizes its own password on drop.
    }
}

impl Host {
    pub fn new(
        vault_id: Id,
        name: impl Into<String>,
        hostname: impl Into<String>,
        port: u16,
    ) -> Result<Self> {
        let name = name.into();
        let hostname = hostname.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        require_non_empty(&hostname, ValidationError::EmptyHostname)?;
        if port == 0 {
            return Err(ValidationError::InvalidPort);
        }
        let ts = now();
        Ok(Self {
            id: new_id(),
            vault_id,
            group_id: None,
            name,
            hostname,
            port,
            identity_id: None,
            username: None,
            tag_ids: Vec::new(),
            jump_host_ids: Vec::new(),
            proxy: None,
            startup_command: None,
            environment: Vec::new(),
            keepalive_secs: Some(30),
            agent_forwarding: false,
            protocol: HostProtocol::Ssh,
            serial: None,
            x11_forwarding: false,
            x11_trusted: false,
            x11_display: default_x11_display(),
            read_only: false,
            inventory: HostInventory::default(),
            last_connected_at: None,
            distro: None,
            docker_socket_path: None,
            created_at: ts,
            updated_at: ts,
        })
    }

    pub fn validate(&self) -> Result<()> {
        require_non_empty(&self.name, ValidationError::EmptyName)?;
        require_non_empty(&self.hostname, ValidationError::EmptyHostname)?;
        if self
            .hostname
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ValidationError::EmptyHostname);
        }
        if self.port == 0 {
            return Err(ValidationError::InvalidPort);
        }
        if self.jump_host_ids.contains(&self.id) {
            return Err(ValidationError::SelfJumpHost);
        }
        // Issue #80: fields that used to be silently ignored at
        // connect time are validated here and honoured (or refused)
        // by the SSH layer — never dropped without a word.
        if let Some(proxy) = &self.proxy {
            proxy.validate()?;
        }
        if let Some(command) = &self.startup_command
            && command.trim().is_empty()
        {
            return Err(ValidationError::EmptyStartupCommand);
        }
        // Issue #104: protocol config is honoured or refused,
        // never silently downgraded to SSH.
        match self.protocol {
            HostProtocol::Serial => match &self.serial {
                Some(serial) => serial.validate()?,
                None => {
                    return Err(ValidationError::InvalidProtocol(
                        "serial host has no device/baud settings".into(),
                    ));
                }
            },
            HostProtocol::Telnet | HostProtocol::Mosh => {
                if self.x11_forwarding {
                    return Err(ValidationError::InvalidProtocol(
                        "X11 forwarding needs an SSH session".into(),
                    ));
                }
            }
            HostProtocol::Ssh => {}
        }
        let mut seen_env: Vec<&str> = Vec::new();
        for (name, _) in &self.environment {
            if !valid_env_name(name) {
                return Err(ValidationError::InvalidEnvironment(format!(
                    "{name:?} is not a valid variable name"
                )));
            }
            if seen_env.contains(&name.as_str()) {
                return Err(ValidationError::InvalidEnvironment(format!(
                    "{name} is set more than once"
                )));
            }
            seen_env.push(name);
        }
        Ok(())
    }
}

/// POSIX environment variable name: `[A-Za-z_][A-Za-z0-9_]*`.
/// Anything else (spaces, `=`, a leading digit) cannot be sent as
/// an SSH `env` request and is refused at validation (issue #80).
pub fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Shape check for a cached [`Host::docker_socket_path`] before it
/// is trusted (issue #120). The cache normally comes from our own
/// discovery probe, but a host record can also arrive via sync from
/// another device or a team member, so the value is never used
/// unchecked: it must be a plain absolute path — no whitespace or
/// control characters (nothing that could smuggle a second token
/// into a channel request or a log line) and a sane length. This
/// only checks shape; whether a daemon actually answers there is
/// verified with `GET /version` at connect time.
pub fn valid_docker_socket_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 4096
        && path.starts_with('/')
        && !path.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A saved command. `{{name}}` / `{{name=default}}` placeholders are
/// filled from built-ins (`host`, `hostname`, `port`, `user`, `date`,
/// `time`) or prompted; expansion itself lives in `veyhost-ops`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Id,
    pub vault_id: Id,
    pub name: String,
    pub command: String,
    /// Free-text explanation shown beside the snippet. Serde-defaulted
    /// so vaults written before it existed keep opening.
    #[serde(default)]
    pub description: String,
    /// Free-form labels for search/grouping (plain strings, not vault
    /// [`Tag`] records: snippet tags never need colours or renaming
    /// across hosts). Serde-defaulted for old vaults.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Vault [`Tag`] ids, kept for vaults/sync records written before
    /// `tags` existed; new code uses `tags`.
    #[serde(default)]
    pub tag_ids: Vec<Id>,
}

/// One `{{name}}` / `{{name=default}}` placeholder in a snippet command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetVariable {
    pub name: String,
    /// Value used when the caller supplies none; `None` = must prompt.
    pub default: Option<String>,
}

/// Extract placeholders from a snippet command, in order of first
/// appearance, de-duplicated by name. Grammar: `{{ name }}` or
/// `{{ name = default }}` (whitespace around name/`=` ignored, the
/// default is trimmed and may itself contain `=` and spaces). A name is
/// `[A-Za-z_][A-Za-z0-9_-]*`. There is no brace escaping: every `{{`
/// starts a placeholder, so an unclosed or malformed one is an error,
/// never silently passed through to the shell. Repeating a variable is
/// fine; giving it two different defaults is not.
pub fn extract_snippet_variables(command: &str) -> Result<Vec<SnippetVariable>> {
    let mut vars: Vec<SnippetVariable> = Vec::new();
    let mut rest = command;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(ValidationError::InvalidPlaceholder(format!(
                "unclosed placeholder in {command:?}"
            )));
        };
        let inner = after[..end].trim();
        let (name, default) = match inner.split_once('=') {
            Some((name, default)) => (name.trim(), Some(default.trim().to_string())),
            None => (inner, None),
        };
        let valid_name = !name.is_empty()
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !valid_name {
            return Err(ValidationError::InvalidPlaceholder(format!(
                "{{{{{inner}}}}} is not a valid variable (use letters, digits, _ or -, \
                 starting with a letter or _)"
            )));
        }
        if let Some(existing) = vars.iter_mut().find(|v| v.name == name) {
            match (&existing.default, &default) {
                (Some(a), Some(b)) if a != b => {
                    return Err(ValidationError::ConflictingDefault(name.to_string()));
                }
                (None, Some(_)) => existing.default = default,
                _ => {}
            }
        } else {
            vars.push(SnippetVariable {
                name: name.to_string(),
                default,
            });
        }
        rest = &after[end + 2..];
    }
    Ok(vars)
}

impl Snippet {
    pub fn new(vault_id: Id, name: impl Into<String>, command: impl Into<String>) -> Result<Self> {
        let snippet = Self {
            id: new_id(),
            vault_id,
            name: name.into(),
            command: command.into(),
            description: String::new(),
            tags: Vec::new(),
            tag_ids: Vec::new(),
        };
        snippet.validate()?;
        Ok(snippet)
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Replace tags, trimming blanks and de-duplicating
    /// case-insensitively (first spelling wins).
    pub fn with_tags(mut self, tags: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.tags = normalize_snippet_tags(tags.into_iter().map(Into::into));
        self
    }

    pub fn validate(&self) -> Result<()> {
        require_non_empty(&self.name, ValidationError::EmptyName)?;
        require_non_empty(&self.command, ValidationError::EmptyCommand)?;
        extract_snippet_variables(&self.command)?;
        Ok(())
    }

    /// Placeholders used in the command, in order of first appearance.
    /// Empty when the command's placeholders are malformed — call
    /// [`Snippet::validate`] (or `extract_snippet_variables`) to see why.
    pub fn variables(&self) -> Vec<SnippetVariable> {
        extract_snippet_variables(&self.command).unwrap_or_default()
    }

    /// Placeholder names only, in order of first appearance.
    pub fn variable_names(&self) -> Vec<String> {
        self.variables().into_iter().map(|v| v.name).collect()
    }
}

/// Trim, drop blanks, de-duplicate case-insensitively.
pub fn normalize_snippet_tags(tags: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags {
        let tag = tag.trim().to_string();
        if !tag.is_empty() && !out.iter().any(|t| t.to_lowercase() == tag.to_lowercase()) {
            out.push(tag);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    /// Listen locally, forward to destination via the host.
    Local,
    /// Listen on the host, forward back to a local destination.
    Remote,
    /// Local SOCKS5 proxy through the host.
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRule {
    pub id: Id,
    pub vault_id: Id,
    pub host_id: Id,
    pub name: String,
    pub kind: TunnelKind,
    pub listen_host: String,
    pub listen_port: u16,
    /// Destination host; empty for dynamic tunnels.
    pub destination_host: String,
    pub destination_port: u16,
    pub auto_start: bool,
}

impl TunnelRule {
    pub fn validate(&self) -> Result<()> {
        require_non_empty(&self.name, ValidationError::EmptyName)?;
        require_non_empty(&self.listen_host, ValidationError::EmptyHostname)?;
        if self.listen_port == 0 {
            return Err(ValidationError::InvalidPort);
        }
        if self.kind != TunnelKind::Dynamic {
            require_non_empty(&self.destination_host, ValidationError::EmptyDestination)?;
            if self.destination_port == 0 {
                return Err(ValidationError::InvalidPort);
            }
        }
        Ok(())
    }
}

/// One open tab inside a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkspaceTab {
    Terminal { host_id: Id },
    Files { host_id: Id },
    Monitor { host_id: Id },
    Docker { host_id: Id },
    Services { host_id: Id },
    Logs { host_id: Id },
    Network { host_id: Id },
    LocalTerminal,
}

/// A saved arrangement of tabs, restored on launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: Id,
    pub name: String,
    pub tabs: Vec<WorkspaceTab>,
    pub active_tab: usize,
}

impl Workspace {
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        Ok(Self {
            id: new_id(),
            name,
            tabs: Vec::new(),
            active_tab: 0,
        })
    }
}

/// A trusted host key (TOFU store entry), synced inside the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub id: Id,
    pub vault_id: Id,
    pub hostname: String,
    pub port: u16,
    pub key_type: String,
    /// SHA-256 fingerprint, `SHA256:...` form.
    pub fingerprint_sha256: String,
    pub first_seen_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation() {
        let vault = Uuid::new_v4();
        assert_eq!(
            Host::new(vault, "  ", "example.com", 22).unwrap_err(),
            ValidationError::EmptyName
        );
        assert_eq!(
            Host::new(vault, "web", "", 22).unwrap_err(),
            ValidationError::EmptyHostname
        );
        assert_eq!(
            Host::new(vault, "web", "example.com", 0).unwrap_err(),
            ValidationError::InvalidPort
        );
        let host = Host::new(vault, "web", "example.com", 22).unwrap();
        assert_eq!(host.port, 22);
        assert!(!host.read_only);
        assert!(!host.agent_forwarding);
        host.validate().unwrap();
    }

    #[test]
    fn host_protocol_defaults_and_validation() {
        let mut host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        assert_eq!(host.protocol, HostProtocol::Ssh);
        assert!(!host.x11_forwarding && !host.x11_trusted);
        let mut value = serde_json::to_value(&host).unwrap();
        for field in ["protocol", "serial", "x11_forwarding", "x11_trusted"] {
            value.as_object_mut().unwrap().remove(field);
        }
        let back: Host = serde_json::from_value(value).unwrap();
        assert_eq!(back.protocol, HostProtocol::Ssh);
        host.protocol = HostProtocol::Serial;
        assert!(host.validate().is_err());
        host.serial = Some(SerialSettings {
            device: "/dev/ttyUSB0".into(),
            baud: 115200,
        });
        host.validate().unwrap();
        host.serial = Some(SerialSettings {
            device: "/dev/tty../../etc/passwd".into(),
            baud: 115200,
        });
        assert!(host.validate().is_err());
        host.serial = Some(SerialSettings {
            device: "COM3".into(),
            baud: 12345,
        });
        assert!(host.validate().is_err());
        host.protocol = HostProtocol::Telnet;
        host.serial = None;
        host.x11_forwarding = true;
        assert!(host.validate().is_err());
        host.protocol = HostProtocol::Ssh;
        host.validate().unwrap();
        assert_eq!(HostProtocol::Telnet.default_port(), 23);
    }

    #[test]
    fn inventory_without_cost_field_still_deserializes() {
        // Vaults written before issue #27's cost field (#27).
        let inv: HostInventory = serde_json::from_str(
            r#"{"provider":"Hetzner","location":"fsn1","renewal_date":null,"notes":null}"#,
        )
        .unwrap();
        assert_eq!(inv.provider.as_deref(), Some("Hetzner"));
        assert_eq!(inv.cost, None);
    }

    #[test]
    fn host_serde_round_trip() {
        let vault = Uuid::new_v4();
        let mut host = Host::new(vault, "db", "10.0.0.5", 2222).unwrap();
        host.jump_host_ids.push(Uuid::new_v4());
        host.environment
            .push(("TERM".to_string(), "xterm-256color".to_string()));
        let json = serde_json::to_string(&host).unwrap();
        let back: Host = serde_json::from_str(&json).unwrap();
        assert_eq!(host, back);
    }

    #[test]
    fn host_without_last_connected_field_still_deserializes() {
        // Vaults written before `last_connected_at` existed must
        // keep opening: the field defaults to None (no recents).
        let host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        let mut value = serde_json::to_value(&host).unwrap();
        value.as_object_mut().unwrap().remove("last_connected_at");
        let back: Host = serde_json::from_value(value).unwrap();
        assert_eq!(back.last_connected_at, None);
        assert_eq!(back.name, "web");
    }

    #[test]
    fn docker_socket_cache_round_trips_and_defaults_for_old_vaults() {
        // Issue #120: the cached socket path survives serde, and a
        // payload written before the field existed opens with no
        // cache (discover once, then cache).
        let mut host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        assert_eq!(host.docker_socket_path, None);
        host.docker_socket_path = Some("/run/user/1000/podman/podman.sock".into());
        let json = serde_json::to_string(&host).unwrap();
        let back: Host = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.docker_socket_path.as_deref(),
            Some("/run/user/1000/podman/podman.sock")
        );
        let mut value = serde_json::to_value(&host).unwrap();
        value.as_object_mut().unwrap().remove("docker_socket_path");
        let back: Host = serde_json::from_value(value).unwrap();
        assert_eq!(back.docker_socket_path, None);
    }

    #[test]
    fn docker_socket_path_shape_check() {
        assert!(valid_docker_socket_path("/var/run/docker.sock"));
        assert!(valid_docker_socket_path("/run/user/1000/docker.sock"));
        for bad in [
            "",
            "/",
            "var/run/docker.sock",
            "./docker.sock",
            "/var/run/docker.sock extra",
            "/var/run/docker.sock\n/var/run/other.sock",
            "/var/run/\u{0}docker.sock",
            " /var/run/docker.sock",
        ] {
            assert!(!valid_docker_socket_path(bad), "accepted {bad:?}");
        }
        assert!(!valid_docker_socket_path(&format!("/{}", "a".repeat(4096))));
    }

    #[test]
    fn parses_os_release_distros() {
        let ubuntu = parse_os_release(
            "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n",
        )
        .unwrap();
        assert_eq!(ubuntu.id, "ubuntu");
        assert_eq!(ubuntu.id_like, vec!["debian"]);
        assert_eq!(ubuntu.pretty_name, "Ubuntu 24.04.1 LTS");
        assert_eq!(ubuntu.version_id.as_deref(), Some("24.04"));
        assert_eq!(ubuntu.family(), DistroFamily::Ubuntu);

        let debian = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n",
        )
        .unwrap();
        assert_eq!(debian.family(), DistroFamily::Debian);

        // RHEL-like derivative: own ID wins, ID_LIKE is the fallback.
        let rocky = parse_os_release(
            "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.4\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"Rocky Linux 9.4 (Blue Onyx)\"\n",
        )
        .unwrap();
        assert_eq!(rocky.id_like, vec!["rhel", "centos", "fedora"]);
        assert_eq!(rocky.family(), DistroFamily::Rocky);
        let derivative = parse_os_release("ID=customos\nID_LIKE=\"rhel fedora\"\n").unwrap();
        assert_eq!(derivative.family(), DistroFamily::Rhel);

        let arch =
            parse_os_release("NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\n").unwrap();
        assert_eq!(arch.family(), DistroFamily::Arch);
        assert_eq!(arch.version_id, None);

        let alpine = parse_os_release(
            "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.0\nPRETTY_NAME=\"Alpine Linux v3.21\"\n",
        )
        .unwrap();
        assert_eq!(alpine.family(), DistroFamily::Alpine);

        // Unknown distro: parsed honestly, family unknown.
        let unknown = parse_os_release("ID=plan9\nPRETTY_NAME=\"Plan 9\"\n").unwrap();
        assert_eq!(unknown.family(), DistroFamily::Unknown);

        // Pretty-name-only (older collector samples) still classifies.
        let pretty_only = parse_os_release("PRETTY_NAME=\"Fedora Linux 41\"\n").unwrap();
        assert_eq!(pretty_only.family(), DistroFamily::Fedora);
    }

    #[test]
    fn os_release_malformed_and_crlf() {
        // CRLF must not poison values; comments/garbage are skipped.
        let info = parse_os_release(
            "# comment\r\nnot a key value\r\nID=ubuntu\r\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\r\nVERSION_ID=\r\n=orphan\r\n",
        )
        .unwrap();
        assert_eq!(info.id, "ubuntu");
        assert_eq!(info.pretty_name, "Ubuntu 24.04 LTS");
        assert_eq!(info.version_id, None);
        // Nothing detectable: None, never a guess.
        assert_eq!(parse_os_release(""), None);
        assert_eq!(parse_os_release("NAME=\"Mystery\"\nHOME_URL=x\n"), None);
        assert_eq!(parse_os_release("garbage\n===\n"), None);
    }

    #[test]
    fn host_without_distro_field_still_deserializes() {
        let host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        let mut value = serde_json::to_value(&host).unwrap();
        value.as_object_mut().unwrap().remove("distro");
        let back: Host = serde_json::from_value(value).unwrap();
        assert_eq!(back.distro, None);
    }

    #[test]
    fn snippet_variables_extracted_once_in_order() {
        let snippet = Snippet::new(
            Uuid::new_v4(),
            "restart",
            "systemctl restart {{service}} && journalctl -u {{ service }} -n {{lines=100}}",
        )
        .unwrap();
        assert_eq!(snippet.variable_names(), vec!["service", "lines"]);
        assert_eq!(snippet.variables()[0].default, None);
        assert_eq!(snippet.variables()[1].default.as_deref(), Some("100"));
    }

    #[test]
    fn snippet_placeholder_grammar_and_validation() {
        // Default may contain '=' and spaces; later bare repeat keeps it,
        // a later default fills in an earlier bare use.
        let vars = extract_snippet_variables("echo {{msg=hello = world}} {{port}} {{ port = 22 }}")
            .unwrap();
        assert_eq!(vars[0].default.as_deref(), Some("hello = world"));
        assert_eq!(vars[1].default.as_deref(), Some("22"));
        for bad in [
            "echo {{}}",
            "echo {{1port}}",
            "echo {{port}",
            "echo {{po rt}}",
            "echo {{port;rm}}",
            "echo {{port=22}} {{port=23}}",
        ] {
            assert!(extract_snippet_variables(bad).is_err(), "{bad:?}");
            assert!(Snippet::new(Uuid::new_v4(), "x", bad).is_err(), "{bad:?}");
        }
        assert!(Snippet::new(Uuid::new_v4(), " ", "ls").is_err());
        assert!(Snippet::new(Uuid::new_v4(), "x", " ").is_err());
    }

    #[test]
    fn snippet_without_description_or_tags_still_deserializes() {
        // Vault/sync records written before description/tags existed.
        let snippet = Snippet::new(Uuid::new_v4(), "disk", "df -h")
            .unwrap()
            .with_description("space left")
            .with_tags([" Disk ", "disk", "", "ops"]);
        assert_eq!(snippet.tags, vec!["Disk", "ops"]);
        let mut value = serde_json::to_value(&snippet).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("description");
        obj.remove("tags");
        obj.remove("tag_ids");
        let back: Snippet = serde_json::from_value(value).unwrap();
        assert_eq!(back.description, "");
        assert!(back.tags.is_empty());
        assert!(back.tag_ids.is_empty());
    }

    #[test]
    fn tunnel_validation() {
        let mut rule = TunnelRule {
            id: Uuid::new_v4(),
            vault_id: Uuid::new_v4(),
            host_id: Uuid::new_v4(),
            name: "db".into(),
            kind: TunnelKind::Local,
            listen_host: "127.0.0.1".into(),
            listen_port: 5433,
            destination_host: "db.internal".into(),
            destination_port: 5432,
            auto_start: false,
        };
        rule.validate().unwrap();
        rule.destination_host.clear();
        assert_eq!(
            rule.validate().unwrap_err(),
            ValidationError::EmptyDestination
        );
        // Dynamic tunnels need no destination.
        rule.kind = TunnelKind::Dynamic;
        rule.destination_port = 0;
        rule.validate().unwrap();
    }

    #[test]
    fn proxy_url_round_trip() {
        assert_eq!(Proxy::parse_url("  ").unwrap(), None);
        let p = Proxy::parse_url("socks5://user:pass@127.0.0.1:1080")
            .unwrap()
            .unwrap();
        assert_eq!(p.to_url(), "socks5://user:pass@127.0.0.1:1080");
        let p = Proxy::parse_url("http://proxy.example.com:3128")
            .unwrap()
            .unwrap();
        assert!(matches!(p, Proxy::HttpConnect { .. }));
        assert!(Proxy::parse_url("ftp://x:21").is_err());
        assert!(Proxy::parse_url("socks5://noport").is_err());
        assert!(Proxy::parse_url("socks5://user@h:1080").is_err());
    }

    #[test]
    fn proxy_and_environment_validation() {
        // Issue #80: a synced host record carrying a malformed
        // proxy/env must fail validation, not connect direct.
        let mut host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        host.proxy = Some(Proxy::Socks5 {
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
        });
        host.environment = vec![("TERM".into(), "xterm".into())];
        host.startup_command = Some("tmux attach".into());
        host.validate().unwrap();

        for bad_proxy in [
            Proxy::Socks5 {
                host: " ".into(),
                port: 1080,
                username: None,
                password: None,
            },
            Proxy::HttpConnect {
                host: "proxy.example.com".into(),
                port: 0,
                username: None,
                password: None,
            },
            Proxy::HttpConnect {
                host: "proxy.example.com".into(),
                port: 8080,
                username: Some("user".into()),
                password: None,
            },
            Proxy::Socks5 {
                host: "evil.example.com\r\nInjected: 1".into(),
                port: 1080,
                username: None,
                password: None,
            },
        ] {
            host.proxy = Some(bad_proxy);
            assert!(
                matches!(host.validate(), Err(ValidationError::InvalidProxy(_))),
                "{:?}",
                host.proxy
            );
        }
        host.proxy = None;
        for bad_env in ["1TERM", "A B", "A=B", ""] {
            host.environment = vec![(bad_env.into(), "x".into())];
            assert!(
                matches!(host.validate(), Err(ValidationError::InvalidEnvironment(_))),
                "{bad_env:?}"
            );
        }
        host.environment = vec![("TERM".into(), "x".into()), ("TERM".into(), "y".into())];
        assert!(host.validate().is_err(), "duplicate env name");
        host.environment.clear();
        host.startup_command = Some("  ".into());
        assert_eq!(
            host.validate().unwrap_err(),
            ValidationError::EmptyStartupCommand
        );
    }

    #[test]
    fn identity_requires_username() {
        let err = Identity::new(
            Uuid::new_v4(),
            "root key",
            " ",
            AuthMethod::Agent {
                key_fingerprint: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ValidationError::EmptyUsername);
    }
    #[test]
    fn secret_debug_is_redacted() {
        // Issue #58: Debug of secret-bearing types must never
        // contain the secret, however it is reached.
        let auth = AuthMethod::Password {
            password: "hunter2-secret".into(),
        };
        assert!(!format!("{auth:?}").contains("hunter2-secret"));
        let identity = Identity::new(
            Uuid::new_v4(),
            "deploy",
            "deploy",
            AuthMethod::PrivateKey {
                key_pem: "PRIVATE-KEY-MATERIAL".into(),
                passphrase: Some("key-pass-secret".into()),
            },
        )
        .unwrap();
        let shown = format!("{identity:?}");
        assert!(!shown.contains("PRIVATE-KEY-MATERIAL"), "{shown}");
        assert!(!shown.contains("key-pass-secret"), "{shown}");
        assert!(shown.contains("[redacted]"));
        let mut host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        host.proxy = Some(Proxy::Socks5 {
            host: "proxy.example.com".into(),
            port: 1080,
            username: Some("u".into()),
            password: Some("proxy-secret".into()),
        });
        host.environment.push(("TOKEN".into(), "env-secret".into()));
        host.startup_command = Some("export X=startup-secret".into());
        let shown = format!("{host:?}");
        for secret in ["proxy-secret", "env-secret", "startup-secret"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    #[test]
    fn auth_zeroize_scrubs_secret_fields() {
        let mut auth = AuthMethod::PrivateKey {
            key_pem: "PRIVATE-KEY-MATERIAL".into(),
            passphrase: Some("key-pass-secret".into()),
        };
        auth.zeroize();
        match &auth {
            AuthMethod::PrivateKey {
                key_pem,
                passphrase,
            } => {
                assert!(key_pem.bytes().all(|b| b == 0));
                assert!(
                    passphrase
                        .as_ref()
                        .is_some_and(|p| p.bytes().all(|b| b == 0))
                );
            }
            _ => panic!("variant changed"),
        }
    }
    #[test]
    fn agent_auth_legacy_record_still_parses_and_pin_round_trips() {
        // Issue #61: pre-pin vault records keep working.
        let legacy: AuthMethod = serde_json::from_str(r#"{"type":"agent"}"#).unwrap();
        assert_eq!(
            legacy,
            AuthMethod::Agent {
                key_fingerprint: None
            }
        );
        let pinned = AuthMethod::Agent {
            key_fingerprint: Some("SHA256:abc".into()),
        };
        let json = serde_json::to_string(&pinned).unwrap();
        assert_eq!(serde_json::from_str::<AuthMethod>(&json).unwrap(), pinned);
    }
}
