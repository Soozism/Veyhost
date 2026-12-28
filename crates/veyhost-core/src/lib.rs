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
    #[error("tunnel destination host must not be empty")]
    EmptyDestination,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Use the local ssh-agent / Pageant; no secret stored.
    Agent,
    /// Ask the user at connect time; nothing stored.
    Interactive,
}

/// A reusable login identity shared by many hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: Id,
    pub vault_id: Id,
    pub name: String,
    pub username: String,
    pub auth: AuthMethod,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Inventory metadata for a host (provider, renewal, cost notes).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInventory {
    pub provider: Option<String>,
    pub location: Option<String>,
    pub renewal_date: Option<DateTime<Utc>>,
    pub notes: Option<String>,
}

/// A server the user connects to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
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
            read_only: false,
            inventory: HostInventory::default(),
            last_connected_at: None,
            created_at: ts,
            updated_at: ts,
        })
    }

    pub fn validate(&self) -> Result<()> {
        require_non_empty(&self.name, ValidationError::EmptyName)?;
        require_non_empty(&self.hostname, ValidationError::EmptyHostname)?;
        if self.port == 0 {
            return Err(ValidationError::InvalidPort);
        }
        if self.jump_host_ids.contains(&self.id) {
            // A host cannot be its own jump host.
            return Err(ValidationError::EmptyHostname);
        }
        Ok(())
    }
}

/// A saved command. `{{name}}` placeholders are filled from built-ins
/// (`host`, `hostname`, `port`, `user`, `date`, `time`) or prompted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Id,
    pub vault_id: Id,
    pub name: String,
    pub command: String,
    pub tag_ids: Vec<Id>,
}

impl Snippet {
    pub fn new(vault_id: Id, name: impl Into<String>, command: impl Into<String>) -> Result<Self> {
        let name = name.into();
        let command = command.into();
        require_non_empty(&name, ValidationError::EmptyName)?;
        require_non_empty(&command, ValidationError::EmptyCommand)?;
        Ok(Self {
            id: new_id(),
            vault_id,
            name,
            command,
            tag_ids: Vec::new(),
        })
    }

    /// Placeholder names used in the command, in order of first appearance.
    pub fn variables(&self) -> Vec<String> {
        let mut vars = Vec::new();
        let mut rest = self.command.as_str();
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else { break };
            let name = after[..end].trim().to_string();
            if !name.is_empty() && !vars.contains(&name) {
                vars.push(name);
            }
            rest = &after[end + 2..];
        }
        vars
    }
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
    fn snippet_variables_extracted_once_in_order() {
        let snippet = Snippet::new(
            Uuid::new_v4(),
            "restart",
            "systemctl restart {{service}} && journalctl -u {{ service }} -n {{lines}}",
        )
        .unwrap();
        assert_eq!(snippet.variables(), vec!["service", "lines"]);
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
    fn identity_requires_username() {
        let err = Identity::new(Uuid::new_v4(), "root key", " ", AuthMethod::Agent).unwrap_err();
        assert_eq!(err, ValidationError::EmptyUsername);
    }
}
