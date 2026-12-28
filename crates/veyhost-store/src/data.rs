//! The decrypted vault contents and every mutation the UI can make.
//!
//! Pure state transitions, no I/O and no GUI: the app translates form input
//! into drafts, calls these methods, then asks the store to persist. That
//! keeps host CRUD testable without a window (design-system / rust-ui
//! skills: domain state and validation live outside the view layer).

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veyhost_core::{AuthMethod, Group, Host, Identity, KnownHost, Tag, Vault, VaultKind};

use crate::{Result, StoreError};

/// Settings stored inside the encrypted payload, so even preferences do not
/// leak in plaintext beside the vault file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// Lock automatically after this many idle minutes; `None` = never.
    pub auto_lock_minutes: Option<u32>,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: Some(15),
        }
    }
}

/// Everything in one personal vault. This is the plaintext that gets
/// encrypted as a single payload record in the local vault file; sync
/// (issue #10) will later split it into per-record envelopes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultData {
    pub vault: Vault,
    pub groups: Vec<Group>,
    pub tags: Vec<Tag>,
    pub identities: Vec<Identity>,
    pub hosts: Vec<Host>,
    /// TOFU-pinned host keys. Inside the encrypted payload like everything
    /// else, so the pin store syncs zero-knowledge later (issue #10) and
    /// never sits in a plaintext `known_hosts` file beside the vault.
    #[serde(default)]
    pub known_hosts: Vec<KnownHost>,
    #[serde(default)]
    pub settings: VaultSettings,
}

impl VaultData {
    pub fn new_personal() -> Self {
        // Vault::new only fails on an empty name; "Personal" is not empty.
        let vault = Vault::new("Personal", VaultKind::Personal).expect("static name is valid");
        Self {
            vault,
            groups: Vec::new(),
            tags: Vec::new(),
            identities: Vec::new(),
            hosts: Vec::new(),
            known_hosts: Vec::new(),
            settings: VaultSettings::default(),
        }
    }

    // ---------- lookups ----------

    pub fn host(&self, id: Uuid) -> Option<&Host> {
        self.hosts.iter().find(|h| h.id == id)
    }

    pub fn group_name(&self, id: Option<Uuid>) -> Option<&str> {
        id.and_then(|id| self.groups.iter().find(|g| g.id == id))
            .map(|g| g.name.as_str())
    }

    pub fn identity(&self, id: Option<Uuid>) -> Option<&Identity> {
        id.and_then(|id| self.identities.iter().find(|i| i.id == id))
    }

    pub fn tag_names(&self, host: &Host) -> Vec<String> {
        host.tag_ids
            .iter()
            .filter_map(|id| self.tags.iter().find(|t| t.id == *id))
            .map(|t| t.name.clone())
            .collect()
    }

    pub fn hosts_using_identity(&self, identity_id: Uuid) -> usize {
        self.hosts
            .iter()
            .filter(|h| h.identity_id == Some(identity_id))
            .count()
    }

    /// Hosts matching a free-text query over name, address, user, group and
    /// tags, sorted by group name then host name (ungrouped last) — the
    /// sidebar order.
    pub fn search_hosts(&self, query: &str) -> Vec<&Host> {
        let q = query.trim().to_lowercase();
        let mut out: Vec<&Host> = self
            .hosts
            .iter()
            .filter(|h| {
                q.is_empty()
                    || h.name.to_lowercase().contains(&q)
                    || h.hostname.to_lowercase().contains(&q)
                    || h.username
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(&q)
                    || self
                        .group_name(h.group_id)
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(&q)
                    || self
                        .tag_names(h)
                        .iter()
                        .any(|t| t.to_lowercase().contains(&q))
            })
            .collect();
        out.sort_by(|a, b| {
            let ga = self.group_name(a.group_id);
            let gb = self.group_name(b.group_id);
            match (ga, gb) {
                (Some(x), Some(y)) => x
                    .to_lowercase()
                    .cmp(&y.to_lowercase())
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            }
        });
        out
    }

    // ---------- groups & tags ----------

    /// Find a group by name (case-insensitive) or create it. The host form
    /// takes a group *name* so typing a new one just works; existing names
    /// are offered as chips in the UI.
    pub fn group_id_for_name(&mut self, name: &str) -> Option<Uuid> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        if let Some(g) = self
            .groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(name))
        {
            return Some(g.id);
        }
        let group = Group::new(self.vault.id, None, name).ok()?;
        let id = group.id;
        self.groups.push(group);
        Some(id)
    }

    /// Delete a group: its hosts become ungrouped, child groups move to the
    /// top level. Hosts are never deleted with a group.
    pub fn delete_group(&mut self, id: Uuid) {
        self.groups.retain(|g| g.id != id);
        for host in &mut self.hosts {
            if host.group_id == Some(id) {
                host.group_id = None;
            }
        }
        for group in &mut self.groups {
            if group.parent_id == Some(id) {
                group.parent_id = None;
            }
        }
    }

    fn tag_id_for_name(&mut self, name: &str) -> Option<Uuid> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        if let Some(t) = self.tags.iter().find(|t| t.name.eq_ignore_ascii_case(name)) {
            return Some(t.id);
        }
        let tag = Tag::new(self.vault.id, name).ok()?;
        let id = tag.id;
        self.tags.push(tag);
        Some(id)
    }

    // ---------- hosts ----------

    pub fn add_host(&mut self, draft: &HostDraft) -> Result<Uuid> {
        let host = self.host_from_draft(None, draft)?;
        let id = host.id;
        self.hosts.push(host);
        Ok(id)
    }

    pub fn update_host(&mut self, id: Uuid, draft: &HostDraft) -> Result<()> {
        let updated = self.host_from_draft(Some(id), draft)?;
        let slot = self
            .hosts
            .iter_mut()
            .find(|h| h.id == id)
            .ok_or(StoreError::NotFound("host"))?;
        // Preserve fields the form does not edit yet (jump hosts, proxy,
        // startup command, … — their issues add the UI).
        let mut updated = updated;
        updated.jump_host_ids = slot.jump_host_ids.clone();
        updated.proxy = slot.proxy.clone();
        updated.startup_command = slot.startup_command.clone();
        updated.environment = slot.environment.clone();
        updated.keepalive_secs = slot.keepalive_secs;
        updated.agent_forwarding = slot.agent_forwarding;
        updated.read_only = slot.read_only;
        updated.inventory = slot.inventory.clone();
        updated.created_at = slot.created_at;
        *slot = updated;
        Ok(())
    }

    pub fn delete_host(&mut self, id: Uuid) -> Result<()> {
        let before = self.hosts.len();
        self.hosts.retain(|h| h.id != id);
        if self.hosts.len() == before {
            return Err(StoreError::NotFound("host"));
        }
        Ok(())
    }

    fn host_from_draft(&mut self, existing: Option<Uuid>, draft: &HostDraft) -> Result<Host> {
        let name = draft.name.trim();
        let hostname = draft.hostname.trim();
        if name.is_empty() {
            return Err(StoreError::Validation("host name is required".into()));
        }
        if hostname.is_empty() {
            return Err(StoreError::Validation(
                "address (hostname or IP) is required".into(),
            ));
        }
        if hostname.contains(char::is_whitespace) {
            return Err(StoreError::Validation(
                "address must not contain spaces".into(),
            ));
        }
        let port: u16 =
            draft.port.trim().parse().map_err(|_| {
                StoreError::Validation("port must be a number from 1 to 65535".into())
            })?;
        if port == 0 {
            return Err(StoreError::Validation(
                "port must be a number from 1 to 65535".into(),
            ));
        }
        if let Some(identity_id) = draft.identity_id
            && !self.identities.iter().any(|i| i.id == identity_id)
        {
            return Err(StoreError::Validation(
                "the chosen identity no longer exists".into(),
            ));
        }
        // Resolve group/tags last so a rejected draft creates nothing.
        let group_id = self.group_id_for_name(&draft.group);
        let tag_ids: Vec<Uuid> = draft
            .tags
            .split(',')
            .filter_map(|t| self.tag_id_for_name(t))
            .collect();
        let mut host = Host::new(self.vault.id, name, hostname, port)
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        if let Some(id) = existing {
            host.id = id;
        }
        host.group_id = group_id;
        host.identity_id = draft.identity_id;
        let username = draft.username.trim();
        host.username = if username.is_empty() {
            None
        } else {
            Some(username.to_string())
        };
        host.tag_ids = tag_ids;
        host.updated_at = chrono::Utc::now();
        host.validate()
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        Ok(host)
    }

    // ---------- identities ----------

    pub fn add_identity(&mut self, draft: &IdentityDraft) -> Result<Uuid> {
        let identity = self.identity_from_draft(None, draft)?;
        let id = identity.id;
        self.identities.push(identity);
        Ok(id)
    }

    pub fn update_identity(&mut self, id: Uuid, draft: &IdentityDraft) -> Result<()> {
        let updated = self.identity_from_draft(Some(id), draft)?;
        let slot = self
            .identities
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or(StoreError::NotFound("identity"))?;
        *slot = updated;
        Ok(())
    }

    /// Delete an identity and detach it from every host using it, so no
    /// host is left pointing at a missing login.
    pub fn delete_identity(&mut self, id: Uuid) -> Result<()> {
        let before = self.identities.len();
        self.identities.retain(|i| i.id != id);
        if self.identities.len() == before {
            return Err(StoreError::NotFound("identity"));
        }
        for host in &mut self.hosts {
            if host.identity_id == Some(id) {
                host.identity_id = None;
            }
        }
        Ok(())
    }

    // ---------- known hosts (TOFU pins) ----------

    /// The pinned host key for an address, if the user has trusted one.
    /// Pins are keyed by hostname+port (the address actually dialled), not
    /// by host record, so two host records pointing at the same server
    /// share one pin — matching OpenSSH `known_hosts` semantics.
    pub fn known_host(&self, hostname: &str, port: u16) -> Option<&KnownHost> {
        self.known_hosts
            .iter()
            .find(|k| k.hostname.eq_ignore_ascii_case(hostname) && k.port == port)
    }

    /// Pin a host key the user explicitly trusted. Replaces any previous
    /// pin for the address (the changed-key flow reaches here only after
    /// the hard warning's explicit "replace" action). Returns true when
    /// an existing pin was replaced.
    pub fn trust_host_key(
        &mut self,
        hostname: &str,
        port: u16,
        key_type: &str,
        fingerprint_sha256: &str,
    ) -> bool {
        if let Some(existing) = self
            .known_hosts
            .iter_mut()
            .find(|k| k.hostname.eq_ignore_ascii_case(hostname) && k.port == port)
        {
            existing.key_type = key_type.to_string();
            existing.fingerprint_sha256 = fingerprint_sha256.to_string();
            return true;
        }
        self.known_hosts.push(KnownHost {
            id: Uuid::new_v4(),
            vault_id: self.vault.id,
            hostname: hostname.to_string(),
            port,
            key_type: key_type.to_string(),
            fingerprint_sha256: fingerprint_sha256.to_string(),
            first_seen_at: chrono::Utc::now(),
        });
        false
    }

    /// Forget a pin; the next connection prompts again (TOFU).
    pub fn forget_host_key(&mut self, hostname: &str, port: u16) -> bool {
        let before = self.known_hosts.len();
        self.known_hosts
            .retain(|k| !(k.hostname.eq_ignore_ascii_case(hostname) && k.port == port));
        self.known_hosts.len() != before
    }

    fn identity_from_draft(
        &self,
        existing: Option<Uuid>,
        draft: &IdentityDraft,
    ) -> Result<Identity> {
        let name = draft.name.trim();
        let username = draft.username.trim();
        if name.is_empty() {
            return Err(StoreError::Validation("identity name is required".into()));
        }
        if username.is_empty() {
            return Err(StoreError::Validation(
                "username is required (the SSH login name)".into(),
            ));
        }
        let auth = match &draft.auth {
            IdentityAuthDraft::Password { password } => {
                if password.is_empty() {
                    // Editing without re-typing keeps the stored password.
                    match existing.and_then(|id| self.identity(Some(id))) {
                        Some(old) if matches!(old.auth, AuthMethod::Password { .. }) => {
                            old.auth.clone()
                        }
                        _ => {
                            return Err(StoreError::Validation(
                                "password is required for a password identity".into(),
                            ));
                        }
                    }
                } else {
                    AuthMethod::Password {
                        password: password.clone(),
                    }
                }
            }
            IdentityAuthDraft::PrivateKey {
                key_pem,
                passphrase,
            } => {
                crate::keys::validate_private_key_pem(key_pem, passphrase.as_deref())?;
                AuthMethod::PrivateKey {
                    key_pem: key_pem.clone(),
                    passphrase: passphrase.clone().filter(|p| !p.is_empty()),
                }
            }
            IdentityAuthDraft::Agent => AuthMethod::Agent,
            IdentityAuthDraft::Interactive => AuthMethod::Interactive,
        };
        let mut identity = Identity::new(self.vault.id, name, username, auth)
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        if let Some(id) = existing {
            identity.id = id;
        }
        Ok(identity)
    }
}

/// Host form input, exactly as typed. Validation happens in
/// [`VaultData::add_host`] / [`VaultData::update_host`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostDraft {
    pub name: String,
    pub hostname: String,
    pub port: String,
    pub username: String,
    /// Group name; empty = ungrouped, unknown name = create the group.
    pub group: String,
    /// Comma-separated tag names; unknown tags are created.
    pub tags: String,
    pub identity_id: Option<Uuid>,
}

impl HostDraft {
    pub fn from_host(data: &VaultData, host: &Host) -> Self {
        Self {
            name: host.name.clone(),
            hostname: host.hostname.clone(),
            port: host.port.to_string(),
            username: host.username.clone().unwrap_or_default(),
            group: data.group_name(host.group_id).unwrap_or_default().into(),
            tags: data.tag_names(host).join(", "),
            identity_id: host.identity_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityAuthDraft {
    Password {
        password: String,
    },
    /// Key material already read/generated; validated before saving.
    PrivateKey {
        key_pem: String,
        passphrase: Option<String>,
    },
    Agent,
    Interactive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityDraft {
    pub name: String,
    pub username: String,
    pub auth: IdentityAuthDraft,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_draft(name: &str) -> HostDraft {
        HostDraft {
            name: name.into(),
            hostname: "example.com".into(),
            port: "22".into(),
            username: "deploy".into(),
            group: "Production".into(),
            tags: "web, eu".into(),
            identity_id: None,
        }
    }

    #[test]
    fn host_crud_with_group_and_tags_created_on_demand() {
        let mut data = VaultData::new_personal();
        let id = data.add_host(&host_draft("api-01")).unwrap();
        assert_eq!(data.groups.len(), 1);
        assert_eq!(data.tags.len(), 2);
        let host = data.host(id).unwrap();
        assert_eq!(data.group_name(host.group_id), Some("Production"));
        assert_eq!(data.tag_names(host), vec!["web", "eu"]);

        // Same group/tag names (any case) are reused, not duplicated.
        let mut second = host_draft("api-02");
        second.group = "production".into();
        second.tags = "WEB".into();
        data.add_host(&second).unwrap();
        assert_eq!(data.groups.len(), 1);
        assert_eq!(data.tags.len(), 2);

        // Edit, then delete.
        let mut edited = host_draft("api-01-renamed");
        edited.port = "2222".into();
        edited.group = String::new();
        data.update_host(id, &edited).unwrap();
        let host = data.host(id).unwrap();
        assert_eq!(host.name, "api-01-renamed");
        assert_eq!(host.port, 2222);
        assert_eq!(host.group_id, None);
        data.delete_host(id).unwrap();
        assert!(data.host(id).is_none());
        assert!(data.delete_host(id).is_err());
    }

    #[test]
    fn invalid_host_drafts_are_rejected_without_side_effects() {
        let mut data = VaultData::new_personal();
        for mutate in [
            |d: &mut HostDraft| d.name = " ".into(),
            |d: &mut HostDraft| d.hostname = String::new(),
            |d: &mut HostDraft| d.hostname = "two words".into(),
            |d: &mut HostDraft| d.port = "0".into(),
            |d: &mut HostDraft| d.port = "99999".into(),
            |d: &mut HostDraft| d.port = "ssh".into(),
            |d: &mut HostDraft| d.identity_id = Some(Uuid::new_v4()),
        ] {
            let mut draft = host_draft("x");
            mutate(&mut draft);
            assert!(data.add_host(&draft).is_err());
        }
        assert!(data.hosts.is_empty());
        assert!(data.groups.is_empty(), "rejected drafts create no group");
        assert!(data.tags.is_empty(), "rejected drafts create no tags");
    }

    #[test]
    fn search_covers_name_address_group_tag_and_user() {
        let mut data = VaultData::new_personal();
        data.add_host(&host_draft("api-01")).unwrap();
        let mut db = host_draft("db-01");
        db.hostname = "10.0.0.5".into();
        db.group = "Data".into();
        db.tags = "postgres".into();
        db.username = "postgres".into();
        data.add_host(&db).unwrap();

        assert_eq!(data.search_hosts("api").len(), 1);
        assert_eq!(data.search_hosts("10.0.0").len(), 1);
        assert_eq!(data.search_hosts("production").len(), 1);
        assert_eq!(data.search_hosts("postgres").len(), 1);
        assert_eq!(data.search_hosts("deploy").len(), 1);
        assert_eq!(data.search_hosts("").len(), 2);
        assert_eq!(data.search_hosts("nope").len(), 0);
        // Sorted by group: Data before Production.
        assert_eq!(data.search_hosts("")[0].name, "db-01");
    }

    #[test]
    fn identity_crud_detaches_from_hosts_on_delete() {
        let mut data = VaultData::new_personal();
        let identity_id = data
            .add_identity(&IdentityDraft {
                name: "deploy password".into(),
                username: "deploy".into(),
                auth: IdentityAuthDraft::Password {
                    password: "hunter2".into(),
                },
            })
            .unwrap();
        let mut draft = host_draft("api-01");
        draft.identity_id = Some(identity_id);
        let host_id = data.add_host(&draft).unwrap();
        assert_eq!(data.hosts_using_identity(identity_id), 1);

        // Edit with empty password keeps the stored one.
        data.update_identity(
            identity_id,
            &IdentityDraft {
                name: "deploy password v2".into(),
                username: "deploy".into(),
                auth: IdentityAuthDraft::Password {
                    password: String::new(),
                },
            },
        )
        .unwrap();
        match &data.identity(Some(identity_id)).unwrap().auth {
            AuthMethod::Password { password } => assert_eq!(password, "hunter2"),
            _ => panic!("auth type changed"),
        }

        data.delete_identity(identity_id).unwrap();
        assert_eq!(data.host(host_id).unwrap().identity_id, None);
    }

    #[test]
    fn identity_validation() {
        let mut data = VaultData::new_personal();
        let empty_password = IdentityDraft {
            name: "x".into(),
            username: "root".into(),
            auth: IdentityAuthDraft::Password {
                password: String::new(),
            },
        };
        assert!(data.add_identity(&empty_password).is_err());
        let bad_key = IdentityDraft {
            name: "x".into(),
            username: "root".into(),
            auth: IdentityAuthDraft::PrivateKey {
                key_pem: "not a key".into(),
                passphrase: None,
            },
        };
        assert!(data.add_identity(&bad_key).is_err());
        assert!(data.identities.is_empty());
    }

    #[test]
    fn host_key_pins_are_per_address_and_replaceable() {
        let mut data = VaultData::new_personal();
        assert!(data.known_host("Example.com", 22).is_none());
        assert!(!data.trust_host_key("example.com", 22, "ssh-ed25519", "SHA256:aaa"));
        // Case-insensitive hostname, port-sensitive.
        assert_eq!(
            data.known_host("EXAMPLE.COM", 22)
                .unwrap()
                .fingerprint_sha256,
            "SHA256:aaa"
        );
        assert!(data.known_host("example.com", 2222).is_none());
        // Replacing a pin keeps one entry and reports the replacement.
        assert!(data.trust_host_key("example.com", 22, "ssh-ed25519", "SHA256:bbb"));
        assert_eq!(data.known_hosts.len(), 1);
        assert_eq!(
            data.known_host("example.com", 22)
                .unwrap()
                .fingerprint_sha256,
            "SHA256:bbb"
        );
        assert!(data.forget_host_key("example.com", 22));
        assert!(data.known_host("example.com", 22).is_none());
        assert!(!data.forget_host_key("example.com", 22));
    }

    #[test]
    fn deleting_group_ungroups_hosts() {
        let mut data = VaultData::new_personal();
        let host_id = data.add_host(&host_draft("api-01")).unwrap();
        let group_id = data.groups[0].id;
        data.delete_group(group_id);
        assert!(data.groups.is_empty());
        assert_eq!(data.host(host_id).unwrap().group_id, None);
    }
}
