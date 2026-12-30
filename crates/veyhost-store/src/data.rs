//! The decrypted vault contents and every mutation the UI can make.
//!
//! Pure state transitions, no I/O and no GUI: the app translates form input
//! into drafts, calls these methods, then asks the store to persist. That
//! keeps host CRUD testable without a window (design-system / rust-ui
//! skills: domain state and validation live outside the view layer).

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veyhost_core::resilience::AuditLog;
use veyhost_core::{
    AuthMethod, Group, Host, Identity, KnownHost, Snippet, Tag, TunnelRule, Vault, VaultKind,
    Workspace, normalize_snippet_tags,
};
use zeroize::Zeroize;

use crate::sync::{RecordSyncState, SyncConflict};
use crate::{Result, StoreError};
pub use veyhost_sync::{MemberInfo, MemberStatus, Role};

/// The account's X25519 sharing keypair (issue #24). The secret
/// lives only inside the encrypted personal vault and syncs between
/// the account's own devices as a personal-vault record; the public
/// half is published to the sync server so teammates can wrap team
/// vault keys for this account. `Debug` redacts the secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamIdentity {
    pub secret_b64: String,
    pub public_key_b64: String,
}

impl Drop for TeamIdentity {
    fn drop(&mut self) {
        self.secret_b64.zeroize();
    }
}

impl std::fmt::Debug for TeamIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeamIdentity")
            .field("secret_b64", &"[redacted]")
            .field("public_key_b64", &self.public_key_b64)
            .finish()
    }
}

/// A pinned team sharing key (issue #44): the X25519 public key
/// this device verified out-of-band for one account, recorded the
/// first time the user explicitly confirmed its SHA-256
/// fingerprint (invite, invite-accept, or pinning an existing
/// member). Later, any different key the server presents for that
/// account is a hard block — the team key is never wrapped for an
/// unpinned or changed key, so a malicious sync server cannot
/// substitute its own key at invite or rotation time.
///
/// Pins live only in this device's encrypted vault payload and are
/// deliberately *not* a sync record: a synced pin store could be
/// rolled back by the server, and each device confirming once is
/// the point of the check. A new device therefore re-pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamKeyPin {
    pub account_id: Uuid,
    pub email: String,
    pub public_key_b64: String,
    /// `SHA256:…` fingerprint shown to and confirmed by the user.
    pub fingerprint: String,
    pub pinned_at: chrono::DateTime<chrono::Utc>,
}

/// Local cache + sync bookkeeping for one team vault this account
/// is an active member of. The vault's records themselves live in
/// the main host/group/tag/identity/snippet lists with
/// `vault_id` = the team vault, encrypted on the server with the
/// team key; this state is device-local (never a sync record) and
/// is rebuilt from the server list on sign-in. `name` comes from
/// the encrypted VaultMeta record — the server never sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TeamVaultState {
    pub vault_id: Uuid,
    pub name: String,
    #[serde(default = "chrono::Utc::now")]
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub role: Role,
    pub key_epoch: u64,
    #[serde(default)]
    pub last_revision: u64,
    #[serde(default)]
    pub members: Vec<MemberInfo>,
    #[serde(default)]
    pub records: std::collections::BTreeMap<Uuid, RecordSyncState>,
    #[serde(default)]
    pub conflicts: Vec<SyncConflict>,
    /// Why local changes cannot be pushed right now (role
    /// downgraded to Viewer with edits pending, key rotated).
    /// Shown in the UI; changes are kept, never silently dropped.
    #[serde(default)]
    pub push_blocked: Option<String>,
    /// The one-time legacy-format audit pull has completed for
    /// this team vault (issue #45); see `SyncState`.
    #[serde(default)]
    pub record_format_migrated: bool,
}

/// A pending team-vault invite for this account. The vault name is
/// inside the encrypted meta record and unknown until acceptance;
/// the inviter and offered role are what the decision is made on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamInvite {
    pub vault_id: Uuid,
    pub invited_by_email: Option<String>,
    pub role: Role,
    pub key_epoch: u64,
    /// Inviter account + sharing public key as last reported by
    /// the server, for the fingerprint check before accepting
    /// (issue #44). Re-fetched and re-verified at accept time; this
    /// cache only lets the UI show what will be checked.
    #[serde(default)]
    pub invited_by_account_id: Option<Uuid>,
    #[serde(default)]
    pub invited_by_public_key_b64: Option<String>,
}

/// How the hosts page lays hosts out (grid cards or list rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostsView {
    #[default]
    Grid,
    List,
}

fn default_auto_lock_minutes() -> Option<u32> {
    Some(15)
}

/// Settings stored inside the encrypted payload, so even preferences do not
/// leak in plaintext beside the vault file. Every field carries a serde
/// default so settings written by an older build keep opening (missing
/// field = the documented default, never a locked-out vault).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// Lock automatically after this many idle minutes; `None` = never.
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: Option<u32>,
    /// Hosts page layout preference.
    #[serde(default)]
    pub hosts_view: HostsView,
    /// Left sidebar collapsed to its icon rail. Serde-defaulted so
    /// settings written before it existed open expanded.
    #[serde(default)]
    pub sidebar_collapsed: bool,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: default_auto_lock_minutes(),
            hosts_view: HostsView::default(),
            sidebar_collapsed: false,
        }
    }
}

/// Everything in one personal vault. This is the plaintext that gets
/// encrypted as a single payload record in the local vault file; sync
/// (issue #10) splits it into per-record envelopes (see `crate::sync`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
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
    /// Saved commands with `{{variable}}` placeholders (see
    /// `veyhost-ops::snippets` for expansion). Serde-defaulted so
    /// vaults written before snippets existed keep opening.
    #[serde(default)]
    pub snippets: Vec<Snippet>,
    #[serde(default)]
    pub settings: VaultSettings,
    /// Sync account + delta state (issue #10), inside the encrypted
    /// payload like everything else. Serde-defaulted so vaults
    /// written before sync existed open signed-out.
    #[serde(default)]
    pub sync: crate::sync::SyncState,
    /// X25519 sharing keypair for team vaults (issue #24); created
    /// on first sign-in and synced as a personal record so every
    /// device of the account can unwrap team keys.
    #[serde(default)]
    pub team_identity: Option<TeamIdentity>,
    /// Team vaults this account belongs to (local cache/bookkeeping;
    /// records live in the main lists with the team `vault_id`).
    #[serde(default)]
    pub team_vaults: Vec<TeamVaultState>,
    /// Pending team invites, refreshed from the server on sync.
    #[serde(default)]
    pub team_invites: Vec<TeamInvite>,
    /// Pinned sharing keys of teammates (issue #44), device-local
    /// inside the encrypted payload; never a sync record.
    #[serde(default)]
    pub team_key_pins: Vec<TeamKeyPin>,
    /// Saved port-forwarding rules; synced as `tunnel_rule` records.
    #[serde(default)]
    pub tunnels: Vec<TunnelRule>,
    /// Last workspace arrangement for session restore. Device-local.
    #[serde(default)]
    pub workspace: Option<Workspace>,
    /// Local audit log. Device-local, never synced.
    #[serde(default)]
    pub audit_log: AuditLog,
}

impl std::fmt::Debug for VaultData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Issue #58: the decrypted vault must never be printable —
        // identities carry passwords/keys, sync state carries the
        // bearer token and record JSON. Counts only.
        f.debug_struct("VaultData")
            .field("vault", &self.vault)
            .field("groups", &self.groups.len())
            .field("tags", &self.tags.len())
            .field("identities", &self.identities.len())
            .field("hosts", &self.hosts.len())
            .field("known_hosts", &self.known_hosts.len())
            .field("snippets", &self.snippets.len())
            .field("sync", &self.sync)
            .field("team_vaults", &self.team_vaults.len())
            .field("team_invites", &self.team_invites.len())
            .finish_non_exhaustive()
    }
}

pub use crate::pins::normalize_pin_hostname;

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
            snippets: Vec::new(),
            settings: VaultSettings::default(),
            sync: crate::sync::SyncState::default(),
            team_identity: None,
            team_vaults: Vec::new(),
            team_invites: Vec::new(),
            team_key_pins: Vec::new(),
            tunnels: Vec::new(),
            workspace: None,
            audit_log: AuditLog::default(),
        }
    }

    pub fn tunnels_for_host(&self, host_id: Uuid) -> Vec<&TunnelRule> {
        self.tunnels.iter().filter(|t| t.host_id == host_id).collect()
    }

    pub fn upsert_tunnel(&mut self, rule: TunnelRule) -> Result<()> {
        rule.validate()
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        self.ensure_can_edit_vault(rule.vault_id)?;
        match self.tunnels.iter_mut().find(|t| t.id == rule.id) {
            Some(existing) => *existing = rule,
            None => self.tunnels.push(rule),
        }
        Ok(())
    }

    pub fn delete_tunnel(&mut self, id: Uuid) -> bool {
        let before = self.tunnels.len();
        self.tunnels.retain(|t| t.id != id);
        self.tunnels.len() != before
    }

    /// The pin for an account, if this device has verified one.
    pub fn team_key_pin(&self, account_id: Uuid) -> Option<&TeamKeyPin> {
        self.team_key_pins
            .iter()
            .find(|p| p.account_id == account_id)
    }

    /// Forget a pin (issue #44). The only way past a key-change
    /// hard block, and deliberately a separate explicit action:
    /// the next invite/accept/pin for this account goes through
    /// fingerprint confirmation again from scratch.
    pub fn forget_team_key_pin(&mut self, account_id: Uuid) -> bool {
        let before = self.team_key_pins.len();
        self.team_key_pins.retain(|p| p.account_id != account_id);
        self.team_key_pins.len() != before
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

    // ---------- team vaults (issue #24) ----------

    pub fn team_vault(&self, vault_id: Uuid) -> Option<&TeamVaultState> {
        self.team_vaults.iter().find(|v| v.vault_id == vault_id)
    }

    /// This account's role in `vault_id`, or `None` for the
    /// personal vault (always fully editable by its owner).
    pub fn role_in_vault(&self, vault_id: Uuid) -> Option<Role> {
        if vault_id == self.vault.id {
            None
        } else {
            self.team_vault(vault_id).map(|v| v.role)
        }
    }

    /// Client-side role enforcement: a Viewer (or a vault this
    /// device no longer belongs to) cannot mutate its records.
    /// The server enforces the same rule on push; this guard keeps
    /// the UI honest and prevents dirty state that can never sync.
    pub fn ensure_can_edit_vault(&self, vault_id: Uuid) -> Result<()> {
        if vault_id == self.vault.id {
            return Ok(());
        }
        match self.team_vault(vault_id) {
            Some(state) if state.role.can_edit() => Ok(()),
            Some(state) => Err(StoreError::Validation(format!(
                "“{}” is shared with you as {} — read-only, so this change                  cannot be made. Ask an owner or admin for Editor access.",
                state.name,
                state.role.label()
            ))),
            None => Err(StoreError::Validation(
                "this record belongs to a team vault you are not a member of".into(),
            )),
        }
    }

    pub fn can_edit_vault(&self, vault_id: Uuid) -> bool {
        self.ensure_can_edit_vault(vault_id).is_ok()
    }

    /// Display label for a record's vault: `None` personal,
    /// `Some("Team name · Viewer")` for team records.
    pub fn team_badge(&self, vault_id: Uuid) -> Option<String> {
        self.team_vault(vault_id)
            .map(|state| format!("{} · {}", state.name, state.role.label()))
    }

    pub fn team_hosts(&self, vault_id: Uuid) -> Vec<&Host> {
        self.hosts
            .iter()
            .filter(|h| h.vault_id == vault_id)
            .collect()
    }

    /// Copy a personal host (with its identity, group and tags,
    /// remapped to fresh ids) into a team vault the account can
    /// edit. Copy, not move: the personal original stays private
    /// and the two diverge from here. Jump-host references are not
    /// shared (they point at personal hosts); the proxy, startup
    /// command and environment travel with the host.
    pub fn share_host_to_team(&mut self, team_vault_id: Uuid, host_id: Uuid) -> Result<Uuid> {
        self.ensure_can_edit_vault(team_vault_id)?;
        if self.team_vault(team_vault_id).is_none() {
            return Err(StoreError::Validation(
                "choose a team vault you belong to".into(),
            ));
        }
        let host = self
            .host(host_id)
            .cloned()
            .ok_or(StoreError::NotFound("host"))?;
        if host.vault_id != self.vault.id {
            return Err(StoreError::Validation(
                "only hosts from your personal vault can be shared into a team vault".into(),
            ));
        }
        let group_id = match host.group_id.and_then(|id| {
            self.groups
                .iter()
                .find(|g| g.id == id)
                .map(|g| g.name.clone())
        }) {
            Some(name) => self.group_id_for_name_in(team_vault_id, &name),
            None => None,
        };
        let tag_ids: Vec<Uuid> = self
            .tag_names(&host)
            .iter()
            .filter_map(|name| self.tag_id_for_name_in(team_vault_id, name))
            .collect();
        let identity_id = match host
            .identity_id
            .and_then(|id| self.identity(Some(id)).cloned())
        {
            Some(identity) => {
                let mut copy = identity;
                copy.id = Uuid::new_v4();
                copy.vault_id = team_vault_id;
                let id = copy.id;
                self.identities.push(copy);
                Some(id)
            }
            None => None,
        };
        let mut copy = host;
        copy.id = Uuid::new_v4();
        copy.vault_id = team_vault_id;
        copy.group_id = group_id;
        copy.tag_ids = tag_ids;
        copy.identity_id = identity_id;
        copy.jump_host_ids = Vec::new();
        copy.last_connected_at = None;
        copy.distro = None;
        copy.created_at = chrono::Utc::now();
        copy.updated_at = chrono::Utc::now();
        let id = copy.id;
        self.hosts.push(copy);
        Ok(id)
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

    /// Record a successful connection to a host (new-tab page
    /// recents). Returns false for an unknown host id; the caller
    /// persists with the usual vault save.
    pub fn record_connection(&mut self, host_id: Uuid, at: chrono::DateTime<chrono::Utc>) -> bool {
        // Connection history is a record edit: a Viewer connecting
        // to a shared host must not dirty a record they cannot push.
        if self
            .host(host_id)
            .is_some_and(|h| !self.can_edit_vault(h.vault_id))
        {
            return false;
        }
        match self.hosts.iter_mut().find(|h| h.id == host_id) {
            Some(host) => {
                host.last_connected_at = Some(at);
                true
            }
            None => false,
        }
    }

    /// Record the OS detected on a host (issue #35). Returns true
    /// only when the stored value actually changed, so the caller
    /// persists once per detection change instead of on every
    /// monitor sample. An empty detection never overwrites a
    /// known distro.
    pub fn record_distro(&mut self, host_id: Uuid, distro: veyhost_core::DistroInfo) -> bool {
        if distro.is_empty() {
            return false;
        }
        if self
            .host(host_id)
            .is_some_and(|h| !self.can_edit_vault(h.vault_id))
        {
            return false;
        }
        match self.hosts.iter_mut().find(|h| h.id == host_id) {
            Some(host) if host.distro.as_ref() != Some(&distro) => {
                host.distro = Some(distro);
                true
            }
            _ => false,
        }
    }

    /// Record the Docker/Podman socket path that answered on a
    /// host (issue #120), or clear it (`None`) when re-discovery
    /// found nothing answering. Returns true only when the stored
    /// value actually changed, so the caller persists once per
    /// change instead of on every reconnect. A malformed path is
    /// refused outright — the cache is only ever written from a
    /// verified discovery, and a bad value must not replace a good
    /// one. Like distro recording, a Viewer of a shared host does
    /// not dirty a record they cannot push; their reconnects just
    /// re-discover.
    pub fn record_docker_socket(&mut self, host_id: Uuid, path: Option<String>) -> bool {
        if let Some(path) = &path
            && !veyhost_core::valid_docker_socket_path(path)
        {
            return false;
        }
        if self
            .host(host_id)
            .is_some_and(|h| !self.can_edit_vault(h.vault_id))
        {
            return false;
        }
        match self.hosts.iter_mut().find(|h| h.id == host_id) {
            Some(host) if host.docker_socket_path != path => {
                host.docker_socket_path = path;
                true
            }
            _ => false,
        }
    }

    /// Hosts connected to before, most recent first (ties by
    /// name), capped at `limit`. Hosts never connected to are
    /// absent — the new-tab page falls back to all hosts with an
    /// honest label instead of inventing recents.
    pub fn recent_hosts(&self, limit: usize) -> Vec<&Host> {
        let mut out: Vec<&Host> = self
            .hosts
            .iter()
            .filter(|h| h.last_connected_at.is_some())
            .collect();
        out.sort_by(|a, b| {
            b.last_connected_at
                .cmp(&a.last_connected_at)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        out.truncate(limit);
        out
    }

    /// Existing host a quick-connect target should reuse instead
    /// of creating a duplicate: same address and port, and —
    /// when the target names a user — the same login (host
    /// override or attached identity). A different user on the
    /// same server is a different host record.
    pub fn host_for_quick_connect(&self, target: &QuickConnect) -> Option<Uuid> {
        self.hosts
            .iter()
            .find(|h| {
                h.hostname.eq_ignore_ascii_case(&target.hostname)
                    && h.port == target.port
                    && match &target.username {
                        None => true,
                        Some(user) => {
                            h.username.as_deref() == Some(user.as_str())
                                || self
                                    .identity(h.identity_id)
                                    .is_some_and(|i| i.username == *user)
                        }
                    }
            })
            .map(|h| h.id)
    }

    // ---------- groups & tags ----------

    /// Find a group by name (case-insensitive) or create it. The host form
    /// takes a group *name* so typing a new one just works; existing names
    /// are offered as chips in the UI.
    pub fn group_id_for_name(&mut self, name: &str) -> Option<Uuid> {
        self.group_id_for_name_in(self.vault.id, name)
    }

    /// Group lookup/creation scoped to one vault, so editing a
    /// team host never creates or references a personal group the
    /// other members cannot see.
    pub fn group_id_for_name_in(&mut self, vault_id: Uuid, name: &str) -> Option<Uuid> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        if let Some(g) = self
            .groups
            .iter()
            .find(|g| g.vault_id == vault_id && g.name.eq_ignore_ascii_case(name))
        {
            return Some(g.id);
        }
        let group = Group::new(vault_id, None, name).ok()?;
        let id = group.id;
        self.groups.push(group);
        Some(id)
    }

    /// Delete a group: its hosts become ungrouped, child groups move to the
    /// top level. Hosts are never deleted with a group.
    pub fn delete_group(&mut self, id: Uuid) -> Result<()> {
        if let Some(group) = self.groups.iter().find(|g| g.id == id) {
            self.ensure_can_edit_vault(group.vault_id)?;
        }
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
        Ok(())
    }

    fn tag_id_for_name_in(&mut self, vault_id: Uuid, name: &str) -> Option<Uuid> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        if let Some(t) = self
            .tags
            .iter()
            .find(|t| t.vault_id == vault_id && t.name.eq_ignore_ascii_case(name))
        {
            return Some(t.id);
        }
        let tag = Tag::new(vault_id, name).ok()?;
        let id = tag.id;
        self.tags.push(tag);
        Some(id)
    }

    // ---------- hosts ----------

    pub fn add_host(&mut self, draft: &HostDraft) -> Result<Uuid> {
        self.add_host_to_vault(self.vault.id, draft)
    }

    /// Add a host directly to a team vault (Editor and above).
    pub fn add_host_to_vault(&mut self, vault_id: Uuid, draft: &HostDraft) -> Result<Uuid> {
        self.ensure_can_edit_vault(vault_id)?;
        let host = self.host_from_draft(vault_id, None, draft)?;
        let id = host.id;
        self.hosts.push(host);
        Ok(id)
    }

    pub fn update_host(&mut self, id: Uuid, draft: &HostDraft) -> Result<()> {
        let vault_id = self
            .host(id)
            .map(|h| h.vault_id)
            .ok_or(StoreError::NotFound("host"))?;
        self.ensure_can_edit_vault(vault_id)?;
        let updated = self.host_from_draft(vault_id, Some(id), draft)?;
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
        // The form does not edit connection history or the
        // detected distro (issue #35).
        updated.last_connected_at = slot.last_connected_at;
        updated.distro = slot.distro.clone();
        // The cached Docker socket (issue #120) survives a rename,
        // but not a change of server or login: a rootless socket
        // path embeds the old user's runtime dir, and a different
        // hostname is a different machine entirely. Dropping it
        // costs one re-discovery on the next connect.
        updated.docker_socket_path = if updated.hostname == slot.hostname
            && updated.port == slot.port
            && updated.username == slot.username
            && updated.identity_id == slot.identity_id
        {
            slot.docker_socket_path.clone()
        } else {
            None
        };
        updated.created_at = slot.created_at;
        *slot = updated;
        Ok(())
    }

    pub fn delete_host(&mut self, id: Uuid) -> Result<()> {
        if let Some(host) = self.host(id) {
            self.ensure_can_edit_vault(host.vault_id)?;
        }
        let before = self.hosts.len();
        self.hosts.retain(|h| h.id != id);
        if self.hosts.len() == before {
            return Err(StoreError::NotFound("host"));
        }
        Ok(())
    }

    fn host_from_draft(
        &mut self,
        vault_id: Uuid,
        existing: Option<Uuid>,
        draft: &HostDraft,
    ) -> Result<Host> {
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
        if let Some(identity_id) = draft.identity_id {
            match self.identities.iter().find(|i| i.id == identity_id) {
                None => {
                    return Err(StoreError::Validation(
                        "the chosen identity no longer exists".into(),
                    ));
                }
                // A team host pointing at a personal identity would
                // share the reference but not the secret: other
                // members could not connect. Identities stay in
                // the host's vault.
                Some(identity) if identity.vault_id != vault_id => {
                    return Err(StoreError::Validation(
                        "the chosen identity belongs to a different vault than the host".into(),
                    ));
                }
                Some(_) => {}
            }
        }
        // Resolve group/tags last so a rejected draft creates nothing.
        let group_id = self.group_id_for_name_in(vault_id, &draft.group);
        let tag_ids: Vec<Uuid> = draft
            .tags
            .split(',')
            .filter_map(|t| self.tag_id_for_name_in(vault_id, t))
            .collect();
        let mut host = Host::new(vault_id, name, hostname, port)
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
        self.add_identity_to_vault(self.vault.id, draft)
    }

    pub fn add_identity_to_vault(&mut self, vault_id: Uuid, draft: &IdentityDraft) -> Result<Uuid> {
        self.ensure_can_edit_vault(vault_id)?;
        let identity = self.identity_from_draft(vault_id, None, draft)?;
        let id = identity.id;
        self.identities.push(identity);
        Ok(id)
    }

    pub fn update_identity(&mut self, id: Uuid, draft: &IdentityDraft) -> Result<()> {
        let vault_id = self
            .identity(Some(id))
            .map(|i| i.vault_id)
            .ok_or(StoreError::NotFound("identity"))?;
        self.ensure_can_edit_vault(vault_id)?;
        let updated = self.identity_from_draft(vault_id, Some(id), draft)?;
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
        if let Some(identity) = self.identity(Some(id)) {
            self.ensure_can_edit_vault(identity.vault_id)?;
        }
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

    /// How many *other* hosts use this identity (excluding
    /// `host_id`, the one being edited; `None` when adding).
    pub fn identity_used_by_others(&self, identity_id: Uuid, host_id: Option<Uuid>) -> usize {
        self.hosts
            .iter()
            .filter(|h| h.identity_id == Some(identity_id) && Some(h.id) != host_id)
            .count()
    }

    /// An existing password identity with exactly this
    /// username+password, for the host form's reuse hint: typing a
    /// login another host already uses offers to share that
    /// identity instead of storing the same secret twice.
    pub fn find_reusable_password_identity(
        &self,
        vault_id: Uuid,
        username: &str,
        password: &str,
        exclude: Option<Uuid>,
    ) -> Option<Uuid> {
        if username.trim().is_empty() || password.is_empty() {
            return None;
        }
        self.identities
            .iter()
            .find(|identity| {
                identity.vault_id == vault_id
                    && Some(identity.id) != exclude
                    && identity.username == username.trim()
                    && matches!(&identity.auth, AuthMethod::Password { password: stored } if stored == password)
            })
            .map(|identity| identity.id)
    }

    /// Create or update the identity behind a host's inline
    /// credential (host form Authentication section, connect-time
    /// prompt with "save to vault"). The user never has to visit
    /// Keys first: saving a host with a typed password/key creates
    /// the vault identity and the caller attaches the returned id.
    ///
    /// Update rule: when `current` is attached only to this host
    /// (or to no host yet), it is updated in place — changing the
    /// password in the host form changes the stored credential.
    /// When other hosts share it, the credential is *forked* into
    /// a new identity for this host, so editing one host can never
    /// silently change another host's login. Returns
    /// `(identity_id, forked)`.
    pub fn upsert_host_credential(
        &mut self,
        vault_id: Uuid,
        current: Option<Uuid>,
        host_id: Option<Uuid>,
        suggested_name: &str,
        username: &str,
        auth: IdentityAuthDraft,
    ) -> Result<(Uuid, bool)> {
        // Inline credentials land in the host's vault: editing a
        // team host as Editor creates/updates a team identity the
        // other members receive; as Viewer it is refused here.
        self.ensure_can_edit_vault(vault_id)?;
        if let Some(current_id) = current
            && self
                .identity(Some(current_id))
                .is_some_and(|i| i.vault_id == vault_id)
            && self.identity_used_by_others(current_id, host_id) == 0
        {
            let name = self
                .identity(Some(current_id))
                .map(|i| i.name.clone())
                .unwrap_or_else(|| suggested_name.to_string());
            self.update_identity(
                current_id,
                &IdentityDraft {
                    name,
                    username: username.to_string(),
                    auth,
                },
            )?;
            return Ok((current_id, false));
        }
        let forked = current.is_some_and(|id| self.identity(Some(id)).is_some());
        // Forking with an untouched (empty) password field copies
        // the stored password into the new identity.
        // AuthMethod/IdentityAuthDraft zeroize on drop (#58), so
        // they cannot be destructured by move; clone via reference.
        let auth = match &auth {
            IdentityAuthDraft::Password { password } if password.is_empty() => {
                let stored = current
                    .and_then(|id| self.identity(Some(id)))
                    .and_then(|i| match &i.auth {
                        AuthMethod::Password { password } => Some(password.clone()),
                        _ => None,
                    });
                IdentityAuthDraft::Password {
                    password: stored.unwrap_or_default(),
                }
            }
            _ => auth.clone(),
        };
        let id = self.add_identity_to_vault(
            vault_id,
            &IdentityDraft {
                name: suggested_name.to_string(),
                username: username.to_string(),
                auth,
            },
        )?;
        Ok((id, forked))
    }

    // ---------- snippets ----------

    pub fn snippet(&self, id: Uuid) -> Option<&Snippet> {
        self.snippets.iter().find(|s| s.id == id)
    }

    pub fn add_snippet(&mut self, draft: &SnippetDraft) -> Result<Uuid> {
        self.add_snippet_to_vault(self.vault.id, draft)
    }

    pub fn add_snippet_to_vault(&mut self, vault_id: Uuid, draft: &SnippetDraft) -> Result<Uuid> {
        self.ensure_can_edit_vault(vault_id)?;
        let snippet = self.snippet_from_draft(vault_id, None, draft)?;
        let id = snippet.id;
        self.snippets.push(snippet);
        Ok(id)
    }

    pub fn update_snippet(&mut self, id: Uuid, draft: &SnippetDraft) -> Result<()> {
        let vault_id = self
            .snippet(id)
            .map(|s| s.vault_id)
            .ok_or(StoreError::NotFound("snippet"))?;
        self.ensure_can_edit_vault(vault_id)?;
        let updated = self.snippet_from_draft(vault_id, Some(id), draft)?;
        let slot = self
            .snippets
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(StoreError::NotFound("snippet"))?;
        // Preserve fields the form does not edit (legacy vault tag ids).
        let mut updated = updated;
        updated.tag_ids = slot.tag_ids.clone();
        *slot = updated;
        Ok(())
    }

    pub fn delete_snippet(&mut self, id: Uuid) -> Result<()> {
        if let Some(snippet) = self.snippet(id) {
            self.ensure_can_edit_vault(snippet.vault_id)?;
        }
        let before = self.snippets.len();
        self.snippets.retain(|s| s.id != id);
        if self.snippets.len() == before {
            return Err(StoreError::NotFound("snippet"));
        }
        Ok(())
    }

    /// Snippets matching a free-text query over name, command,
    /// description and tags, sorted by name.
    pub fn search_snippets(&self, query: &str) -> Vec<&Snippet> {
        let q = query.trim().to_lowercase();
        let mut out: Vec<&Snippet> = self
            .snippets
            .iter()
            .filter(|s| {
                q.is_empty()
                    || s.name.to_lowercase().contains(&q)
                    || s.command.to_lowercase().contains(&q)
                    || s.description.to_lowercase().contains(&q)
                    || s.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        out
    }

    fn snippet_from_draft(
        &self,
        vault_id: Uuid,
        existing: Option<Uuid>,
        draft: &SnippetDraft,
    ) -> Result<Snippet> {
        // Snippet::new validates name/command and the placeholder
        // grammar, so a malformed {{variable}} is rejected at save
        // time, not when the user tries to run it.
        let mut snippet = Snippet::new(vault_id, draft.name.trim(), draft.command.trim())
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        if let Some(id) = existing {
            snippet.id = id;
        }
        snippet.description = draft.description.trim().to_string();
        snippet.tags = normalize_snippet_tags(
            draft
                .tags
                .split(',')
                .map(str::to_string)
                .collect::<Vec<_>>(),
        );
        Ok(snippet)
    }

    // ---------- known hosts (TOFU pins) ----------

    /// The pinned host key for an address, if the user has trusted one.
    /// Pins are keyed by hostname+port (the address actually dialled), not
    /// by host record, so two host records pointing at the same server
    /// share one pin — matching OpenSSH `known_hosts` semantics.
    pub fn known_host(&self, hostname: &str, port: u16) -> Option<&KnownHost> {
        let wanted = normalize_pin_hostname(hostname);
        self.known_hosts
            .iter()
            .find(|k| normalize_pin_hostname(&k.hostname) == wanted && k.port == port)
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
        let normalized = normalize_pin_hostname(hostname);
        if let Some(existing) = self
            .known_hosts
            .iter_mut()
            .find(|k| normalize_pin_hostname(&k.hostname) == normalized && k.port == port)
        {
            existing.hostname = normalized;
            existing.key_type = key_type.to_string();
            existing.fingerprint_sha256 = fingerprint_sha256.to_string();
            return true;
        }
        self.known_hosts.push(KnownHost {
            id: Uuid::new_v4(),
            vault_id: self.vault.id,
            hostname: normalized,
            port,
            key_type: key_type.to_string(),
            fingerprint_sha256: fingerprint_sha256.to_string(),
            first_seen_at: chrono::Utc::now(),
        });
        false
    }

    /// Forget a pin; the next connection prompts again (TOFU).
    pub fn forget_host_key(&mut self, hostname: &str, port: u16) -> bool {
        let wanted = normalize_pin_hostname(hostname);
        let before = self.known_hosts.len();
        self.known_hosts
            .retain(|k| !(normalize_pin_hostname(&k.hostname) == wanted && k.port == port));
        self.known_hosts.len() != before
    }

    fn identity_from_draft(
        &self,
        vault_id: Uuid,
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
            IdentityAuthDraft::Certificate {
                key_pem,
                certificate,
                passphrase,
            } => {
                let passphrase = passphrase.clone().filter(|p| !p.is_empty());
                crate::keys::validate_certificate_identity(
                    key_pem,
                    passphrase.as_deref(),
                    certificate,
                    chrono::Utc::now().timestamp().max(0) as u64,
                )?;
                AuthMethod::Certificate {
                    key_pem: key_pem.clone(),
                    certificate: certificate.trim().to_string(),
                    passphrase,
                }
            }
            IdentityAuthDraft::SecurityKey {
                key_pem,
                passphrase,
                certificate,
            } => {
                let passphrase = passphrase.clone().filter(|p| !p.is_empty());
                let certificate = certificate
                    .clone()
                    .filter(|c| !c.trim().is_empty())
                    .map(|c| c.trim().to_string());
                crate::keys::validate_security_key_identity(
                    key_pem,
                    passphrase.as_deref(),
                    certificate.as_deref(),
                    chrono::Utc::now().timestamp().max(0) as u64,
                )?;
                AuthMethod::SecurityKey {
                    key_pem: key_pem.clone(),
                    passphrase,
                    certificate,
                }
            }
            IdentityAuthDraft::Agent { key_fingerprint } => AuthMethod::Agent {
                key_fingerprint: key_fingerprint.clone(),
            },
            IdentityAuthDraft::Interactive => AuthMethod::Interactive,
        };
        let mut identity = Identity::new(vault_id, name, username, auth)
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        if let Some(id) = existing {
            identity.id = id;
        }
        Ok(identity)
    }
}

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

#[derive(Clone, PartialEq, Eq)]
pub enum IdentityAuthDraft {
    Password {
        password: String,
    },
    /// Key material already read/generated; validated before saving.
    PrivateKey {
        key_pem: String,
        passphrase: Option<String>,
    },
    /// Private key + OpenSSH user certificate text (issue #3);
    /// validated (key match, user cert, validity) before saving.
    Certificate {
        key_pem: String,
        certificate: String,
        passphrase: Option<String>,
    },
    /// FIDO2 security-key handle file (+ optional certificate);
    /// validated to really be an `sk-` key before saving.
    SecurityKey {
        key_pem: String,
        passphrase: Option<String>,
        certificate: Option<String>,
    },
    Agent {
        key_fingerprint: Option<String>,
    },
    Interactive,
}

impl std::fmt::Debug for IdentityAuthDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Issue #58: form drafts carry typed secrets.
        match self {
            IdentityAuthDraft::Password { .. } => f
                .debug_struct("Password")
                .field("password", &"[redacted]")
                .finish(),
            IdentityAuthDraft::PrivateKey { passphrase, .. } => f
                .debug_struct("PrivateKey")
                .field("key_pem", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .finish(),
            IdentityAuthDraft::Certificate { passphrase, .. } => f
                .debug_struct("Certificate")
                .field("key_pem", &"[redacted]")
                .field("certificate", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .finish(),
            IdentityAuthDraft::SecurityKey {
                passphrase,
                certificate,
                ..
            } => f
                .debug_struct("SecurityKey")
                .field("key_pem", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .field("certificate", &certificate.as_ref().map(|_| "[redacted]"))
                .finish(),
            IdentityAuthDraft::Agent { key_fingerprint } => f
                .debug_struct("Agent")
                .field("key_fingerprint", key_fingerprint)
                .finish(),
            IdentityAuthDraft::Interactive => f.write_str("Interactive"),
        }
    }
}

impl Drop for IdentityAuthDraft {
    fn drop(&mut self) {
        match self {
            IdentityAuthDraft::Password { password } => password.zeroize(),
            IdentityAuthDraft::PrivateKey {
                key_pem,
                passphrase,
            }
            | IdentityAuthDraft::Certificate {
                key_pem,
                passphrase,
                ..
            }
            | IdentityAuthDraft::SecurityKey {
                key_pem,
                passphrase,
                ..
            } => {
                key_pem.zeroize();
                if let Some(passphrase) = passphrase {
                    passphrase.zeroize();
                }
            }
            IdentityAuthDraft::Agent { .. } | IdentityAuthDraft::Interactive => {}
        }
        if let IdentityAuthDraft::Certificate { certificate, .. } = self {
            certificate.zeroize();
        }
        if let IdentityAuthDraft::SecurityKey { certificate, .. } = self
            && let Some(certificate) = certificate
        {
            certificate.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IdentityDraft {
    pub name: String,
    pub username: String,
    pub auth: IdentityAuthDraft,
}

impl std::fmt::Debug for IdentityDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityDraft")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .finish()
    }
}

/// Snippet form input, exactly as typed. Validation happens in
/// [`VaultData::add_snippet`] / [`VaultData::update_snippet`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnippetDraft {
    pub name: String,
    /// Command text, may contain `{{name}}` / `{{name=default}}`
    /// placeholders.
    pub command: String,
    pub description: String,
    /// Comma-separated tag names.
    pub tags: String,
}

impl SnippetDraft {
    pub fn from_snippet(snippet: &Snippet) -> Self {
        Self {
            name: snippet.name.clone(),
            command: snippet.command.clone(),
            description: snippet.description.clone(),
            tags: snippet.tags.join(", "),
        }
    }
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
    fn recents_are_most_recent_first_and_survive_edits() {
        let mut data = VaultData::new_personal();
        let a = data.add_host(&host_draft("api-01")).unwrap();
        let mut db = host_draft("db-01");
        db.hostname = "10.0.0.5".into();
        let b = data.add_host(&db).unwrap();
        let mut cache = host_draft("cache-01");
        cache.hostname = "10.0.0.6".into();
        let c = data.add_host(&cache).unwrap();

        // No connections yet: no recents, never invented.
        assert!(data.recent_hosts(8).is_empty());

        let t0 = chrono::Utc::now();
        assert!(data.record_connection(a, t0));
        assert!(data.record_connection(b, t0 + chrono::Duration::hours(2)));
        assert!(data.record_connection(c, t0 + chrono::Duration::hours(1)));
        assert!(!data.record_connection(Uuid::new_v4(), t0));
        let names: Vec<&str> = data
            .recent_hosts(8)
            .iter()
            .map(|h| h.name.as_str())
            .collect();
        assert_eq!(names, vec!["db-01", "cache-01", "api-01"]);
        assert_eq!(data.recent_hosts(2).len(), 2);

        // Reconnecting moves a host to the front.
        assert!(data.record_connection(a, t0 + chrono::Duration::hours(3)));
        assert_eq!(data.recent_hosts(8)[0].name, "api-01");

        // Editing the host through the form keeps its history.
        data.update_host(a, &host_draft("api-01-renamed")).unwrap();
        assert_eq!(
            data.host(a).unwrap().last_connected_at,
            Some(t0 + chrono::Duration::hours(3))
        );
    }

    #[test]
    fn distro_recorded_once_and_survives_edits() {
        let mut data = VaultData::new_personal();
        let a = data.add_host(&host_draft("api-01")).unwrap();
        let ubuntu = veyhost_core::parse_os_release(
            "ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"\n",
        )
        .unwrap();
        assert!(data.record_distro(a, ubuntu.clone()));
        // Same detection again: no change, no vault save needed.
        assert!(!data.record_distro(a, ubuntu.clone()));
        // Empty detection never erases a known distro.
        assert!(!data.record_distro(a, veyhost_core::DistroInfo::default()));
        assert!(!data.record_distro(Uuid::new_v4(), ubuntu.clone()));
        assert_eq!(data.host(a).unwrap().distro, Some(ubuntu));
        // Editing the host keeps the detected distro.
        data.update_host(a, &host_draft("api-01-renamed")).unwrap();
        assert_eq!(data.host(a).unwrap().distro.as_ref().unwrap().id, "ubuntu");
    }

    #[test]
    fn docker_socket_cached_once_cleared_and_survives_rename_only() {
        // Issue #120: record once, no vault save on repeats,
        // malformed paths refused, explicit clear works.
        let mut data = VaultData::new_personal();
        let a = data.add_host(&host_draft("api-01")).unwrap();
        assert_eq!(data.host(a).unwrap().docker_socket_path, None);
        assert!(data.record_docker_socket(a, Some("/var/run/docker.sock".into())));
        assert!(!data.record_docker_socket(a, Some("/var/run/docker.sock".into())));
        assert!(!data.record_docker_socket(a, Some("relative.sock".into())));
        assert!(!data.record_docker_socket(a, Some("/var/run/docker.sock\n".into())));
        assert!(!data.record_docker_socket(Uuid::new_v4(), Some("/var/run/docker.sock".into())));
        assert_eq!(
            data.host(a).unwrap().docker_socket_path.as_deref(),
            Some("/var/run/docker.sock")
        );
        // A rename keeps the cache…
        data.update_host(a, &host_draft("api-01-renamed")).unwrap();
        assert_eq!(
            data.host(a).unwrap().docker_socket_path.as_deref(),
            Some("/var/run/docker.sock")
        );
        // …but pointing the record at another server drops it.
        let mut moved = host_draft("api-01-renamed");
        moved.hostname = "other.example.com".into();
        data.update_host(a, &moved).unwrap();
        assert_eq!(data.host(a).unwrap().docker_socket_path, None);
        // Re-cache, then a login change drops it too (rootless
        // socket paths embed the old user's runtime dir).
        assert!(data.record_docker_socket(a, Some("/run/user/1000/docker.sock".into())));
        let mut relogin = moved.clone();
        relogin.username = "root".into();
        data.update_host(a, &relogin).unwrap();
        assert_eq!(data.host(a).unwrap().docker_socket_path, None);
        // Clearing an already-empty cache is not a change.
        assert!(!data.record_docker_socket(a, None));
        assert!(data.record_docker_socket(a, Some("/var/run/docker.sock".into())));
        assert!(data.record_docker_socket(a, None));
        assert_eq!(data.host(a).unwrap().docker_socket_path, None);
    }

    #[test]
    fn old_vault_payload_without_last_connected_still_opens() {
        // A payload written before `last_connected_at` existed:
        // strip the field from every host and re-read.
        let mut data = VaultData::new_personal();
        data.add_host(&host_draft("api-01")).unwrap();
        let mut value = serde_json::to_value(&data).unwrap();
        for host in value["hosts"].as_array_mut().unwrap() {
            host.as_object_mut().unwrap().remove("last_connected_at");
            host.as_object_mut().unwrap().remove("distro");
            host.as_object_mut().unwrap().remove("docker_socket_path");
        }
        let back: VaultData = serde_json::from_value(value).unwrap();
        assert_eq!(back.hosts.len(), 1);
        assert_eq!(back.hosts[0].last_connected_at, None);
        assert_eq!(back.hosts[0].distro, None);
        assert_eq!(back.hosts[0].docker_socket_path, None);
        assert!(back.recent_hosts(8).is_empty());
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
    fn host_key_pins_normalize_hostname_spellings() {
        // Issue #81: one server, many spellings, one pin. A key
        // pinned under one spelling must be found (and warn on
        // change) under every other spelling of the same address.
        let mut data = VaultData::new_personal();
        assert!(!data.trust_host_key("Example.COM.", 22, "ssh-ed25519", "SHA256:aaa"));
        for spelling in [
            "example.com",
            "EXAMPLE.COM",
            " example.com. ",
            "example.com..",
        ] {
            assert_eq!(
                data.known_host(spelling, 22).unwrap().fingerprint_sha256,
                "SHA256:aaa",
                "{spelling:?}"
            );
        }
        assert_eq!(data.known_hosts[0].hostname, "example.com");
        // Re-trusting under another spelling replaces, not duplicates.
        assert!(data.trust_host_key("EXAMPLE.com.", 22, "ssh-ed25519", "SHA256:bbb"));
        assert_eq!(data.known_hosts.len(), 1);
        assert!(data.forget_host_key("Example.com.", 22));

        // IPv6 literals canonicalise, brackets or not.
        assert!(!data.trust_host_key("[2001:0db8:0000:0000::1]", 22, "ssh-ed25519", "SHA256:v6"));
        assert_eq!(data.known_hosts[0].hostname, "2001:db8::1");
        assert!(data.known_host("2001:db8::1", 22).is_some());
        assert!(data.known_host("[2001:DB8::1]", 22).is_some());
        assert!(data.known_host("2001:db8::2", 22).is_none());
        // IPv4 canonicalises; leading-zero forms do not parse as
        // an IP in Rust (some resolvers read them as octal), so
        // they stay a distinct pin spelling — an extra prompt,
        // never a missed warning.
        assert_eq!(normalize_pin_hostname("192.168.1.10"), "192.168.1.10");
        assert_eq!(normalize_pin_hostname("192.168.001.010"), "192.168.001.010");
        assert_eq!(normalize_pin_hostname("fe80::1%ETH0"), "fe80::1%eth0");
    }

    #[test]
    fn inline_credential_creates_updates_forks_and_is_reusable() {
        let mut data = VaultData::new_personal();
        // Saving a host with a typed password creates the identity
        // behind the scenes (no Keys visit first).
        let (identity_id, forked) = data
            .upsert_host_credential(
                data.vault.id,
                None,
                None,
                "deploy@api-01",
                "deploy",
                IdentityAuthDraft::Password {
                    password: "hunter2".into(),
                },
            )
            .unwrap();
        assert!(!forked);
        let mut draft = host_draft("api-01");
        draft.identity_id = Some(identity_id);
        let host_id = data.add_host(&draft).unwrap();

        // Editing that host's password updates the stored
        // credential in place.
        let (same_id, forked) = data
            .upsert_host_credential(
                data.vault.id,
                Some(identity_id),
                Some(host_id),
                "deploy@api-01",
                "deploy",
                IdentityAuthDraft::Password {
                    password: "hunter3".into(),
                },
            )
            .unwrap();
        assert_eq!(same_id, identity_id);
        assert!(!forked);
        match &data.identity(Some(identity_id)).unwrap().auth {
            AuthMethod::Password { password } => assert_eq!(password, "hunter3"),
            _ => panic!("auth type changed"),
        }

        // Reuse hint: the same login typed for another host finds
        // this identity; a different password does not.
        assert_eq!(
            data.find_reusable_password_identity(data.vault.id, "deploy", "hunter3", None),
            Some(identity_id)
        );
        assert_eq!(
            data.find_reusable_password_identity(data.vault.id, "deploy", "wrong", None),
            None
        );
        assert_eq!(
            data.find_reusable_password_identity(
                data.vault.id,
                "deploy",
                "hunter3",
                Some(identity_id)
            ),
            None
        );

        // A second host shares the identity; editing the first
        // host's password now forks instead of changing the
        // second host's login.
        let mut second = host_draft("api-02");
        second.identity_id = Some(identity_id);
        data.add_host(&second).unwrap();
        assert_eq!(data.identity_used_by_others(identity_id, Some(host_id)), 1);
        let (forked_id, forked) = data
            .upsert_host_credential(
                data.vault.id,
                Some(identity_id),
                Some(host_id),
                "deploy@api-01",
                "deploy",
                IdentityAuthDraft::Password {
                    password: "only-api-01".into(),
                },
            )
            .unwrap();
        assert!(forked);
        assert_ne!(forked_id, identity_id);
        match &data.identity(Some(identity_id)).unwrap().auth {
            AuthMethod::Password { password } => assert_eq!(password, "hunter3"),
            _ => panic!("shared credential must not change"),
        }
        match &data.identity(Some(forked_id)).unwrap().auth {
            AuthMethod::Password { password } => assert_eq!(password, "only-api-01"),
            _ => panic!("auth type changed"),
        }
    }

    #[test]
    fn quick_connect_parsing_table() {
        let ok = [
            // (input, user, host, port, explicit)
            ("example.com", None, "example.com", 22, false),
            ("192.168.1.13", None, "192.168.1.13", 22, false),
            (
                "deploy@example.com",
                Some("deploy"),
                "example.com",
                22,
                true,
            ),
            (
                "deploy@example.com:2222",
                Some("deploy"),
                "example.com",
                2222,
                true,
            ),
            ("example.com:2200", None, "example.com", 2200, true),
            (
                "ssh deploy@example.com",
                Some("deploy"),
                "example.com",
                22,
                true,
            ),
            (
                "ssh -p 2222 deploy@example.com",
                Some("deploy"),
                "example.com",
                2222,
                true,
            ),
            (
                "ssh -l deploy example.com",
                Some("deploy"),
                "example.com",
                22,
                true,
            ),
            (
                "ssh://deploy@example.com:2222",
                Some("deploy"),
                "example.com",
                2222,
                true,
            ),
            ("deploy@[::1]:2222", Some("deploy"), "::1", 2222, true),
            ("::1", None, "::1", 22, false),
            (
                "  root@db-01.internal  ",
                Some("root"),
                "db-01.internal",
                22,
                true,
            ),
        ];
        for (input, user, host, port, explicit) in ok {
            let parsed = parse_quick_connect(input)
                .unwrap_or_else(|e| panic!("{input:?} should parse: {e}"));
            assert_eq!(parsed.username.as_deref(), user, "{input}");
            assert_eq!(parsed.hostname, host, "{input}");
            assert_eq!(parsed.port, port, "{input}");
            assert_eq!(parsed.explicit, explicit, "{input}");
        }
        for input in [
            "",
            "ssh",
            "ssh -p",
            "ssh -i key deploy@example.com",
            "ssh deploy@example.com extra",
            "@example.com",
            "deploy@",
            "deploy@example.com:0",
            "deploy@example.com:99999",
            "deploy@example.com:ssh",
            "deploy@@example.com",
            "two words",
            "-bad-.example.com",
            "deploy@[::1",
            "deploy@[not-an-ip]:22",
        ] {
            assert!(parse_quick_connect(input).is_err(), "{input:?} must fail");
        }
    }

    #[test]
    fn quick_connect_reuses_matching_host_only() {
        let mut data = VaultData::new_personal();
        let id = data.add_host(&host_draft("api-01")).unwrap();
        let same = parse_quick_connect("deploy@example.com").unwrap();
        assert_eq!(data.host_for_quick_connect(&same), Some(id));
        // No user named: same address+port is enough.
        let bare = parse_quick_connect("example.com").unwrap();
        assert_eq!(data.host_for_quick_connect(&bare), Some(id));
        // Different user or port: a different host record.
        let other_user = parse_quick_connect("root@example.com").unwrap();
        assert_eq!(data.host_for_quick_connect(&other_user), None);
        let other_port = parse_quick_connect("deploy@example.com:2222").unwrap();
        assert_eq!(data.host_for_quick_connect(&other_port), None);
    }

    #[test]
    fn old_settings_without_hosts_view_still_open() {
        let settings: VaultSettings = serde_json::from_str(r#"{"auto_lock_minutes":30}"#).unwrap();
        assert_eq!(settings.auto_lock_minutes, Some(30));
        assert_eq!(settings.hosts_view, HostsView::Grid);
        assert!(!settings.sidebar_collapsed);
        let empty: VaultSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.auto_lock_minutes, Some(15));
        assert_eq!(empty.hosts_view, HostsView::Grid);
        assert!(!empty.sidebar_collapsed);
        let collapsed: VaultSettings =
            serde_json::from_str(r#"{"sidebar_collapsed":true}"#).unwrap();
        assert!(collapsed.sidebar_collapsed);
    }

    fn snippet_draft(name: &str) -> SnippetDraft {
        SnippetDraft {
            name: name.into(),
            command: "journalctl -u {{service}} -n {{lines=100}}".into(),
            description: "tail one unit".into(),
            tags: "systemd, logs".into(),
        }
    }

    #[test]
    fn snippet_crud_search_and_validation() {
        let mut data = VaultData::new_personal();
        let id = data.add_snippet(&snippet_draft("unit logs")).unwrap();
        let snippet = data.snippet(id).unwrap();
        assert_eq!(snippet.description, "tail one unit");
        assert_eq!(snippet.tags, vec!["systemd", "logs"]);
        assert_eq!(snippet.variable_names(), vec!["service", "lines"]);
        assert_eq!(SnippetDraft::from_snippet(snippet).tags, "systemd, logs");

        let mut disk = snippet_draft("disk space");
        disk.command = "df -h".into();
        disk.description = "free space".into();
        disk.tags = "disk".into();
        data.add_snippet(&disk).unwrap();

        // Search covers name, command, description and tags; sorted.
        assert_eq!(data.search_snippets("").len(), 2);
        assert_eq!(data.search_snippets("")[0].name, "disk space");
        assert_eq!(data.search_snippets("journalctl").len(), 1);
        assert_eq!(data.search_snippets("free").len(), 1);
        assert_eq!(data.search_snippets("LOGS").len(), 1);
        assert_eq!(data.search_snippets("nope").len(), 0);

        // Edit keeps the id; tags are trimmed/de-duplicated.
        let mut edited = snippet_draft("unit logs v2");
        edited.tags = " Logs , logs, , ops ".into();
        data.update_snippet(id, &edited).unwrap();
        let snippet = data.snippet(id).unwrap();
        assert_eq!(snippet.name, "unit logs v2");
        assert_eq!(snippet.tags, vec!["Logs", "ops"]);
        assert!(data.update_snippet(Uuid::new_v4(), &edited).is_err());

        data.delete_snippet(id).unwrap();
        assert!(data.snippet(id).is_none());
        assert!(data.delete_snippet(id).is_err());

        // Invalid drafts create nothing: empty name/command and
        // malformed placeholders are rejected at save time.
        for mutate in [
            |d: &mut SnippetDraft| d.name = " ".into(),
            |d: &mut SnippetDraft| d.command = String::new(),
            |d: &mut SnippetDraft| d.command = "echo {{}}".into(),
            |d: &mut SnippetDraft| d.command = "echo {{unclosed}".into(),
            |d: &mut SnippetDraft| d.command = "echo {{x=1}} {{x=2}}".into(),
        ] {
            let mut draft = snippet_draft("bad");
            mutate(&mut draft);
            assert!(data.add_snippet(&draft).is_err());
        }
        assert_eq!(data.snippets.len(), 1);
    }

    #[test]
    fn old_vault_payload_without_snippets_still_opens() {
        // A payload written before snippets/sidebar_collapsed existed:
        // strip both fields and re-read.
        let mut data = VaultData::new_personal();
        data.add_host(&host_draft("api-01")).unwrap();
        data.add_snippet(&snippet_draft("unit logs")).unwrap();
        data.settings.sidebar_collapsed = true;
        let mut value = serde_json::to_value(&data).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("snippets");
        obj["settings"]
            .as_object_mut()
            .unwrap()
            .remove("sidebar_collapsed");
        let back: VaultData = serde_json::from_value(value).unwrap();
        assert_eq!(back.hosts.len(), 1);
        assert!(back.snippets.is_empty());
        assert!(!back.settings.sidebar_collapsed);

        // And the current shape round-trips snippets + the setting.
        let json = serde_json::to_string(&data).unwrap();
        let back: VaultData = serde_json::from_str(&json).unwrap();
        assert_eq!(back.snippets.len(), 1);
        assert_eq!(back.snippets[0].name, "unit logs");
        assert!(back.settings.sidebar_collapsed);
    }

    #[test]
    fn deleting_group_ungroups_hosts() {
        let mut data = VaultData::new_personal();
        let host_id = data.add_host(&host_draft("api-01")).unwrap();
        let group_id = data.groups[0].id;
        data.delete_group(group_id).unwrap();
        assert!(data.groups.is_empty());
        assert_eq!(data.host(host_id).unwrap().group_id, None);
    }
    #[test]
    fn vault_data_debug_never_prints_secrets() {
        // Issue #58: AuthMethod/Identity/VaultData and drafts.
        let mut data = VaultData::new_personal();
        data.add_identity(&IdentityDraft {
            name: "deploy".into(),
            username: "deploy".into(),
            auth: IdentityAuthDraft::Password {
                password: "vault-secret-58".into(),
            },
        })
        .unwrap();
        data.sync.token = Some("bearer-secret-58".into());
        data.team_identity = Some(TeamIdentity {
            secret_b64: "sharing-secret-58".into(),
            public_key_b64: "public".into(),
        });
        let shown = format!("{data:?}");
        for secret in ["vault-secret-58", "bearer-secret-58", "sharing-secret-58"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        let draft = IdentityDraft {
            name: "x".into(),
            username: "x".into(),
            auth: IdentityAuthDraft::PrivateKey {
                key_pem: "draft-key-secret".into(),
                passphrase: Some("draft-pass-secret".into()),
            },
        };
        let shown = format!("{draft:?}");
        assert!(!shown.contains("draft-key-secret"), "{shown}");
        assert!(!shown.contains("draft-pass-secret"), "{shown}");
        // Sync bookkeeping JSON (identity record base) is redacted.
        let state = crate::sync::RecordSyncState {
            kind: veyhost_sync::RecordKind::Identity,
            revision: 1,
            base: Some(serde_json::json!({"auth": {"password": "base-secret-58"}})),
            needs_reencrypt: false,
        };
        assert!(!format!("{state:?}").contains("base-secret-58"));
    }
}
