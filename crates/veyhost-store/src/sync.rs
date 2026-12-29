//! End-to-end encrypted vault sync engine (issues #9/#10).
//!
//! Model: the local encrypted vault stays the source of truth
//! (offline-first). Each domain object — vault meta, groups, tags,
//! identities, hosts, known hosts, snippets, settings — becomes one
//! sync record: its JSON encrypted with the vault key
//! (XChaCha20-Poly1305, AAD bound to vault+record id) inside a
//! [`RecordEnvelope`]. The server only ever sees ciphertext, ids,
//! kinds, revisions and timestamps. The vault key itself is uploaded
//! only wrapped by an Argon2id KEK from the master password (plus the
//! recovery-key slot), so a second device can unwrap it after the
//! user types the master password there; the master password and the
//! vault key never leave a device.
//!
//! Delta sync: [`SyncState`] (stored inside the encrypted payload)
//! keeps, per record, the server revision and the last-synced JSON
//! ("base"). A record is dirty when its current JSON differs from
//! base; deletions of previously-synced records push tombstones.
//! Pull applies remote records newer than `last_revision`; when both
//! sides changed a record since base, fields merge
//! (`veyhost_sync::merge_json_fields`) and same-field conflicts are
//! kept in [`SyncState::conflicts`] for the UI — nothing is silently
//! dropped or overwritten.
//!
//! The account password only authenticates to the sync server; it is
//! never stored. The bearer token is stored inside the encrypted
//! vault payload, so at rest it has the same protection as the hosts.
//!
//! Team vaults (issue #24, `crate::team`) reuse the same envelope,
//! delta and merge machinery per team vault, with records encrypted
//! under the team key instead of the personal vault key. Personal
//! records are exactly those with the personal `vault_id`; team
//! records never enter the personal delta.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
/// Record JSON type, re-exported for the app's conflict UI.
pub use serde_json::Value as JsonValue;
use uuid::Uuid;
use veyhost_core::{Group, Host, Identity, KnownHost, Snippet, Tag, Vault, VaultKind};
pub use veyhost_sync::client::ClientError;
use veyhost_sync::client::{SyncClient, normalize_server_url};
use veyhost_sync::{
    AuthResponse, CreateVaultRequest, DeviceInfo, PasskeyInfo, PullRequest, PushOutcome,
    PushRequest, RecordEnvelope, RecordKind, VaultInfo, merge_json_fields,
};
use veyhost_vault::{EncryptedRecord, SecretKey, decrypt_record, encrypt_record, unwrap_vault_key};
use zeroize::Zeroizing;

use crate::data::{TeamIdentity, VaultData, VaultSettings};
use crate::{Result as StoreResult, StoreError, UnlockedVault};

pub use veyhost_sync::DEFAULT_SERVER_URL;

/// Per-record sync bookkeeping. `base` is the last JSON both sides
/// agreed on (`None` = agreed deleted / never existed on the server).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordSyncState {
    pub kind: RecordKind,
    pub revision: u64,
    #[serde(default)]
    pub base: Option<serde_json::Value>,
}

/// One field both sides changed differently. Values are kept for the
/// conflict UI; secret-looking fields are masked there, never here
/// (this state lives inside the encrypted payload).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldConflict {
    pub field: String,
    pub local: Option<serde_json::Value>,
    pub remote: Option<serde_json::Value>,
}

/// A record that needs a user decision. `merged` is the field-merge
/// result with local values winning conflicted fields (what is
/// currently in the vault); resolving "theirs" rewrites the
/// conflicted fields from `remote`, resolving "mine" keeps `merged`.
/// Either way the auto-merged disjoint fields survive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncConflict {
    pub id: Uuid,
    pub kind: RecordKind,
    /// Display label from the record's name (client-side only).
    pub label: String,
    pub fields: Vec<FieldConflict>,
    pub merged: Option<serde_json::Value>,
    pub remote: Option<serde_json::Value>,
    pub server_revision: u64,
}

/// Sync account + delta state, persisted inside the encrypted vault.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncState {
    /// Self-hosted server URL; defaults to the hosted endpoint.
    #[serde(default = "default_server_url")]
    pub server_url: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub account_id: Option<Uuid>,
    #[serde(default)]
    pub device_id: Option<Uuid>,
    #[serde(default)]
    pub device_name: String,
    /// Bearer token (server stores only its SHA-256 hash). Inside the
    /// encrypted payload; cleared on sign-out and on 401.
    #[serde(default)]
    pub token: Option<String>,
    /// Highest server revision this device has applied.
    #[serde(default)]
    pub last_revision: u64,
    #[serde(default)]
    pub last_synced_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub records: BTreeMap<Uuid, RecordSyncState>,
    #[serde(default)]
    pub conflicts: Vec<SyncConflict>,
}

fn default_server_url() -> String {
    DEFAULT_SERVER_URL.to_string()
}

impl Default for SyncState {
    fn default() -> Self {
        Self {
            server_url: default_server_url(),
            email: None,
            account_id: None,
            device_id: None,
            device_name: String::new(),
            token: None,
            last_revision: 0,
            last_synced_at: None,
            records: BTreeMap::new(),
            conflicts: Vec::new(),
        }
    }
}

impl std::fmt::Debug for SyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncState")
            .field("server_url", &self.server_url)
            .field("email", &self.email)
            .field("signed_in", &self.token.is_some())
            .field("last_revision", &self.last_revision)
            .field("records", &self.records.len())
            .field("conflicts", &self.conflicts.len())
            .finish_non_exhaustive()
    }
}

impl SyncState {
    pub fn signed_in(&self) -> bool {
        self.token.is_some() && self.account_id.is_some()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("{0}")]
    Client(#[from] ClientError),
    #[error("not signed in to sync")]
    NotSignedIn,
    #[error("session expired or device revoked; sign in again")]
    SessionExpired,
    #[error("wrong master password for the synced vault")]
    WrongMasterPassword,
    #[error("synced vault has no wrapped key on the server")]
    NoWrappedKey,
    #[error("record decryption failed (wrong vault key or tampered data)")]
    DecryptionFailed,
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, SyncError>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub pushed: usize,
    pub pulled: usize,
    pub conflicts: usize,
    pub vault_revision: u64,
    /// Team vault deltas in the same round (issue #24).
    pub team_pushed: usize,
    pub team_pulled: usize,
    /// Human notices from team sync (invites, removal, blocked
    /// pushes) for the UI; never silent state changes.
    pub team_notices: Vec<String>,
    /// Team sync failed after personal sync succeeded; personal
    /// state is still applied and this is shown, not hidden.
    pub team_error: Option<String>,
}

/// Outcome of sign-in: either this device's vault is the account's
/// vault and sync ran, or the account already has a different vault
/// that this device must adopt (master password required) first.
#[derive(Debug)]
pub enum SignInOutcome {
    Synced(SyncReport),
    RemoteVaultExists(VaultInfo),
}

/// An owned snapshot of everything sync needs, so the app can run the
/// network work off the UI thread and apply the result back only if
/// the vault did not change underneath it.
pub struct SyncSnapshot {
    pub data: VaultData,
    pub vault_id: Uuid,
    key: SecretKey,
    wrapped_key: veyhost_vault::WrappedVaultKey,
    recovery_wrapped: Option<EncryptedRecord>,
}

impl SyncSnapshot {
    pub fn new(vault: &UnlockedVault) -> Self {
        Self {
            data: vault.data.clone(),
            vault_id: vault.vault_id,
            key: vault.key.clone(),
            wrapped_key: vault.wrapped_key.clone(),
            recovery_wrapped: vault.recovery_wrapped.clone(),
        }
    }

    pub(crate) fn client(&self) -> Result<SyncClient> {
        Ok(SyncClient::new(&self.data.sync.server_url)?)
    }

    pub(crate) fn token(&self) -> Result<String> {
        self.data.sync.token.clone().ok_or(SyncError::NotSignedIn)
    }
}

/// Poll a passkey ticket until the browser ceremony completes or
/// the ticket expires (issue #3). The poll secret never leaves this
/// device except to the sync server over the same channel as every
/// other API call.
async fn poll_passkey_ticket(
    client: &SyncClient,
    ticket: &veyhost_sync::PasskeyTicketResponse,
) -> Result<veyhost_sync::PasskeyStatusResponse> {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(ticket.expires_in_secs);
    loop {
        let status = client
            .passkey_poll(ticket.ticket_id, &ticket.poll_secret)
            .await
            .map_err(map_client_err)?;
        match status.status.as_str() {
            "complete" => return Ok(status),
            "expired" => {
                return Err(SyncError::Invalid(
                    "passkey link expired before the ceremony finished; try again".into(),
                ));
            }
            _ => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(SyncError::Invalid(
                        "passkey ceremony timed out; try again or use password sign-in".into(),
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
}

pub(crate) fn map_client_err(e: ClientError) -> SyncError {
    match e {
        ClientError::Http { status: 401, .. } => SyncError::SessionExpired,
        other => SyncError::Client(other),
    }
}

// ---------- record mapping ----------

/// Deterministic ids for the singleton records, derived from the
/// vault id so every device agrees without coordination.
fn settings_record_id(vault_id: Uuid) -> Uuid {
    Uuid::from_u128(vault_id.as_u128() ^ 0x5e77_1a65_0000_0000_0000_0000_0000_0001)
}

fn team_identity_record_id(vault_id: Uuid) -> Uuid {
    Uuid::from_u128(vault_id.as_u128() ^ 0x7eaa_1de7_0000_0000_0000_0000_0000_0002)
}

/// Which vault a record delta belongs to: the personal vault or one
/// team vault. Merge/dirty/conflict machinery is shared; only the
/// record set, bookkeeping map and encryption key differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordScope {
    Personal,
    Team(Uuid),
}

impl RecordScope {
    pub(crate) fn vault_id(self, data: &VaultData) -> Uuid {
        match self {
            RecordScope::Personal => data.vault.id,
            RecordScope::Team(vault_id) => vault_id,
        }
    }
}

fn to_json<T: Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).expect("domain records always serialize")
}

/// Every syncable *personal* record currently in the vault, as
/// (id, kind, JSON). Team records (other `vault_id`s) are excluded:
/// they sync under the team key in their own delta.
pub fn current_records(data: &VaultData) -> Vec<(Uuid, RecordKind, serde_json::Value)> {
    records_in_scope(data, RecordScope::Personal)
}

/// Records of one scope. Personal: vault meta, settings, sharing
/// identity, and every record whose `vault_id` is the personal
/// vault. Team: the team meta (name/kind from local state) and the
/// team records; settings, known-host pins and the sharing identity
/// are personal-only and never enter a team vault.
pub(crate) fn records_in_scope(
    data: &VaultData,
    scope: RecordScope,
) -> Vec<(Uuid, RecordKind, serde_json::Value)> {
    let vault_id = scope.vault_id(data);
    let mut out = Vec::new();
    match scope {
        RecordScope::Personal => {
            out.push((data.vault.id, RecordKind::VaultMeta, to_json(&data.vault)));
            out.push((
                settings_record_id(data.vault.id),
                RecordKind::Settings,
                to_json(&data.settings),
            ));
            if let Some(identity) = &data.team_identity {
                out.push((
                    team_identity_record_id(data.vault.id),
                    RecordKind::TeamIdentity,
                    to_json(identity),
                ));
            }
        }
        RecordScope::Team(team_vault_id) => {
            if let Some(state) = data.team_vault(team_vault_id) {
                let meta = Vault {
                    id: team_vault_id,
                    name: state.name.clone(),
                    kind: VaultKind::Team,
                    created_at: state.created_at,
                };
                out.push((team_vault_id, RecordKind::VaultMeta, to_json(&meta)));
            }
        }
    }
    out.extend(
        data.groups
            .iter()
            .filter(|g| g.vault_id == vault_id)
            .map(|g| (g.id, RecordKind::Group, to_json(g))),
    );
    out.extend(
        data.tags
            .iter()
            .filter(|t| t.vault_id == vault_id)
            .map(|t| (t.id, RecordKind::Tag, to_json(t))),
    );
    out.extend(
        data.identities
            .iter()
            .filter(|i| i.vault_id == vault_id)
            .map(|i| (i.id, RecordKind::Identity, to_json(i))),
    );
    out.extend(
        data.hosts
            .iter()
            .filter(|h| h.vault_id == vault_id)
            .map(|h| (h.id, RecordKind::Host, to_json(h))),
    );
    if scope == RecordScope::Personal {
        out.extend(
            data.known_hosts
                .iter()
                .map(|k| (k.id, RecordKind::KnownHost, to_json(k))),
        );
    }
    out.extend(
        data.snippets
            .iter()
            .filter(|s| s.vault_id == vault_id)
            .map(|s| (s.id, RecordKind::Snippet, to_json(s))),
    );
    out
}

fn upsert<T: PartialEq>(list: &mut Vec<T>, item: T, id: impl Fn(&T) -> Uuid) {
    match list.iter_mut().find(|existing| id(existing) == id(&item)) {
        Some(existing) => *existing = item,
        None => list.push(item),
    }
}

/// Apply one personal record JSON (or tombstone) to the vault data.
pub fn apply_record(
    data: &mut VaultData,
    id: Uuid,
    kind: RecordKind,
    json: Option<&serde_json::Value>,
) {
    apply_record_in(data, RecordScope::Personal, id, kind, json);
}

/// Apply one record of `scope`. Records whose JSON names a
/// different `vault_id` than the scope are ignored, so a buggy or
/// malicious server cannot transplant a record between the
/// personal vault and a team vault (or between team vaults).
/// Unknown kinds and malformed records are ignored rather than
/// failing the whole sync: a newer client may write kinds this
/// build does not know, and they must not block the rest.
pub(crate) fn apply_record_in(
    data: &mut VaultData,
    scope: RecordScope,
    id: Uuid,
    kind: RecordKind,
    json: Option<&serde_json::Value>,
) {
    let vault_id = scope.vault_id(data);
    let in_scope = |json: &serde_json::Value| {
        json.get("vault_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            .is_some_and(|record_vault| record_vault == vault_id)
    };
    match (kind, json) {
        (RecordKind::VaultMeta, Some(json)) => {
            if let Ok(vault) = serde_json::from_value::<Vault>(json.clone())
                && vault.id == vault_id
            {
                match scope {
                    RecordScope::Personal => data.vault = vault,
                    RecordScope::Team(team_vault_id) => {
                        if let Some(state) = data
                            .team_vaults
                            .iter_mut()
                            .find(|v| v.vault_id == team_vault_id)
                        {
                            state.name = vault.name;
                            state.created_at = vault.created_at;
                        }
                    }
                }
            }
        }
        (RecordKind::Settings, Some(json)) if scope == RecordScope::Personal => {
            if let Ok(settings) = serde_json::from_value::<VaultSettings>(json.clone()) {
                data.settings = settings;
            }
        }
        (RecordKind::TeamIdentity, Some(json)) if scope == RecordScope::Personal => {
            if let Ok(identity) = serde_json::from_value::<TeamIdentity>(json.clone()) {
                data.team_identity = Some(identity);
            }
        }
        (RecordKind::Group, Some(json)) if in_scope(json) => {
            if let Ok(group) = serde_json::from_value::<Group>(json.clone()) {
                upsert(&mut data.groups, group, |g| g.id);
            }
        }
        (RecordKind::Group, None) => data.groups.retain(|g| g.id != id),
        (RecordKind::Tag, Some(json)) if in_scope(json) => {
            if let Ok(tag) = serde_json::from_value::<Tag>(json.clone()) {
                upsert(&mut data.tags, tag, |t| t.id);
            }
        }
        (RecordKind::Tag, None) => data.tags.retain(|t| t.id != id),
        (RecordKind::Identity, Some(json)) if in_scope(json) => {
            if let Ok(identity) = serde_json::from_value::<Identity>(json.clone()) {
                upsert(&mut data.identities, identity, |i| i.id);
            }
        }
        (RecordKind::Identity, None) => data.identities.retain(|i| i.id != id),
        (RecordKind::Host, Some(json)) if in_scope(json) => {
            if let Ok(host) = serde_json::from_value::<Host>(json.clone()) {
                upsert(&mut data.hosts, host, |h| h.id);
            }
        }
        (RecordKind::Host, None) => data.hosts.retain(|h| h.id != id),
        (RecordKind::KnownHost, Some(json)) if scope == RecordScope::Personal => {
            if let Ok(known) = serde_json::from_value::<KnownHost>(json.clone()) {
                upsert(&mut data.known_hosts, known, |k| k.id);
            }
        }
        (RecordKind::KnownHost, None) => data.known_hosts.retain(|k| k.id != id),
        (RecordKind::Snippet, Some(json)) if in_scope(json) => {
            if let Ok(snippet) = serde_json::from_value::<Snippet>(json.clone()) {
                upsert(&mut data.snippets, snippet, |s| s.id);
            }
        }
        (RecordKind::Snippet, None) => data.snippets.retain(|s| s.id != id),
        // Vault meta / settings / sharing-identity tombstones and
        // kinds this build does not model yet (tunnels, workspaces,
        // notes) never delete local state.
        _ => {}
    }
}

/// Records whose current JSON differs from the last-synced base
/// (new, edited, or deleted locally), excluding conflicted records
/// waiting on the user.
pub fn dirty_records(data: &VaultData) -> Vec<(Uuid, RecordKind, Option<serde_json::Value>)> {
    dirty_records_in(data, RecordScope::Personal)
}

pub(crate) fn dirty_records_in(
    data: &VaultData,
    scope: RecordScope,
) -> Vec<(Uuid, RecordKind, Option<serde_json::Value>)> {
    let current: BTreeMap<Uuid, (RecordKind, serde_json::Value)> = records_in_scope(data, scope)
        .into_iter()
        .map(|(id, kind, json)| (id, (kind, json)))
        .collect();
    let (bookkeeping, conflicts) = match scope {
        RecordScope::Personal => (&data.sync.records, &data.sync.conflicts),
        RecordScope::Team(vault_id) => match data.team_vault(vault_id) {
            Some(state) => (&state.records, &state.conflicts),
            None => return Vec::new(),
        },
    };
    let conflicted: Vec<Uuid> = conflicts.iter().map(|c| c.id).collect();
    let mut dirty = Vec::new();
    for (id, (kind, json)) in &current {
        if conflicted.contains(id) {
            continue;
        }
        let base = bookkeeping.get(id).and_then(|r| r.base.as_ref());
        if base != Some(json) {
            dirty.push((*id, *kind, Some(json.clone())));
        }
    }
    for (id, state) in bookkeeping {
        if conflicted.contains(id) {
            continue;
        }
        if state.base.is_some() && !current.contains_key(id) {
            dirty.push((*id, state.kind, None));
        }
    }
    dirty
}

/// Pending changes across the personal vault and every team vault
/// this account can edit. A Viewer's vault contributes nothing
/// (edits are refused locally); a downgraded member's stranded
/// edits count, with `push_blocked` explaining why in the UI.
pub fn pending_count(data: &VaultData) -> usize {
    let mut pending = dirty_records(data).len();
    for state in &data.team_vaults {
        pending += dirty_records_in(data, RecordScope::Team(state.vault_id)).len();
    }
    pending
}

fn record_label(kind: RecordKind, json: Option<&serde_json::Value>) -> String {
    let name = json
        .and_then(|j| j.get("name"))
        .and_then(|n| n.as_str())
        .filter(|n| !n.is_empty());
    match name {
        Some(name) => format!("{} “{name}”", kind.label()),
        None => kind.label().to_string(),
    }
}

// ---------- merge / conflict handling ----------

fn scope_bookkeeping_mut(
    data: &mut VaultData,
    scope: RecordScope,
) -> Option<(&mut BTreeMap<Uuid, RecordSyncState>, &mut Vec<SyncConflict>)> {
    match scope {
        RecordScope::Personal => Some((&mut data.sync.records, &mut data.sync.conflicts)),
        RecordScope::Team(vault_id) => data
            .team_vaults
            .iter_mut()
            .find(|v| v.vault_id == vault_id)
            .map(|state| (&mut state.records, &mut state.conflicts)),
    }
}

fn scope_base(data: &VaultData, scope: RecordScope, id: Uuid) -> Option<serde_json::Value> {
    let records = match scope {
        RecordScope::Personal => &data.sync.records,
        RecordScope::Team(vault_id) => &data.team_vault(vault_id)?.records,
    };
    records.get(&id).and_then(|r| r.base.clone())
}

/// Fold one remote record version into local data. Returns true when
/// a user-visible conflict was recorded. `remote` is the decrypted
/// JSON, or `None` for a tombstone.
fn merge_remote(
    data: &mut VaultData,
    id: Uuid,
    kind: RecordKind,
    remote: Option<serde_json::Value>,
    server_revision: u64,
) -> bool {
    merge_remote_in(
        data,
        RecordScope::Personal,
        id,
        kind,
        remote,
        server_revision,
    )
}

pub(crate) fn merge_remote_in(
    data: &mut VaultData,
    scope: RecordScope,
    id: Uuid,
    kind: RecordKind,
    remote: Option<serde_json::Value>,
    server_revision: u64,
) -> bool {
    let current: BTreeMap<Uuid, serde_json::Value> = records_in_scope(data, scope)
        .into_iter()
        .map(|(rid, _, json)| (rid, json))
        .collect();
    let local = current.get(&id).cloned();
    let base = scope_base(data, scope, id);

    let settle = |data: &mut VaultData, base: Option<serde_json::Value>| {
        if let Some((records, conflicts)) = scope_bookkeeping_mut(data, scope) {
            records.insert(
                id,
                RecordSyncState {
                    kind,
                    revision: server_revision,
                    base,
                },
            );
            conflicts.retain(|c| c.id != id);
        }
    };

    if kind == RecordKind::VaultMeta && base.is_none() && remote.is_some() {
        // First sight of the meta record: the local value is a
        // placeholder (team vault name before first pull) or the
        // seed name, never a user edit worth conflicting over.
        apply_record_in(data, scope, id, kind, remote.as_ref());
        settle(data, remote);
        return false;
    }
    if local == base {
        // Only the remote side changed (or neither): take remote.
        apply_record_in(data, scope, id, kind, remote.as_ref());
        settle(data, remote);
        return false;
    }
    if local == remote {
        // Both sides made the same change.
        settle(data, remote);
        return false;
    }
    match (&base, &local, &remote) {
        (Some(base_json), Some(local_json), Some(remote_json)) => {
            let (merged, conflict_fields) = merge_json_fields(base_json, local_json, remote_json);
            apply_record_in(data, scope, id, kind, Some(&merged));
            if conflict_fields.is_empty() {
                // Clean field merge: base becomes remote, merged is
                // dirty against it and pushes next round.
                settle(data, remote);
                false
            } else {
                let fields = conflict_fields
                    .iter()
                    .map(|field| FieldConflict {
                        field: field.clone(),
                        local: local_json.get(field).cloned(),
                        remote: remote_json.get(field).cloned(),
                    })
                    .collect();
                if let Some((records, conflicts)) = scope_bookkeeping_mut(data, scope) {
                    records.insert(
                        id,
                        RecordSyncState {
                            kind,
                            revision: server_revision,
                            base: base.clone(),
                        },
                    );
                    conflicts.retain(|c| c.id != id);
                    conflicts.push(SyncConflict {
                        id,
                        kind,
                        label: record_label(kind, Some(&merged)),
                        fields,
                        merged: Some(merged),
                        remote: remote.clone(),
                        server_revision,
                    });
                }
                true
            }
        }
        _ => {
            // Edit-vs-delete (or create-vs-create with no base):
            // whole-record conflict, local stays visible.
            let fields = vec![FieldConflict {
                field: "<record>".to_string(),
                local: local.clone(),
                remote: remote.clone(),
            }];
            if let Some((records, conflicts)) = scope_bookkeeping_mut(data, scope) {
                records.insert(
                    id,
                    RecordSyncState {
                        kind,
                        revision: server_revision,
                        base: base.clone(),
                    },
                );
                conflicts.retain(|c| c.id != id);
                conflicts.push(SyncConflict {
                    id,
                    kind,
                    label: record_label(kind, local.as_ref().or(remote.as_ref())),
                    fields,
                    merged: local.clone(),
                    remote: remote.clone(),
                    server_revision,
                });
            }
            true
        }
    }
}

/// Resolve a personal-vault conflict. See [`resolve_conflict_in`].
pub fn resolve_conflict(data: &mut VaultData, id: Uuid, keep_mine: bool) -> bool {
    resolve_conflict_in(data, RecordScope::Personal, id, keep_mine)
}

/// Resolve a conflict. `keep_mine` keeps the merged local version;
/// otherwise conflicted fields take the remote values (auto-merged
/// disjoint fields survive either way). The record becomes dirty
/// against the remote base and pushes on the next sync.
pub(crate) fn resolve_conflict_in(
    data: &mut VaultData,
    scope: RecordScope,
    id: Uuid,
    keep_mine: bool,
) -> bool {
    let Some((_, conflicts)) = scope_bookkeeping_mut(data, scope) else {
        return false;
    };
    let Some(pos) = conflicts.iter().position(|c| c.id == id) else {
        return false;
    };
    let conflict = conflicts.remove(pos);
    if !keep_mine {
        match (&conflict.merged, &conflict.remote) {
            (Some(merged), Some(remote)) => {
                let mut resolved = merged.clone();
                if let (Some(obj), Some(remote_obj)) =
                    (resolved.as_object_mut(), remote.as_object())
                {
                    for field in &conflict.fields {
                        match remote_obj.get(&field.field) {
                            Some(value) => {
                                obj.insert(field.field.clone(), value.clone());
                            }
                            None => {
                                obj.remove(&field.field);
                            }
                        }
                    }
                }
                apply_record_in(data, scope, id, conflict.kind, Some(&resolved));
            }
            _ => apply_record_in(data, scope, id, conflict.kind, conflict.remote.as_ref()),
        }
    }
    if let Some((records, _)) = scope_bookkeeping_mut(data, scope) {
        records.insert(
            id,
            RecordSyncState {
                kind: conflict.kind,
                revision: conflict.server_revision,
                base: conflict.remote.clone(),
            },
        );
    }
    true
}

/// Resolve a team-vault conflict (issue #24 UI).
pub fn resolve_team_conflict(
    data: &mut VaultData,
    team_vault_id: Uuid,
    id: Uuid,
    keep_mine: bool,
) -> bool {
    resolve_conflict_in(data, RecordScope::Team(team_vault_id), id, keep_mine)
}

// ---------- envelope crypto ----------

pub(crate) fn encrypt_envelope_with(
    key: &SecretKey,
    vault_id: Uuid,
    id: Uuid,
    kind: RecordKind,
    json: Option<&serde_json::Value>,
    base_revision: u64,
    device_id: Uuid,
) -> RecordEnvelope {
    let mut envelope = RecordEnvelope {
        id,
        vault_id,
        kind,
        revision: 0,
        base_revision,
        deleted: json.is_none(),
        nonce_b64: String::new(),
        ciphertext_b64: String::new(),
        updated_at: Utc::now(),
        updated_by_device: device_id,
    };
    if let Some(json) = json {
        let plaintext = Zeroizing::new(serde_json::to_vec(json).expect("record json"));
        let encrypted = encrypt_record(key, &plaintext, &envelope.aad());
        envelope.nonce_b64 = encrypted.nonce_b64;
        envelope.ciphertext_b64 = encrypted.ciphertext_b64;
    }
    envelope
}

pub(crate) fn decrypt_envelope(
    key: &SecretKey,
    envelope: &RecordEnvelope,
) -> Result<Option<serde_json::Value>> {
    if envelope.deleted {
        return Ok(None);
    }
    let record = EncryptedRecord {
        nonce_b64: envelope.nonce_b64.clone(),
        ciphertext_b64: envelope.ciphertext_b64.clone(),
    };
    let plaintext =
        decrypt_record(key, &record, &envelope.aad()).map_err(|_| SyncError::DecryptionFailed)?;
    let json: serde_json::Value =
        serde_json::from_slice(&plaintext).map_err(|_| SyncError::DecryptionFailed)?;
    Ok(Some(json))
}

// ---------- engine ----------

impl SyncSnapshot {
    /// Register or log in, register/bind this device, then either
    /// create/claim this vault on the server and sync, or report the
    /// account's existing different vault for adoption. The account
    /// password is used for this call only and never stored.
    pub async fn sign_in(
        &mut self,
        register: bool,
        server_url: &str,
        email: &str,
        account_password: &str,
        device_name: &str,
    ) -> Result<SignInOutcome> {
        let server_url = normalize_server_url(server_url)?;
        self.data.sync.server_url = server_url;
        let client = self.client()?;
        let auth = if register {
            client.register(email, account_password).await
        } else {
            client.login(email, account_password).await
        }
        .map_err(map_client_err)?;
        self.finish_sign_in(&client, auth, email, device_name).await
    }

    /// Passkey sign-in (issue #3): request a login ticket, hand the
    /// browser URL to `open_browser` (the app opens the system
    /// browser; WebAuthn runs on the server's origin there), poll
    /// until the ceremony completes or the ticket expires, then run
    /// the exact same device-binding + sync as password sign-in.
    /// The account password is not involved and remains available
    /// as a fallback.
    pub async fn sign_in_with_passkey(
        &mut self,
        server_url: &str,
        device_name: &str,
        open_browser: impl FnOnce(&str) -> std::result::Result<(), String>,
    ) -> Result<SignInOutcome> {
        let server_url = normalize_server_url(server_url)?;
        self.data.sync.server_url = server_url.clone();
        let client = self.client()?;
        let ticket = client
            .passkey_login_ticket()
            .await
            .map_err(map_client_err)?;
        open_browser(&format!("{server_url}{}", ticket.browser_url)).map_err(SyncError::Invalid)?;
        let status = poll_passkey_ticket(&client, &ticket).await?;
        let auth = status.auth.ok_or_else(|| {
            SyncError::Invalid("passkey login completed without a session".into())
        })?;
        let email = status.email.unwrap_or_default();
        self.finish_sign_in(&client, auth, &email, device_name)
            .await
    }

    /// Enroll a passkey for the signed-in account (issue #3): same
    /// ticket/browser/poll flow as login, authenticated. Returns
    /// when the credential is stored server-side.
    pub async fn enroll_passkey(
        &self,
        label: &str,
        open_browser: impl FnOnce(&str) -> std::result::Result<(), String>,
    ) -> Result<()> {
        let token = self.token()?;
        let client = self.client()?;
        let ticket = client
            .passkey_enroll_ticket(&token, label)
            .await
            .map_err(map_client_err)?;
        open_browser(&format!(
            "{}{}",
            self.data.sync.server_url, ticket.browser_url
        ))
        .map_err(SyncError::Invalid)?;
        poll_passkey_ticket(&client, &ticket).await?;
        Ok(())
    }

    pub async fn list_passkeys(&self) -> Result<Vec<PasskeyInfo>> {
        let token = self.token()?;
        let client = self.client()?;
        Ok(client
            .list_passkeys(&token)
            .await
            .map_err(map_client_err)?
            .passkeys)
    }

    pub async fn delete_passkey(&self, credential_id: &str) -> Result<()> {
        let token = self.token()?;
        let client = self.client()?;
        client
            .delete_passkey(&token, credential_id)
            .await
            .map_err(map_client_err)
    }

    /// Shared tail of password and passkey sign-in: record the
    /// session, bind this device, claim-or-report the server vault,
    /// and run the first sync.
    async fn finish_sign_in(
        &mut self,
        client: &SyncClient,
        auth: AuthResponse,
        email: &str,
        device_name: &str,
    ) -> Result<SignInOutcome> {
        self.data.sync.email = Some(email.trim().to_lowercase());
        self.data.sync.account_id = Some(auth.account_id);
        self.data.sync.token = Some(auth.token.clone());
        if !device_name.trim().is_empty() {
            self.data.sync.device_name = device_name.trim().to_string();
        }
        if self.data.sync.device_name.is_empty() {
            self.data.sync.device_name = default_device_name();
        }
        // Bind this device; a revoked/foreign stored id falls back to
        // a fresh device registration (signing in again is explicit).
        let device = match client
            .register_device(
                &auth.token,
                &self.data.sync.device_name.clone(),
                self.data.sync.device_id,
            )
            .await
        {
            Ok(device) => device,
            Err(ClientError::Http { status: 403, .. }) if self.data.sync.device_id.is_some() => {
                self.data.sync.device_id = None;
                client
                    .register_device(&auth.token, &self.data.sync.device_name.clone(), None)
                    .await
                    .map_err(map_client_err)?
            }
            Err(e) => return Err(map_client_err(e)),
        };
        self.data.sync.device_id = Some(device.device_id);

        let vaults = client
            .list_vaults(&auth.token)
            .await
            .map_err(map_client_err)?;
        if let Some(remote) = vaults.vaults.iter().find(|v| v.vault_id != self.vault_id) {
            // Another vault already syncs for this account. Do not
            // push this device's different vault over it; the user
            // adopts the remote one (master password) or signs in
            // with a different account.
            return Ok(SignInOutcome::RemoteVaultExists(remote.clone()));
        }
        self.ensure_server_vault(client, &auth.token).await?;
        let report = self.sync_now().await?;
        Ok(SignInOutcome::Synced(report))
    }

    async fn ensure_server_vault(&self, client: &SyncClient, token: &str) -> Result<()> {
        client
            .create_vault(
                token,
                &CreateVaultRequest {
                    vault_id: self.vault_id,
                    wrapped_key: Some(self.wrapped_key.clone()),
                    recovery_wrapped: self.recovery_wrapped.clone(),
                },
            )
            .await
            .map_err(map_client_err)?;
        Ok(())
    }

    /// One full sync round: personal delta, then team vaults
    /// (issue #24). A team failure after personal success is
    /// reported in `team_error`, not hidden and not fatal to the
    /// personal state already applied.
    pub async fn sync_now(&mut self) -> Result<SyncReport> {
        let mut report = self.sync_personal().await?;
        if self.data.sync.signed_in() {
            match self.sync_team().await {
                Ok(team) => {
                    report.team_pushed = team.pushed;
                    report.team_pulled = team.pulled;
                    report.team_notices = team.notices;
                    report.conflicts = self.data.sync.conflicts.len()
                        + self
                            .data
                            .team_vaults
                            .iter()
                            .map(|v| v.conflicts.len())
                            .sum::<usize>();
                    if team.identity_created {
                        // Push the new sharing-identity record so
                        // the account's other devices can unwrap
                        // team keys too.
                        let again = self.sync_personal().await?;
                        report.pushed += again.pushed;
                        report.pulled += again.pulled;
                    }
                }
                Err(e) => {
                    report.team_error = Some(e.to_string());
                }
            }
        }
        Ok(report)
    }

    /// One personal delta sync round: pull (merge), push dirty
    /// records (merging push conflicts), pull again to catch
    /// anything that landed in between. Offline errors leave local
    /// data untouched apart from merges already applied from a
    /// successful pull.
    pub(crate) async fn sync_personal(&mut self) -> Result<SyncReport> {
        let token = self.token()?;
        let device_id = self.data.sync.device_id.ok_or(SyncError::NotSignedIn)?;
        let client = self.client()?;
        self.ensure_server_vault(&client, &token).await?;
        let mut report = SyncReport::default();

        for _round in 0..4 {
            // Pull everything newer than what we applied.
            loop {
                let pull = client
                    .pull(
                        &token,
                        &PullRequest {
                            vault_id: self.vault_id,
                            since_revision: self.data.sync.last_revision,
                        },
                    )
                    .await
                    .map_err(map_client_err)?;
                let mut highest = self.data.sync.last_revision;
                for envelope in &pull.records {
                    highest = highest.max(envelope.revision);
                    // Our own echoes settle base/revision; merge_remote
                    // handles them as local == remote.
                    let remote = decrypt_envelope(&self.key, envelope)?;
                    if merge_remote(
                        &mut self.data,
                        envelope.id,
                        envelope.kind,
                        remote,
                        envelope.revision,
                    ) {
                        report.conflicts += 1;
                    } else if envelope.updated_by_device != device_id {
                        report.pulled += 1;
                    }
                }
                self.data.sync.last_revision = if pull.has_more {
                    highest
                } else {
                    pull.vault_revision.max(highest)
                };
                report.vault_revision = pull.vault_revision;
                if !pull.has_more {
                    break;
                }
            }

            // Push dirty records in bounded batches.
            let dirty = dirty_records(&self.data);
            if dirty.is_empty() {
                break;
            }
            let mut merged_conflict = false;
            for batch in dirty.chunks(200) {
                let records: Vec<RecordEnvelope> = batch
                    .iter()
                    .map(|(id, kind, json)| {
                        let base_revision = self
                            .data
                            .sync
                            .records
                            .get(id)
                            .map(|r| r.revision)
                            .unwrap_or(0);
                        encrypt_envelope_with(
                            &self.key,
                            self.vault_id,
                            *id,
                            *kind,
                            json.as_ref(),
                            base_revision,
                            device_id,
                        )
                    })
                    .collect();
                let pushed_json: BTreeMap<Uuid, Option<serde_json::Value>> = batch
                    .iter()
                    .map(|(id, _, json)| (*id, json.clone()))
                    .collect();
                let kinds: BTreeMap<Uuid, RecordKind> =
                    batch.iter().map(|(id, kind, _)| (*id, *kind)).collect();
                let response = client
                    .push(
                        &token,
                        &PushRequest {
                            vault_id: self.vault_id,
                            records,
                            key_epoch: None,
                        },
                    )
                    .await
                    .map_err(map_client_err)?;
                report.vault_revision = response.vault_revision;
                for outcome in response.outcomes {
                    match outcome {
                        PushOutcome::Accepted { id, revision } => {
                            report.pushed += 1;
                            self.data.sync.records.insert(
                                id,
                                RecordSyncState {
                                    kind: kinds[&id],
                                    revision,
                                    base: pushed_json[&id].clone(),
                                },
                            );
                        }
                        PushOutcome::Conflict { id, server } => {
                            let remote = decrypt_envelope(&self.key, &server)?;
                            if merge_remote(&mut self.data, id, kinds[&id], remote, server.revision)
                            {
                                report.conflicts += 1;
                            } else {
                                merged_conflict = true;
                            }
                        }
                    }
                }
            }
            if !merged_conflict && dirty_records(&self.data).is_empty() {
                // Final pull happens next round to catch interleaved
                // pushes; loop breaks when a pull finds nothing dirty.
                continue;
            }
        }
        self.data.sync.last_synced_at = Some(Utc::now());
        report.conflicts = self.data.sync.conflicts.len();
        Ok(report)
    }

    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>> {
        let token = self.token()?;
        let client = self.client()?;
        Ok(client
            .list_devices(&token)
            .await
            .map_err(map_client_err)?
            .devices)
    }

    pub async fn revoke_device(&self, device_id: Uuid) -> Result<()> {
        let token = self.token()?;
        let client = self.client()?;
        client
            .revoke_device(&token, device_id)
            .await
            .map_err(map_client_err)
    }

    /// Sign out: best-effort server logout, then clear the local
    /// session. Records/revisions stay so signing back in resumes
    /// delta sync instead of re-uploading everything.
    pub async fn sign_out(&mut self) {
        if let (Ok(client), Some(token)) = (self.client(), self.data.sync.token.clone()) {
            let _ = client.logout(&token).await;
        }
        self.data.sync.token = None;
        self.data.sync.account_id = None;
        self.data.sync.email = None;
    }
}

pub fn default_device_name() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(name) = std::env::var(var)
            && !name.trim().is_empty()
        {
            return name.trim().to_string();
        }
    }
    "This device".to_string()
}

/// Adopt the account's synced vault on this device: unwrap the vault
/// key with the master password from the first device (wrong password
/// fails here, before anything local is touched), pull every record,
/// rebuild the vault data and atomically replace the local vault
/// file. The previous local vault is gone after this — callers must
/// confirm with the user first.
/// Everything adoption needs; grouped so callers cannot mix up the
/// account password (never passed here) with the master password.
pub struct AdoptRequest<'a> {
    pub path: &'a Path,
    pub server_url: &'a str,
    pub email: &'a str,
    pub account_id: Uuid,
    pub token: &'a str,
    pub device_id: Uuid,
    pub device_name: &'a str,
    pub remote: &'a VaultInfo,
    pub master_password: &'a str,
}

pub async fn adopt_remote_vault(req: AdoptRequest<'_>) -> StoreResult<UnlockedVault> {
    let AdoptRequest {
        path,
        server_url,
        email,
        account_id,
        token,
        device_id,
        device_name,
        remote,
        master_password,
    } = req;
    let wrapped = remote
        .wrapped_key
        .clone()
        .ok_or_else(|| StoreError::Validation(SyncError::NoWrappedKey.to_string()))?;
    let key = unwrap_vault_key(&wrapped, master_password).map_err(|_| StoreError::WrongPassword)?;
    let client = SyncClient::new(server_url).map_err(|e| StoreError::Validation(e.to_string()))?;

    // Pull the whole vault (paged) and rebuild from records.
    let mut data = VaultData::new_personal();
    data.vault.id = remote.vault_id;
    data.sync = SyncState {
        server_url: normalize_server_url(server_url)
            .map_err(|e| StoreError::Validation(e.to_string()))?,
        email: Some(email.to_string()),
        account_id: Some(account_id),
        device_id: Some(device_id),
        device_name: device_name.to_string(),
        token: Some(token.to_string()),
        last_revision: 0,
        last_synced_at: None,
        records: BTreeMap::new(),
        conflicts: Vec::new(),
    };
    let mut since = 0u64;
    loop {
        let pull = client
            .pull(
                token,
                &PullRequest {
                    vault_id: remote.vault_id,
                    since_revision: since,
                },
            )
            .await
            .map_err(|e| StoreError::Validation(map_client_err(e).to_string()))?;
        let mut highest = since;
        for envelope in &pull.records {
            highest = highest.max(envelope.revision);
            let json = decrypt_envelope(&key, envelope)
                .map_err(|e| StoreError::Validation(e.to_string()))?;
            apply_record(&mut data, envelope.id, envelope.kind, json.as_ref());
            data.sync.records.insert(
                envelope.id,
                RecordSyncState {
                    kind: envelope.kind,
                    revision: envelope.revision,
                    base: json,
                },
            );
        }
        since = if pull.has_more {
            highest
        } else {
            pull.vault_revision
        };
        if !pull.has_more {
            break;
        }
    }
    data.sync.last_revision = since;
    data.sync.last_synced_at = Some(Utc::now());
    if data.vault.id != remote.vault_id {
        return Err(StoreError::Corrupted);
    }
    let unlocked = UnlockedVault {
        path: PathBuf::from(path),
        vault_id: remote.vault_id,
        key,
        wrapped_key: wrapped,
        recovery_wrapped: remote.recovery_wrapped.clone(),
        data,
    };
    unlocked.save()?;
    Ok(unlocked)
}

/// Merge a finished sync snapshot back into live data that may have
/// been edited while sync ran: records the user did not touch since
/// `baseline` take the snapshot version (pulled/merged state);
/// records edited meanwhile keep the live version and stay dirty
/// against the snapshot's sync bookkeeping, so the next sync pushes
/// or merges them. Sync state itself always comes from the snapshot.
pub fn merge_snapshot_data(
    baseline: &VaultData,
    current: &VaultData,
    snapshot: VaultData,
) -> VaultData {
    let base_map: BTreeMap<Uuid, (RecordKind, serde_json::Value)> = current_records(baseline)
        .into_iter()
        .map(|(id, kind, json)| (id, (kind, json)))
        .collect();
    let current_map: BTreeMap<Uuid, (RecordKind, serde_json::Value)> = current_records(current)
        .into_iter()
        .map(|(id, kind, json)| (id, (kind, json)))
        .collect();
    let snapshot_map: BTreeMap<Uuid, (RecordKind, serde_json::Value)> = current_records(&snapshot)
        .into_iter()
        .map(|(id, kind, json)| (id, (kind, json)))
        .collect();
    let mut merged = snapshot;
    let ids: std::collections::BTreeSet<Uuid> = base_map
        .keys()
        .chain(current_map.keys())
        .chain(snapshot_map.keys())
        .copied()
        .collect();
    for id in ids {
        let base = base_map.get(&id).map(|(_, json)| json);
        let live = current_map.get(&id);
        if live.map(|(_, json)| json) != base {
            // Edited (or created/deleted) while sync ran: keep live.
            let kind = live
                .map(|(kind, _)| *kind)
                .or_else(|| base_map.get(&id).map(|(kind, _)| *kind))
                .expect("id came from one of the maps");
            apply_record(&mut merged, id, kind, live.map(|(_, json)| json));
        }
    }
    // Team records/state are not personal records, so the loop
    // above does not see edits made to them while sync ran. If the
    // live team state moved since baseline, it wins wholesale:
    // pulled team records are re-fetched next round (live
    // `last_revision` is older), while a user's team edit is never
    // overwritten by a snapshot taken before it.
    let team_changed = current.team_vaults != baseline.team_vaults
        || current.team_invites != baseline.team_invites
        || team_record_json(current) != team_record_json(baseline);
    if team_changed {
        merged.groups.retain(|g| g.vault_id == merged.vault.id);
        merged.tags.retain(|t| t.vault_id == merged.vault.id);
        merged.identities.retain(|i| i.vault_id == merged.vault.id);
        merged.hosts.retain(|h| h.vault_id == merged.vault.id);
        merged.snippets.retain(|s| s.vault_id == merged.vault.id);
        merged.groups.extend(
            current
                .groups
                .iter()
                .filter(|g| g.vault_id != current.vault.id)
                .cloned(),
        );
        merged.tags.extend(
            current
                .tags
                .iter()
                .filter(|t| t.vault_id != current.vault.id)
                .cloned(),
        );
        merged.identities.extend(
            current
                .identities
                .iter()
                .filter(|i| i.vault_id != current.vault.id)
                .cloned(),
        );
        merged.hosts.extend(
            current
                .hosts
                .iter()
                .filter(|h| h.vault_id != current.vault.id)
                .cloned(),
        );
        merged.snippets.extend(
            current
                .snippets
                .iter()
                .filter(|s| s.vault_id != current.vault.id)
                .cloned(),
        );
        merged.team_vaults = current.team_vaults.clone();
        merged.team_invites = current.team_invites.clone();
    }
    merged
}

fn team_record_json(data: &VaultData) -> BTreeMap<Uuid, serde_json::Value> {
    let mut out = BTreeMap::new();
    for state in &data.team_vaults {
        for (id, _kind, json) in records_in_scope(data, RecordScope::Team(state.vault_id)) {
            out.insert(id, json);
        }
    }
    // Records of a vault whose state was purged locally still count.
    for host in data.hosts.iter().filter(|h| h.vault_id != data.vault.id) {
        out.insert(host.id, to_json(host));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{HostDraft, IdentityAuthDraft, IdentityDraft, SnippetDraft};
    use crate::{create_vault, unlock_vault};

    const MASTER: &str = "master-password-1";
    const ACCOUNT_PW: &str = "account-password-1";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "veyhost-sync-test-{name}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn spawn_server(db_path: &Path) -> String {
        let state = veyhost_server::open_db(db_path.to_str().unwrap()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                veyhost_server::router(state)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        format!("http://{addr}")
    }

    fn seed(vault: &mut UnlockedVault) -> Uuid {
        let identity_id = vault
            .data
            .add_identity(&IdentityDraft {
                name: "deploy".into(),
                username: "deploy".into(),
                auth: IdentityAuthDraft::Password {
                    password: "ssh-secret-password".into(),
                },
            })
            .unwrap();
        let host_id = vault
            .data
            .add_host(&HostDraft {
                name: "api-prod-01".into(),
                hostname: "secret-host.example.internal".into(),
                port: "2222".into(),
                username: "deploy".into(),
                group: "Production".into(),
                tags: "web".into(),
                identity_id: Some(identity_id),
            })
            .unwrap();
        vault
            .data
            .add_snippet(&SnippetDraft {
                name: "disk".into(),
                command: "df -h".into(),
                description: String::new(),
                tags: String::new(),
            })
            .unwrap();
        vault.data.settings.auto_lock_minutes = Some(30);
        host_id
    }

    fn apply(vault: &mut UnlockedVault, snapshot: SyncSnapshot) {
        vault.data = snapshot.data;
        vault.save().unwrap();
    }

    /// Full two-device flow against the real server binary logic:
    /// register + push on A, adopt on B (wrong master password
    /// refused first), edit on B, pull on A, tombstone, field merge,
    /// same-field conflict + resolution, device revoke, and a
    /// plaintext scan of the server database file.
    #[tokio::test]
    async fn two_devices_sync_both_ways_zero_knowledge() {
        let dir = temp_dir("two-devices");
        let server_db = dir.join("server.db");
        let url = spawn_server(&server_db).await;

        // Device A: create vault, seed, register, sync.
        let path_a = dir.join("a/vault.json");
        let (mut a, _recovery) = create_vault(&path_a, MASTER).unwrap();
        let host_id = seed(&mut a);
        a.save().unwrap();
        let mut snap = SyncSnapshot::new(&a);
        let outcome = snap
            .sign_in(true, &url, "user@example.com", ACCOUNT_PW, "laptop-a")
            .await
            .unwrap();
        let SignInOutcome::Synced(report) = outcome else {
            panic!("first device must sync, not adopt");
        };
        assert!(
            report.pushed >= 6,
            "vault+settings+group+tag+identity+host+snippet: {report:?}"
        );
        assert_eq!(pending_count(&snap.data), 0);
        apply(&mut a, snap);

        // Device B: fresh vault with a different master password.
        let path_b = dir.join("b/vault.json");
        let (b, _recovery) = create_vault(&path_b, "other-password-99").unwrap();
        b.save().unwrap();
        let mut snap_b = SyncSnapshot::new(&b);
        let outcome = snap_b
            .sign_in(false, &url, "user@example.com", ACCOUNT_PW, "desktop-b")
            .await
            .unwrap();
        let SignInOutcome::RemoteVaultExists(remote) = outcome else {
            panic!("second device must be offered the remote vault");
        };
        // Wrong master password cannot unwrap / decrypt.
        let wrong = adopt_remote_vault(AdoptRequest {
            path: &path_b,
            server_url: &url,
            email: "user@example.com",
            account_id: snap_b.data.sync.account_id.unwrap(),
            token: snap_b.data.sync.token.as_deref().unwrap(),
            device_id: snap_b.data.sync.device_id.unwrap(),
            device_name: "desktop-b",
            remote: &remote,
            master_password: "wrong-master-password",
        })
        .await;
        assert!(matches!(wrong, Err(StoreError::WrongPassword)));
        // Correct master password adopts; hosts/snippets/settings land.
        let b = adopt_remote_vault(AdoptRequest {
            path: &path_b,
            server_url: &url,
            email: "user@example.com",
            account_id: snap_b.data.sync.account_id.unwrap(),
            token: snap_b.data.sync.token.as_deref().unwrap(),
            device_id: snap_b.data.sync.device_id.unwrap(),
            device_name: "desktop-b",
            remote: &remote,
            master_password: MASTER,
        })
        .await
        .unwrap();
        assert_eq!(b.data.hosts.len(), 1);
        assert_eq!(b.data.hosts[0].hostname, "secret-host.example.internal");
        assert_eq!(b.data.snippets.len(), 1);
        assert_eq!(b.data.settings.auto_lock_minutes, Some(30));
        // The adopted vault now opens with A's master password.
        drop(b);
        let mut b = unlock_vault(&path_b, MASTER).unwrap();

        // B edits the host port + adds a host; A pulls both.
        b.data.hosts[0].port = 2200;
        b.data
            .add_host(&HostDraft {
                name: "db-01".into(),
                hostname: "db.example.internal".into(),
                port: "22".into(),
                username: "deploy".into(),
                group: String::new(),
                tags: String::new(),
                identity_id: None,
            })
            .unwrap();
        b.save().unwrap();
        let mut snap_b = SyncSnapshot::new(&b);
        snap_b.sync_now().await.unwrap();
        apply(&mut b, snap_b);

        let mut snap_a = SyncSnapshot::new(&a);
        snap_a.sync_now().await.unwrap();
        apply(&mut a, snap_a);
        assert_eq!(a.data.hosts.len(), 2);
        assert_eq!(a.data.host(host_id).unwrap().port, 2200);

        // Disjoint offline edits merge by field: A renames, B changes
        // the username; both sync, no conflict, both changes present.
        a.data
            .hosts
            .iter_mut()
            .find(|h| h.id == host_id)
            .unwrap()
            .name = "api-prod-02".into();
        a.save().unwrap();
        b.data
            .hosts
            .iter_mut()
            .find(|h| h.id == host_id)
            .unwrap()
            .username = Some("ops".into());
        b.save().unwrap();
        let mut snap_b = SyncSnapshot::new(&b);
        snap_b.sync_now().await.unwrap();
        apply(&mut b, snap_b);
        let mut snap_a = SyncSnapshot::new(&a);
        let report = snap_a.sync_now().await.unwrap();
        assert_eq!(report.conflicts, 0, "{report:?}");
        apply(&mut a, snap_a);
        let host = a.data.host(host_id).unwrap();
        assert_eq!(host.name, "api-prod-02");
        assert_eq!(host.username.as_deref(), Some("ops"));
        // B converges on the merged record too.
        let mut snap_b = SyncSnapshot::new(&b);
        snap_b.sync_now().await.unwrap();
        apply(&mut b, snap_b);
        assert_eq!(b.data.host(host_id).unwrap().name, "api-prod-02");

        // Same-field conflict: both rename differently offline.
        a.data
            .hosts
            .iter_mut()
            .find(|h| h.id == host_id)
            .unwrap()
            .name = "name-from-a".into();
        a.save().unwrap();
        b.data
            .hosts
            .iter_mut()
            .find(|h| h.id == host_id)
            .unwrap()
            .name = "name-from-b".into();
        b.save().unwrap();
        let mut snap_b = SyncSnapshot::new(&b);
        snap_b.sync_now().await.unwrap();
        apply(&mut b, snap_b);
        let mut snap_a = SyncSnapshot::new(&a);
        let report = snap_a.sync_now().await.unwrap();
        assert_eq!(report.conflicts, 1);
        assert_eq!(snap_a.data.sync.conflicts[0].fields[0].field, "name");
        // Local value stays visible; resolving "theirs" takes B's.
        assert_eq!(snap_a.data.host(host_id).unwrap().name, "name-from-a");
        assert!(resolve_conflict(&mut snap_a.data, host_id, false));
        assert_eq!(snap_a.data.host(host_id).unwrap().name, "name-from-b");
        snap_a.sync_now().await.unwrap();
        apply(&mut a, snap_a);
        assert_eq!(pending_count(&a.data), 0);

        // Tombstone: A deletes the snippet, B's copy disappears.
        let snippet_id = a.data.snippets[0].id;
        a.data.delete_snippet(snippet_id).unwrap();
        a.save().unwrap();
        let mut snap_a = SyncSnapshot::new(&a);
        snap_a.sync_now().await.unwrap();
        apply(&mut a, snap_a);
        let mut snap_b = SyncSnapshot::new(&b);
        snap_b.sync_now().await.unwrap();
        apply(&mut b, snap_b);
        assert!(b.data.snippets.is_empty(), "tombstone must propagate");

        // Devices: A lists both, revokes B; B can no longer sync.
        let snap_a = SyncSnapshot::new(&a);
        let devices = snap_a.list_devices().await.unwrap();
        assert_eq!(devices.iter().filter(|d| !d.revoked).count(), 2);
        let device_b = b.data.sync.device_id.unwrap();
        snap_a.revoke_device(device_b).await.unwrap();
        let mut snap_b = SyncSnapshot::new(&b);
        let err = snap_b.sync_now().await.unwrap_err();
        assert!(matches!(err, SyncError::SessionExpired), "{err}");

        // Zero-knowledge proof: scan the server DB (plus WAL) for
        // plaintext hostnames, names, passwords and the token.
        let mut raw = std::fs::read(&server_db).unwrap();
        if let Ok(wal) = std::fs::read(dir.join("server.db-wal")) {
            raw.extend(wal);
        }
        let raw = String::from_utf8_lossy(&raw);
        for secret in [
            "secret-host.example.internal",
            "db.example.internal",
            "api-prod",
            "ssh-secret-password",
            MASTER,
            ACCOUNT_PW,
            "Production",
            "df -h",
        ] {
            assert!(
                !raw.contains(secret),
                "server DB leaked plaintext: {secret}"
            );
        }
        let token = a.data.sync.token.as_deref().unwrap();
        assert!(!raw.contains(token), "server DB leaked the bearer token");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_snapshot_keeps_edits_made_during_sync() {
        let dir = temp_dir("merge-snapshot");
        let path = dir.join("vault.json");
        let (mut vault, _recovery) = create_vault(&path, MASTER).unwrap();
        let host_id = seed(&mut vault);
        let baseline = vault.data.clone();
        // Snapshot: remote renamed the host and added a snippet.
        let mut snapshot = baseline.clone();
        snapshot.hosts[0].name = "remote-name".into();
        snapshot
            .add_snippet(&SnippetDraft {
                name: "remote".into(),
                command: "uptime".into(),
                description: String::new(),
                tags: String::new(),
            })
            .unwrap();
        // Live: user changed the port meanwhile.
        let mut current = baseline.clone();
        current.hosts[0].port = 2200;
        let merged = merge_snapshot_data(&baseline, &current, snapshot);
        let host = merged.host(host_id).unwrap();
        assert_eq!(host.port, 2200, "live edit wins for touched record");
        assert_eq!(merged.snippets.len(), 2, "untouched records take snapshot");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dirty_tracking_and_conflict_resolution_units() {
        let dir = temp_dir("units");
        let path = dir.join("vault.json");
        let (mut vault, _recovery) = create_vault(&path, MASTER).unwrap();
        let host_id = seed(&mut vault);
        // Nothing synced yet: everything is dirty.
        assert!(pending_count(&vault.data) >= 6);
        // Simulate a synced base, then edit + delete.
        for (id, kind, json) in current_records(&vault.data) {
            vault.data.sync.records.insert(
                id,
                RecordSyncState {
                    kind,
                    revision: 1,
                    base: Some(json),
                },
            );
        }
        assert_eq!(pending_count(&vault.data), 0);
        vault.data.hosts[0].port = 22;
        assert_eq!(pending_count(&vault.data), 1);
        vault.data.delete_host(host_id).unwrap();
        let dirty = dirty_records(&vault.data);
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].0, host_id);
        assert!(dirty[0].2.is_none(), "deletion is a tombstone");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
