//! Sync protocol types shared by the Veyhost client and sync server.
//!
//! The server is zero-knowledge: it stores opaque encrypted record
//! envelopes and only ever sees ids, revisions, sizes and timestamps.
//! Plaintext (host names, usernames, passwords, keys) never leaves the
//! client unencrypted.
//!
//! Sync is offline-first and delta-based. Each record carries a per-vault
//! monotonic `revision` assigned by the server on push, plus the
//! `base_revision` the client edited from, which is how conflicts are
//! detected. Deletions are tombstones so they propagate to every device.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What kind of domain object a record holds. The server treats this as an
/// opaque label; it is included so clients can route records without
/// decrypting first. It reveals no names or secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    VaultMeta,
    Host,
    Group,
    Tag,
    Identity,
    Snippet,
    TunnelRule,
    KnownHost,
    Workspace,
    Note,
    Settings,
}

/// One encrypted record as stored on the server and exchanged in deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordEnvelope {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub kind: RecordKind,
    /// Server-assigned revision within the vault; 0 means not yet pushed.
    pub revision: u64,
    /// Revision the client based this edit on; used for conflict detection.
    pub base_revision: u64,
    /// True when this record is a deletion tombstone. Ciphertext is empty.
    pub deleted: bool,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub updated_at: DateTime<Utc>,
    /// Device that made the change, for display in conflict UI.
    pub updated_by_device: Uuid,
}

impl RecordEnvelope {
    /// AAD binding ciphertext to this record, matching `veyhost-vault`.
    pub fn aad(&self) -> Vec<u8> {
        format!("veyhost/record/v1/{}/{}", self.vault_id, self.id).into_bytes()
    }
}

/// Client → server: push locally changed records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRequest {
    pub vault_id: Uuid,
    pub records: Vec<RecordEnvelope>,
}

/// Per-record outcome of a push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PushOutcome {
    /// Stored; carries the new server revision.
    Accepted { id: Uuid, revision: u64 },
    /// Someone else changed the record since `base_revision`. The current
    /// server version is returned so the client can merge.
    Conflict {
        id: Uuid,
        server: Box<RecordEnvelope>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushResponse {
    pub outcomes: Vec<PushOutcome>,
    /// Highest revision in the vault after this push.
    pub vault_revision: u64,
}

/// Client → server: pull everything newer than `since_revision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequest {
    pub vault_id: Uuid,
    pub since_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullResponse {
    pub records: Vec<RecordEnvelope>,
    /// Highest revision in the vault; store it as the next `since_revision`.
    pub vault_revision: u64,
}

/// Decide whether a push conflicts with the stored record.
///
/// A push is clean when the client edited from the current server revision
/// (or the record is new). Anything else is a conflict the client must
/// merge; the server never silently overwrites.
pub fn is_conflict(stored: Option<&RecordEnvelope>, incoming: &RecordEnvelope) -> bool {
    match stored {
        None => incoming.base_revision != 0,
        Some(current) => incoming.base_revision != current.revision,
    }
}

/// Merge two versions of a record's decrypted JSON field-by-field.
///
/// Fields changed on only one side relative to `base` are taken from that
/// side. Fields changed on both sides to different values are reported in
/// the returned conflict list and keep the `local` value, so the UI can ask
/// the user; nothing is silently dropped.
pub fn merge_json_fields(
    base: &serde_json::Value,
    local: &serde_json::Value,
    remote: &serde_json::Value,
) -> (serde_json::Value, Vec<String>) {
    let (Some(base), Some(local), Some(remote)) =
        (base.as_object(), local.as_object(), remote.as_object())
    else {
        // Non-object records cannot be field-merged.
        return (local.clone(), vec!["<record>".to_string()]);
    };
    let mut merged = serde_json::Map::new();
    let mut conflicts = Vec::new();
    let mut keys: Vec<&String> = base
        .keys()
        .chain(local.keys())
        .chain(remote.keys())
        .collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let b = base.get(key);
        let l = local.get(key);
        let r = remote.get(key);
        let chosen = if l == r {
            l
        } else if l == b {
            r // only remote changed it
        } else if r == b {
            l // only local changed it
        } else {
            conflicts.push(key.clone());
            l
        };
        if let Some(value) = chosen {
            merged.insert(key.clone(), value.clone());
        }
    }
    (serde_json::Value::Object(merged), conflicts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn envelope(base_revision: u64, revision: u64) -> RecordEnvelope {
        RecordEnvelope {
            id: Uuid::new_v4(),
            vault_id: Uuid::new_v4(),
            kind: RecordKind::Host,
            revision,
            base_revision,
            deleted: false,
            nonce_b64: "bm9uY2U=".into(),
            ciphertext_b64: "Y2lwaGVy".into(),
            updated_at: Utc::now(),
            updated_by_device: Uuid::new_v4(),
        }
    }

    #[test]
    fn conflict_detection() {
        let stored = envelope(3, 5);
        assert!(!is_conflict(Some(&stored), &envelope(5, 0)));
        assert!(is_conflict(Some(&stored), &envelope(4, 0)));
        assert!(!is_conflict(None, &envelope(0, 0)));
        assert!(is_conflict(None, &envelope(2, 0)));
    }

    #[test]
    fn envelope_serde_round_trip() {
        let env = envelope(1, 2);
        let json = serde_json::to_string(&env).unwrap();
        let back: RecordEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(env, back);
        assert!(env.aad().starts_with(b"veyhost/record/v1/"));
    }

    #[test]
    fn field_merge_combines_disjoint_changes() {
        let base = json!({"name": "web", "port": 22, "notes": ""});
        let local = json!({"name": "web-1", "port": 22, "notes": ""});
        let remote = json!({"name": "web", "port": 2222, "notes": ""});
        let (merged, conflicts) = merge_json_fields(&base, &local, &remote);
        assert!(conflicts.is_empty());
        assert_eq!(merged, json!({"name": "web-1", "port": 2222, "notes": ""}));
    }

    #[test]
    fn field_merge_reports_same_field_conflict() {
        let base = json!({"name": "web"});
        let local = json!({"name": "web-local"});
        let remote = json!({"name": "web-remote"});
        let (merged, conflicts) = merge_json_fields(&base, &local, &remote);
        assert_eq!(conflicts, vec!["name"]);
        assert_eq!(merged["name"], "web-local");
    }
}
