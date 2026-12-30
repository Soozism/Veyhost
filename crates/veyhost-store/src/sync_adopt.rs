//! Adopting the account's synced vault on a new device
//! (issue #79: slice out of the `sync.rs` god object): unwrap
//! the vault key with the master password, pull and verify
//! every record, rebuild the vault data and atomically replace
//! the local vault file. `sync.rs` re-exports these names, so
//! `veyhost_store::sync::{AdoptRequest, adopt_remote_vault, …}`
//! is unchanged.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::Utc;
use uuid::Uuid;
use veyhost_sync::client::{SyncClient, normalize_server_url};
use veyhost_sync::{PullRequest, VaultInfo};
use veyhost_vault::unwrap_vault_key;

use crate::data::VaultData;
use crate::sync::{
    RecordScope, RecordSyncState, RemoteAction, SyncError, SyncState, apply_record,
    check_pull_page, map_client_err, verify_remote,
};
use crate::{Result as StoreResult, StoreError, UnlockedVault};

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
        token_rotated_at: None,
        last_revision: 0,
        last_synced_at: None,
        records: BTreeMap::new(),
        conflicts: Vec::new(),
        // Set once every record verified as v2 below; a legacy
        // record fails adoption instead of being trusted (#45).
        record_format_migrated: false,
    };
    let mut since = 0u64;
    let mut seen = std::collections::BTreeSet::new();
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
        let highest = check_pull_page(since, pull.vault_revision, &pull.records)
            .map_err(|e| StoreError::Validation(e.to_string()))?;
        if pull.records.iter().any(|r| r.revision <= since) {
            return Err(StoreError::Validation(
                "sync server replayed already-applied records; refusing".into(),
            ));
        }
        for envelope in &pull.records {
            if !seen.insert(envelope.id) {
                return Err(StoreError::Validation(
                    "sync server sent the same record twice; refusing".into(),
                ));
            }
            // Full authentication + monotonic checks (#45). This
            // device has no known base, so legacy v1 records are
            // refused here: sync from an existing device first so
            // they are re-uploaded in the authenticated format.
            let action = verify_remote(&data, RecordScope::Personal, &key, envelope)
                .map_err(|e| StoreError::Validation(e.to_string()))?;
            let RemoteAction::Apply(json) = action else {
                return Err(StoreError::Validation(
                    "sync server sent an unverifiable record; refusing".into(),
                ));
            };
            apply_record(&mut data, envelope.id, envelope.kind, json.as_ref());
            data.sync.records.insert(
                envelope.id,
                RecordSyncState {
                    kind: envelope.kind,
                    revision: envelope.revision,
                    base: json,
                    needs_reencrypt: false,
                },
            );
        }
        if pull.has_more && highest <= since {
            return Err(StoreError::Validation(
                "sync server pull made no progress; refusing".into(),
            ));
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
    data.sync.record_format_migrated = true;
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
        // Adopted vault: no biometric slot on this device yet;
        // the device secret never syncs (#103).
        biometric_wrapped: None,
        data,
    };
    unlocked.save()?;
    Ok(unlocked)
}
