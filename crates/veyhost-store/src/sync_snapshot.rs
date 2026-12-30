//! Snapshot merge-back after a sync round, split out of
//! `sync.rs` (issue #79 god-object ratchet).

use std::collections::BTreeMap;

use uuid::Uuid;
use veyhost_sync::RecordKind;

use crate::data::VaultData;
use crate::sync::{RecordScope, apply_record, current_records, records_in_scope, to_json};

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
        || current.team_key_pins != baseline.team_key_pins
        || team_record_json(current) != team_record_json(baseline);
    if team_changed {
        merged.groups.retain(|g| g.vault_id == merged.vault.id);
        merged.tags.retain(|t| t.vault_id == merged.vault.id);
        merged.identities.retain(|i| i.vault_id == merged.vault.id);
        merged.hosts.retain(|h| h.vault_id == merged.vault.id);
        merged.snippets.retain(|s| s.vault_id == merged.vault.id);
        merged.tunnels.retain(|t| t.vault_id == merged.vault.id);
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
        merged.tunnels.extend(
            current
                .tunnels
                .iter()
                .filter(|t| t.vault_id != current.vault.id)
                .cloned(),
        );
        merged.team_vaults = current.team_vaults.clone();
        merged.team_invites = current.team_invites.clone();
        // A pin forgotten (or added) locally while sync ran must
        // not be resurrected/overwritten by the stale snapshot.
        merged.team_key_pins = current.team_key_pins.clone();
        merged.workspace = current.workspace.clone();
        merged.audit_log = current.audit_log.clone();
    }
    // Device-local state never comes from a sync snapshot: an AI
    // key (#101), audit entry or workspace change made while sync
    // ran must survive the merge-back.
    merged.ai = current.ai.clone();
    merged.audit_log = current.audit_log.clone();
    merged.workspace = current.workspace.clone();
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
