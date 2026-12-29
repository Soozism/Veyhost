//! Team vaults (issue #24): shared vaults with per-member X25519
//! key wrapping, Owner/Admin/Editor/Viewer roles and key rotation
//! on member removal — still zero-knowledge for the server.
//!
//! Model: each team vault has its own random 256-bit key. Records
//! (meta with the vault name, groups, tags, identities, hosts,
//! snippets) are encrypted with the team key exactly like personal
//! records, and live in the same local lists with the team
//! `vault_id`. The team key itself is never stored: the server
//! holds one copy wrapped for each member's X25519 sharing public
//! key (ephemeral-static ECDH + HKDF-SHA256 + XChaCha20-Poly1305,
//! context-bound to vault + epoch + account), and this device
//! unwraps its copy with the sharing secret from the encrypted
//! personal vault. Settings, known-host pins and the sharing
//! identity itself stay personal and never enter a team vault.
//!
//! Roles are enforced three times: the UI hides what a role cannot
//! do, the data layer (`VaultData::ensure_can_edit_vault`) refuses
//! Viewer mutations, and the server rejects a Viewer push even from
//! a raw client. Invites are pending until accepted — the server
//! releases neither the wrapped key nor records before consent, so
//! declining needs no rotation. Removing an active member rotates:
//! fresh key, every live record re-encrypted, new key wrapped for
//! every remaining member, one atomic server transaction. The
//! removed member keeps the old key, which decrypts nothing
//! written after the rotation.

use std::collections::BTreeMap;

use chrono::Utc;
use uuid::Uuid;
use veyhost_sync::client::ClientError;
use veyhost_sync::{
    CreateTeamVaultRequest, InviteMemberRequest, MemberKeyWrap, MemberStatus, PullRequest,
    PushOutcome, PushRequest, RecordEnvelope, RecordKind, RemoveMemberRequest, Role, TeamVaultInfo,
    member_wrap_context,
};
use veyhost_vault::{
    SecretKey, SharingKeypair, unwrap_vault_key_for_member, wrap_vault_key_for_member,
};

use crate::data::{TeamIdentity, TeamInvite, TeamVaultState};
use crate::sync::{
    RecordScope, RecordSyncState, Result, SyncError, SyncSnapshot, decrypt_envelope,
    dirty_records_in, encrypt_envelope_with, map_client_err, merge_remote_in, records_in_scope,
};

/// Outcome of one team sync round, folded into `SyncReport`.
#[derive(Debug, Default)]
pub(crate) struct TeamSyncOutcome {
    pub pushed: usize,
    pub pulled: usize,
    pub notices: Vec<String>,
    pub identity_created: bool,
}

impl SyncSnapshot {
    fn account_id(&self) -> Result<Uuid> {
        self.data.sync.account_id.ok_or(SyncError::NotSignedIn)
    }

    fn device_id(&self) -> Result<Uuid> {
        self.data.sync.device_id.ok_or(SyncError::NotSignedIn)
    }

    /// The account sharing keypair, generating and storing it in
    /// the personal vault on first use. Returns whether it was
    /// just created (the caller then pushes the identity record so
    /// the account's other devices receive the secret).
    fn ensure_team_identity(&mut self) -> Result<(SharingKeypair, bool)> {
        if let Some(identity) = &self.data.team_identity {
            let keypair = SharingKeypair::from_secret_b64(&identity.secret_b64)
                .map_err(|_| SyncError::Invalid("stored sharing key is corrupted".into()))?;
            return Ok((keypair, false));
        }
        let keypair = SharingKeypair::generate();
        self.data.team_identity = Some(TeamIdentity {
            secret_b64: keypair.secret_b64(),
            public_key_b64: keypair.public_key_b64(),
        });
        Ok((keypair, true))
    }

    /// Ensure the sharing identity exists and its public half is
    /// published, so teammates can invite this account. A publish
    /// conflict (a different key already published while team
    /// memberships exist) is an error the UI must show: team access
    /// would otherwise silently break.
    async fn ensure_sharing_key_published(&mut self) -> Result<(SharingKeypair, bool)> {
        let (keypair, created) = self.ensure_team_identity()?;
        let token = self.token()?;
        let client = self.client()?;
        client
            .publish_sharing_key(&token, &keypair.public_key_b64())
            .await
            .map_err(map_client_err)?;
        Ok((keypair, created))
    }

    /// Unwrap this account's copy of a team vault key.
    fn unwrap_team_key(&self, keypair: &SharingKeypair, info: &TeamVaultInfo) -> Result<SecretKey> {
        let wrapped = info.wrapped_key.as_ref().ok_or_else(|| {
            SyncError::Invalid("server sent no wrapped team key for an active member".into())
        })?;
        let context = member_wrap_context(info.vault_id, info.key_epoch, self.account_id()?);
        unwrap_vault_key_for_member(keypair, wrapped, &context).map_err(|_| {
            SyncError::Invalid(
                "cannot unwrap this team vault's key — it was wrapped for a \
                 different sharing key. Ask an owner or admin to remove and \
                 re-invite this account."
                    .into(),
            )
        })
    }

    /// Refresh team vaults from the server and sync each active
    /// one: publish sharing key, update invites, purge vaults this
    /// account was removed from (local records deleted, with a
    /// notice), pull/merge/push deltas per role.
    pub(crate) async fn sync_team(&mut self) -> Result<TeamSyncOutcome> {
        let token = self.token()?;
        let client = self.client()?;
        let (keypair, identity_created) = self.ensure_sharing_key_published().await?;
        let list = client
            .list_team_vaults(&token)
            .await
            .map_err(map_client_err)?;
        let mut outcome = TeamSyncOutcome {
            identity_created,
            ..Default::default()
        };

        // Pending invites: offer only, no key, no records.
        self.data.team_invites = list
            .vaults
            .iter()
            .filter(|info| info.status == MemberStatus::Invited)
            .map(|info| TeamInvite {
                vault_id: info.vault_id,
                invited_by_email: info.invited_by_email.clone(),
                role: info.role,
                key_epoch: info.key_epoch,
            })
            .collect();

        // Purge vaults we are no longer an active member of
        // (removed, or the vault is gone). Their records leave the
        // local lists; the notice names the vault so the change is
        // never silent.
        let active_ids: Vec<Uuid> = list
            .vaults
            .iter()
            .filter(|info| info.status == MemberStatus::Active)
            .map(|info| info.vault_id)
            .collect();
        let removed: Vec<TeamVaultState> = self
            .data
            .team_vaults
            .iter()
            .filter(|state| !active_ids.contains(&state.vault_id))
            .cloned()
            .collect();
        for state in &removed {
            outcome.notices.push(format!(
                "You are no longer a member of team vault “{}” — its local copy was deleted.",
                state.name
            ));
            self.purge_team_vault(state.vault_id);
        }

        for info in list
            .vaults
            .iter()
            .filter(|info| info.status == MemberStatus::Active)
        {
            match self.sync_one_team_vault(&keypair, info).await {
                Ok((pushed, pulled, notices)) => {
                    outcome.pushed += pushed;
                    outcome.pulled += pulled;
                    outcome.notices.extend(notices);
                }
                Err(e) => {
                    // One broken vault must not block the others;
                    // the failure is named, not swallowed.
                    let name = self
                        .data
                        .team_vault(info.vault_id)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "team vault".to_string());
                    outcome
                        .notices
                        .push(format!("Team vault “{name}” did not sync: {e}"));
                }
            }
        }
        Ok(outcome)
    }

    fn purge_team_vault(&mut self, vault_id: Uuid) {
        self.data.groups.retain(|g| g.vault_id != vault_id);
        self.data.tags.retain(|t| t.vault_id != vault_id);
        self.data.identities.retain(|i| i.vault_id != vault_id);
        self.data.hosts.retain(|h| h.vault_id != vault_id);
        self.data.snippets.retain(|s| s.vault_id != vault_id);
        self.data.team_vaults.retain(|v| v.vault_id != vault_id);
    }

    /// Pull/merge/push one team vault. Role, epoch and members are
    /// refreshed from the server info first, so a downgrade or
    /// rotation that happened while offline takes effect before
    /// anything is pushed.
    async fn sync_one_team_vault(
        &mut self,
        keypair: &SharingKeypair,
        info: &TeamVaultInfo,
    ) -> Result<(usize, usize, Vec<String>)> {
        let token = self.token()?;
        let device_id = self.device_id()?;
        let client = self.client()?;
        let vault_id = info.vault_id;
        let scope = RecordScope::Team(vault_id);
        let mut notices = Vec::new();

        if self.data.team_vault(vault_id).is_none() {
            self.data.team_vaults.push(TeamVaultState {
                vault_id,
                // Replaced by the encrypted meta record on pull.
                name: "Team vault".to_string(),
                created_at: Utc::now(),
                role: info.role,
                key_epoch: info.key_epoch,
                last_revision: 0,
                members: info.members.clone(),
                records: BTreeMap::new(),
                conflicts: Vec::new(),
                push_blocked: None,
            });
        }
        let epoch_changed = {
            let state = self
                .data
                .team_vaults
                .iter_mut()
                .find(|v| v.vault_id == vault_id)
                .expect("state just ensured");
            let epoch_changed = state.key_epoch != info.key_epoch && state.last_revision > 0;
            state.role = info.role;
            state.key_epoch = info.key_epoch;
            state.members = info.members.clone();
            epoch_changed
        };
        if epoch_changed {
            notices.push(
                "A member was removed and this team vault's key was rotated; \
                 records were re-encrypted under the new key."
                    .to_string(),
            );
        }

        let key = self.unwrap_team_key(keypair, info)?;
        let mut pushed = 0usize;
        let mut pulled = 0usize;

        for _round in 0..4 {
            // Pull everything newer than what we applied. After a
            // rotation every live record carries a fresh revision,
            // so the delta contains the re-encrypted set.
            loop {
                let since = self
                    .data
                    .team_vault(vault_id)
                    .map(|s| s.last_revision)
                    .unwrap_or(0);
                let pull = client
                    .pull(
                        &token,
                        &PullRequest {
                            vault_id,
                            since_revision: since,
                        },
                    )
                    .await
                    .map_err(map_client_err)?;
                let mut highest = since;
                for envelope in &pull.records {
                    highest = highest.max(envelope.revision);
                    let remote = decrypt_envelope(&key, envelope)?;
                    let conflict = merge_remote_in(
                        &mut self.data,
                        scope,
                        envelope.id,
                        envelope.kind,
                        remote,
                        envelope.revision,
                    );
                    if !conflict && envelope.updated_by_device != device_id {
                        pulled += 1;
                    }
                }
                let state = self
                    .data
                    .team_vaults
                    .iter_mut()
                    .find(|v| v.vault_id == vault_id)
                    .expect("state exists");
                state.last_revision = if pull.has_more {
                    highest
                } else {
                    pull.vault_revision.max(highest)
                };
                if !pull.has_more {
                    break;
                }
            }

            // Push dirty records — only when the role allows it.
            // A Viewer never attempts a push (the server would
            // reject it); stranded edits from a downgrade stay
            // local and visibly blocked instead of being dropped.
            let dirty = dirty_records_in(&self.data, scope);
            if dirty.is_empty() {
                if let Some(state) = self
                    .data
                    .team_vaults
                    .iter_mut()
                    .find(|v| v.vault_id == vault_id)
                {
                    state.push_blocked = None;
                }
                break;
            }
            if !info.role.can_edit() {
                let message = format!(
                    "You are {} in this vault (read-only), so {} local change(s) \
                     cannot be pushed. They are kept on this device; ask an owner \
                     or admin for Editor access, or discard them by rejoining.",
                    info.role.label(),
                    dirty.len()
                );
                if let Some(state) = self
                    .data
                    .team_vaults
                    .iter_mut()
                    .find(|v| v.vault_id == vault_id)
                {
                    state.push_blocked = Some(message.clone());
                }
                notices.push(message);
                break;
            }
            let mut merged_conflict = false;
            let mut push_failed = false;
            for batch in dirty.chunks(200) {
                let records: Vec<RecordEnvelope> = batch
                    .iter()
                    .map(|(id, kind, json)| {
                        let base_revision = self
                            .data
                            .team_vault(vault_id)
                            .and_then(|s| s.records.get(id))
                            .map(|r| r.revision)
                            .unwrap_or(0);
                        encrypt_envelope_with(
                            &key,
                            vault_id,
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
                let response = match client
                    .push(
                        &token,
                        &PushRequest {
                            vault_id,
                            records,
                            key_epoch: Some(info.key_epoch),
                        },
                    )
                    .await
                {
                    Ok(response) => response,
                    Err(ClientError::Http { status, message })
                        if status == 403 || status == 409 =>
                    {
                        // Downgraded or rotated between list and
                        // push: keep the edits, say why, stop.
                        let blocked = format!(
                            "Changes could not be pushed ({message}). They are kept \
                             on this device and will retry on the next sync."
                        );
                        if let Some(state) = self
                            .data
                            .team_vaults
                            .iter_mut()
                            .find(|v| v.vault_id == vault_id)
                        {
                            state.push_blocked = Some(blocked.clone());
                        }
                        notices.push(blocked);
                        push_failed = true;
                        break;
                    }
                    Err(e) => return Err(map_client_err(e)),
                };
                for outcome in response.outcomes {
                    match outcome {
                        PushOutcome::Accepted { id, revision } => {
                            pushed += 1;
                            if let Some(state) = self
                                .data
                                .team_vaults
                                .iter_mut()
                                .find(|v| v.vault_id == vault_id)
                            {
                                state.records.insert(
                                    id,
                                    RecordSyncState {
                                        kind: kinds[&id],
                                        revision,
                                        base: pushed_json[&id].clone(),
                                    },
                                );
                                state.push_blocked = None;
                            }
                        }
                        PushOutcome::Conflict { id, server } => {
                            let remote = decrypt_envelope(&key, &server)?;
                            if !merge_remote_in(
                                &mut self.data,
                                scope,
                                id,
                                kinds[&id],
                                remote,
                                server.revision,
                            ) {
                                merged_conflict = true;
                            }
                        }
                    }
                }
            }
            if push_failed {
                break;
            }
            if !merged_conflict && dirty_records_in(&self.data, scope).is_empty() {
                continue;
            }
        }
        Ok((pushed, pulled, notices))
    }

    /// Create a team vault owned by this account and push its
    /// encrypted meta record (the name never reaches the server).
    pub async fn create_team_vault(&mut self, name: &str) -> Result<Uuid> {
        let name = name.trim();
        if name.is_empty() {
            return Err(SyncError::Invalid("team vault name is required".into()));
        }
        let token = self.token()?;
        let client = self.client()?;
        let (keypair, _created) = self.ensure_sharing_key_published().await?;
        let vault_id = Uuid::new_v4();
        let team_key = SecretKey::generate();
        let context = member_wrap_context(vault_id, 1, self.account_id()?);
        let wrapped_key = wrap_vault_key_for_member(&team_key, &keypair.public_key_b64(), &context)
            .map_err(|e| SyncError::Invalid(e.to_string()))?;
        let info = client
            .create_team_vault(
                &token,
                &CreateTeamVaultRequest {
                    vault_id,
                    wrapped_key,
                },
            )
            .await
            .map_err(map_client_err)?;
        self.data.team_vaults.push(TeamVaultState {
            vault_id,
            name: name.to_string(),
            created_at: Utc::now(),
            role: Role::Owner,
            key_epoch: 1,
            last_revision: 0,
            members: info.members.clone(),
            records: BTreeMap::new(),
            conflicts: Vec::new(),
            push_blocked: None,
        });
        // Push the meta record (and anything already shared in).
        self.sync_one_team_vault(&keypair, &info).await?;
        Ok(vault_id)
    }

    /// Invite an account by email. The current team key is wrapped
    /// for the invitee's sharing public key here; the server holds
    /// the blob until they accept.
    pub async fn invite_member(&mut self, vault_id: Uuid, email: &str, role: Role) -> Result<()> {
        let email = email.trim().to_lowercase();
        if email.is_empty() {
            return Err(SyncError::Invalid("invite email is required".into()));
        }
        let state = self
            .data
            .team_vault(vault_id)
            .ok_or_else(|| SyncError::Invalid("team vault not found on this device".into()))?;
        if !state.role.can_assign(None, role) {
            return Err(SyncError::Invalid(format!(
                "your role ({}) cannot invite a member as {}",
                state.role.label(),
                role.label()
            )));
        }
        let token = self.token()?;
        let client = self.client()?;
        let (keypair, _created) = self.ensure_sharing_key_published().await?;
        let invitee = client
            .sharing_key_for_email(&token, &email)
            .await
            .map_err(map_client_err)?;
        let info = client
            .team_vault(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        let team_key = self.unwrap_team_key(&keypair, &info)?;
        let context = member_wrap_context(vault_id, info.key_epoch, invitee.account_id);
        let wrapped_key = wrap_vault_key_for_member(&team_key, &invitee.public_key_b64, &context)
            .map_err(|e| SyncError::Invalid(e.to_string()))?;
        let info = client
            .invite_member(
                &token,
                vault_id,
                &InviteMemberRequest {
                    email,
                    role,
                    wrapped_key,
                },
            )
            .await
            .map_err(map_client_err)?;
        self.update_members_cache(&info);
        Ok(())
    }

    fn update_members_cache(&mut self, info: &TeamVaultInfo) {
        if let Some(state) = self
            .data
            .team_vaults
            .iter_mut()
            .find(|v| v.vault_id == info.vault_id)
        {
            state.members = info.members.clone();
            state.role = info.role;
            state.key_epoch = info.key_epoch;
        }
    }

    /// Accept a pending invite, then pull the vault's records.
    pub async fn accept_invite(&mut self, vault_id: Uuid) -> Result<()> {
        let token = self.token()?;
        let client = self.client()?;
        client
            .accept_invite(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        self.data.team_invites.retain(|i| i.vault_id != vault_id);
        self.sync_team().await?;
        Ok(())
    }

    /// Decline a pending invite. The wrapped key was never
    /// released, so nothing needs rotating.
    pub async fn decline_invite(&mut self, vault_id: Uuid) -> Result<()> {
        let token = self.token()?;
        let client = self.client()?;
        client
            .decline_invite(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        self.data.team_invites.retain(|i| i.vault_id != vault_id);
        Ok(())
    }

    pub async fn change_member_role(
        &mut self,
        vault_id: Uuid,
        account_id: Uuid,
        role: Role,
    ) -> Result<()> {
        let state = self
            .data
            .team_vault(vault_id)
            .ok_or_else(|| SyncError::Invalid("team vault not found on this device".into()))?;
        let target = state
            .members
            .iter()
            .find(|m| m.account_id == account_id)
            .ok_or_else(|| SyncError::Invalid("member not found".into()))?;
        if !state.role.can_assign(Some(target.role), role) {
            return Err(SyncError::Invalid(format!(
                "your role ({}) cannot change {} from {} to {}",
                state.role.label(),
                target.email,
                target.role.label(),
                role.label()
            )));
        }
        let token = self.token()?;
        let client = self.client()?;
        let info = client
            .change_member_role(&token, vault_id, account_id, role)
            .await
            .map_err(map_client_err)?;
        self.update_members_cache(&info);
        Ok(())
    }

    /// Cancel a pending invite (no rotation needed).
    pub async fn cancel_invite(&mut self, vault_id: Uuid, account_id: Uuid) -> Result<()> {
        let token = self.token()?;
        let client = self.client()?;
        let info = client
            .cancel_invite(&token, vault_id, account_id)
            .await
            .map_err(map_client_err)?;
        self.update_members_cache(&info);
        Ok(())
    }

    /// Remove an active member and rotate the vault key.
    ///
    /// Syncs first so the local record set is complete and clean
    /// (pending edits/conflicts abort the removal rather than being
    /// swept into the rotation), then re-encrypts every live record
    /// under a fresh key and wraps it for every remaining member.
    /// The server applies records + epoch + wraps + membership
    /// deletion atomically; a concurrent edit aborts with a
    /// conflict the caller can retry after refreshing.
    pub async fn remove_member(&mut self, vault_id: Uuid, account_id: Uuid) -> Result<()> {
        let state = self
            .data
            .team_vault(vault_id)
            .ok_or_else(|| SyncError::Invalid("team vault not found on this device".into()))?;
        let target = state
            .members
            .iter()
            .find(|m| m.account_id == account_id)
            .cloned()
            .ok_or_else(|| SyncError::Invalid("member not found".into()))?;
        if target.status != MemberStatus::Active {
            return Err(SyncError::Invalid(
                "pending invites are cancelled, not removed with rotation".into(),
            ));
        }
        if !state.role.can_remove(target.role) {
            return Err(SyncError::Invalid(format!(
                "your role ({}) cannot remove {} ({})",
                state.role.label(),
                target.email,
                target.role.label()
            )));
        }
        // Complete + clean local state before rotating.
        self.sync_team().await?;
        let scope = RecordScope::Team(vault_id);
        if !dirty_records_in(&self.data, scope).is_empty() {
            return Err(SyncError::Invalid(
                "this vault has unsynced changes; sync and resolve them before \
                 removing a member"
                    .into(),
            ));
        }
        let state = self
            .data
            .team_vault(vault_id)
            .ok_or_else(|| SyncError::Invalid("team vault disappeared during sync".into()))?;
        if !state.conflicts.is_empty() {
            return Err(SyncError::Invalid(
                "resolve this vault's sync conflicts before removing a member".into(),
            ));
        }

        let token = self.token()?;
        let device_id = self.device_id()?;
        let client = self.client()?;
        let (keypair, _created) = self.ensure_sharing_key_published().await?;
        let info = client
            .team_vault(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        // The old key is not needed to re-encrypt (plaintext JSON
        // is local), but unwrapping proves this device holds the
        // current epoch before it replaces it.
        let _old_key = self.unwrap_team_key(&keypair, &info)?;
        let new_epoch = info.key_epoch + 1;
        let new_key = SecretKey::generate();

        let state = self.data.team_vault(vault_id).expect("state checked above");
        let records: Vec<RecordEnvelope> = records_in_scope(&self.data, scope)
            .into_iter()
            .map(|(id, kind, json)| {
                let base_revision = state.records.get(&id).map(|r| r.revision).unwrap_or(0);
                encrypt_envelope_with(
                    &new_key,
                    vault_id,
                    id,
                    kind,
                    Some(&json),
                    base_revision,
                    device_id,
                )
            })
            .collect();
        let mut wrapped_keys = Vec::new();
        for member in info.members.iter().filter(|m| m.account_id != account_id) {
            let public_key = member.public_key_b64.as_deref().ok_or_else(|| {
                SyncError::Invalid(format!(
                    "{} has no sharing key published, so the rotated key cannot \
                     be wrapped for them",
                    member.email
                ))
            })?;
            let context = member_wrap_context(vault_id, new_epoch, member.account_id);
            wrapped_keys.push(MemberKeyWrap {
                account_id: member.account_id,
                wrapped_key: wrap_vault_key_for_member(&new_key, public_key, &context)
                    .map_err(|e| SyncError::Invalid(e.to_string()))?,
            });
        }
        let response = client
            .remove_member(
                &token,
                vault_id,
                account_id,
                &RemoveMemberRequest {
                    new_epoch,
                    wrapped_keys,
                    records,
                },
            )
            .await
            .map_err(map_client_err)?;
        // Local bookkeeping follows the rotation: same plaintext
        // bases, new revisions and epoch, member gone.
        if let Some(state) = self
            .data
            .team_vaults
            .iter_mut()
            .find(|v| v.vault_id == vault_id)
        {
            state.key_epoch = response.key_epoch;
            state.last_revision = response.vault_revision;
            state.members.retain(|m| m.account_id != account_id);
            state.push_blocked = None;
            for revision in &response.revisions {
                if let Some(record) = state.records.get_mut(&revision.id) {
                    record.revision = revision.revision;
                }
            }
        }
        Ok(())
    }

    /// Share a personal host into a team vault (copy) and push it.
    pub async fn share_host(&mut self, vault_id: Uuid, host_id: Uuid) -> Result<Uuid> {
        let shared_id = self
            .data
            .share_host_to_team(vault_id, host_id)
            .map_err(|e| SyncError::Invalid(e.to_string()))?;
        self.sync_team().await?;
        Ok(shared_id)
    }

    /// Refresh team vaults/invites/members and sync deltas (the
    /// Settings "Refresh" action). Returns human notices.
    pub async fn refresh_team(&mut self) -> Result<Vec<String>> {
        let outcome = self.sync_team().await?;
        Ok(outcome.notices)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{HostDraft, IdentityAuthDraft, IdentityDraft};
    use crate::sync::{AdoptRequest, SignInOutcome, adopt_remote_vault};
    use crate::{UnlockedVault, create_vault};
    use std::path::{Path, PathBuf};
    use veyhost_sync::client::SyncClient;
    use veyhost_sync::member_wrap_context;
    use veyhost_vault::{SharingKeypair, unwrap_vault_key_for_member};

    const OWNER_MASTER: &str = "owner-master-1";
    const MEMBER_MASTER: &str = "member-master-1";
    const ACCOUNT_PW: &str = "account-password-1";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "veyhost-team-test-{name}-{}-{}",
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

    fn apply(vault: &mut UnlockedVault, snapshot: SyncSnapshot) {
        vault.data = snapshot.data;
        vault.save().unwrap();
    }

    async fn sign_in(vault: &mut UnlockedVault, url: &str, email: &str, device: &str) {
        let mut snapshot = SyncSnapshot::new(vault);
        let outcome = snapshot
            .sign_in(true, url, email, ACCOUNT_PW, device)
            .await
            .unwrap();
        assert!(matches!(outcome, SignInOutcome::Synced(_)), "{outcome:?}");
        apply(vault, snapshot);
    }

    async fn sync(vault: &mut UnlockedVault) -> crate::SyncReport {
        let mut snapshot = SyncSnapshot::new(vault);
        let report = snapshot.sync_now().await.unwrap();
        assert!(report.team_error.is_none(), "{report:?}");
        apply(vault, snapshot);
        report
    }

    /// The account's current team key, unwrapped the way the
    /// engine does it — used to prove the pre-rotation key cannot
    /// decrypt post-rotation records.
    async fn current_team_key(vault: &UnlockedVault, url: &str, vault_id: Uuid) -> SecretKey {
        let client = SyncClient::new(url).unwrap();
        let token = vault.data.sync.token.as_deref().unwrap();
        let info = client.team_vault(token, vault_id).await.unwrap();
        let identity = vault.data.team_identity.as_ref().unwrap();
        let keypair = SharingKeypair::from_secret_b64(&identity.secret_b64).unwrap();
        let context = member_wrap_context(
            vault_id,
            info.key_epoch,
            vault.data.sync.account_id.unwrap(),
        );
        unwrap_vault_key_for_member(&keypair, info.wrapped_key.as_ref().unwrap(), &context).unwrap()
    }

    /// Full two-account flow against the real server: owner shares
    /// a host, Viewer cannot edit (data layer + raw server push),
    /// Editor can, removal rotates the key so the removed member
    /// cannot decrypt new records, and the server DB holds no
    /// plaintext.
    #[tokio::test]
    async fn two_accounts_share_edit_and_rotate_on_removal() {
        let dir = temp_dir("two-accounts");
        let server_db = dir.join("server.db");
        let url = spawn_server(&server_db).await;

        // Owner: vault with a host + identity, registered + synced
        // (sharing identity created and published by sync).
        let (mut owner, _recovery) =
            create_vault(&dir.join("owner/vault.json"), OWNER_MASTER).unwrap();
        let identity_id = owner
            .data
            .add_identity(&IdentityDraft {
                name: "deploy".into(),
                username: "deploy".into(),
                auth: IdentityAuthDraft::Password {
                    password: "team-ssh-secret".into(),
                },
            })
            .unwrap();
        let host_id = owner
            .data
            .add_host(&HostDraft {
                name: "api-prod-01".into(),
                hostname: "secret-team-host.example.internal".into(),
                port: "2222".into(),
                username: "deploy".into(),
                group: "Production".into(),
                tags: "web".into(),
                identity_id: Some(identity_id),
            })
            .unwrap();
        owner.save().unwrap();
        sign_in(&mut owner, &url, "owner@example.com", "owner-laptop").await;
        assert!(owner.data.team_identity.is_some());

        // Member: own account/vault, registered + synced so their
        // sharing key is published and they can be invited.
        let (mut member, _recovery) =
            create_vault(&dir.join("member/vault.json"), MEMBER_MASTER).unwrap();
        member.save().unwrap();
        sign_in(&mut member, &url, "member@example.com", "member-laptop").await;
        assert!(member.data.team_vaults.is_empty());
        assert!(member.data.team_invites.is_empty());

        // Owner creates the team vault, shares the host (copy),
        // invites the member as Viewer.
        let mut snapshot = SyncSnapshot::new(&owner);
        let team_id = snapshot
            .create_team_vault("Production servers")
            .await
            .unwrap();
        let shared_host_id = snapshot.share_host(team_id, host_id).await.unwrap();
        snapshot
            .invite_member(team_id, "member@example.com", Role::Viewer)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        assert_eq!(owner.data.team_hosts(team_id).len(), 1);
        // Personal original is untouched and still personal.
        assert_eq!(
            owner.data.host(host_id).unwrap().vault_id,
            owner.data.vault.id
        );

        // Before accepting: invite visible, no records, no key.
        sync(&mut member).await;
        assert_eq!(member.data.team_invites.len(), 1);
        assert_eq!(member.data.team_invites[0].role, Role::Viewer);
        assert_eq!(
            member.data.team_invites[0].invited_by_email.as_deref(),
            Some("owner@example.com")
        );
        assert!(member.data.team_hosts(team_id).is_empty());
        let client = SyncClient::new(&url).unwrap();
        let member_token = member.data.sync.token.clone().unwrap();
        let member_device = member.data.sync.device_id.unwrap();
        let err = client
            .pull(
                &member_token,
                &PullRequest {
                    vault_id: team_id,
                    since_revision: 0,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Http { status: 403, .. }),
            "invited member must not pull records: {err}"
        );

        // Accept: shared host + identity appear, name decrypts.
        let mut snapshot = SyncSnapshot::new(&member);
        snapshot.accept_invite(team_id).await.unwrap();
        apply(&mut member, snapshot);
        let state = member.data.team_vault(team_id).unwrap();
        assert_eq!(state.name, "Production servers");
        assert_eq!(state.role, Role::Viewer);
        let shared = member.data.host(shared_host_id).unwrap();
        assert_eq!(shared.hostname, "secret-team-host.example.internal");
        let shared_identity = member.data.identity(shared.identity_id).unwrap();
        match &shared_identity.auth {
            veyhost_core::AuthMethod::Password { password } => {
                assert_eq!(password, "team-ssh-secret")
            }
            _ => panic!("shared identity auth changed"),
        }

        // Viewer cannot edit: data layer refuses every mutation.
        let mut draft = HostDraft::from_host(&member.data, shared);
        draft.port = "2200".into();
        let err = member.data.update_host(shared_host_id, &draft).unwrap_err();
        assert!(err.to_string().contains("read-only"), "{err}");
        assert!(member.data.delete_host(shared_host_id).is_err());
        assert!(member.data.add_host_to_vault(team_id, &draft).is_err());
        assert!(!member.data.record_connection(shared_host_id, Utc::now()));
        // Viewer cannot edit: a raw push bypassing the client
        // guards is rejected by the server.
        let raw = RecordEnvelope {
            id: Uuid::new_v4(),
            vault_id: team_id,
            kind: RecordKind::Host,
            revision: 0,
            base_revision: 0,
            deleted: false,
            nonce_b64: "bm9uY2U=".into(),
            ciphertext_b64: "Y2lwaGVydGV4dA==".into(),
            updated_at: Utc::now(),
            updated_by_device: member_device,
        };
        let err = client
            .push(
                &member_token,
                &PushRequest {
                    vault_id: team_id,
                    records: vec![raw],
                    key_epoch: Some(1),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Http { status: 403, .. }),
            "viewer push must be rejected by the server: {err}"
        );

        // Owner promotes to Editor; member edits, owner sees it.
        let member_account = owner
            .data
            .team_vault(team_id)
            .unwrap()
            .members
            .iter()
            .find(|m| m.email == "member@example.com")
            .unwrap()
            .account_id;
        let mut snapshot = SyncSnapshot::new(&owner);
        snapshot
            .change_member_role(team_id, member_account, Role::Editor)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        sync(&mut member).await;
        assert_eq!(member.data.team_vault(team_id).unwrap().role, Role::Editor);
        let shared = member.data.host(shared_host_id).unwrap().clone();
        let mut draft = HostDraft::from_host(&member.data, &shared);
        draft.port = "2200".into();
        member.data.update_host(shared_host_id, &draft).unwrap();
        member.save().unwrap();
        sync(&mut member).await;
        sync(&mut owner).await;
        assert_eq!(owner.data.host(shared_host_id).unwrap().port, 2200);

        // Capture the pre-rotation team key, then remove the
        // member: rotation to epoch 2.
        let old_key = current_team_key(&owner, &url, team_id).await;
        let mut snapshot = SyncSnapshot::new(&owner);
        snapshot
            .remove_member(team_id, member_account)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        assert_eq!(owner.data.team_vault(team_id).unwrap().key_epoch, 2);
        assert_eq!(owner.data.team_vault(team_id).unwrap().members.len(), 1);

        // Owner writes a new record after rotation.
        let new_host_id = owner
            .data
            .add_host_to_vault(
                team_id,
                &HostDraft {
                    name: "db-after-rotation".into(),
                    hostname: "db-secret.example.internal".into(),
                    port: "22".into(),
                    username: "deploy".into(),
                    group: String::new(),
                    tags: String::new(),
                    identity_id: None,
                },
            )
            .unwrap();
        owner.save().unwrap();
        sync(&mut owner).await;

        // Removed member: sync purges the local copy with a
        // notice, server refuses pull, and the old key cannot
        // decrypt records written after rotation (nor the
        // re-encrypted shared host).
        let report = sync(&mut member).await;
        assert!(member.data.team_vault(team_id).is_none());
        assert!(member.data.host(shared_host_id).is_none());
        assert!(
            report
                .team_notices
                .iter()
                .any(|n| n.contains("no longer a member")),
            "{report:?}"
        );
        let err = client
            .pull(
                &member_token,
                &PullRequest {
                    vault_id: team_id,
                    since_revision: 0,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Http { status: 403, .. }),
            "{err}"
        );

        let owner_token = owner.data.sync.token.clone().unwrap();
        let pull = client
            .pull(
                &owner_token,
                &PullRequest {
                    vault_id: team_id,
                    since_revision: 0,
                },
            )
            .await
            .unwrap();
        assert_eq!(pull.key_epoch, Some(2));
        for envelope in pull.records.iter().filter(|r| !r.deleted) {
            assert!(
                decrypt_envelope(&old_key, envelope).is_err(),
                "old key decrypted a post-rotation record ({:?})",
                envelope.kind
            );
        }
        let new_key = current_team_key(&owner, &url, team_id).await;
        let new_envelope = pull.records.iter().find(|r| r.id == new_host_id).unwrap();
        let json = decrypt_envelope(&new_key, new_envelope).unwrap().unwrap();
        assert_eq!(json["hostname"], "db-secret.example.internal");

        // Re-invite + decline needs no rotation; re-invite +
        // cancel likewise. Epoch stays 2.
        let mut snapshot = SyncSnapshot::new(&owner);
        snapshot
            .invite_member(team_id, "member@example.com", Role::Viewer)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        sync(&mut member).await;
        assert_eq!(member.data.team_invites.len(), 1);
        let mut snapshot = SyncSnapshot::new(&member);
        snapshot.decline_invite(team_id).await.unwrap();
        apply(&mut member, snapshot);
        assert!(member.data.team_invites.is_empty());

        let mut snapshot = SyncSnapshot::new(&owner);
        snapshot
            .invite_member(team_id, "member@example.com", Role::Editor)
            .await
            .unwrap();
        snapshot
            .cancel_invite(team_id, member_account)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        sync(&mut member).await;
        assert!(member.data.team_invites.is_empty());
        sync(&mut owner).await;
        assert_eq!(owner.data.team_vault(team_id).unwrap().key_epoch, 2);
        assert_eq!(owner.data.team_vault(team_id).unwrap().members.len(), 1);

        // Owner's second device: adopts the personal vault (the
        // sharing identity record travels with it) and can unwrap
        // the team key without any re-invite.
        let owner2_path = dir.join("owner2/vault.json");
        let (owner2, _recovery) = create_vault(&owner2_path, "owner2-master-1").unwrap();
        owner2.save().unwrap();
        let mut snapshot = SyncSnapshot::new(&owner2);
        let outcome = snapshot
            .sign_in(
                false,
                &url,
                "owner@example.com",
                ACCOUNT_PW,
                "owner-desktop",
            )
            .await
            .unwrap();
        let SignInOutcome::RemoteVaultExists(remote) = outcome else {
            panic!("second device must adopt the personal vault");
        };
        let mut owner2 = adopt_remote_vault(AdoptRequest {
            path: &owner2_path,
            server_url: &url,
            email: "owner@example.com",
            account_id: snapshot.data.sync.account_id.unwrap(),
            token: snapshot.data.sync.token.as_deref().unwrap(),
            device_id: snapshot.data.sync.device_id.unwrap(),
            device_name: "owner-desktop",
            remote: &remote,
            master_password: OWNER_MASTER,
        })
        .await
        .unwrap();
        assert!(owner2.data.team_identity.is_some());
        sync(&mut owner2).await;
        let state = owner2.data.team_vault(team_id).unwrap();
        assert_eq!(state.role, Role::Owner);
        assert_eq!(state.key_epoch, 2);
        assert_eq!(owner2.data.team_hosts(team_id).len(), 2);

        // Zero-knowledge proof over the server DB (+ WAL): no team
        // name, hostnames, host names, identity password or master
        // / account passwords. (Account emails are server-side by
        // design — they are the invite address.)
        let mut raw = std::fs::read(&server_db).unwrap();
        if let Ok(wal) = std::fs::read(dir.join("server.db-wal")) {
            raw.extend(wal);
        }
        let raw = String::from_utf8_lossy(&raw);
        for secret in [
            "Production servers",
            "secret-team-host.example.internal",
            "db-secret.example.internal",
            "api-prod-01",
            "db-after-rotation",
            "team-ssh-secret",
            OWNER_MASTER,
            MEMBER_MASTER,
            ACCOUNT_PW,
        ] {
            assert!(
                !raw.contains(secret),
                "server DB leaked plaintext: {secret}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
