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
//! a raw client. Honestly (issue #56): every active member holds
//! the same symmetric team key, so read access is cryptographic
//! but write restriction is an access rule enforced by the server
//! and honest clients, not separate cryptography — a Viewer who
//! extracts the key could forge ciphertext, and only the server's
//! role check stops it being accepted. Invites are pending until
//! accepted — the server releases neither the wrapped key nor
//! records before consent, so declining needs no rotation.
//! Removing *or demoting* an active member rotates: fresh key,
//! every live record re-encrypted, new key wrapped for the
//! remaining members (demotion: everyone, including the demoted
//! member at their new role), one atomic server transaction. The
//! old key decrypts nothing written after the rotation.
//!
//! Sharing-key recovery (issue #56): a lost sharing secret no
//! longer bricks membership. The account explicitly replaces its
//! published key (`recover_sharing_identity`); replacement alone
//! grants nothing, then an owner/admin of each vault verifies the
//! new fingerprint out-of-band and re-wraps the team key for it
//! (`rewrap_member_key`). A possibly-compromised secret is not a
//! recovery case: removal + re-invite rotates instead.
//!
//! Sharing keys come from the server, so they are pinned before
//! any team key is wrapped for them (issue #44): the first invite,
//! invite-accept or member pin shows the key's SHA-256 fingerprint
//! for explicit user confirmation (compared out-of-band with the
//! owner) and records it in the encrypted vault
//! ([`crate::data::TeamKeyPin`]). A different key for a pinned
//! account afterwards is a hard block everywhere — invite, accept,
//! rotation and sync — so a malicious server substituting its own
//! key gets a refusal, never the team key. Rotation wraps only
//! for pinned keys (and this account's own local key).

use std::collections::BTreeMap;

use chrono::Utc;
use uuid::Uuid;
use veyhost_sync::client::ClientError;
use veyhost_sync::{
    ChangeRoleRequest, CreateTeamVaultRequest, InviteMemberRequest, MemberInfo, MemberKeyWrap,
    MemberStatus, PullRequest, PushOutcome, PushRequest, RecordEnvelope, RecordKind,
    RemoveMemberRequest, RemoveMemberResponse, RewrapMemberKeyRequest, Role, TeamVaultInfo,
    member_wrap_context,
};
use veyhost_vault::{
    SecretKey, SharingKeypair, sharing_key_fingerprint, unwrap_vault_key_for_member,
    wrap_vault_key_for_member,
};

use crate::data::{TeamIdentity, TeamInvite, TeamKeyPin, TeamVaultState};
use crate::sync::{
    RecordScope, RecordSyncState, RemoteAction, Result, SyncError, SyncSnapshot,
    apply_verified_remote, check_pull_page, dirty_records_in, encrypt_envelope_with,
    envelope_error, map_client_err, merge_remote_in, records_in_scope, verify_remote,
};

/// Outcome of one team sync round, folded into `SyncReport`.
#[derive(Debug, Default)]
pub(crate) struct TeamSyncOutcome {
    pub pushed: usize,
    pub pulled: usize,
    pub notices: Vec<String>,
    pub identity_created: bool,
}

/// Whether a presented sharing key matches this device's pin
/// store (issue #44).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStatus {
    /// Never verified on this device: the user must compare the
    /// fingerprint with the key owner out-of-band and explicitly
    /// confirm before anything is wrapped for this key.
    New,
    /// Matches the pinned key for this account.
    Pinned,
    /// A different key than the pinned one (or a different account
    /// for a pinned email). Hard block: confirming the new
    /// fingerprint does *not* override this; the pin must be
    /// forgotten explicitly first, after out-of-band verification
    /// that the change is legitimate.
    Changed { pinned_fingerprint: String },
}

/// One sharing key as presented by the server, with its
/// fingerprint and pin status, for the confirmation UI. The
/// fingerprint in here is what the user confirms; the confirming
/// call re-fetches the key and refuses if the server presents a
/// different one by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberKeyCheck {
    pub account_id: Uuid,
    pub email: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub pin_status: PinStatus,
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
            .publish_sharing_key(&token, &keypair.public_key_b64(), false)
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
                 different sharing key. If your sharing secret was lost, run \
                 sharing-key recovery, then ask an owner or admin to re-wrap \
                 this vault's key for your new key."
                    .into(),
            )
        })
    }

    /// This account's own sharing-key fingerprint, to read to a
    /// teammate who is about to invite this account (issue #44).
    pub fn own_sharing_fingerprint(&self) -> Option<String> {
        self.data
            .team_identity
            .as_ref()
            .and_then(|identity| sharing_key_fingerprint(&identity.public_key_b64).ok())
    }

    /// Fingerprint + pin status for a server-presented key.
    fn key_check(
        &self,
        account_id: Uuid,
        email: &str,
        public_key_b64: &str,
    ) -> Result<MemberKeyCheck> {
        let fingerprint = sharing_key_fingerprint(public_key_b64).map_err(|_| {
            SyncError::Invalid(format!(
                "the server presented a malformed sharing key for {email}; refusing"
            ))
        })?;
        let pin_status = match self.data.team_key_pin(account_id) {
            Some(pin) if pin.public_key_b64 == public_key_b64 => PinStatus::Pinned,
            Some(pin) => PinStatus::Changed {
                pinned_fingerprint: pin.fingerprint.clone(),
            },
            None => match self
                .data
                .team_key_pins
                .iter()
                .find(|pin| pin.email.eq_ignore_ascii_case(email))
            {
                // Same email, different account id than pinned:
                // the server is pointing this email at another
                // account. Treat exactly like a key change.
                Some(pin) => PinStatus::Changed {
                    pinned_fingerprint: pin.fingerprint.clone(),
                },
                None => PinStatus::New,
            },
        };
        Ok(MemberKeyCheck {
            account_id,
            email: email.to_string(),
            public_key_b64: public_key_b64.to_string(),
            fingerprint,
            pin_status,
        })
    }

    /// The gate every wrap/accept goes through (issue #44): the
    /// key the server presents *now* must be the exact key whose
    /// fingerprint the user confirmed, and must not contradict an
    /// existing pin. Returns the check to record as a pin once the
    /// operation succeeds.
    fn verify_confirmed_key(
        &self,
        account_id: Uuid,
        email: &str,
        public_key_b64: &str,
        confirmed_fingerprint: &str,
    ) -> Result<MemberKeyCheck> {
        let check = self.key_check(account_id, email, public_key_b64)?;
        if let PinStatus::Changed { pinned_fingerprint } = &check.pin_status {
            return Err(SyncError::Invalid(format!(
                "sharing key for {email} changed: this device pinned                  {pinned_fingerprint}, but the server now presents {}.                  Blocked — nothing was wrapped or accepted. If {email}                  legitimately replaced their key, verify the new                  fingerprint with them out-of-band, forget the old pin                  in Members, and try again. Otherwise the server may                  be substituting its own key.",
                check.fingerprint
            )));
        }
        if check.fingerprint != confirmed_fingerprint.trim() {
            return Err(SyncError::Invalid(format!(
                "sharing key for {email} changed since it was shown: you                  confirmed {confirmed_fingerprint}, but the server now                  presents {}. Blocked — nothing was wrapped or accepted.                  Verify the fingerprint with {email} out-of-band and                  try again.",
                check.fingerprint
            )));
        }
        Ok(check)
    }

    fn record_pin(&mut self, check: &MemberKeyCheck) {
        if self.data.team_key_pin(check.account_id).is_none() {
            self.data.team_key_pins.push(TeamKeyPin {
                account_id: check.account_id,
                email: check.email.clone(),
                public_key_b64: check.public_key_b64.clone(),
                fingerprint: check.fingerprint.clone(),
                pinned_at: Utc::now(),
            });
        }
    }

    /// Rotation gate (issue #44): the rotated key is wrapped only
    /// for keys this device has pinned. An unpinned member blocks
    /// the rotation with instructions, a changed key blocks it as
    /// a possible substitution.
    fn require_pinned_key(
        &self,
        account_id: Uuid,
        email: &str,
        public_key_b64: &str,
    ) -> Result<()> {
        let check = self.key_check(account_id, email, public_key_b64)?;
        match check.pin_status {
            PinStatus::Pinned => Ok(()),
            PinStatus::New => Err(SyncError::Invalid(format!(
                "cannot rotate: {email}'s sharing key is not pinned on                  this device (fingerprint {}). Verify it with them                  out-of-band and pin it under Members first — the new                  vault key is only wrapped for verified keys.",
                check.fingerprint
            ))),
            PinStatus::Changed { pinned_fingerprint } => Err(SyncError::Invalid(format!(
                "cannot rotate: sharing key for {email} changed — pinned                  {pinned_fingerprint}, server now presents {}. Blocked;                  the server may be substituting its own key. Verify                  out-of-band before forgetting the old pin.",
                check.fingerprint
            ))),
        }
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
                invited_by_account_id: info.invited_by_account_id,
                invited_by_public_key_b64: info.invited_by_public_key_b64.clone(),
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

        // A pinned member whose server-presented key changed
        // blocks this vault entirely (issue #44): syncing on would
        // normalize a possible key substitution, and a later
        // rotation must never wrap for the new key. Unpinned
        // members do not block sync — no key is wrapped for them
        // here — but the UI marks them unverified.
        for member in &info.members {
            if Some(member.account_id) == self.data.sync.account_id {
                continue;
            }
            if let Some(public_key) = &member.public_key_b64 {
                let check = self.key_check(member.account_id, &member.email, public_key)?;
                if let PinStatus::Changed { pinned_fingerprint } = check.pin_status {
                    return Err(SyncError::Invalid(format!(
                        "sharing key for {} changed — pinned {pinned_fingerprint}, \
                         server now presents {}. This vault will not sync until \
                         you verify the change with them out-of-band and forget \
                         the old pin under Members.",
                        member.email, check.fingerprint
                    )));
                }
            }
        }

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
                record_format_migrated: false,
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
            // so the delta contains the re-encrypted set. Until
            // the legacy-format audit completes (issue #45), pull
            // from 0 so no v1 record hides behind `last_revision`.
            let mut pull_since = {
                let state = self.data.team_vault(vault_id).expect("state exists");
                if state.record_format_migrated {
                    state.last_revision
                } else {
                    0
                }
            };
            loop {
                let last_revision = self
                    .data
                    .team_vault(vault_id)
                    .map(|s| s.last_revision)
                    .unwrap_or(0);
                let pull = client
                    .pull(
                        &token,
                        &PullRequest {
                            vault_id,
                            since_revision: pull_since,
                        },
                    )
                    .await
                    .map_err(map_client_err)?;
                let highest = check_pull_page(last_revision, pull.vault_revision, &pull.records)?;
                if pull.records.iter().any(|r| r.revision <= pull_since) {
                    return Err(envelope_error(
                        "sync server replayed already-applied records; refusing to sync".into(),
                    ));
                }
                for envelope in &pull.records {
                    let action = verify_remote(&self.data, scope, &key, envelope)?;
                    let applied = matches!(action, RemoteAction::Apply(_));
                    let conflict = apply_verified_remote(&mut self.data, scope, envelope, action);
                    if conflict {
                        // merge_remote_in recorded it; count via notices below.
                    } else if applied && envelope.updated_by_device != device_id {
                        pulled += 1;
                    }
                }
                let state = self
                    .data
                    .team_vaults
                    .iter_mut()
                    .find(|v| v.vault_id == vault_id)
                    .expect("state exists");
                if pull.has_more {
                    if highest <= pull_since {
                        return Err(envelope_error(
                            "sync server pull made no progress; refusing to sync".into(),
                        ));
                    }
                    pull_since = highest;
                    state.last_revision = state.last_revision.max(highest);
                } else {
                    state.last_revision = pull.vault_revision;
                    state.record_format_migrated = true;
                }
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
                let last_revision = self
                    .data
                    .team_vault(vault_id)
                    .map(|s| s.last_revision)
                    .unwrap_or(0);
                if response.vault_revision < last_revision {
                    return Err(envelope_error(
                        "sync server rolled this vault back during push; refusing".into(),
                    ));
                }
                let mut seen_outcomes = std::collections::BTreeSet::new();
                for outcome in response.outcomes {
                    let outcome_id = match &outcome {
                        PushOutcome::Accepted { id, .. } => *id,
                        PushOutcome::Conflict { id, .. } => *id,
                    };
                    if !kinds.contains_key(&outcome_id) || !seen_outcomes.insert(outcome_id) {
                        return Err(envelope_error(
                            "sync server answered for a record that was not pushed; \
                             refusing"
                                .into(),
                        ));
                    }
                    match outcome {
                        PushOutcome::Accepted { id, revision } => {
                            let known_revision = self
                                .data
                                .team_vault(vault_id)
                                .and_then(|s| s.records.get(&id))
                                .map(|r| r.revision)
                                .unwrap_or(0);
                            if revision <= known_revision || revision > response.vault_revision {
                                return Err(envelope_error(format!(
                                    "sync server assigned an impossible revision \
                                     ({revision}) to a pushed record; refusing"
                                )));
                            }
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
                                        needs_reencrypt: false,
                                    },
                                );
                                state.push_blocked = None;
                            }
                        }
                        PushOutcome::Conflict { id, server } => {
                            if server.id != id {
                                return Err(envelope_error(
                                    "sync server conflict answer names a different \
                                     record; refusing"
                                        .into(),
                                ));
                            }
                            let action = verify_remote(&self.data, scope, &key, &server)?;
                            match action {
                                RemoteAction::Apply(json) => {
                                    if !merge_remote_in(
                                        &mut self.data,
                                        scope,
                                        id,
                                        kinds[&id],
                                        json,
                                        server.revision,
                                    ) {
                                        merged_conflict = true;
                                    }
                                }
                                _ => {
                                    return Err(envelope_error(
                                        "sync server reported a conflict with the \
                                         record this device already has; refusing"
                                            .into(),
                                    ));
                                }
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
            record_format_migrated: false,
        });
        // Push the meta record (and anything already shared in).
        self.sync_one_team_vault(&keypair, &info).await?;
        Ok(vault_id)
    }

    fn check_can_invite(&self, vault_id: Uuid, role: Role) -> Result<()> {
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
        Ok(())
    }

    /// Step 1 of inviting (issue #44): fetch the invitee's sharing
    /// key from the server and return its fingerprint + pin status
    /// for explicit user confirmation. Nothing is wrapped yet; a
    /// malicious server can present any key here, which is exactly
    /// why the user compares the fingerprint out-of-band.
    pub async fn prepare_invite(
        &mut self,
        vault_id: Uuid,
        email: &str,
        role: Role,
    ) -> Result<MemberKeyCheck> {
        let email = email.trim().to_lowercase();
        if email.is_empty() {
            return Err(SyncError::Invalid("invite email is required".into()));
        }
        self.check_can_invite(vault_id, role)?;
        let token = self.token()?;
        let client = self.client()?;
        let _ = self.ensure_sharing_key_published().await?;
        let invitee = client
            .sharing_key_for_email(&token, &email)
            .await
            .map_err(map_client_err)?;
        self.key_check(invitee.account_id, &email, &invitee.public_key_b64)
    }

    /// Step 2 of inviting: re-fetch the invitee's key, refuse
    /// unless it is exactly the key whose fingerprint the user
    /// confirmed (and matches any existing pin), then wrap the
    /// current team key for it and pin it. The server holds the
    /// wrapped blob until the invitee accepts.
    pub async fn invite_member(
        &mut self,
        vault_id: Uuid,
        email: &str,
        role: Role,
        confirmed_fingerprint: &str,
    ) -> Result<()> {
        let email = email.trim().to_lowercase();
        if email.is_empty() {
            return Err(SyncError::Invalid("invite email is required".into()));
        }
        self.check_can_invite(vault_id, role)?;
        let token = self.token()?;
        let client = self.client()?;
        let (keypair, _created) = self.ensure_sharing_key_published().await?;
        let invitee = client
            .sharing_key_for_email(&token, &email)
            .await
            .map_err(map_client_err)?;
        // Hard gate before any wrapping (issue #44).
        let check = self.verify_confirmed_key(
            invitee.account_id,
            &email,
            &invitee.public_key_b64,
            confirmed_fingerprint,
        )?;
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
        self.record_pin(&check);
        self.update_members_cache(&info);
        Ok(())
    }

    /// Step 1 of pinning an existing member (issue #44): their
    /// server-presented key + fingerprint, for confirmation.
    /// Needed before a rotation can wrap for a member this device
    /// did not invite itself.
    pub async fn prepare_pin_member_key(
        &mut self,
        vault_id: Uuid,
        account_id: Uuid,
    ) -> Result<MemberKeyCheck> {
        let token = self.token()?;
        let client = self.client()?;
        let info = client
            .team_vault(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        let member = info
            .members
            .iter()
            .find(|m| m.account_id == account_id)
            .ok_or_else(|| SyncError::Invalid("member not found".into()))?;
        let public_key = member.public_key_b64.as_deref().ok_or_else(|| {
            SyncError::Invalid(format!("{} has no sharing key published", member.email))
        })?;
        self.key_check(member.account_id, &member.email, public_key)
    }

    /// Step 2 of pinning an existing member: re-fetch and pin only
    /// the exact confirmed key.
    pub async fn pin_member_key(
        &mut self,
        vault_id: Uuid,
        account_id: Uuid,
        confirmed_fingerprint: &str,
    ) -> Result<()> {
        let check = self.prepare_pin_member_key(vault_id, account_id).await?;
        let verified = self.verify_confirmed_key(
            check.account_id,
            &check.email,
            &check.public_key_b64,
            confirmed_fingerprint,
        )?;
        self.record_pin(&verified);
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

    /// Step 1 of accepting an invite (issue #44): the inviter's
    /// server-presented sharing key + fingerprint, for explicit
    /// confirmation against what the inviter reads out-of-band.
    /// Refuses when the server does not identify the inviter's key
    /// (older server) instead of skipping the check.
    pub async fn prepare_accept_invite(&mut self, vault_id: Uuid) -> Result<MemberKeyCheck> {
        let token = self.token()?;
        let client = self.client()?;
        let list = client
            .list_team_vaults(&token)
            .await
            .map_err(map_client_err)?;
        let info = list
            .vaults
            .iter()
            .find(|info| info.vault_id == vault_id && info.status == MemberStatus::Invited)
            .ok_or_else(|| SyncError::Invalid("no pending invite for this vault".into()))?;
        let (Some(account_id), Some(public_key), Some(email)) = (
            info.invited_by_account_id,
            info.invited_by_public_key_b64.as_deref(),
            info.invited_by_email.as_deref(),
        ) else {
            return Err(SyncError::Invalid(
                "the server did not identify the inviter's sharing key, so it                  cannot be verified. Refusing to accept — the sync server                  may need updating."
                    .into(),
            ));
        };
        self.key_check(account_id, email, public_key)
    }

    /// Step 2 of accepting: re-fetch the inviter's key, refuse
    /// unless it is exactly the confirmed/pinned key, pin it, then
    /// accept and pull the vault's records.
    pub async fn accept_invite(
        &mut self,
        vault_id: Uuid,
        confirmed_fingerprint: &str,
    ) -> Result<()> {
        let check = self.prepare_accept_invite(vault_id).await?;
        let verified = self.verify_confirmed_key(
            check.account_id,
            &check.email,
            &check.public_key_b64,
            confirmed_fingerprint,
        )?;
        let token = self.token()?;
        let client = self.client()?;
        client
            .accept_invite(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        self.record_pin(&verified);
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

    /// Change a member's role. Demoting an active member rotates
    /// the team key (issue #56): they already hold the current
    /// key, so the new epoch is wrapped for every member
    /// including them at their new role, and their old key
    /// decrypts nothing written after the demotion beyond what
    /// the server serves their new role. Promotions and invited
    /// members need no rotation.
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
            .cloned()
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
        // Local member cache may still show the target as invited
        // (they accepted since our last sync); refresh before
        // deciding whether this is an active demotion, or the
        // server would rightly refuse a rotation-less demotion.
        let target = if role < target.role {
            self.sync_team().await?;
            self.data
                .team_vault(vault_id)
                .and_then(|state| {
                    state
                        .members
                        .iter()
                        .find(|m| m.account_id == account_id)
                        .cloned()
                })
                .ok_or_else(|| SyncError::Invalid("member not found".into()))?
        } else {
            target
        };
        let demotion = target.status == MemberStatus::Active && role < target.role;
        let rotation = if demotion {
            Some(self.build_rotation(vault_id, |_| true).await?)
        } else {
            None
        };
        let (rotation_request, rotation_bases) = match rotation {
            Some((request, bases)) => (Some(request), bases),
            None => (None, BTreeMap::new()),
        };
        let new_epoch = rotation_request.as_ref().map(|r| r.new_epoch);
        let token = self.token()?;
        let client = self.client()?;
        let response = client
            .change_member_role(
                &token,
                vault_id,
                account_id,
                &ChangeRoleRequest {
                    role,
                    rotation: rotation_request,
                },
            )
            .await
            .map_err(map_client_err)?;
        if let (Some(new_epoch), Some(rotation)) = (new_epoch, &response.rotation) {
            self.validate_rotation_response(vault_id, rotation, &rotation_bases, new_epoch)?;
            self.apply_rotation_bookkeeping(vault_id, rotation);
        } else if demotion {
            return Err(envelope_error(
                "sync server demoted without rotating the key; refresh before \
                 trusting this vault"
                    .into(),
            ));
        }
        self.update_members_cache(&response.info);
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
        let (request, rotation_bases) = self
            .build_rotation(vault_id, |member| member.account_id != account_id)
            .await?;
        let new_epoch = request.new_epoch;
        let token = self.token()?;
        let client = self.client()?;
        let response = client
            .remove_member(&token, vault_id, account_id, &request)
            .await
            .map_err(map_client_err)?;
        self.validate_rotation_response(vault_id, &response, &rotation_bases, new_epoch)?;
        self.apply_rotation_bookkeeping(vault_id, &response);
        if let Some(state) = self
            .data
            .team_vaults
            .iter_mut()
            .find(|v| v.vault_id == vault_id)
        {
            state.members.retain(|m| m.account_id != account_id);
        }
        Ok(())
    }

    /// Build a rotation payload: sync to a complete clean state,
    /// re-encrypt every record (tombstones included) under a fresh
    /// key, wrap it for the members `wrap_for` selects. Only
    /// pinned sharing keys receive the new key (issue #44); our
    /// own copy wraps for the local identity, never for whatever
    /// key the server lists for us.
    async fn build_rotation(
        &mut self,
        vault_id: Uuid,
        wrap_for: impl Fn(&MemberInfo) -> bool,
    ) -> Result<(RemoveMemberRequest, BTreeMap<Uuid, u64>)> {
        self.sync_team().await?;
        let scope = RecordScope::Team(vault_id);
        if !dirty_records_in(&self.data, scope).is_empty() {
            return Err(SyncError::Invalid(
                "this vault has unsynced changes; sync and resolve them before \
                 rotating its key"
                    .into(),
            ));
        }
        let state = self
            .data
            .team_vault(vault_id)
            .ok_or_else(|| SyncError::Invalid("team vault disappeared during sync".into()))?;
        if !state.conflicts.is_empty() {
            return Err(SyncError::Invalid(
                "resolve this vault's sync conflicts before rotating its key".into(),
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
        let mut records: Vec<RecordEnvelope> = records_in_scope(&self.data, scope)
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
        // Authenticated tombstones rotate too (issue #45): left
        // under the old key, nobody could verify the delete after
        // rotation. The server requires the exact stored set.
        for (id, record_state) in &state.records {
            if record_state.base.is_none() && !records.iter().any(|r| r.id == *id) {
                records.push(encrypt_envelope_with(
                    &new_key,
                    vault_id,
                    *id,
                    record_state.kind,
                    None,
                    record_state.revision,
                    device_id,
                ));
            }
        }
        let rotation_bases: BTreeMap<Uuid, u64> =
            records.iter().map(|r| (r.id, r.base_revision)).collect();
        let mut wrapped_keys = Vec::new();
        for member in info.members.iter().filter(|m| wrap_for(m)) {
            let public_key = member.public_key_b64.as_deref().ok_or_else(|| {
                SyncError::Invalid(format!(
                    "{} has no sharing key published, so the rotated key cannot \
                     be wrapped for them",
                    member.email
                ))
            })?;
            let wrap_for_key = if member.account_id == self.account_id()? {
                if public_key != keypair.public_key_b64() {
                    return Err(SyncError::Invalid(
                        "the server lists a different sharing key for your own \
                         account than this device holds; rotation blocked"
                            .into(),
                    ));
                }
                keypair.public_key_b64()
            } else {
                self.require_pinned_key(member.account_id, &member.email, public_key)?;
                public_key.to_string()
            };
            let context = member_wrap_context(vault_id, new_epoch, member.account_id);
            wrapped_keys.push(MemberKeyWrap {
                account_id: member.account_id,
                wrapped_key: wrap_vault_key_for_member(&new_key, &wrap_for_key, &context)
                    .map_err(|e| SyncError::Invalid(e.to_string()))?,
            });
        }
        Ok((
            RemoveMemberRequest {
                new_epoch,
                wrapped_keys,
                records,
            },
            rotation_bases,
        ))
    }

    /// The server's answer must describe exactly the rotation we
    /// sent (issue #45): right epoch, no rollback, one new
    /// revision per record, each newer than its base.
    fn validate_rotation_response(
        &self,
        vault_id: Uuid,
        response: &RemoveMemberResponse,
        rotation_bases: &BTreeMap<Uuid, u64>,
        new_epoch: u64,
    ) -> Result<()> {
        let last_revision = self
            .data
            .team_vault(vault_id)
            .map(|s| s.last_revision)
            .unwrap_or(0);
        if response.key_epoch != new_epoch
            || response.vault_revision < last_revision
            || response.revisions.len() != rotation_bases.len()
            || response.revisions.iter().any(|revision| {
                rotation_bases
                    .get(&revision.id)
                    .is_none_or(|base| revision.revision <= *base)
                    || revision.revision > response.vault_revision
            })
        {
            return Err(envelope_error(
                "sync server answered the key rotation inconsistently; \
                 refresh before trusting this vault"
                    .into(),
            ));
        }
        Ok(())
    }

    fn apply_rotation_bookkeeping(&mut self, vault_id: Uuid, response: &RemoveMemberResponse) {
        if let Some(state) = self
            .data
            .team_vaults
            .iter_mut()
            .find(|v| v.vault_id == vault_id)
        {
            state.key_epoch = response.key_epoch;
            state.last_revision = response.vault_revision;
            state.push_blocked = None;
            for revision in &response.revisions {
                if let Some(record) = state.records.get_mut(&revision.id) {
                    record.revision = revision.revision;
                }
            }
        }
    }

    /// Sharing-key recovery (issue #56): the local sharing secret
    /// is lost (new personal vault, corrupted identity), so every
    /// wrapped team key addresses a key this account can no
    /// longer use. Generate a fresh identity and explicitly
    /// replace the published key. This alone restores nothing:
    /// an owner/admin of each team vault must verify the new
    /// fingerprint out-of-band and re-wrap that vault's key
    /// ([`Self::rewrap_member_key`]). Returns the new fingerprint
    /// to read to them. The caller must sync afterwards so the
    /// new identity record reaches the account's other devices.
    /// If the old secret may be *compromised* rather than lost,
    /// do not use this: ask to be removed and re-invited, which
    /// rotates every vault key.
    pub async fn recover_sharing_identity(&mut self) -> Result<String> {
        let keypair = SharingKeypair::generate();
        let token = self.token()?;
        let client = self.client()?;
        client
            .publish_sharing_key(&token, &keypair.public_key_b64(), true)
            .await
            .map_err(map_client_err)?;
        self.data.team_identity = Some(TeamIdentity {
            secret_b64: keypair.secret_b64(),
            public_key_b64: keypair.public_key_b64(),
        });
        sharing_key_fingerprint(&keypair.public_key_b64())
            .map_err(|e| SyncError::Invalid(e.to_string()))
    }

    /// Re-wrap this vault's current team key for a member who
    /// recovered their sharing identity (issue #56). The member's
    /// new key must be exactly the fingerprint the user confirmed
    /// out-of-band (a changed pin blocks until forgotten, #44).
    pub async fn rewrap_member_key(
        &mut self,
        vault_id: Uuid,
        account_id: Uuid,
        confirmed_fingerprint: &str,
    ) -> Result<()> {
        let state = self
            .data
            .team_vault(vault_id)
            .ok_or_else(|| SyncError::Invalid("team vault not found on this device".into()))?;
        if !state.role.can_manage_members() {
            return Err(SyncError::Invalid(
                "only an owner or admin can re-wrap a member's team key".into(),
            ));
        }
        let check = self.prepare_pin_member_key(vault_id, account_id).await?;
        let verified = self.verify_confirmed_key(
            check.account_id,
            &check.email,
            &check.public_key_b64,
            confirmed_fingerprint,
        )?;
        let token = self.token()?;
        let client = self.client()?;
        let (keypair, _created) = self.ensure_sharing_key_published().await?;
        let info = client
            .team_vault(&token, vault_id)
            .await
            .map_err(map_client_err)?;
        let team_key = self.unwrap_team_key(&keypair, &info)?;
        let context = member_wrap_context(vault_id, info.key_epoch, account_id);
        let wrapped_key = wrap_vault_key_for_member(&team_key, &verified.public_key_b64, &context)
            .map_err(|e| SyncError::Invalid(e.to_string()))?;
        let info = client
            .rewrap_member_key(
                &token,
                vault_id,
                account_id,
                &RewrapMemberKeyRequest { wrapped_key },
            )
            .await
            .map_err(map_client_err)?;
        self.record_pin(&verified);
        self.update_members_cache(&info);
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
    use crate::drafts::{HostDraft, IdentityAuthDraft, IdentityDraft};
    use crate::sync::{AdoptRequest, SignInOutcome, adopt_remote_vault, decrypt_envelope};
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

    /// Invite the way the UI does (issue #44): prepare, show the
    /// fingerprint, confirm exactly that fingerprint.
    async fn invite_confirmed(
        snapshot: &mut SyncSnapshot,
        vault_id: Uuid,
        email: &str,
        role: Role,
    ) -> MemberKeyCheck {
        let check = snapshot
            .prepare_invite(vault_id, email, role)
            .await
            .unwrap();
        snapshot
            .invite_member(vault_id, email, role, &check.fingerprint)
            .await
            .unwrap();
        check
    }

    async fn accept_confirmed(snapshot: &mut SyncSnapshot, vault_id: Uuid) -> MemberKeyCheck {
        let check = snapshot.prepare_accept_invite(vault_id).await.unwrap();
        snapshot
            .accept_invite(vault_id, &check.fingerprint)
            .await
            .unwrap();
        check
    }

    /// Rewrite an account's published sharing key directly in the
    /// server DB: a malicious/compromised server substituting its
    /// own key (issue #44 adversarial fixture).
    fn tamper_sharing_key(db_path: &Path, email: &str, public_key_b64: &str) {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        conn.execute_batch("PRAGMA busy_timeout = 5000").unwrap();
        let changed = conn
            .execute(
                "UPDATE accounts SET sharing_public_key = ?1 WHERE email = ?2",
                rusqlite::params![public_key_b64, email],
            )
            .unwrap();
        assert_eq!(changed, 1, "tamper target {email} not found");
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
        invite_confirmed(&mut snapshot, team_id, "member@example.com", Role::Viewer).await;
        apply(&mut owner, snapshot);
        assert_eq!(owner.data.team_hosts(team_id).len(), 1);
        // The confirmed invite pinned the member's key (#44).
        assert_eq!(owner.data.team_key_pins.len(), 1);
        assert_eq!(owner.data.team_key_pins[0].email, "member@example.com");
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
        accept_confirmed(&mut snapshot, team_id).await;
        apply(&mut member, snapshot);
        // Accepting pinned the inviter's key (#44).
        assert_eq!(member.data.team_key_pins.len(), 1);
        assert_eq!(member.data.team_key_pins[0].email, "owner@example.com");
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
            format_version: veyhost_sync::RECORD_FORMAT_CURRENT,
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
                decrypt_envelope(&old_key, RecordScope::Team(team_id), &owner.data, envelope)
                    .is_err(),
                "old key decrypted a post-rotation record ({:?})",
                envelope.kind
            );
        }
        let new_key = current_team_key(&owner, &url, team_id).await;
        let new_envelope = pull.records.iter().find(|r| r.id == new_host_id).unwrap();
        let json = decrypt_envelope(
            &new_key,
            RecordScope::Team(team_id),
            &owner.data,
            new_envelope,
        )
        .unwrap()
        .json
        .unwrap();
        assert_eq!(json["hostname"], "db-secret.example.internal");

        // Re-invite + decline needs no rotation; re-invite +
        // cancel likewise. Epoch stays 2.
        let mut snapshot = SyncSnapshot::new(&owner);
        invite_confirmed(&mut snapshot, team_id, "member@example.com", Role::Viewer).await;
        apply(&mut owner, snapshot);
        sync(&mut member).await;
        assert_eq!(member.data.team_invites.len(), 1);
        let mut snapshot = SyncSnapshot::new(&member);
        snapshot.decline_invite(team_id).await.unwrap();
        apply(&mut member, snapshot);
        assert!(member.data.team_invites.is_empty());

        let mut snapshot = SyncSnapshot::new(&owner);
        invite_confirmed(&mut snapshot, team_id, "member@example.com", Role::Editor).await;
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
    /// Issue #44 adversarial: a malicious server substituting its
    /// own sharing key — between fingerprint display and confirm,
    /// after pinning, at accept time, and at rotation — must get a
    /// refusal every time, never a wrapped team key.
    /// Issue #56: demoting an active member rotates the key
    /// (server refuses demotion without rotation), and a lost
    /// sharing secret is recoverable via explicit key replacement
    /// plus owner re-wrap after fingerprint verification.
    #[tokio::test]
    async fn demotion_rotates_and_sharing_key_recovery_rewraps() {
        let dir = temp_dir("demotion-recovery");
        let url = spawn_server(&dir.join("server.db")).await;
        let (mut owner, _r) = create_vault(&dir.join("owner/vault.json"), OWNER_MASTER).unwrap();
        owner.save().unwrap();
        sign_in(&mut owner, &url, "owner@example.com", "owner-laptop").await;
        let (mut member, _r) = create_vault(&dir.join("member/vault.json"), MEMBER_MASTER).unwrap();
        member.save().unwrap();
        sign_in(&mut member, &url, "member@example.com", "member-laptop").await;

        let mut snapshot = SyncSnapshot::new(&owner);
        let team_id = snapshot.create_team_vault("Ops").await.unwrap();
        invite_confirmed(&mut snapshot, team_id, "member@example.com", Role::Editor).await;
        apply(&mut owner, snapshot);
        sync(&mut member).await;
        let mut snapshot = SyncSnapshot::new(&member);
        accept_confirmed(&mut snapshot, team_id).await;
        apply(&mut member, snapshot);
        let member_account = member.data.sync.account_id.unwrap();
        assert_eq!(member.data.team_vault(team_id).unwrap().role, Role::Editor);
        let old_key = current_team_key(&member, &url, team_id).await;

        // Raw demotion without rotation is refused by the server.
        let client = SyncClient::new(&url).unwrap();
        let owner_token = owner.data.sync.token.clone().unwrap();
        let err = client
            .change_member_role(
                &owner_token,
                team_id,
                member_account,
                &ChangeRoleRequest {
                    role: Role::Viewer,
                    rotation: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Http { status: 400, .. }),
            "demotion without rotation must be refused: {err}"
        );

        // Proper demotion rotates to epoch 2; member keeps read
        // access under the new key, old key decrypts nothing new.
        let mut snapshot = SyncSnapshot::new(&owner);
        snapshot
            .change_member_role(team_id, member_account, Role::Viewer)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        assert_eq!(owner.data.team_vault(team_id).unwrap().key_epoch, 2);
        sync(&mut member).await;
        let state = member.data.team_vault(team_id).unwrap();
        assert_eq!(state.role, Role::Viewer);
        assert_eq!(state.key_epoch, 2);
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
                decrypt_envelope(&old_key, RecordScope::Team(team_id), &owner.data, envelope)
                    .is_err(),
                "pre-demotion key decrypted a post-demotion record"
            );
        }

        // Recovery: member's sharing secret is lost. Replacing the
        // published key without the explicit flag is refused;
        // with it, the vault stays locked until re-wrapped.
        let member_token = member.data.sync.token.clone().unwrap();
        let stray = SharingKeypair::generate();
        let err = client
            .publish_sharing_key(&member_token, &stray.public_key_b64(), false)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Http { status: 409, .. }),
            "silent key replacement must be refused: {err}"
        );
        let mut snapshot = SyncSnapshot::new(&member);
        let fingerprint = snapshot.recover_sharing_identity().await.unwrap();
        apply(&mut member, snapshot);
        let mut snapshot = SyncSnapshot::new(&member);
        let report = snapshot.sync_now().await.unwrap();
        apply(&mut member, snapshot);
        assert!(
            report.team_notices.iter().any(|n| n.contains("re-wrap")),
            "vault must stay locked until re-wrap: {report:?}"
        );

        // Owner pinned the old key: re-wrap is blocked until the
        // pin is forgotten after out-of-band verification, then
        // the confirmed new fingerprint re-wraps and member syncs.
        let mut snapshot = SyncSnapshot::new(&owner);
        assert!(
            snapshot
                .rewrap_member_key(team_id, member_account, &fingerprint)
                .await
                .is_err(),
            "changed pin must block re-wrap"
        );
        apply(&mut owner, snapshot);
        assert!(owner.data.forget_team_key_pin(member_account));
        owner.save().unwrap();
        let mut snapshot = SyncSnapshot::new(&owner);
        snapshot
            .rewrap_member_key(team_id, member_account, &fingerprint)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        sync(&mut member).await;
        let state = member.data.team_vault(team_id).unwrap();
        assert_eq!(state.role, Role::Viewer);
        assert_eq!(state.name, "Ops");
    }

    #[tokio::test]
    async fn server_substituted_sharing_key_is_refused_everywhere() {
        let dir = temp_dir("key-substitution");
        let server_db = dir.join("server.db");
        let url = spawn_server(&server_db).await;
        let attacker = SharingKeypair::generate();

        let (mut owner, _r) = create_vault(&dir.join("owner/vault.json"), OWNER_MASTER).unwrap();
        owner.save().unwrap();
        sign_in(&mut owner, &url, "owner@example.com", "owner-laptop").await;
        let (mut member, _r) = create_vault(&dir.join("member/vault.json"), MEMBER_MASTER).unwrap();
        member.save().unwrap();
        sign_in(&mut member, &url, "member@example.com", "member-laptop").await;
        let (mut third, _r) =
            create_vault(&dir.join("third/vault.json"), "third-master-1").unwrap();
        third.save().unwrap();
        sign_in(&mut third, &url, "third@example.com", "third-laptop").await;

        let member_key = member
            .data
            .team_identity
            .as_ref()
            .unwrap()
            .public_key_b64
            .clone();
        let owner_key = owner
            .data
            .team_identity
            .as_ref()
            .unwrap()
            .public_key_b64
            .clone();
        let third_key = third
            .data
            .team_identity
            .as_ref()
            .unwrap()
            .public_key_b64
            .clone();

        let mut snapshot = SyncSnapshot::new(&owner);
        let team_id = snapshot.create_team_vault("Ops").await.unwrap();

        // 1. Substitution between prepare (fingerprint shown) and
        // confirm: wrap refused, no invite, no pin.
        let check = snapshot
            .prepare_invite(team_id, "member@example.com", Role::Editor)
            .await
            .unwrap();
        assert_eq!(check.pin_status, PinStatus::New);
        tamper_sharing_key(&server_db, "member@example.com", &attacker.public_key_b64());
        let err = snapshot
            .invite_member(
                team_id,
                "member@example.com",
                Role::Editor,
                &check.fingerprint,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("changed since it was shown"),
            "{err}"
        );
        assert!(snapshot.data.team_key_pins.is_empty());
        sync(&mut member).await;
        assert!(
            member.data.team_invites.is_empty(),
            "substituted invite must not exist"
        );

        // Honest key restored: same confirmed fingerprint invites + pins.
        tamper_sharing_key(&server_db, "member@example.com", &member_key);
        snapshot
            .invite_member(
                team_id,
                "member@example.com",
                Role::Editor,
                &check.fingerprint,
            )
            .await
            .unwrap();
        assert_eq!(snapshot.data.team_key_pins.len(), 1);
        apply(&mut owner, snapshot);

        // 2. Substitution of the inviter's key at accept time.
        sync(&mut member).await;
        assert_eq!(member.data.team_invites.len(), 1);
        let mut snapshot = SyncSnapshot::new(&member);
        let check = snapshot.prepare_accept_invite(team_id).await.unwrap();
        assert_eq!(check.email, "owner@example.com");
        tamper_sharing_key(&server_db, "owner@example.com", &attacker.public_key_b64());
        let err = snapshot
            .accept_invite(team_id, &check.fingerprint)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("changed since it was shown"),
            "{err}"
        );
        tamper_sharing_key(&server_db, "owner@example.com", &owner_key);
        snapshot
            .accept_invite(team_id, &check.fingerprint)
            .await
            .unwrap();
        apply(&mut member, snapshot);
        assert_eq!(member.data.team_key_pins.len(), 1);

        // Third member joins honestly (owner pins them at invite).
        let mut snapshot = SyncSnapshot::new(&owner);
        invite_confirmed(&mut snapshot, team_id, "third@example.com", Role::Viewer).await;
        apply(&mut owner, snapshot);
        sync(&mut third).await;
        let mut snapshot = SyncSnapshot::new(&third);
        accept_confirmed(&mut snapshot, team_id).await;
        apply(&mut third, snapshot);

        let member_account = owner.data.team_key_pins[0].account_id;
        let third_account = owner
            .data
            .team_key_pins
            .iter()
            .find(|p| p.email == "third@example.com")
            .unwrap()
            .account_id;

        // 3. Key change for a pinned member: confirming even the
        // *new* fingerprint is a hard block while the pin stands.
        tamper_sharing_key(&server_db, "member@example.com", &attacker.public_key_b64());
        let mut snapshot = SyncSnapshot::new(&owner);
        let check = snapshot
            .prepare_invite(team_id, "member@example.com", Role::Editor)
            .await
            .unwrap();
        assert!(
            matches!(check.pin_status, PinStatus::Changed { .. }),
            "{check:?}"
        );
        let err = snapshot
            .invite_member(
                team_id,
                "member@example.com",
                Role::Editor,
                &check.fingerprint,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("pinned"), "{err}");
        // Sync also refuses this vault while the key is substituted.
        let report = snapshot.sync_now().await.unwrap();
        assert!(
            report
                .team_notices
                .iter()
                .any(|n| n.contains("sharing key for member@example.com changed")),
            "{report:?}"
        );
        tamper_sharing_key(&server_db, "member@example.com", &member_key);
        apply(&mut owner, snapshot);

        // 4. Rotation wraps only for pinned keys: unpinned third
        // blocks removal; substituted third blocks it too; honest
        // pinned third lets it through.
        owner.data.forget_team_key_pin(third_account);
        owner.save().unwrap();
        let mut snapshot = SyncSnapshot::new(&owner);
        let err = snapshot
            .remove_member(team_id, member_account)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not pinned"), "{err}");
        // Pin third again through the explicit confirm flow.
        let check = snapshot
            .prepare_pin_member_key(team_id, third_account)
            .await
            .unwrap();
        snapshot
            .pin_member_key(team_id, third_account, &check.fingerprint)
            .await
            .unwrap();
        tamper_sharing_key(&server_db, "third@example.com", &attacker.public_key_b64());
        let err = snapshot
            .remove_member(team_id, member_account)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("changed"), "{err}");
        assert_eq!(snapshot.data.team_vault(team_id).unwrap().key_epoch, 1);
        tamper_sharing_key(&server_db, "third@example.com", &third_key);
        snapshot
            .remove_member(team_id, member_account)
            .await
            .unwrap();
        apply(&mut owner, snapshot);
        assert_eq!(owner.data.team_vault(team_id).unwrap().key_epoch, 2);
        // Third still unwraps + syncs after the honest rotation.
        sync(&mut third).await;
        assert_eq!(third.data.team_vault(team_id).unwrap().key_epoch, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
