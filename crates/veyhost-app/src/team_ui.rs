//! Team vaults card and actions (issue #24), split out of the
//! `sync_ui.rs` god object (issue #79): members, roles,
//! invites, removal with key rotation, host sharing and team
//! conflict resolution, over the same background-task channel
//! as personal sync. State stays in `sync_ui::SyncUi`; this
//! module is the `impl Shell` team surface plus its inline
//! confirmation box.

use std::time::Instant;

use gpui::{Context, Div, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_store::{
    MemberKeyCheck, MemberStatus, PinStatus, Role as TeamRole, SyncError, SyncSnapshot,
    resolve_team_conflict, sharing_key_fingerprint,
};

use crate::components::*;
use crate::session::runtime;
use crate::shell::Shell;
use crate::sync_ui::{
    KeyConfirmKind, SYNC_FIELD_INVITE_EMAIL, SYNC_FIELD_TEAM_NAME, SyncFailure, SyncTaskResult,
    conflict_value_text,
};
use crate::theme::*;

// ---------- Team vaults (issue #24) ----------

impl Shell {
    /// Run one team operation on the Tokio runtime through the
    /// shared sync channel. The closure receives the snapshot and
    /// returns it with a success notice or failure.
    fn team_task<F>(&mut self, label: &'static str, make: impl FnOnce(SyncSnapshot) -> F)
    where
        F: std::future::Future<Output = (SyncSnapshot, Result<String, SyncFailure>)>
            + Send
            + 'static,
    {
        if self.sync_ui.busy {
            return;
        }
        let Some(vault) = &self.vault else {
            self.sync_ui.error = Some("Unlock your vault first.".into());
            return;
        };
        if !vault.data.sync.signed_in() {
            self.sync_ui.error =
                Some("Sign in to sync first — team vaults belong to your sync account.".into());
            return;
        }
        let baseline = vault.data.clone();
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = label;
        self.sync_ui.error = None;
        self.sync_ui.notice = None;
        self.sync_ui.last_attempt = Some(Instant::now());
        let tx = self.sync_ui.tx.clone();
        let future = make(snapshot);
        runtime().spawn(async move {
            let (snapshot, outcome) = future.await;
            let _ = tx.send(SyncTaskResult::Team {
                baseline,
                data: snapshot.data,
                outcome,
            });
        });
    }

    pub fn team_create(&mut self) {
        let name = self.sync_ui.team_name.trim().to_string();
        if name.is_empty() {
            self.sync_ui.error = Some("Name the team vault first.".into());
            return;
        }
        self.sync_ui.team_name.clear();
        self.sync_ui.cursors[SYNC_FIELD_TEAM_NAME] = 0;
        self.team_task("Creating team vault", move |mut snapshot| async move {
            let outcome = snapshot
                .create_team_vault(&name)
                .await
                .map(|_| {
                    format!(
                        "Team vault “{name}” created. Share a host into it, then invite members by email."
                    )
                })
                .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    /// Fetch a sharing key's fingerprint for confirmation (#44).
    /// The result lands in `confirm_key`; nothing is wrapped or
    /// accepted until the user confirms the fingerprint there.
    fn key_check_task<F>(
        &mut self,
        label: &'static str,
        kind: KeyConfirmKind,
        make: impl FnOnce(SyncSnapshot) -> F,
    ) where
        F: std::future::Future<Output = (SyncSnapshot, Result<MemberKeyCheck, SyncFailure>)>
            + Send
            + 'static,
    {
        if self.sync_ui.busy {
            return;
        }
        let Some(vault) = &self.vault else {
            self.sync_ui.error = Some("Unlock your vault first.".into());
            return;
        };
        if !vault.data.sync.signed_in() {
            self.sync_ui.error =
                Some("Sign in to sync first — team vaults belong to your sync account.".into());
            return;
        }
        let baseline = vault.data.clone();
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = label;
        self.sync_ui.error = None;
        self.sync_ui.notice = None;
        self.sync_ui.confirm_key = None;
        self.sync_ui.last_attempt = Some(Instant::now());
        let tx = self.sync_ui.tx.clone();
        let future = make(snapshot);
        runtime().spawn(async move {
            let (snapshot, outcome) = future.await;
            let _ = tx.send(SyncTaskResult::KeyCheck {
                baseline,
                data: snapshot.data,
                outcome: outcome.map(|check| (kind, check)),
            });
        });
    }

    /// Invite step 1: show the invitee's key fingerprint. The
    /// actual invite (and wrapping) happens in
    /// `team_confirm_key` after explicit confirmation.
    pub fn team_invite(&mut self, vault_id: Uuid) {
        let email = self.sync_ui.invite_email.trim().to_string();
        let role = self.sync_ui.invite_role;
        if email.is_empty() {
            self.sync_ui.error = Some("Enter the invitee's account email.".into());
            return;
        }
        let kind = KeyConfirmKind::Invite {
            vault_id,
            email: email.clone(),
            role,
        };
        self.key_check_task(
            "Checking member key",
            kind,
            move |mut snapshot| async move {
                let outcome = snapshot
                    .prepare_invite(vault_id, &email, role)
                    .await
                    .map_err(SyncFailure::from);
                (snapshot, outcome)
            },
        );
    }

    /// Accept step 1: show the inviter's key fingerprint.
    pub fn team_accept_invite(&mut self, vault_id: Uuid) {
        let kind = KeyConfirmKind::Accept { vault_id };
        self.key_check_task(
            "Checking inviter key",
            kind,
            move |mut snapshot| async move {
                let outcome = snapshot
                    .prepare_accept_invite(vault_id)
                    .await
                    .map_err(SyncFailure::from);
                (snapshot, outcome)
            },
        );
    }

    /// Pin step 1 for an existing member (needed before rotation
    /// can wrap for someone this device did not invite).
    pub fn team_pin_member(&mut self, vault_id: Uuid, account_id: Uuid) {
        let kind = KeyConfirmKind::PinMember {
            vault_id,
            account_id,
        };
        self.key_check_task(
            "Checking member key",
            kind,
            move |mut snapshot| async move {
                let outcome = snapshot
                    .prepare_pin_member_key(vault_id, account_id)
                    .await
                    .map_err(SyncFailure::from);
                (snapshot, outcome)
            },
        );
    }

    /// Re-wrap step 1: show the member's (recovered) key
    /// fingerprint for confirmation before wrapping (#56).
    pub fn team_rewrap_member(&mut self, vault_id: Uuid, account_id: Uuid) {
        let kind = KeyConfirmKind::Rewrap {
            vault_id,
            account_id,
        };
        self.key_check_task(
            "Checking member key",
            kind,
            move |mut snapshot| async move {
                let outcome = snapshot
                    .prepare_pin_member_key(vault_id, account_id)
                    .await
                    .map_err(SyncFailure::from);
                (snapshot, outcome)
            },
        );
    }

    /// Sharing-key recovery (#56): replace the published sharing
    /// key with a fresh identity. Team vaults stay locked until
    /// an owner/admin of each re-wraps its key for the new
    /// fingerprint shown in the notice.
    pub fn team_recover_sharing(&mut self) {
        self.sync_ui.confirm_recover_sharing = false;
        self.team_task("Replacing sharing key", move |mut snapshot| async move {
            let outcome = async {
                let fingerprint = snapshot.recover_sharing_identity().await?;
                // Push the new identity record to other devices;
                // team vaults will report they cannot unwrap until
                // re-wrapped, which is expected, not fatal here.
                let _ = snapshot.sync_now().await;
                Ok::<_, SyncError>(format!(
                    "Sharing key replaced. New fingerprint: {fingerprint}. \
                     Read it to an owner or admin of each team vault and ask \
                     them to use Re-wrap key for you; vaults stay locked \
                     until then."
                ))
            }
            .await
            .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    /// The user confirmed the fingerprint matches what the key
    /// owner read to them out-of-band: run the authorized action
    /// with exactly that fingerprint. The store re-fetches the key
    /// and refuses if the server presents a different one now.
    pub fn team_confirm_key(&mut self) {
        let Some((kind, check)) = self.sync_ui.confirm_key.take() else {
            return;
        };
        let fingerprint = check.fingerprint.clone();
        let email = check.email.clone();
        match kind {
            KeyConfirmKind::Invite {
                vault_id,
                email: invite_email,
                role,
            } => {
                self.sync_ui.invite_email.clear();
                self.sync_ui.cursors[SYNC_FIELD_INVITE_EMAIL] = 0;
                self.team_task("Inviting member", move |mut snapshot| async move {
                    let outcome = snapshot
                        .invite_member(vault_id, &invite_email, role, &fingerprint)
                        .await
                        .map(|()| {
                            format!(
                                "Invited {invite_email} as {} and pinned their key. \
                                 They get access only after accepting the invite.",
                                role.label()
                            )
                        })
                        .map_err(SyncFailure::from);
                    (snapshot, outcome)
                });
            }
            KeyConfirmKind::Accept { vault_id } => {
                self.team_task("Accepting invite", move |mut snapshot| async move {
                    let outcome = snapshot
                        .accept_invite(vault_id, &fingerprint)
                        .await
                        .map(|()| {
                            "Invite accepted and the inviter's key pinned — the \
                             shared vault is syncing to this device."
                                .into()
                        })
                        .map_err(SyncFailure::from);
                    (snapshot, outcome)
                });
            }
            KeyConfirmKind::PinMember {
                vault_id,
                account_id,
            } => {
                self.team_task("Pinning member key", move |mut snapshot| async move {
                    let outcome = snapshot
                        .pin_member_key(vault_id, account_id, &fingerprint)
                        .await
                        .map(|()| format!("Pinned {email}'s sharing key on this device."))
                        .map_err(SyncFailure::from);
                    (snapshot, outcome)
                });
            }
            KeyConfirmKind::Rewrap {
                vault_id,
                account_id,
            } => {
                self.team_task("Re-wrapping team key", move |mut snapshot| async move {
                    let outcome = snapshot
                        .rewrap_member_key(vault_id, account_id, &fingerprint)
                        .await
                        .map(|()| {
                            format!(
                                "Team key re-wrapped for {email}'s recovered sharing \
                                 key and pinned. They can sync this vault again."
                            )
                        })
                        .map_err(SyncFailure::from);
                    (snapshot, outcome)
                });
            }
        }
    }

    /// Forget a pin after its own confirmation (#44): the only
    /// way past a key-change block, and the next use of that
    /// account's key goes through fingerprint confirmation again.
    pub fn team_forget_pin(&mut self, account_id: Uuid, email: String) {
        self.sync_ui.confirm_forget_pin = None;
        if let Some(vault) = &mut self.vault
            && vault.data.forget_team_key_pin(account_id)
        {
            if let Err(e) = vault.save() {
                self.status_message = Some(format!("Could not save vault: {e}"));
                return;
            }
            self.sync_ui.notice = Some(format!(
                "Forgot the pinned key for {email}. Verify their new \
                 fingerprint out-of-band and pin it again before inviting \
                 them or rotating a vault they belong to."
            ));
        }
    }

    pub fn team_decline_invite(&mut self, vault_id: Uuid) {
        self.team_task("Declining invite", move |mut snapshot| async move {
            let outcome = snapshot
                .decline_invite(vault_id)
                .await
                .map(|()| "Invite declined.".into())
                .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    pub fn team_change_role(
        &mut self,
        vault_id: Uuid,
        account_id: Uuid,
        role: TeamRole,
        email: String,
    ) {
        self.sync_ui.confirm_role_change = None;
        self.team_task("Changing role", move |mut snapshot| async move {
            let outcome = snapshot
                .change_member_role(vault_id, account_id, role)
                .await
                .map(|()| format!("{email} is now {}.", role.label()))
                .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    pub fn team_remove_member(&mut self, vault_id: Uuid, account_id: Uuid, email: String) {
        self.sync_ui.confirm_remove_member = None;
        self.team_task(
            "Removing member and rotating key",
            move |mut snapshot| async move {
                let outcome = snapshot
                    .remove_member(vault_id, account_id)
                    .await
                    .map(|()| {
                        format!(
                            "{email} removed. The vault key was rotated and every record \
                             re-encrypted, so their old key cannot decrypt new records."
                        )
                    })
                    .map_err(SyncFailure::from);
                (snapshot, outcome)
            },
        );
    }

    pub fn team_cancel_invite(&mut self, vault_id: Uuid, account_id: Uuid, email: String) {
        self.sync_ui.confirm_cancel_invite = None;
        self.team_task("Cancelling invite", move |mut snapshot| async move {
            let outcome = snapshot
                .cancel_invite(vault_id, account_id)
                .await
                .map(|()| format!("Invite for {email} cancelled."))
                .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    pub fn team_share_host(&mut self, vault_id: Uuid, host_id: Uuid, host_name: String) {
        self.sync_ui.confirm_share = None;
        self.sync_ui.share_host_pick = None;
        self.team_task("Sharing host", move |mut snapshot| async move {
            let outcome = snapshot
                .share_host(vault_id, host_id)
                .await
                .map(|_| {
                    format!(
                        "“{host_name}” copied into the team vault. Members can now connect with its identity."
                    )
                })
                .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    pub fn team_refresh(&mut self) {
        self.team_task("Refreshing team vaults", move |mut snapshot| async move {
            let outcome = snapshot
                .refresh_team()
                .await
                .map(|notices| {
                    if notices.is_empty() {
                        "Team vaults are up to date.".to_string()
                    } else {
                        notices.join(" ")
                    }
                })
                .map_err(SyncFailure::from);
            (snapshot, outcome)
        });
    }

    pub fn team_resolve_conflict(&mut self, vault_id: Uuid, id: Uuid, keep_mine: bool) {
        if let Some(vault) = &mut self.vault
            && resolve_team_conflict(&mut vault.data, vault_id, id, keep_mine)
        {
            if let Err(e) = vault.save() {
                self.status_message = Some(format!("Could not save vault: {e}"));
            }
            self.sync_ui.notice = Some(if keep_mine {
                "Kept your version; it will sync next.".into()
            } else {
                "Took the other member's version; it will sync next.".into()
            });
            self.sync_schedule(true);
        }
    }

    /// The team vault currently shown in detail: the selected one,
    /// or the first membership.
    pub(crate) fn selected_team_vault(&self) -> Option<Uuid> {
        let vault = self.vault.as_ref()?;
        if let Some(selected) = self.sync_ui.selected_team
            && vault.data.team_vault(selected).is_some()
        {
            return Some(selected);
        }
        vault.data.team_vaults.first().map(|v| v.vault_id)
    }

    pub(crate) fn team_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .max_w(px(820.))
            .child(caption("Team vaults"));
        let Some(vault) = &self.vault else {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Unlock your vault to manage team vaults."),
            );
        };
        let data = &vault.data;
        card = card.child(
            div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child(
                    "Share hosts and identities with a team, still end-to-end encrypted: \
                     each team vault has its own key, wrapped for every member with \
                     their X25519 sharing key. The server stores only ciphertext, \
                     member emails and roles — never the vault name, hosts or secrets. \
                     Owner and Admin manage members, Editor changes records, Viewer \
                     is read-only (enforced here and on the server; every member \
                     holds the same vault key, so read-only is an access rule, not \
                     separate cryptography). Removing or demoting a member \
                     rotates the key and re-encrypts every record.",
                ),
        );
        if !data.sync.signed_in() {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_secondary()))
                    .child(
                        "Sign in to sync above first. Signing in publishes your sharing \
                         public key, which is how teammates wrap team keys for you — \
                         invitees must have signed in once before they can be invited.",
                    ),
            );
        }

        // Own fingerprint, so teammates can verify this account
        // before wrapping a team key for it (issue #44).
        if let Some(identity) = &data.team_identity
            && let Ok(fingerprint) = sharing_key_fingerprint(&identity.public_key_b64)
        {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(caption("Your sharing key fingerprint"))
                    .child(
                        div()
                            .font_family(MONO_FONT)
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_secondary()))
                            .child(fingerprint),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Read this to a teammate when they invite you; they \
                                 compare it before the vault key is wrapped for you.",
                            ),
                    ),
            );
        }

        // Sharing-key recovery (issue #56).
        if !self.sync_ui.confirm_recover_sharing {
            card = card.child(
                div().flex().child(
                    action_button(
                        "team-recover-sharing",
                        IconName::KeyRound,
                        "Lost your sharing secret? Replace sharing key…",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.sync_ui.confirm_recover_sharing = true;
                        cx.notify();
                    })),
                ),
            );
        } else {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded(px(radius::CONTROL))
                    .border_1()
                    .border_color(tint(danger(), 0.55))
                    .bg(tint(danger(), 0.08))
                    .child(div().text_size(px(scaled(type_scale::META))).child(
                        "Replace your sharing key with a fresh one? Only do this if \
                         the old secret is lost. Every team vault stays locked \
                         until an owner or admin re-wraps its key for your new \
                         fingerprint. If the old secret may be compromised, ask \
                         to be removed and re-invited instead — that rotates \
                         every vault key.",
                    ))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                action_button(
                                    "team-recover-sharing-confirm",
                                    IconName::KeyRound,
                                    "Replace sharing key",
                                    ButtonVariant::Danger,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.team_recover_sharing();
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                action_button(
                                    "team-recover-sharing-cancel",
                                    IconName::X,
                                    "Cancel",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.sync_ui.confirm_recover_sharing = false;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        }

        // Fingerprint confirmation (issue #44): the gate before an
        // invite wraps the team key, an accept trusts the inviter,
        // or a member key is pinned. A changed key offers no
        // confirm button at all — only the forget-pin path.
        if let Some((kind, check)) = &self.sync_ui.confirm_key {
            let (title, confirm_label) = match kind {
                KeyConfirmKind::Invite { role, .. } => (
                    format!(
                        "Verify {}'s key before inviting as {}",
                        check.email,
                        role.label()
                    ),
                    "Fingerprint matches — invite and pin",
                ),
                KeyConfirmKind::Accept { .. } => (
                    format!("Verify {}'s key before accepting", check.email),
                    "Fingerprint matches — accept and pin",
                ),
                KeyConfirmKind::PinMember { .. } => (
                    format!("Verify {}'s key before pinning", check.email),
                    "Fingerprint matches — pin key",
                ),
                KeyConfirmKind::Rewrap { .. } => (
                    format!("Verify {}'s recovered key before re-wrapping", check.email),
                    "Fingerprint matches — re-wrap and pin",
                ),
            };
            let changed = matches!(check.pin_status, PinStatus::Changed { .. });
            let mut confirm = div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(radius::CONTROL))
                .border_1()
                .border_color(tint(if changed { danger() } else { warning() }, 0.55))
                .bg(tint(if changed { danger() } else { warning() }, 0.08))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .child(
                    div()
                        .font_family(MONO_FONT)
                        .text_size(px(scaled(type_scale::META)))
                        .child(check.fingerprint.clone()),
                );
            confirm = match &check.pin_status {
                PinStatus::New => {
                    confirm.child(div().text_size(px(scaled(type_scale::META))).child(
                        "First time this device sees this key. Ask the owner to read \
                     their fingerprint to you through a channel the sync server \
                     does not control (in person, a call, another messenger) and \
                     compare every group. The server hands out these keys, so \
                     confirming a substituted key would hand it the vault key.",
                    ))
                }
                PinStatus::Pinned => {
                    confirm.child(div().text_size(px(scaled(type_scale::META))).child(
                        "This matches the key already pinned on this device for this account.",
                    ))
                }
                PinStatus::Changed { pinned_fingerprint } => confirm.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(danger()))
                        .child(format!(
                            "Key changed — blocked. This device pinned \
                                 {pinned_fingerprint}. Nothing will be wrapped or \
                                 accepted for the new key. If the change is \
                                 legitimate, verify it out-of-band, forget the old \
                                 pin under Members, and start again."
                        )),
                ),
            };
            let mut buttons = div().flex().gap_2();
            if !changed {
                buttons = buttons.child(
                    action_button(
                        "team-key-confirm",
                        IconName::ShieldCheck,
                        confirm_label,
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.team_confirm_key();
                        cx.notify();
                    })),
                );
            }
            buttons = buttons.child(
                action_button(
                    "team-key-cancel",
                    IconName::X,
                    "Cancel",
                    ButtonVariant::Secondary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.sync_ui.confirm_key = None;
                    cx.notify();
                })),
            );
            card = card.child(confirm.child(buttons));
        }

        // Pending invites for this account.
        for (index, invite) in data.team_invites.iter().enumerate() {
            let vault_id = invite.vault_id;
            card = card.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .border_1()
                    .border_color(tint(info(), 0.5))
                    .bg(tint(info(), 0.08))
                    .child(icon(IconName::Users, 15., info()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(px(scaled(type_scale::BODY)))
                            .child(format!(
                                "Invitation{} to a team vault as {}. The vault name and \
                                 contents stay encrypted until you accept.",
                                invite
                                    .invited_by_email
                                    .as_ref()
                                    .map(|email| format!(" from {email}"))
                                    .unwrap_or_default(),
                                invite.role.label()
                            )),
                    )
                    .child(
                        action_button(
                            ("team-invite-accept", index),
                            IconName::Check,
                            "Accept",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.team_accept_invite(vault_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            ("team-invite-decline", index),
                            IconName::X,
                            "Decline",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.team_decline_invite(vault_id);
                            cx.notify();
                        })),
                    ),
            );
        }

        // Create + refresh.
        card = card.child(
            div()
                .flex()
                .items_end()
                .gap_2()
                .child(self.sync_text_field(
                    SYNC_FIELD_TEAM_NAME,
                    "New team vault",
                    "e.g. Production servers",
                    false,
                    true,
                ))
                .child(
                    action_button(
                        "team-create",
                        IconName::Plus,
                        if self.sync_ui.busy {
                            "Working…"
                        } else {
                            "Create team vault"
                        },
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.team_create();
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "team-refresh",
                        IconName::RefreshCw,
                        "Refresh",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.team_refresh();
                        cx.notify();
                    })),
                ),
        );

        if data.team_vaults.is_empty() {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "No team vaults yet. Create one, share a host into it, and invite \
                         members by their account email.",
                    ),
            );
        }

        // Vault selector.
        let selected = self.selected_team_vault();
        let mut selector = div().flex().flex_wrap().gap_2();
        for (index, state) in data.team_vaults.iter().enumerate() {
            let vault_id = state.vault_id;
            let active = selected == Some(vault_id);
            selector = selector.child(
                div()
                    .id(("team-vault-chip", index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!(
                        "Team vault {} as {}",
                        state.name,
                        state.role.label()
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(active, |el| {
                        el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                    })
                    .when(!active, |el| {
                        el.bg(rgb(surface()))
                            .border_1()
                            .border_color(stroke())
                            .text_color(rgb(text_secondary()))
                    })
                    .hover(|el| el.bg(rgb(raised())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.sync_ui.selected_team = Some(vault_id);
                        this.sync_ui.confirm_remove_member = None;
                        this.sync_ui.confirm_role_change = None;
                        this.sync_ui.confirm_cancel_invite = None;
                        this.sync_ui.confirm_share = None;
                        cx.notify();
                    }))
                    .child(icon(
                        IconName::Users,
                        14.,
                        if active { on_accent() } else { text_muted() },
                    ))
                    .child(format!(
                        "{} · {} · {} member{}",
                        state.name,
                        state.role.label(),
                        state.members.len(),
                        if state.members.len() == 1 { "" } else { "s" }
                    )),
            );
        }
        card = card.child(selector);

        let Some(selected) = selected else {
            return card;
        };
        let Some(state) = data.team_vault(selected) else {
            return card;
        };
        let my_account = data.sync.account_id;
        card = card.child(
            div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child(format!(
                    "You are {} · key epoch {} · {} shared host{}",
                    state.role.label(),
                    state.key_epoch,
                    data.team_hosts(selected).len(),
                    if data.team_hosts(selected).len() == 1 {
                        ""
                    } else {
                        "s"
                    }
                )),
        );
        if let Some(blocked) = &state.push_blocked {
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(warning(), 0.14))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_secondary()))
                    .child(icon(IconName::TriangleAlert, 14., warning()))
                    .child(blocked.clone()),
            );
        }

        // Conflicts in this vault.
        for (index, conflict) in state.conflicts.iter().enumerate() {
            let conflict_id = conflict.id;
            let mut box_ = div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(radius::CONTROL))
                .border_1()
                .border_color(tint(warning(), 0.55))
                .bg(tint(warning(), 0.08))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("Sync conflict — {}", conflict.label)),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_secondary()))
                        .child(
                            "Changed by you and another member. Other fields already \
                             merged; choose which version wins:",
                        ),
                );
            for field in &conflict.fields {
                box_ = box_.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .px_3()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .child(caption(&field.field))
                        .child(div().text_size(px(scaled(type_scale::META))).child(format!(
                            "Mine: {}",
                            conflict_value_text(&field.field, &field.local)
                        )))
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_secondary()))
                                .child(format!(
                                    "Theirs: {}",
                                    conflict_value_text(&field.field, &field.remote)
                                )),
                        ),
                );
            }
            box_ = box_.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        action_button(
                            ("team-conflict-mine", index),
                            IconName::Check,
                            "Keep mine",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.team_resolve_conflict(selected, conflict_id, true);
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            ("team-conflict-theirs", index),
                            IconName::Download,
                            "Use theirs",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.team_resolve_conflict(selected, conflict_id, false);
                            cx.notify();
                        })),
                    ),
            );
            card = card.child(box_);
        }

        // Shared hosts.
        card = card.child(caption("Shared hosts"));
        let team_hosts = data.team_hosts(selected);
        if team_hosts.is_empty() {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("No hosts shared into this vault yet."),
            );
        }
        for host in &team_hosts {
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(rgb(inset()))
                    .child(icon(IconName::Server, 15., text_muted()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::BODY)))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(host.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .child(format!(
                                        "{}:{} · connect from the Hosts page{}",
                                        host.hostname,
                                        host.port,
                                        if state.role.can_edit() {
                                            ""
                                        } else {
                                            " · read-only for you"
                                        }
                                    )),
                            ),
                    )
                    .child(chip(state.role.label(), info())),
            );
        }

        // Share a personal host in (Editor and above).
        if state.role.can_edit() {
            let personal_hosts: Vec<_> = data
                .hosts
                .iter()
                .filter(|h| h.vault_id == data.vault.id)
                .collect();
            card = card.child(caption("Share a host from your personal vault"));
            if personal_hosts.is_empty() {
                card = card.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child("Add a host to your personal vault first, then share a copy here."),
                );
            } else {
                let mut chips = div().flex().flex_wrap().gap_1();
                for host in &personal_hosts {
                    let host_id = host.id;
                    let picked = self.sync_ui.share_host_pick == Some(host_id);
                    chips = chips.child(
                        div()
                            .id(SharedString::from(format!("team-share-pick-{host_id}")))
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!("Share host {}", host.name)))
                            .px(px(10.))
                            .py(px(5.))
                            .rounded(px(radius::CONTROL))
                            .cursor_pointer()
                            .text_size(px(12.5))
                            .when(picked, |el| {
                                el.bg(rgb(accent_deep()))
                                    .text_color(rgb(on_accent()))
                                    .font_weight(FontWeight::SEMIBOLD)
                            })
                            .when(!picked, |el| {
                                el.bg(rgb(surface()))
                                    .border_1()
                                    .border_color(stroke())
                                    .text_color(rgb(text_secondary()))
                            })
                            .hover(|el| el.bg(rgb(raised())))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.sync_ui.share_host_pick = Some(host_id);
                                this.sync_ui.confirm_share = None;
                                cx.notify();
                            }))
                            .child(host.name.clone()),
                    );
                }
                card = card.child(chips);
                if let Some(picked_id) = self.sync_ui.share_host_pick
                    && let Some(host) = data.host(picked_id)
                {
                    let host_name = host.name.clone();
                    if self.sync_ui.confirm_share.as_ref().map(|(_, id, _)| *id) == Some(picked_id)
                    {
                        card =
                            card.child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .p_3()
                                    .rounded(px(radius::CONTROL))
                                    .border_1()
                                    .border_color(tint(warning(), 0.55))
                                    .bg(tint(warning(), 0.08))
                                    .child(div().text_size(px(scaled(type_scale::META))).child(
                                        format!(
                                            "Copy “{host_name}” with its identity into “{}”? Every \
                                     member will be able to connect with that identity, \
                                     including Viewers. Your personal original stays \
                                     private and the two copies diverge from here.",
                                            state.name
                                        ),
                                    ))
                                    .child(
                                        div()
                                            .flex()
                                            .gap_2()
                                            .child(
                                                action_button(
                                                    "team-share-confirm",
                                                    IconName::Upload,
                                                    "Share copy",
                                                    ButtonVariant::Primary,
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.team_share_host(
                                                        selected,
                                                        picked_id,
                                                        host_name.clone(),
                                                    );
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                action_button(
                                                    "team-share-cancel",
                                                    IconName::X,
                                                    "Cancel",
                                                    ButtonVariant::Secondary,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.sync_ui.confirm_share = None;
                                                    cx.notify();
                                                })),
                                            ),
                                    ),
                            );
                    } else {
                        card = card.child(
                            div().flex().child(
                                action_button(
                                    "team-share-start",
                                    IconName::Upload,
                                    "Share selected host…",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.sync_ui.confirm_share =
                                            Some((selected, picked_id, host_name.clone()));
                                        cx.notify();
                                    },
                                )),
                            ),
                        );
                    }
                }
            }
        }

        // Members.
        card = card.child(caption("Members"));
        for (index, member) in state.members.iter().enumerate() {
            let account_id = member.account_id;
            let email = member.email.clone();
            let is_me = my_account == Some(account_id);
            let mut row = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .child(icon(IconName::Users, 15., text_muted()))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .text_size(px(scaled(type_scale::BODY)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(if is_me {
                            format!("{email} (you)")
                        } else {
                            email.clone()
                        }),
                )
                .child(chip(
                    member.role.label(),
                    match member.role {
                        TeamRole::Owner => success(),
                        TeamRole::Admin => info(),
                        TeamRole::Editor => info(),
                        TeamRole::Viewer => warning(),
                    },
                ));
            if member.status == MemberStatus::Invited {
                row = row.child(chip("Invited", warning()));
            }
            // Pin status for this member's sharing key (#44).
            let pin = data.team_key_pin(account_id);
            if !is_me {
                match (pin, &member.public_key_b64) {
                    (Some(pin), Some(public_key)) if &pin.public_key_b64 == public_key => {
                        row = row.child(chip("Key pinned", success()));
                    }
                    (Some(_), _) => {
                        row = row.child(chip("Key changed — blocked", danger()));
                    }
                    (None, Some(_)) => {
                        row = row.child(chip("Key not pinned", warning()));
                    }
                    (None, None) => {}
                }
            }
            if !is_me && member.public_key_b64.is_some() {
                if pin.is_none() {
                    row = row.child(
                        action_button(
                            ("team-member-pin", index),
                            IconName::ShieldCheck,
                            "Verify & pin key",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.team_pin_member(selected, account_id);
                            cx.notify();
                        })),
                    );
                } else {
                    let email = email.clone();
                    row = row.child(
                        action_button(
                            ("team-member-forget-pin", index),
                            IconName::KeyRound,
                            "Forget pin",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_ui.confirm_forget_pin = Some((account_id, email.clone()));
                            cx.notify();
                        })),
                    );
                }
            }
            if !is_me && member.public_key_b64.is_some() && state.role.can_manage_members() {
                row = row.child(
                    action_button(
                        ("team-member-rewrap", index),
                        IconName::KeyRound,
                        "Re-wrap key",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.team_rewrap_member(selected, account_id);
                        cx.notify();
                    })),
                );
            }
            // Role change buttons for every role the actor may
            // assign to this member (confirm before applying).
            if !is_me {
                for role in [TeamRole::Viewer, TeamRole::Editor, TeamRole::Admin] {
                    if role != member.role && state.role.can_assign(Some(member.role), role) {
                        let email = email.clone();
                        row = row.child(
                            action_button(
                                ("team-member-role", index * 4 + role as usize),
                                IconName::ShieldCheck,
                                &format!("Make {}", role.label()),
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.sync_ui.confirm_role_change =
                                        Some((selected, account_id, role, email.clone()));
                                    this.sync_ui.confirm_remove_member = None;
                                    this.sync_ui.confirm_cancel_invite = None;
                                    cx.notify();
                                },
                            )),
                        );
                    }
                }
                if member.status == MemberStatus::Active && state.role.can_remove(member.role) {
                    let email = email.clone();
                    row = row.child(
                        action_button(
                            ("team-member-remove", index),
                            IconName::Trash,
                            "Remove",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_ui.confirm_remove_member =
                                Some((selected, account_id, email.clone()));
                            this.sync_ui.confirm_role_change = None;
                            this.sync_ui.confirm_cancel_invite = None;
                            cx.notify();
                        })),
                    );
                }
                if member.status == MemberStatus::Invited && state.role.can_remove(member.role) {
                    let email = email.clone();
                    row = row.child(
                        action_button(
                            ("team-member-cancel-invite", index),
                            IconName::X,
                            "Cancel invite",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_ui.confirm_cancel_invite =
                                Some((selected, account_id, email.clone()));
                            this.sync_ui.confirm_remove_member = None;
                            this.sync_ui.confirm_role_change = None;
                            cx.notify();
                        })),
                    );
                }
            }
            card = card.child(row);

            if let Some(public_key) = &member.public_key_b64
                && let Ok(fingerprint) = sharing_key_fingerprint(public_key)
            {
                card = card.child(
                    div()
                        .px_3()
                        .font_family(MONO_FONT)
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(format!("{email} key {fingerprint}")),
                );
            }
            if let Some((target, target_email)) = &self.sync_ui.confirm_forget_pin
                && *target == account_id
            {
                let target_email = target_email.clone();
                card = card.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .p_3()
                        .rounded(px(radius::CONTROL))
                        .border_1()
                        .border_color(tint(danger(), 0.55))
                        .bg(tint(danger(), 0.08))
                        .child(div().text_size(px(scaled(type_scale::META))).child(format!(
                            "Forget the pinned key for {target_email}? Only do this \
                             after verifying their new fingerprint out-of-band — \
                             afterwards this device will trust the next key you \
                             confirm for them."
                        )))
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    action_button(
                                        ("team-forget-pin-confirm", index),
                                        IconName::KeyRound,
                                        "Forget pin",
                                        ButtonVariant::Danger,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.team_forget_pin(account_id, target_email.clone());
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    action_button(
                                        ("team-forget-pin-cancel", index),
                                        IconName::X,
                                        "Cancel",
                                        ButtonVariant::Secondary,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.sync_ui.confirm_forget_pin = None;
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                );
            }
            // Inline confirmations under the member row.
            if let Some((vault_id, target, new_role, target_email)) =
                &self.sync_ui.confirm_role_change
                && *vault_id == selected
                && *target == account_id
            {
                let new_role = *new_role;
                let target_email = target_email.clone();
                card = card.child(confirm_box(
                    SharedString::from(format!("team-role-cancel-{index}")),
                    format!(
                        "Change {target_email} from {} to {}?{}",
                        member.role.label(),
                        new_role.label(),
                        if new_role < member.role && member.status == MemberStatus::Active {
                            " The vault key will be rotated and every record \
                             re-encrypted, so the key they hold now cannot \
                             decrypt or change anything written after this."
                        } else if new_role == TeamRole::Viewer {
                            " They keep read access and can still connect to shared \
                             hosts, but can no longer change records."
                        } else if new_role.can_manage_members() {
                            " They will be able to invite and manage Editors and Viewers."
                        } else {
                            " They will be able to change shared records."
                        }
                    ),
                    action_button(
                        ("team-role-confirm", index),
                        IconName::Check,
                        &format!("Make {}", new_role.label()),
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.team_change_role(selected, account_id, new_role, target_email.clone());
                        cx.notify();
                    })),
                    cx,
                ));
            }
            if let Some((vault_id, target, target_email)) = &self.sync_ui.confirm_remove_member
                && *vault_id == selected
                && *target == account_id
            {
                let target_email = target_email.clone();
                card = card.child(confirm_box(
                    SharedString::from(format!("team-remove-cancel-{index}")),
                    format!(
                        "Remove {target_email} from “{}” and rotate the vault key? Every \
                         record is re-encrypted under a fresh key wrapped for the \
                         remaining members, so their old key cannot decrypt anything \
                         written after removal. Secrets they already copied cannot be \
                         taken back — rotate those credentials too if that matters.",
                        state.name
                    ),
                    action_button(
                        ("team-remove-confirm", index),
                        IconName::Trash,
                        "Remove and rotate key",
                        ButtonVariant::Danger,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.team_remove_member(selected, account_id, target_email.clone());
                        cx.notify();
                    })),
                    cx,
                ));
            }
            if let Some((vault_id, target, target_email)) = &self.sync_ui.confirm_cancel_invite
                && *vault_id == selected
                && *target == account_id
            {
                let target_email = target_email.clone();
                card = card.child(confirm_box(
                    SharedString::from(format!("team-cancel-invite-cancel-{index}")),
                    format!(
                        "Cancel the invite for {target_email}? They never received the \
                         vault key, so no rotation is needed."
                    ),
                    action_button(
                        ("team-cancel-invite-confirm", index),
                        IconName::X,
                        "Cancel invite",
                        ButtonVariant::Danger,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.team_cancel_invite(selected, account_id, target_email.clone());
                        cx.notify();
                    })),
                    cx,
                ));
            }
        }

        // Invite form (Owner/Admin).
        if state.role.can_manage_members() {
            card = card.child(caption("Invite by account email"));
            let mut role_chips = div().flex().gap_2();
            for (index, role) in [TeamRole::Viewer, TeamRole::Editor, TeamRole::Admin]
                .into_iter()
                .enumerate()
            {
                if !state.role.can_assign(None, role) {
                    continue;
                }
                let active = self.sync_ui.invite_role == role;
                role_chips = role_chips.child(
                    div()
                        .id(("team-invite-role", index))
                        .role(Role::Button)
                        .aria_label(SharedString::from(format!("Invite as {}", role.label())))
                        .px(px(12.))
                        .py(px(6.))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .when(active, |el| {
                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                        })
                        .when(!active, |el| {
                            el.bg(rgb(surface()))
                                .border_1()
                                .border_color(stroke())
                                .text_color(rgb(text_secondary()))
                        })
                        .hover(|el| el.bg(rgb(raised())))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_ui.invite_role = role;
                            cx.notify();
                        }))
                        .child(role.label()),
                );
            }
            card = card
                .child(role_chips)
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap_2()
                        .child(self.sync_text_field(
                            SYNC_FIELD_INVITE_EMAIL,
                            "Account email",
                            "teammate@example.com",
                            false,
                            true,
                        ))
                        .child(
                            action_button(
                                "team-invite",
                                IconName::Plus,
                                if self.sync_ui.busy {
                                    "Working…"
                                } else {
                                    "Invite"
                                },
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.team_invite(selected);
                                    cx.notify();
                                },
                            )),
                        ),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "They must have a sync account on this server and have signed \
                             in once (that publishes their sharing key). The invite stays \
                             pending until they accept; no records or keys are released \
                             before that.",
                        ),
                );
        } else {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Only the Owner and Admins can invite members or change roles."),
            );
        }
        card
    }
}

/// Inline confirmation box: the exact consequence, a confirm
/// button naming the action, and Cancel. Used for role change,
/// member removal (key rotation) and invite cancellation.
fn confirm_box(
    cancel_id: SharedString,
    text: String,
    confirm: gpui::Stateful<Div>,
    cx: &mut Context<Shell>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(tint(warning(), 0.55))
        .bg(tint(warning(), 0.08))
        .child(div().text_size(px(scaled(type_scale::META))).child(text))
        .child(div().flex().gap_2().child(confirm).child(
            action_button(cancel_id, IconName::X, "Cancel", ButtonVariant::Secondary).on_click(
                cx.listener(|this, _, _, cx| {
                    this.sync_ui.confirm_remove_member = None;
                    this.sync_ui.confirm_role_change = None;
                    this.sync_ui.confirm_cancel_invite = None;
                    cx.notify();
                }),
            ),
        ))
}
