//! Sync settings card, status and background task plumbing
//! (issues #9/#10), plus the team vaults card (issue #24):
//! members, roles, invites, removal with key rotation and host
//! sharing, all over the same background-task channel.
//!
//! All network work runs on the Tokio runtime (see `session.rs`);
//! results come back over a channel the shell ticker drains, so the
//! UI thread never blocks. A finished snapshot is merged with
//! `merge_snapshot_data`, so edits made while sync ran are kept and
//! pushed by the next round instead of being overwritten.
//!
//! Secrets: the account password and the adopt master password live
//! only in these form buffers, are masked, and are zeroized on
//! submit and on vault lock. The master password is never sent to
//! the server — it only unwraps the vault key locally.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui::{Context, Div, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_store::sync::{AdoptRequest, adopt_remote_vault, pending_count, resolve_conflict};
use veyhost_store::{
    DeviceInfo, MemberKeyCheck, MemberStatus, PasskeyInfo, PinStatus, Role as TeamRole,
    SignInOutcome, SyncError, SyncReport, SyncSnapshot, UnlockedVault, VaultData, VaultInfo,
    merge_snapshot_data, resolve_team_conflict, sharing_key_fingerprint,
};
use zeroize::{Zeroize, Zeroizing};

use crate::components::*;
use crate::forms::{form_field, visibility_toggle};
use crate::session::runtime;
use crate::shell::Shell;
use crate::theme::*;

/// Field indices in the sync form / focus pool.
pub(crate) const SYNC_FIELD_SERVER: usize = 0;
pub(crate) const SYNC_FIELD_EMAIL: usize = 1;
pub(crate) const SYNC_FIELD_ACCOUNT_PW: usize = 2;
pub(crate) const SYNC_FIELD_DEVICE: usize = 3;
pub(crate) const SYNC_FIELD_MASTER_PW: usize = 4;
pub(crate) const SYNC_FIELD_TEAM_NAME: usize = 5;
pub(crate) const SYNC_FIELD_INVITE_EMAIL: usize = 6;
pub(crate) const SYNC_FIELD_TOTP: usize = 7;
pub(crate) const SYNC_FIELDS: usize = 8;

pub(crate) enum SyncTaskResult {
    SignIn {
        baseline: VaultData,
        data: VaultData,
        outcome: Result<SignInOutcome, SyncFailure>,
    },
    Sync {
        baseline: VaultData,
        data: VaultData,
        outcome: Result<SyncReport, SyncFailure>,
    },
    Adopt {
        outcome: Result<Box<UnlockedVault>, String>,
    },
    Devices {
        outcome: Result<Vec<DeviceInfo>, SyncFailure>,
    },
    Revoke {
        device_id: Uuid,
        outcome: Result<(), SyncFailure>,
    },
    SignOut {
        baseline: VaultData,
        data: VaultData,
    },
    /// Confirmation code to show while a passkey ceremony waits in
    /// the browser (issue #54); the ceremony is still running, so
    /// this does not clear the busy state.
    PasskeyCode(String),
    /// Passkey list refresh / enroll / delete (issue #3); the string
    /// is an optional success notice.
    Passkeys {
        outcome: Result<(Vec<PasskeyInfo>, Option<String>), SyncFailure>,
    },
    /// TOTP two-factor (issue #9): (enabled, enrollment secret to
    /// show once, success notice).
    Totp {
        outcome: Result<(bool, Option<String>, Option<String>), SyncFailure>,
    },
    /// A realtime change notice arrived (issue #10): sync now.
    RemoteChange,
    /// A sharing-key fingerprint check (issue #44) ready for the
    /// user's explicit confirmation before invite/accept/pin.
    KeyCheck {
        baseline: VaultData,
        data: VaultData,
        outcome: Result<(KeyConfirmKind, MemberKeyCheck), SyncFailure>,
    },
    /// Any team-vault operation (create/invite/accept/role/remove/
    /// share/refresh); the string is the success notice.
    Team {
        baseline: VaultData,
        data: VaultData,
        outcome: Result<String, SyncFailure>,
    },
}

/// What a confirmed fingerprint will authorize (issue #44).
#[derive(Clone)]
pub(crate) enum KeyConfirmKind {
    Invite {
        vault_id: Uuid,
        email: String,
        role: TeamRole,
    },
    Accept {
        vault_id: Uuid,
    },
    PinMember {
        vault_id: Uuid,
        account_id: Uuid,
    },
    /// Re-wrap the team key for a member's recovered sharing
    /// key (issue #56).
    Rewrap {
        vault_id: Uuid,
        account_id: Uuid,
    },
}

#[derive(Clone)]
pub(crate) struct SyncFailure {
    pub message: String,
    pub offline: bool,
    pub session_expired: bool,
}

impl From<SyncError> for SyncFailure {
    fn from(e: SyncError) -> Self {
        let offline = matches!(
            e,
            SyncError::Client(veyhost_store::sync::ClientError::Offline(_))
        );
        let session_expired = matches!(e, SyncError::SessionExpired);
        Self {
            message: e.to_string(),
            offline,
            session_expired,
        }
    }
}

pub(crate) struct SyncUi {
    pub mode_register: bool,
    pub server_url: String,
    pub email: String,
    pub account_password: String,
    pub device_name: String,
    pub master_password: String,
    pub cursors: [usize; SYNC_FIELDS],
    pub show_account_password: bool,
    pub show_master_password: bool,
    pub busy: bool,
    pub busy_label: &'static str,
    pub error: Option<String>,
    pub offline: bool,
    pub notice: Option<String>,
    pub devices: Vec<DeviceInfo>,
    /// Enrolled passkeys for the signed-in account (issue #3).
    pub passkeys: Vec<PasskeyInfo>,
    pub confirm_delete_passkey: Option<String>,
    /// TOTP code form buffer (login + enroll/disable confirm).
    pub totp_code: String,
    /// Known 2FA state; `None` until first status load.
    pub totp_enabled: Option<bool>,
    /// Enrollment secret being shown for authenticator setup.
    pub totp_secret: Option<String>,
    /// Realtime watcher (issue #10): shared current
    /// (server_url, token) the watcher task reads on each
    /// reconnect, so token rotation/sign-out take effect
    /// without restarting it.
    pub events_credentials: std::sync::Arc<std::sync::Mutex<Option<(String, String)>>>,
    pub events_started: bool,
    pub remote_change_pending: bool,
    /// The account already syncs a different vault; adoption pending.
    pub remote_vault: Option<VaultInfo>,
    pub confirm_adopt: bool,
    pub confirm_revoke: Option<Uuid>,
    // Team vaults (#24) form + confirmation state.
    pub team_name: String,
    pub invite_email: String,
    pub invite_role: TeamRole,
    pub selected_team: Option<Uuid>,
    pub share_host_pick: Option<Uuid>,
    /// (team vault, host, host name) awaiting share confirmation.
    pub confirm_share: Option<(Uuid, Uuid, String)>,
    /// (team vault, account, email) awaiting removal confirmation.
    pub confirm_remove_member: Option<(Uuid, Uuid, String)>,
    /// (team vault, account, new role, email) awaiting confirmation.
    pub confirm_role_change: Option<(Uuid, Uuid, TeamRole, String)>,
    /// (team vault, account, email) awaiting invite-cancel confirm.
    pub confirm_cancel_invite: Option<(Uuid, Uuid, String)>,
    /// Sharing-key fingerprint awaiting explicit confirmation
    /// before an invite/accept/pin wraps or trusts anything (#44).
    pub confirm_key: Option<(KeyConfirmKind, MemberKeyCheck)>,
    /// (account, email) awaiting forget-pin confirmation (#44).
    pub confirm_forget_pin: Option<(Uuid, String)>,
    /// Sharing-key recovery awaiting confirmation (#56).
    pub confirm_recover_sharing: bool,
    pub last_attempt: Option<Instant>,
    pub tx: mpsc::Sender<SyncTaskResult>,
    pub rx: mpsc::Receiver<SyncTaskResult>,
}

impl Drop for SyncUi {
    fn drop(&mut self) {
        // Issue #58: form passwords scrubbed on drop, not only
        // on submit/lock paths.
        self.account_password.zeroize();
        self.master_password.zeroize();
    }
}

impl Default for SyncUi {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            mode_register: false,
            server_url: veyhost_store::DEFAULT_SERVER_URL.to_string(),
            email: String::new(),
            account_password: String::new(),
            device_name: String::new(),
            master_password: String::new(),
            cursors: [0; SYNC_FIELDS],
            show_account_password: false,
            show_master_password: false,
            busy: false,
            busy_label: "",
            error: None,
            offline: false,
            notice: None,
            devices: Vec::new(),
            passkeys: Vec::new(),
            confirm_delete_passkey: None,
            totp_code: String::new(),
            totp_enabled: None,
            totp_secret: None,
            events_credentials: std::sync::Arc::new(std::sync::Mutex::new(None)),
            events_started: false,
            remote_change_pending: false,
            remote_vault: None,
            confirm_adopt: false,
            confirm_revoke: None,
            team_name: String::new(),
            invite_email: String::new(),
            invite_role: TeamRole::Viewer,
            selected_team: None,
            share_host_pick: None,
            confirm_share: None,
            confirm_remove_member: None,
            confirm_role_change: None,
            confirm_cancel_invite: None,
            confirm_key: None,
            confirm_forget_pin: None,
            confirm_recover_sharing: false,
            last_attempt: None,
            tx,
            rx,
        }
    }
}

impl SyncUi {
    pub fn field_mut(&mut self, index: usize) -> (&mut String, &mut usize) {
        let buf = match index {
            SYNC_FIELD_SERVER => &mut self.server_url,
            SYNC_FIELD_EMAIL => &mut self.email,
            SYNC_FIELD_ACCOUNT_PW => &mut self.account_password,
            SYNC_FIELD_DEVICE => &mut self.device_name,
            SYNC_FIELD_TEAM_NAME => &mut self.team_name,
            SYNC_FIELD_INVITE_EMAIL => &mut self.invite_email,
            SYNC_FIELD_TOTP => &mut self.totp_code,
            _ => &mut self.master_password,
        };
        (buf, &mut self.cursors[index])
    }

    /// Lock: secrets and account-derived lists leave memory.
    pub fn reset_on_lock(&mut self) {
        self.account_password.zeroize();
        self.master_password.zeroize();
        self.show_account_password = false;
        self.show_master_password = false;
        self.devices.clear();
        self.passkeys.clear();
        self.confirm_delete_passkey = None;
        self.totp_code.zeroize();
        self.totp_enabled = None;
        if let Some(secret) = &mut self.totp_secret {
            secret.zeroize();
        }
        self.totp_secret = None;
        *self.events_credentials.lock().unwrap() = None;
        self.remote_change_pending = false;
        self.remote_vault = None;
        self.confirm_adopt = false;
        self.confirm_revoke = None;
        self.selected_team = None;
        self.share_host_pick = None;
        self.confirm_share = None;
        self.confirm_remove_member = None;
        self.confirm_role_change = None;
        self.confirm_cancel_invite = None;
        self.confirm_key = None;
        self.confirm_forget_pin = None;
        self.confirm_recover_sharing = false;
        self.error = None;
        self.notice = None;
        self.offline = false;
    }
}

impl Shell {
    /// Status-bar sync label + dot colour. Honest states only:
    /// signed out, syncing, conflict, offline/error with pending
    /// count, pending, or last synced time.
    pub fn sync_status(&self) -> (String, u32) {
        let Some(vault) = &self.vault else {
            return ("Sync locked".into(), text_faint());
        };
        let state = &vault.data.sync;
        if !state.signed_in() {
            return ("Not signed in · sync in Settings".into(), text_faint());
        }
        if self.sync_ui.busy {
            return (format!("{}…", self.sync_ui.busy_label), info());
        }
        let conflicts = state.conflicts.len();
        if conflicts > 0 {
            return (
                format!("Sync conflict · {conflicts} to resolve in Settings"),
                warning(),
            );
        }
        let pending = pending_count(&vault.data);
        if self.sync_ui.offline {
            return (format!("Sync offline · {pending} pending"), warning());
        }
        if self.sync_ui.error.is_some() {
            return (format!("Sync error · {pending} pending"), danger());
        }
        if pending > 0 {
            return (format!("Sync pending · {pending}"), warning());
        }
        match state.last_synced_at {
            Some(at) => (
                format!(
                    "Synced {}",
                    at.with_timezone(&chrono::Local).format("%H:%M")
                ),
                success(),
            ),
            None => ("Sync ready".into(), success()),
        }
    }

    /// Prefill the form from the vault's sync state after unlock.
    pub fn sync_prefill(&mut self) {
        if let Some(vault) = &self.vault {
            let state = &vault.data.sync;
            self.sync_ui.server_url = state.server_url.clone();
            self.sync_ui.email = state.email.clone().unwrap_or_default();
            self.sync_ui.device_name = if state.device_name.is_empty() {
                veyhost_store::sync::default_device_name()
            } else {
                state.device_name.clone()
            };
            for (i, value) in [
                self.sync_ui.server_url.clone(),
                self.sync_ui.email.clone(),
                String::new(),
                self.sync_ui.device_name.clone(),
                String::new(),
                self.sync_ui.team_name.clone(),
                self.sync_ui.invite_email.clone(),
            ]
            .iter()
            .enumerate()
            {
                self.sync_ui.cursors[i] = value.len();
            }
        }
    }

    fn sync_signed_in(&self) -> bool {
        self.vault.as_ref().is_some_and(|v| v.data.sync.signed_in())
    }

    /// Start a background delta sync when signed in. `force` bypasses
    /// the pending/throttle checks (manual button, unlock, periodic).
    pub fn sync_schedule(&mut self, force: bool) {
        self.ensure_sync_events();
        if self.sync_ui.busy || !self.sync_signed_in() {
            return;
        }
        if !force {
            let pending = self
                .vault
                .as_ref()
                .map(|v| pending_count(&v.data))
                .unwrap_or(0);
            if pending == 0 {
                return;
            }
            if self
                .sync_ui
                .last_attempt
                .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
            {
                return;
            }
        }
        let Some(vault) = &self.vault else { return };
        let baseline = vault.data.clone();
        let mut snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Syncing";
        self.sync_ui.last_attempt = Some(Instant::now());
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = snapshot.sync_now().await.map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Sync {
                baseline,
                data: snapshot.data,
                outcome,
            });
        });
    }

    /// Keep the realtime change watcher (issue #10) alive while
    /// signed in: one background task reconnecting with backoff,
    /// sending `RemoteChange` per notice. Credentials are read
    /// from shared state on every reconnect so rotation and
    /// sign-out apply without a restart; when signed out the
    /// watcher idles instead of hammering the server.
    pub fn ensure_sync_events(&mut self) {
        let credentials = self.vault.as_ref().and_then(|v| {
            let state = &v.data.sync;
            state
                .token
                .clone()
                .map(|token| (state.server_url.clone(), token))
        });
        *self.sync_ui.events_credentials.lock().unwrap() = credentials;
        if self.sync_ui.events_started {
            return;
        }
        self.sync_ui.events_started = true;
        let shared = self.sync_ui.events_credentials.clone();
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                let credentials = shared.lock().unwrap().clone();
                let Some((server_url, token)) = credentials else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                };
                match veyhost_store::sync::sync_event_stream(&server_url, &token).await {
                    Ok(mut stream) => {
                        backoff = Duration::from_secs(2);
                        // Sync once on (re)connect: notices missed
                        // while disconnected are caught by pull.
                        let _ = tx.send(SyncTaskResult::RemoteChange);
                        loop {
                            match stream.next_notice().await {
                                Ok(Some(_notice)) => {
                                    if tx.send(SyncTaskResult::RemoteChange).is_err() {
                                        return;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                    Err(_) => {}
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        });
    }

    pub fn sync_sign_in(&mut self) {
        if self.sync_ui.busy {
            return;
        }
        let Some(vault) = &self.vault else {
            self.sync_ui.error = Some("Unlock your vault first.".into());
            return;
        };
        let register = self.sync_ui.mode_register;
        let server_url = self.sync_ui.server_url.trim().to_string();
        let email = self.sync_ui.email.trim().to_string();
        let device_name = self.sync_ui.device_name.trim().to_string();
        let totp_code = std::mem::take(&mut self.sync_ui.totp_code);
        self.sync_ui.cursors[SYNC_FIELD_TOTP] = 0;
        let account_password = Zeroizing::new(std::mem::take(&mut self.sync_ui.account_password));
        self.sync_ui.show_account_password = false;
        if email.is_empty() || account_password.is_empty() {
            self.sync_ui.error = Some("Enter your email and account password.".into());
            return;
        }
        if register && account_password.chars().count() < 12 {
            self.sync_ui.error = Some("Account password must be at least 12 characters.".into());
            return;
        }
        let baseline = vault.data.clone();
        let mut snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = if register {
            "Creating account"
        } else {
            "Signing in"
        };
        self.sync_ui.error = None;
        self.sync_ui.notice = None;
        self.sync_ui.last_attempt = Some(Instant::now());
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = snapshot
                .sign_in_with_totp(
                    register,
                    &server_url,
                    &email,
                    &account_password,
                    (!totp_code.trim().is_empty()).then_some(totp_code.trim()),
                    &device_name,
                )
                .await
                .map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::SignIn {
                baseline,
                data: snapshot.data,
                outcome,
            });
        });
    }

    pub fn sync_sign_out(&mut self) {
        if self.sync_ui.busy {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let baseline = vault.data.clone();
        let mut snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Signing out";
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            snapshot.sign_out().await;
            let _ = tx.send(SyncTaskResult::SignOut {
                baseline,
                data: snapshot.data,
            });
        });
    }

    /// Passkey sign-in (issue #3): the ceremony runs in the system
    /// browser on the sync server's origin; this polls in the
    /// background and lands in the same SignIn result as password
    /// sign-in. Password sign-in above remains the fallback.
    pub fn sync_passkey_sign_in(&mut self) {
        if self.sync_ui.busy {
            return;
        }
        let Some(vault) = &self.vault else {
            self.sync_ui.error = Some("Unlock your vault first.".into());
            return;
        };
        let server_url = self.sync_ui.server_url.trim().to_string();
        let device_name = self.sync_ui.device_name.trim().to_string();
        let baseline = vault.data.clone();
        let mut snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Waiting for passkey in browser";
        self.sync_ui.error = None;
        self.sync_ui.notice = Some(
            "Your browser should open the sync server's passkey page. Confirm there, then return here."
                .into(),
        );
        self.sync_ui.last_attempt = Some(Instant::now());
        let tx = self.sync_ui.tx.clone();
        let tx_code = tx.clone();
        runtime().spawn(async move {
            let outcome = snapshot
                .sign_in_with_passkey(&server_url, &device_name, move |url, code| {
                    let _ = tx_code.send(SyncTaskResult::PasskeyCode(code.to_string()));
                    open_in_browser(url)
                })
                .await
                .map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::SignIn {
                baseline,
                data: snapshot.data,
                outcome,
            });
        });
    }

    /// Enroll a passkey for the signed-in account (browser ceremony,
    /// then refresh the list).
    pub fn sync_enroll_passkey(&mut self) {
        if self.sync_ui.busy || !self.sync_signed_in() {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let label = if self.sync_ui.device_name.trim().is_empty() {
            "This device".to_string()
        } else {
            self.sync_ui.device_name.trim().to_string()
        };
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Waiting for passkey in browser";
        self.sync_ui.error = None;
        self.sync_ui.notice = Some(
            "Your browser should open the sync server's passkey page. Create the passkey there, then return here."
                .into(),
        );
        let tx = self.sync_ui.tx.clone();
        let tx_code = tx.clone();
        runtime().spawn(async move {
            let outcome = async {
                snapshot
                    .enroll_passkey(&label, move |url, code| {
                        let _ = tx_code.send(SyncTaskResult::PasskeyCode(code.to_string()));
                        open_in_browser(url)
                    })
                    .await?;
                let passkeys = snapshot.list_passkeys().await?;
                Ok::<_, SyncError>((
                    passkeys,
                    Some("Passkey enrolled. You can now sign in with it.".to_string()),
                ))
            }
            .await
            .map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Passkeys { outcome });
        });
    }

    pub fn sync_refresh_passkeys(&mut self) {
        if self.sync_ui.busy || !self.sync_signed_in() {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Loading passkeys";
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = snapshot
                .list_passkeys()
                .await
                .map(|passkeys| (passkeys, None))
                .map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Passkeys { outcome });
        });
    }

    pub fn sync_delete_passkey(&mut self, credential_id: String) {
        if self.sync_ui.busy || !self.sync_signed_in() {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Deleting passkey";
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = async {
                snapshot.delete_passkey(&credential_id).await?;
                let passkeys = snapshot.list_passkeys().await?;
                Ok::<_, SyncError>((passkeys, Some("Passkey deleted.".to_string())))
            }
            .await
            .map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Passkeys { outcome });
        });
    }

    fn totp_task<F>(&mut self, label: &'static str, make: impl FnOnce(SyncSnapshot) -> F)
    where
        F: std::future::Future<Output = Result<(bool, Option<String>, Option<String>), SyncError>>
            + Send
            + 'static,
    {
        if self.sync_ui.busy || !self.sync_signed_in() {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = label;
        let tx = self.sync_ui.tx.clone();
        let future = make(snapshot);
        runtime().spawn(async move {
            let outcome = future.await.map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Totp { outcome });
        });
    }

    pub fn sync_refresh_totp(&mut self) {
        self.totp_task("Loading two-factor state", |snapshot| async move {
            let status = snapshot.totp_status().await?;
            Ok((status.enabled, None, None))
        });
    }

    pub fn sync_enroll_totp(&mut self) {
        self.totp_task("Starting two-factor enrollment", |snapshot| async move {
            let enroll = snapshot.totp_enroll().await?;
            Ok((
                false,
                Some(enroll.secret.clone()),
                Some(
                    "Add the secret to your authenticator app, then enter a code to confirm."
                        .to_string(),
                ),
            ))
        });
    }

    pub fn sync_confirm_totp(&mut self) {
        let code = std::mem::take(&mut self.sync_ui.totp_code);
        self.sync_ui.cursors[SYNC_FIELD_TOTP] = 0;
        if code.trim().len() != 6 {
            self.sync_ui.error = Some("Enter the 6-digit code from your authenticator app.".into());
            return;
        }
        self.totp_task("Confirming two-factor", move |snapshot| async move {
            let status = snapshot.totp_confirm(code.trim()).await?;
            Ok((
                status.enabled,
                None,
                Some("Two-factor authentication is on. Sign-in now needs a code.".to_string()),
            ))
        });
    }

    pub fn sync_disable_totp(&mut self) {
        let code = std::mem::take(&mut self.sync_ui.totp_code);
        self.sync_ui.cursors[SYNC_FIELD_TOTP] = 0;
        if code.trim().len() != 6 {
            self.sync_ui.error =
                Some("Enter a current 6-digit code to turn two-factor off.".into());
            return;
        }
        self.totp_task("Disabling two-factor", move |snapshot| async move {
            let status = snapshot.totp_disable(code.trim()).await?;
            Ok((
                status.enabled,
                None,
                Some("Two-factor authentication is off.".to_string()),
            ))
        });
    }

    pub fn sync_refresh_devices(&mut self) {
        if self.sync_ui.busy || !self.sync_signed_in() {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Loading devices";
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = snapshot.list_devices().await.map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Devices { outcome });
        });
    }

    pub fn sync_revoke(&mut self, device_id: Uuid) {
        if self.sync_ui.busy {
            return;
        }
        let Some(vault) = &self.vault else { return };
        let snapshot = SyncSnapshot::new(vault);
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Revoking device";
        self.sync_ui.confirm_revoke = None;
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = snapshot
                .revoke_device(device_id)
                .await
                .map_err(SyncFailure::from);
            let _ = tx.send(SyncTaskResult::Revoke { device_id, outcome });
        });
    }

    /// Adopt the account's remote vault, replacing this device's
    /// local vault file. Only reachable after the inline confirm.
    pub fn sync_adopt(&mut self) {
        if self.sync_ui.busy {
            return;
        }
        let (Some(vault), Some(remote)) = (&self.vault, self.sync_ui.remote_vault.clone()) else {
            return;
        };
        let state = &vault.data.sync;
        let (Some(account_id), Some(token), Some(device_id)) =
            (state.account_id, state.token.clone(), state.device_id)
        else {
            self.sync_ui.error = Some("Sign in again before adopting the vault.".into());
            return;
        };
        let master_password = Zeroizing::new(std::mem::take(&mut self.sync_ui.master_password));
        self.sync_ui.show_master_password = false;
        if master_password.is_empty() {
            self.sync_ui.error = Some(
                "Enter the master password from the device that created the synced vault.".into(),
            );
            return;
        }
        let path = self.vault_path.clone();
        let server_url = state.server_url.clone();
        let email = state.email.clone().unwrap_or_default();
        let device_name = state.device_name.clone();
        self.sync_ui.busy = true;
        self.sync_ui.busy_label = "Downloading vault";
        self.sync_ui.error = None;
        let tx = self.sync_ui.tx.clone();
        runtime().spawn(async move {
            let outcome = adopt_remote_vault(AdoptRequest {
                path: &path,
                server_url: &server_url,
                email: &email,
                account_id,
                token: &token,
                device_id,
                device_name: &device_name,
                remote: &remote,
                master_password: &master_password,
            })
            .await
            .map(Box::new)
            .map_err(|e| match e {
                veyhost_store::StoreError::WrongPassword => {
                    "That master password does not unlock the synced vault.".to_string()
                }
                other => other.to_string(),
            });
            let _ = tx.send(SyncTaskResult::Adopt { outcome });
        });
    }

    pub fn sync_resolve(&mut self, id: Uuid, keep_mine: bool) {
        if let Some(vault) = &mut self.vault
            && resolve_conflict(&mut vault.data, id, keep_mine)
        {
            if let Err(e) = vault.save() {
                self.status_message = Some(format!("Could not save vault: {e}"));
            }
            self.sync_ui.notice = Some(if keep_mine {
                "Kept your version; it will sync next.".into()
            } else {
                "Took the other device's version; it will sync next.".into()
            });
            self.sync_schedule(true);
        }
    }

    fn apply_sync_data(&mut self, baseline: VaultData, data: VaultData) {
        if let Some(vault) = &mut self.vault {
            vault.data = merge_snapshot_data(&baseline, &vault.data, data);
            if let Err(e) = vault.save() {
                self.status_message = Some(format!("Could not save vault: {e}"));
            }
        }
    }

    fn handle_sync_failure(&mut self, failure: SyncFailure) {
        self.sync_ui.offline = failure.offline;
        if failure.session_expired {
            // Token dead (expired/revoked): sign out locally so the
            // status and card tell the truth.
            if let Some(vault) = &mut self.vault {
                vault.data.sync.token = None;
                vault.data.sync.account_id = None;
                let _ = vault.save();
            }
            self.sync_ui.devices.clear();
            self.sync_ui.error =
                Some("Session expired or this device was revoked. Sign in again.".into());
        } else {
            self.sync_ui.error = Some(failure.message);
        }
    }

    /// Drain finished background sync work. Called from the ticker;
    /// returns true when anything changed (repaint).
    pub fn sync_drain_results(&mut self) -> bool {
        let mut changed = false;
        while let Ok(result) = self.sync_ui.rx.try_recv() {
            changed = true;
            self.sync_ui.busy = false;
            if self.vault.is_none() {
                // Locked while work ran: never resurrect a vault.
                continue;
            }
            match result {
                SyncTaskResult::SignIn {
                    baseline,
                    data,
                    outcome,
                } => match outcome {
                    Ok(SignInOutcome::Synced(report)) => {
                        self.apply_sync_data(baseline, data);
                        self.sync_ui.error = None;
                        self.sync_ui.offline = false;
                        self.sync_ui.remote_vault = None;
                        self.sync_ui.notice = Some(format!(
                            "Signed in and synced ({} pushed, {} pulled).",
                            report.pushed, report.pulled
                        ));
                        self.status_message = Some("Sync signed in".into());
                        self.sync_refresh_devices();
                    }
                    Ok(SignInOutcome::RemoteVaultExists(remote)) => {
                        self.apply_sync_data(baseline, data);
                        self.sync_ui.error = None;
                        self.sync_ui.offline = false;
                        self.sync_ui.remote_vault = Some(remote);
                        self.sync_ui.notice =
                            Some("This account already syncs a vault from another device.".into());
                    }
                    Err(failure) => {
                        // Keep any token/device the attempt established
                        // only on success paths; on failure the local
                        // state stays as it was before the attempt.
                        let _ = (baseline, data);
                        self.handle_sync_failure(failure);
                    }
                },
                SyncTaskResult::Sync {
                    baseline,
                    data,
                    outcome,
                } => match outcome {
                    Ok(report) => {
                        self.apply_sync_data(baseline, data);
                        self.sync_ui.error = None;
                        self.sync_ui.offline = false;
                        if let Some(team_error) = &report.team_error {
                            self.sync_ui.error =
                                Some(format!("Team vaults did not sync: {team_error}"));
                        } else if !report.team_notices.is_empty() {
                            self.sync_ui.notice = Some(report.team_notices.join(" "));
                        }
                        if report.conflicts > 0 {
                            self.sync_ui.notice = Some(format!(
                                "{} sync conflict(s) need your decision below.",
                                report.conflicts
                            ));
                        }
                        // Edits made during sync stay pending: push now.
                        if self
                            .vault
                            .as_ref()
                            .is_some_and(|v| pending_count(&v.data) > 0)
                        {
                            self.sync_schedule(true);
                        } else if self.sync_ui.devices.is_empty() {
                            self.sync_refresh_devices();
                        }
                    }
                    Err(failure) => {
                        // A failed pull/push may still have merged
                        // pulled records into the snapshot; keep them.
                        self.apply_sync_data(baseline, data);
                        self.handle_sync_failure(failure);
                    }
                },
                SyncTaskResult::Adopt { outcome } => match outcome {
                    Ok(vault) => {
                        self.vault = Some(vault);
                        self.sync_ui.remote_vault = None;
                        self.sync_ui.confirm_adopt = false;
                        self.sync_ui.error = None;
                        self.sync_ui.offline = false;
                        self.sync_ui.notice =
                            Some("Synced vault downloaded to this device.".into());
                        self.status_message = Some("Synced vault adopted".into());
                        self.host = 0;
                        self.sync_prefill();
                        self.sync_refresh_devices();
                    }
                    Err(message) => {
                        self.sync_ui.error = Some(message);
                    }
                },
                SyncTaskResult::Devices { outcome } => match outcome {
                    Ok(devices) => {
                        self.sync_ui.devices = devices;
                        // Keep the passkey list current alongside devices.
                        if self.sync_signed_in() {
                            self.sync_refresh_passkeys();
                        }
                    }
                    Err(failure) => self.handle_sync_failure(failure),
                },
                SyncTaskResult::Revoke { device_id, outcome } => match outcome {
                    Ok(()) => {
                        let self_revoked = self
                            .vault
                            .as_ref()
                            .is_some_and(|v| v.data.sync.device_id == Some(device_id));
                        self.sync_ui.notice = Some("Device revoked.".into());
                        if self_revoked {
                            if let Some(vault) = &mut self.vault {
                                vault.data.sync.token = None;
                                vault.data.sync.account_id = None;
                                vault.data.sync.device_id = None;
                                let _ = vault.save();
                            }
                            self.sync_ui.devices.clear();
                        } else {
                            self.sync_refresh_devices();
                        }
                    }
                    Err(failure) => self.handle_sync_failure(failure),
                },
                SyncTaskResult::KeyCheck {
                    baseline,
                    data,
                    outcome,
                } => {
                    self.apply_sync_data(baseline, data);
                    match outcome {
                        Ok(pending) => {
                            self.sync_ui.error = None;
                            self.sync_ui.offline = false;
                            self.sync_ui.confirm_key = Some(pending);
                        }
                        Err(failure) => self.handle_sync_failure(failure),
                    }
                }
                SyncTaskResult::Team {
                    baseline,
                    data,
                    outcome,
                } => {
                    // Apply even on failure: a half-finished team
                    // operation may have created local state (e.g.
                    // the vault exists but its meta push failed)
                    // that must not be lost.
                    self.apply_sync_data(baseline, data);
                    match outcome {
                        Ok(notice) => {
                            self.sync_ui.error = None;
                            self.sync_ui.offline = false;
                            self.sync_ui.notice = Some(notice);
                            // Converge personal + team state (a
                            // newly created sharing identity record
                            // still needs pushing, members refresh).
                            self.sync_schedule(true);
                        }
                        Err(failure) => self.handle_sync_failure(failure),
                    }
                }
                SyncTaskResult::PasskeyCode(code) => {
                    // Ceremony still running in the browser.
                    self.sync_ui.busy = true;
                    self.sync_ui.notice = Some(format!(
                        "Enter confirmation code {code} on the passkey page in your browser, then confirm there and return here."
                    ));
                }
                SyncTaskResult::Passkeys { outcome } => match outcome {
                    Ok((passkeys, notice)) => {
                        self.sync_ui.passkeys = passkeys;
                        self.sync_ui.confirm_delete_passkey = None;
                        if let Some(notice) = notice {
                            self.sync_ui.notice = Some(notice);
                            self.sync_ui.error = None;
                        }
                    }
                    Err(failure) => self.handle_sync_failure(failure),
                },
                SyncTaskResult::Totp { outcome } => match outcome {
                    Ok((enabled, secret, notice)) => {
                        self.sync_ui.totp_enabled = Some(enabled);
                        if secret.is_some() {
                            self.sync_ui.totp_secret = secret;
                        } else if enabled {
                            self.sync_ui.totp_secret = None;
                        }
                        if let Some(notice) = notice {
                            self.sync_ui.notice = Some(notice);
                            self.sync_ui.error = None;
                        }
                    }
                    Err(failure) => self.handle_sync_failure(failure),
                },
                SyncTaskResult::RemoteChange => {
                    self.sync_ui.remote_change_pending = true;
                }
                SyncTaskResult::SignOut { baseline, data } => {
                    self.apply_sync_data(baseline, data);
                    self.sync_ui.devices.clear();
                    self.sync_ui.passkeys.clear();
                    self.sync_ui.totp_enabled = None;
                    self.sync_ui.totp_secret = None;
                    self.sync_ui.remote_vault = None;
                    self.sync_ui.error = None;
                    self.sync_ui.offline = false;
                    self.sync_ui.notice = Some("Signed out of sync on this device.".into());
                }
            }
        }
        if self.sync_ui.remote_change_pending && !self.sync_ui.busy && self.sync_signed_in() {
            self.sync_ui.remote_change_pending = false;
            self.sync_schedule(true);
            changed = true;
        }
        changed
    }
}

// ---------- Settings sync card ----------

fn masked_value(value: &veyhost_store::sync::JsonValue) -> String {
    match value {
        veyhost_store::sync::JsonValue::String(s) => {
            if s.chars().count() > 60 {
                format!("{}…", s.chars().take(60).collect::<String>())
            } else {
                s.clone()
            }
        }
        other => {
            let text = other.to_string();
            if text.chars().count() > 60 {
                format!("{}…", text.chars().take(60).collect::<String>())
            } else {
                text
            }
        }
    }
}

fn conflict_value_text(field: &str, value: &Option<veyhost_store::sync::JsonValue>) -> String {
    let secret = ["password", "key_pem", "passphrase", "certificate"]
        .iter()
        .any(|needle| field.contains(needle));
    match value {
        None => "(deleted / empty)".into(),
        Some(_) if secret => "•••••• (secret, hidden)".into(),
        Some(v) => masked_value(v),
    }
}

impl Shell {
    fn sync_text_field(
        &self,
        index: usize,
        label: &'static str,
        placeholder: &'static str,
        masked: bool,
        shown: bool,
    ) -> Div {
        let value = match index {
            SYNC_FIELD_SERVER => &self.sync_ui.server_url,
            SYNC_FIELD_EMAIL => &self.sync_ui.email,
            SYNC_FIELD_ACCOUNT_PW => &self.sync_ui.account_password,
            SYNC_FIELD_DEVICE => &self.sync_ui.device_name,
            SYNC_FIELD_TEAM_NAME => &self.sync_ui.team_name,
            SYNC_FIELD_INVITE_EMAIL => &self.sync_ui.invite_email,
            SYNC_FIELD_TOTP => &self.sync_ui.totp_code,
            _ => &self.sync_ui.master_password,
        };
        let key = [
            "sync-server",
            "sync-email",
            "sync-account-pw",
            "sync-device",
            "sync-master-pw",
            "team-name",
            "team-invite-email",
            "sync-totp",
        ][index];
        let caret = self.input_caret(key, value, self.sync_ui.cursors[index]);
        let field = focus_ring(
            form_field(
                ("sync-field", index),
                label,
                value,
                placeholder,
                caret.is_some(),
                masked && !shown,
                caret,
            ),
            &self.sync_focus[index],
        );
        div().flex_1().min_w(px(0.)).child(field)
    }

    pub(crate) fn sync_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .max_w(px(820.))
            .child(caption("Sync"));
        let Some(vault) = &self.vault else {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Unlock your vault to manage sync."),
            );
        };
        let state = &vault.data.sync;
        let signed_in = state.signed_in();
        let (status_label, status_color) = self.sync_status();

        card = card
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(status_color, 8.))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(status_label),
                    )
                    .when(signed_in, |el| {
                        el.child(chip(state.email.clone().unwrap_or_default(), info()))
                    }),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "Hosts, identities, snippets, known hosts and settings sync \
                         end-to-end encrypted: records are encrypted on this device and \
                         the server only stores ciphertext. Your master password never \
                         leaves this device; the account password below only signs in \
                         to the sync server.",
                    ),
            );

        if let Some(error) = &self.sync_ui.error {
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(danger(), 0.14))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(danger()))
                    .child(icon(IconName::CircleAlert, 14., danger()))
                    .child(error.clone()),
            );
        }
        if let Some(notice) = &self.sync_ui.notice {
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(success(), 0.12))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_secondary()))
                    .child(icon(IconName::Check, 14., success()))
                    .child(notice.clone()),
            );
        }

        if !signed_in {
            // Sign-in / register form.
            let mode_chip = |label: &'static str, register: bool, cx: &mut Context<Self>| {
                let active = self.sync_ui.mode_register == register;
                div()
                    .id(("sync-mode", register as usize))
                    .role(Role::Button)
                    .aria_label(label)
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
                        this.sync_ui.mode_register = register;
                        this.sync_ui.error = None;
                        cx.notify();
                    }))
                    .child(label)
            };
            card = card
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(mode_chip("Sign in", false, cx))
                        .child(mode_chip("Create account", true, cx)),
                )
                .child(self.sync_text_field(
                    SYNC_FIELD_SERVER,
                    "Sync server",
                    veyhost_store::DEFAULT_SERVER_URL,
                    false,
                    true,
                ))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "Default is the hosted server. Point this at your own \
                             veyhost-server for self-hosting; use https on untrusted \
                             networks (http is fine on localhost/LAN — records stay \
                             encrypted either way).",
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(self.sync_text_field(
                            SYNC_FIELD_EMAIL,
                            "Email",
                            "you@example.com",
                            false,
                            true,
                        ))
                        .child(self.sync_text_field(
                            SYNC_FIELD_DEVICE,
                            "Device name",
                            "This device",
                            false,
                            true,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap_2()
                        .child(self.sync_text_field(
                            SYNC_FIELD_ACCOUNT_PW,
                            "Account password",
                            "At least 10 characters",
                            true,
                            self.sync_ui.show_account_password,
                        ))
                        .child(
                            visibility_toggle(
                                "sync-account-pw-visibility",
                                self.sync_ui.show_account_password,
                                "account password",
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sync_ui.show_account_password =
                                    !this.sync_ui.show_account_password;
                                cx.notify();
                            })),
                        ),
                )
                .when(!self.sync_ui.mode_register, |el| {
                    el.child(self.sync_text_field(
                        SYNC_FIELD_TOTP,
                        "Two-factor code (if enabled)",
                        "123456",
                        false,
                        true,
                    ))
                })
                .child(
                    div().flex().child(
                        action_button(
                            "sync-sign-in",
                            IconName::RefreshCw,
                            if self.sync_ui.busy {
                                "Working…"
                            } else if self.sync_ui.mode_register {
                                "Create account and sync"
                            } else {
                                "Sign in and sync"
                            },
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_sign_in();
                            cx.notify();
                        })),
                    ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            action_button(
                                "sync-passkey-sign-in",
                                IconName::KeyRound,
                                if self.sync_ui.busy {
                                    "Waiting for passkey…"
                                } else {
                                    "Sign in with passkey"
                                },
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sync_passkey_sign_in();
                                cx.notify();
                            })),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_muted()))
                                .child(
                                    "Opens your browser on the sync server to confirm with                                      fingerprint, face, PIN or a security key. Needs an https                                      server (or localhost) and a passkey enrolled for this                                      account; password sign-in stays available.",
                                ),
                        ),
                );
            return card;
        }

        // Signed in: actions, server, devices, conflicts.
        let pending = pending_count(&vault.data);
        card = card
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        action_button(
                            "sync-now",
                            IconName::RefreshCw,
                            if self.sync_ui.busy {
                                "Syncing…"
                            } else {
                                "Sync now"
                            },
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_schedule(true);
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "sync-refresh-devices",
                            IconName::Laptop,
                            "Refresh devices",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_refresh_devices();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "sync-sign-out",
                            IconName::X,
                            "Sign out",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_sign_out();
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "Server {} · device {} · revision {} · {} pending{}",
                        state.server_url,
                        if state.device_name.is_empty() {
                            "this device"
                        } else {
                            &state.device_name
                        },
                        state.last_revision,
                        pending,
                        match state.last_synced_at {
                            Some(at) => format!(
                                " · last synced {}",
                                at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")
                            ),
                            None => String::new(),
                        }
                    )),
            );

        // Adopt remote vault (second-device flow).
        if self.sync_ui.remote_vault.is_some() {
            let mut adopt = div()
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
                        .child("This account already syncs a vault"),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_secondary()))
                        .child(
                            "Download that vault to this device instead of syncing the \
                             local one. This replaces the local vault file — hosts only \
                             in the local vault will be lost. You will need the master \
                             password from the device that created the synced vault; it \
                             is checked locally and never sent to the server.",
                        ),
                );
            if !self.sync_ui.confirm_adopt {
                adopt = adopt.child(
                    div().flex().child(
                        action_button(
                            "sync-adopt-start",
                            IconName::Download,
                            "Replace this vault with the synced one…",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_ui.confirm_adopt = true;
                            cx.notify();
                        })),
                    ),
                );
            } else {
                adopt = adopt
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child(self.sync_text_field(
                                SYNC_FIELD_MASTER_PW,
                                "Master password of the synced vault",
                                "Master password",
                                true,
                                self.sync_ui.show_master_password,
                            ))
                            .child(
                                visibility_toggle(
                                    "sync-master-pw-visibility",
                                    self.sync_ui.show_master_password,
                                    "master password",
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.sync_ui.show_master_password =
                                            !this.sync_ui.show_master_password;
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                action_button(
                                    "sync-adopt-confirm",
                                    IconName::Download,
                                    if self.sync_ui.busy {
                                        "Downloading…"
                                    } else {
                                        "Replace local vault and download"
                                    },
                                    ButtonVariant::Danger,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.sync_adopt();
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                action_button(
                                    "sync-adopt-cancel",
                                    IconName::X,
                                    "Cancel",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.sync_ui.confirm_adopt = false;
                                        this.sync_ui.master_password.zeroize();
                                        cx.notify();
                                    },
                                )),
                            ),
                    );
            }
            card = card.child(adopt);
        }

        // Conflicts needing a decision.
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
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon(IconName::TriangleAlert, 15., warning()))
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::BODY)))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("Sync conflict — {}", conflict.label)),
                        ),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_secondary()))
                        .child(
                            "Changed on this device and another device. Other fields \
                             already merged; choose which value wins for these:",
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
                            ("sync-conflict-mine", index),
                            IconName::Check,
                            "Keep mine",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_resolve(conflict_id, true);
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            ("sync-conflict-theirs", index),
                            IconName::Download,
                            "Use theirs",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_resolve(conflict_id, false);
                            cx.notify();
                        })),
                    ),
            );
            card = card.child(box_);
        }

        // Devices.
        if !self.sync_ui.devices.is_empty() {
            card = card.child(caption("Devices"));
            for (index, device) in self.sync_ui.devices.iter().enumerate() {
                let is_self = state.device_id == Some(device.device_id);
                let device_id = device.device_id;
                let confirming = self.sync_ui.confirm_revoke == Some(device_id);
                let mut row = div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(rgb(inset()))
                    .child(icon(IconName::Laptop, 16., text_muted()))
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
                                    .child(device.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .child(format!(
                                        "Added {}{}",
                                        device
                                            .created_at
                                            .with_timezone(&chrono::Local)
                                            .format("%Y-%m-%d"),
                                        match device.last_seen_at {
                                            Some(at) => format!(
                                                " · last seen {}",
                                                at.with_timezone(&chrono::Local)
                                                    .format("%Y-%m-%d %H:%M")
                                            ),
                                            None => String::new(),
                                        }
                                    )),
                            ),
                    );
                if device.revoked {
                    row = row.child(chip("Revoked", danger()));
                } else if is_self {
                    row = row.child(chip("This device", success()));
                }
                if !device.revoked && !confirming {
                    row = row.child(
                        action_button(
                            ("sync-device-revoke", index),
                            IconName::X,
                            "Revoke",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_ui.confirm_revoke = Some(device_id);
                            cx.notify();
                        })),
                    );
                }
                if confirming {
                    row = row
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(danger()))
                                .child(if is_self {
                                    "Revoke this device? It will be signed out."
                                } else {
                                    "Revoke? That device stops syncing immediately."
                                }),
                        )
                        .child(
                            action_button(
                                ("sync-device-revoke-confirm", index),
                                IconName::TriangleAlert,
                                "Revoke device",
                                ButtonVariant::Danger,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.sync_revoke(device_id);
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            action_button(
                                ("sync-device-revoke-cancel", index),
                                IconName::X,
                                "Cancel",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sync_ui.confirm_revoke = None;
                                cx.notify();
                            })),
                        );
                }
                card = card.child(row);
            }
        }

        // Passkeys (issue #3): enroll in the browser, list, delete.
        card = card
            .child(caption("Passkeys"))
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "Sign in to sync without the account password. Enrollment and                          sign-in run in your browser on the sync server (https or                          localhost); the master password is never involved.",
                    ),
            );
        for (index, passkey) in self.sync_ui.passkeys.iter().enumerate() {
            let cred_id = passkey.id.clone();
            let confirming = self.sync_ui.confirm_delete_passkey.as_deref() == Some(&cred_id);
            let mut row = div()
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py_2()
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .child(icon(IconName::KeyRound, 16., text_muted()))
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
                                .child(if passkey.label.is_empty() {
                                    "Passkey".to_string()
                                } else {
                                    passkey.label.clone()
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_muted()))
                                .child(format!(
                                    "Added {}{}",
                                    passkey
                                        .created_at
                                        .with_timezone(&chrono::Local)
                                        .format("%Y-%m-%d"),
                                    match passkey.last_used_at {
                                        Some(at) => format!(
                                            " · last used {}",
                                            at.with_timezone(&chrono::Local)
                                                .format("%Y-%m-%d %H:%M")
                                        ),
                                        None => " · never used".to_string(),
                                    }
                                )),
                        ),
                );
            if confirming {
                row = row
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(danger()))
                            .child("Delete this passkey? It will no longer sign in."),
                    )
                    .child(
                        action_button(
                            ("sync-passkey-delete-confirm", index),
                            IconName::TriangleAlert,
                            "Delete passkey",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.sync_delete_passkey(cred_id.clone());
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            ("sync-passkey-delete-cancel", index),
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_ui.confirm_delete_passkey = None;
                            cx.notify();
                        })),
                    );
            } else {
                row = row.child(
                    action_button(
                        ("sync-passkey-delete", index),
                        IconName::Trash,
                        "Delete",
                        ButtonVariant::Danger,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.sync_ui.confirm_delete_passkey = Some(cred_id.clone());
                        cx.notify();
                    })),
                );
            }
            card = card.child(row);
        }
        card = card.child(
            div().flex().child(
                action_button(
                    "sync-passkey-enroll",
                    IconName::KeyRound,
                    if self.sync_ui.busy {
                        "Waiting for passkey…"
                    } else {
                        "Add a passkey"
                    },
                    ButtonVariant::Secondary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.sync_enroll_passkey();
                    cx.notify();
                })),
            ),
        );

        // TOTP two-factor (issue #9).
        let totp_enabled = self.sync_ui.totp_enabled;
        card = card
            .child(caption("Two-factor authentication"))
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(match totp_enabled {
                        Some(true) => {
                            "On: sign-in needs a 6-digit code from your authenticator app."
                        }
                        Some(false) => {
                            "Off: sign-in needs only the account password. Add an authenticator app code as a second factor."
                        }
                        None => "Loading two-factor state…",
                    }),
            );
        if let Some(secret) = &self.sync_ui.totp_secret {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(rgb(inset()))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .child("Authenticator secret (shown once — store it in your app now):"),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(secret.clone()),
                    ),
            );
        }
        card = card.child(
            div()
                .flex()
                .items_end()
                .gap_2()
                .child(self.sync_text_field(
                    SYNC_FIELD_TOTP,
                    "Authenticator code",
                    "123456",
                    false,
                    true,
                ))
                .when(totp_enabled != Some(true), |el| {
                    el.child(
                        action_button(
                            "sync-totp-enroll",
                            IconName::KeyRound,
                            "Set up two-factor",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_enroll_totp();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "sync-totp-confirm",
                            IconName::Check,
                            "Confirm code",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_confirm_totp();
                            cx.notify();
                        })),
                    )
                })
                .when(totp_enabled == Some(true), |el| {
                    el.child(
                        action_button(
                            "sync-totp-disable",
                            IconName::TriangleAlert,
                            "Turn off with code",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_disable_totp();
                            cx.notify();
                        })),
                    )
                })
                .when(totp_enabled.is_none(), |el| {
                    el.child(
                        action_button(
                            "sync-totp-refresh",
                            IconName::RefreshCw,
                            "Load state",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_refresh_totp();
                            cx.notify();
                        })),
                    )
                }),
        );
        card
    }
}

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

/// Open a URL in the system browser (passkey ceremony, issue #3).
/// The URL is built from the user-entered sync server address plus a
/// server-issued ticket path; it is passed as one argument, never
/// through a shell.
fn open_in_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    let (program, args): (&str, Vec<&str>) = ("cmd", vec!["/C", "start", ""]);
    #[cfg(target_os = "macos")]
    let (program, args): (&str, Vec<&str>) = ("open", vec![]);
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let (program, args): (&str, Vec<&str>) = ("xdg-open", vec![]);
    std::process::Command::new(program)
        .args(&args)
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            format!("Could not open your browser ({e}). Open this address manually: {url}")
        })
}
