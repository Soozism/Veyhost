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
//!
//! Record format v2 (issue #45) authenticates the envelope itself:
//! kind, id, vault (scope), deleted flag and `base_revision` are
//! bound into the AEAD AAD *and* repeated inside the encrypted
//! wrapper the client checks field by field, and tombstones carry
//! an encrypted wrapper instead of empty ciphertext. A malicious
//! server therefore cannot forge a delete, transplant a record to
//! another kind/id/vault, or replay an old version as a newer one
//! (the authenticated `base_revision` chain plus the client's
//! per-record monotonic revision check reject rollbacks). The
//! server-assigned `revision` cannot be in the AAD — it does not
//! exist yet when the client encrypts — so `base_revision`, the
//! revision the edit is based on, is the authenticated revision
//! link. Legacy v1 records (AAD bound only vault+id, tombstones
//! unauthenticated) are never silently accepted: see the migration
//! rules in `veyhost-store`'s sync engine.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veyhost_vault::{EncryptedRecord, MemberWrappedKey, WrappedVaultKey};
use zeroize::Zeroize;

pub mod client;

/// Default hosted sync endpoint. Self-hosted installs override this in
/// Settings; the protocol is identical either way. The account password
/// authenticates to this server, but the master password and vault key
/// never leave the device (only the Argon2id-wrapped vault key does).
pub const DEFAULT_SERVER_URL: &str = "https://sync.veyhost.app";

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
    /// The account's X25519 sharing keypair (issue #24), synced
    /// between the account's own devices inside the personal vault
    /// so every device can unwrap team vault keys. Never present
    /// in a team vault.
    TeamIdentity,
}

/// Current record format. v1 bound only vault+id in the AAD and
/// left tombstones unauthenticated; v2 binds kind/id/vault/
/// deleted/base_revision and encrypts tombstones (issue #45).
pub const RECORD_FORMAT_CURRENT: u32 = 2;

fn default_record_format_version() -> u32 {
    // Envelopes from before versioning existed are v1 by definition.
    1
}

/// One encrypted record as stored on the server and exchanged in deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordEnvelope {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub kind: RecordKind,
    /// Record format version; absent (pre-versioning peers/rows)
    /// means legacy v1, which clients must not silently accept.
    #[serde(default = "default_record_format_version")]
    pub format_version: u32,
    /// Server-assigned revision within the vault; 0 means not yet pushed.
    pub revision: u64,
    /// Revision the client based this edit on; used for conflict detection.
    pub base_revision: u64,
    /// True when this record is a deletion tombstone. In v2 the
    /// ciphertext is an authenticated wrapper with a null body, so
    /// a delete cannot be forged by flipping this flag; only
    /// legacy v1 tombstones had empty ciphertext.
    pub deleted: bool,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub updated_at: DateTime<Utc>,
    /// Device that made the change, for display in conflict UI.
    pub updated_by_device: Uuid,
}

impl RecordKind {
    /// Stable wire label (the serde snake_case name), used in the
    /// v2 AAD and the encrypted wrapper.
    pub fn wire_name(self) -> &'static str {
        match self {
            RecordKind::VaultMeta => "vault_meta",
            RecordKind::Host => "host",
            RecordKind::Group => "group",
            RecordKind::Tag => "tag",
            RecordKind::Identity => "identity",
            RecordKind::Snippet => "snippet",
            RecordKind::TunnelRule => "tunnel_rule",
            RecordKind::KnownHost => "known_host",
            RecordKind::Workspace => "workspace",
            RecordKind::Note => "note",
            RecordKind::Settings => "settings",
            RecordKind::TeamIdentity => "team_identity",
        }
    }
}

impl RecordEnvelope {
    /// AAD binding ciphertext to this envelope. v2 binds vault
    /// (scope), id, kind, deleted flag and the authenticated
    /// `base_revision` link; v1 (legacy, verification against a
    /// locally known copy only) bound just vault+id.
    pub fn aad(&self) -> Vec<u8> {
        if self.format_version >= 2 {
            format!(
                "veyhost/record/v2/{}/{}/{}/{}/base-{}",
                self.vault_id,
                self.id,
                self.kind.wire_name(),
                u8::from(self.deleted),
                self.base_revision
            )
            .into_bytes()
        } else {
            format!("veyhost/record/v1/{}/{}", self.vault_id, self.id).into_bytes()
        }
    }
}

/// Client → server: push locally changed records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRequest {
    pub vault_id: Uuid,
    pub records: Vec<RecordEnvelope>,
    /// Team vaults only: the key epoch the records were encrypted
    /// under. The server rejects a stale epoch (the key rotated
    /// since) instead of storing ciphertext nobody can decrypt.
    /// `None` for personal vaults.
    #[serde(default)]
    pub key_epoch: Option<u64>,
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
    /// True when the server capped the page; pull again from the last
    /// returned revision. Serde-defaulted for older servers.
    #[serde(default)]
    pub has_more: bool,
    /// Team vaults only: current key epoch, so a client that missed
    /// a rotation notices before pushing old-key ciphertext.
    #[serde(default)]
    pub key_epoch: Option<u64>,
}

// ---------- account / device / vault API (issue #9) ----------

/// Register or log in. `password` here is the *account* password, which
/// only authenticates to the sync server. It is unrelated to the vault
/// master password, which is never sent anywhere.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub email: String,
    pub password: String,
    /// TOTP code (issue #9), required at login when the account
    /// has two-factor enabled; ignored on register and when 2FA
    /// is off. Serde-defaulted so older clients still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
}

/// TOTP two-factor state for the signed-in account (issue #9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpStatusResponse {
    pub enabled: bool,
    /// An enrollment secret was issued but not yet confirmed
    /// with a code; login does not require a code until then.
    pub pending: bool,
}

/// A fresh TOTP enrollment secret. Shown once for the user to
/// put in an authenticator app; confirming with a code from it
/// enables 2FA. Secret-bearing: redacted Debug, zeroized drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct TotpEnrollResponse {
    /// Base32 secret for manual entry.
    pub secret: String,
    /// `otpauth://totp/...` URL for QR/manual import.
    pub otpauth_url: String,
}

impl std::fmt::Debug for TotpEnrollResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEnrollResponse")
            .field("secret", &"[redacted]")
            .field("otpauth_url", &"[redacted]")
            .finish()
    }
}

impl Drop for TotpEnrollResponse {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.otpauth_url.zeroize();
    }
}

/// Confirm enrollment / disable 2FA with a current code.
#[derive(Clone, Serialize, Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

impl Drop for TotpCodeRequest {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub account_id: Uuid,
    /// Bearer token; the server stores only its SHA-256 hash.
    pub token: String,
}

// Issue #58: secret-bearing protocol types redact Debug and
// zeroize on drop; a logged request/response must not leak the
// account password, session token or passkey poll secret.
impl Drop for Credentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for AuthResponse {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Register (or re-bind) this device. `device_id` is sent when the
/// device already has one so re-login does not mint a duplicate; the
/// server rejects ids owned by another account or already revoked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub name: String,
    #[serde(default)]
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceResponse {
    pub device_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceInfo>,
}

/// Create (or update the wrapped-key slots of) the account's vault.
/// `wrapped_key` is the vault key encrypted under an Argon2id KEK from
/// the master password; `recovery_wrapped` is the same key encrypted
/// under the recovery key. Both are ciphertext the server cannot open.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVaultRequest {
    pub vault_id: Uuid,
    #[serde(default)]
    pub wrapped_key: Option<WrappedVaultKey>,
    #[serde(default)]
    pub recovery_wrapped: Option<EncryptedRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInfo {
    pub vault_id: Uuid,
    pub revision: u64,
    #[serde(default)]
    pub wrapped_key: Option<WrappedVaultKey>,
    #[serde(default)]
    pub recovery_wrapped: Option<EncryptedRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultListResponse {
    pub vaults: Vec<VaultInfo>,
}

/// Realtime change notification (issue #10): pushed over the
/// WebSocket at `/v1/sync/events` after a push lands. Carries
/// only the vault id and new revision — never record data; the
/// client reacts by running a normal delta pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncNotice {
    pub vault_id: Uuid,
    pub revision: u64,
}

// ---------- passkey login (issue #3) ----------
//
// WebAuthn runs in the user's browser on the sync server's own
// origin (the desktop app has no WebAuthn API). The app asks the
// server for a short-lived, single-use ticket, opens
// `{server}/passkey#ticket=…` in the system browser, and polls with
// a secret only the app knows. The ticket rides in the URL
// fragment (never sent to the server, so never logged), and the
// browser page additionally requires the confirmation code shown
// in the app, so holding the link alone cannot complete or hijack
// the ceremony (issue #54). The browser page performs
// `navigator.credentials.create/get`; the server verifies the
// attestation/assertion itself. Password login remains available.

/// A passkey ceremony ticket handed to the desktop app. `browser_url`
/// is a path on the sync server; the app opens `server + browser_url`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PasskeyTicketResponse {
    pub ticket_id: Uuid,
    /// Secret the app presents when polling; never put in the URL.
    pub poll_secret: String,
    pub browser_url: String,
    /// Six-digit code the app shows the user; the browser page must
    /// enter it before options/verify. Never put in the URL.
    #[serde(default)]
    pub confirm_code: String,
    pub expires_in_secs: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PasskeyPollRequest {
    pub poll_secret: String,
}

/// Poll result: `status` is `pending`, `complete` or `expired`.
/// On a completed login ticket, `auth` + `email` carry the new
/// session exactly like password login; the ticket is then deleted
/// server-side, so the session is handed out exactly once.
#[derive(Clone, Serialize, Deserialize)]
pub struct PasskeyStatusResponse {
    pub status: String,
    #[serde(default)]
    pub auth: Option<AuthResponse>,
    #[serde(default)]
    pub email: Option<String>,
}

impl std::fmt::Debug for PasskeyTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyTicketResponse")
            .field("ticket_id", &self.ticket_id)
            .field("poll_secret", &"[redacted]")
            .field("browser_url", &"[redacted]")
            .field("confirm_code", &"[redacted]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

impl Drop for PasskeyTicketResponse {
    fn drop(&mut self) {
        self.poll_secret.zeroize();
        self.browser_url.zeroize();
        self.confirm_code.zeroize();
    }
}

impl std::fmt::Debug for PasskeyPollRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyPollRequest")
            .field("poll_secret", &"[redacted]")
            .finish()
    }
}

impl Drop for PasskeyPollRequest {
    fn drop(&mut self) {
        self.poll_secret.zeroize();
    }
}

impl std::fmt::Debug for PasskeyStatusResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyStatusResponse")
            .field("status", &self.status)
            .field("auth", &self.auth)
            .field("email", &self.email)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyEnrollRequest {
    /// Human label for the credential list (e.g. device name).
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyInfo {
    /// Credential id, base64url.
    pub id: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyListResponse {
    pub passkeys: Vec<PasskeyInfo>,
}

// ---------- team vaults (issue #24) ----------

/// A member's role in a team vault. Enforced on the client (the UI
/// and data layer refuse edits a Viewer cannot make) and again on
/// the server (a Viewer push is rejected even from a raw client),
/// because the server is the only side every member must go through.
///
/// Trust model, honestly (issue #56): every active member holds the
/// same symmetric team key, so read access is cryptographic but
/// *write* restriction is not — a Viewer who extracts the key could
/// forge record ciphertext that only the server's role check (and
/// honest clients refusing to originate such edits) stops. There is
/// no per-member record signing yet, so a malicious server colluding
/// with a Viewer could inject forged records. Demoting an active
/// member therefore rotates the key (see [`ChangeRoleRequest`]) so
/// the demoted member's old-epoch key decrypts nothing new beyond
/// what their new role is served, and removing a member rotates
/// without re-wrapping for them at all.
///
/// - `Owner`: everything, including inviting Admins and removing
///   anyone. Exactly one per vault; ownership transfer is not in
///   this stage, so the owner cannot be removed or demoted.
/// - `Admin`: edit records; invite/change/remove Editors and
///   Viewers. Cannot touch the Owner or other Admins.
/// - `Editor`: edit records.
/// - `Viewer`: read-only. Pulls and decrypts, never pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Editor,
    Admin,
    Owner,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Owner => "Owner",
            Role::Admin => "Admin",
            Role::Editor => "Editor",
            Role::Viewer => "Viewer",
        }
    }

    /// May create/edit/delete records in the vault.
    pub fn can_edit(self) -> bool {
        self >= Role::Editor
    }

    /// May invite members or change/remove at least some members.
    pub fn can_manage_members(self) -> bool {
        self >= Role::Admin
    }

    /// May `self` invite a member with role `invited`, or change a
    /// member from `current` to `invited`? Nobody grants Owner;
    /// Admins manage only Editor/Viewer and cannot touch Admins or
    /// the Owner. This is the single rule table both sides use.
    pub fn can_assign(self, current: Option<Role>, invited: Role) -> bool {
        if invited == Role::Owner || current == Some(Role::Owner) {
            return false;
        }
        match self {
            Role::Owner => true,
            Role::Admin => {
                invited <= Role::Editor && current.is_none_or(|role| role <= Role::Editor)
            }
            Role::Editor | Role::Viewer => false,
        }
    }

    /// May `self` remove a member whose role is `target`? Removing
    /// an active member rotates the vault key (see
    /// [`RemoveMemberRequest`]); cancelling a pending invite does
    /// not need rotation because the invitee never received the key.
    pub fn can_remove(self, target: Role) -> bool {
        if target == Role::Owner {
            return false;
        }
        match self {
            Role::Owner => true,
            Role::Admin => target <= Role::Editor,
            Role::Editor | Role::Viewer => false,
        }
    }
}

/// Membership lifecycle. An invited member has a wrapped key waiting
/// on the server but the server releases neither it nor any record
/// until they accept — consent before access, and declining needs
/// no key rotation because the key was never handed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberStatus {
    Invited,
    Active,
}

/// Publish (or confirm) this account's X25519 sharing public key.
/// The secret never leaves the user's devices.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishSharingKeyRequest {
    pub public_key_b64: String,
    /// Explicit recovery (issue #56): replace a different published
    /// key even though memberships exist. Without this, a different
    /// key is refused, so a fresh device that has not yet pulled
    /// the synced sharing identity cannot silently clobber it.
    /// Replacement alone grants nothing — every wrapped team key
    /// still addresses the old key until an owner/admin re-wraps
    /// for the new one after fingerprint verification.
    #[serde(default)]
    pub replace_existing: bool,
}

/// Result of looking an account up by email for an invite. Only the
/// public key: everything needed to wrap the team vault key for
/// them, nothing that decrypts anything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharingKeyResponse {
    pub account_id: Uuid,
    pub email: String,
    pub public_key_b64: String,
    /// True when this publish replaced a different key (recovery).
    #[serde(default)]
    pub replaced: bool,
}

/// Create a team vault. `wrapped_key` is the new team vault key
/// wrapped for the creator (the Owner). The vault name is *not*
/// sent: it lives in the encrypted VaultMeta record, so the server
/// never learns it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTeamVaultRequest {
    pub vault_id: Uuid,
    pub wrapped_key: MemberWrappedKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInfo {
    pub account_id: Uuid,
    pub email: String,
    pub role: Role,
    pub status: MemberStatus,
    /// The member's sharing public key, present once they have
    /// published one. Needed to wrap a rotated key for them.
    #[serde(default)]
    pub public_key_b64: Option<String>,
}

/// One team vault as the server sees it for this account. For a
/// pending invite, `wrapped_key` and `members` are withheld and
/// only `invited_by_email` + `role` describe the offer; the name
/// stays encrypted until acceptance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamVaultInfo {
    pub vault_id: Uuid,
    pub role: Role,
    pub status: MemberStatus,
    pub key_epoch: u64,
    pub revision: u64,
    #[serde(default)]
    pub wrapped_key: Option<MemberWrappedKey>,
    #[serde(default)]
    pub members: Vec<MemberInfo>,
    #[serde(default)]
    pub invited_by_email: Option<String>,
    /// Pending invites only: who invited this account and their
    /// sharing public key, so the invitee can verify the inviter's
    /// key fingerprint out-of-band and pin it before accepting
    /// (issue #44). Absent from older servers; clients must refuse
    /// to accept without it rather than skip the check.
    #[serde(default)]
    pub invited_by_account_id: Option<Uuid>,
    #[serde(default)]
    pub invited_by_public_key_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamVaultListResponse {
    pub vaults: Vec<TeamVaultInfo>,
}

/// Invite an account by email. The inviter wraps the current team
/// vault key for the invitee's sharing public key client-side; the
/// server stores the wrapped blob and releases it only on accept.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteMemberRequest {
    pub email: String,
    pub role: Role,
    pub wrapped_key: MemberWrappedKey,
}

/// Change a member's role. Demoting an *active* member must carry
/// a key rotation (`rotation`, same payload as member removal but
/// wrapping for every member including the demoted one): the
/// demoted member already holds the current team key, so without
/// rotation their old key would keep decrypting — and forging —
/// at the old privilege level indefinitely (issue #56). The
/// server refuses an active demotion without rotation, and
/// refuses rotation on a promotion/invite change. Promotions and
/// invited-member role changes need no rotation: no key was held
/// at a higher privilege.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRoleRequest {
    pub role: Role,
    #[serde(default)]
    pub rotation: Option<RemoveMemberRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRoleResponse {
    pub info: TeamVaultInfo,
    /// Present when the change was a demotion with rotation.
    #[serde(default)]
    pub rotation: Option<RemoveMemberResponse>,
}

/// Re-wrap the current team key for one member's (recovered)
/// sharing key (issue #56). The caller must be an active
/// owner/admin, must have verified the member's new fingerprint
/// out-of-band, and wraps client-side; the server only stores the
/// blob. This is for a *lost* sharing secret: if the old secret
/// may be compromised, remove the member instead, which rotates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewrapMemberKeyRequest {
    pub wrapped_key: MemberWrappedKey,
}

/// One remaining member's copy of the rotated vault key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberKeyWrap {
    pub account_id: Uuid,
    pub wrapped_key: MemberWrappedKey,
}

/// Remove an active member *and* rotate the vault key, atomically.
///
/// The remover generates a fresh vault key, re-encrypts every live
/// record under it (`records`, each with `base_revision` = the
/// revision it replaces, so a concurrent edit aborts the rotation
/// instead of being clobbered), and wraps the new key for every
/// remaining member (`wrapped_keys`, invited members included).
/// The server verifies the record set is exactly the live set and
/// the wraps cover exactly the remaining members, then in one
/// transaction: stores the re-encrypted records with new revisions,
/// bumps `key_epoch` to `new_epoch`, replaces every wrapped key and
/// deletes the removed membership. The removed member keeps the old
/// key — it decrypts nothing written after the rotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveMemberRequest {
    pub new_epoch: u64,
    pub wrapped_keys: Vec<MemberKeyWrap>,
    pub records: Vec<RecordEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveMemberResponse {
    pub key_epoch: u64,
    pub vault_revision: u64,
    /// New server revision per re-encrypted record.
    pub revisions: Vec<RecordRevision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRevision {
    pub id: Uuid,
    pub revision: u64,
}

/// Context binding a wrapped team key to its vault, epoch and
/// recipient account (HKDF info + AEAD AAD in `veyhost-vault`), so
/// a wrapped blob cannot be replayed into another slot.
pub fn member_wrap_context(vault_id: Uuid, key_epoch: u64, account_id: Uuid) -> Vec<u8> {
    format!("{vault_id}/epoch-{key_epoch}/{account_id}").into_bytes()
}

impl RecordKind {
    /// Human label for conflict UI; never a record name (names are
    /// inside the ciphertext and only the client can read them).
    pub fn label(self) -> &'static str {
        match self {
            RecordKind::VaultMeta => "Vault",
            RecordKind::Host => "Host",
            RecordKind::Group => "Group",
            RecordKind::Tag => "Tag",
            RecordKind::Identity => "Identity",
            RecordKind::Snippet => "Snippet",
            RecordKind::TunnelRule => "Tunnel",
            RecordKind::KnownHost => "Known host",
            RecordKind::Workspace => "Workspace",
            RecordKind::Note => "Note",
            RecordKind::Settings => "Settings",
            RecordKind::TeamIdentity => "Sharing key",
        }
    }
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

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("email", &self.email)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl std::fmt::Debug for AuthResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthResponse")
            .field("account_id", &self.account_id)
            .field("token", &"[redacted]")
            .finish()
    }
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
            format_version: RECORD_FORMAT_CURRENT,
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
        // v2 AAD binds scope/id/kind/deleted/base_revision (#45):
        // changing any of them changes the AAD, so AEAD verification
        // fails for a server that flips a field.
        assert!(env.aad().starts_with(b"veyhost/record/v2/"));
        let mut flipped = env.clone();
        flipped.deleted = true;
        assert_ne!(env.aad(), flipped.aad());
        let mut rekinded = env.clone();
        rekinded.kind = RecordKind::Identity;
        assert_ne!(env.aad(), rekinded.aad());
        let mut rebased = env.clone();
        rebased.base_revision += 1;
        assert_ne!(env.aad(), rebased.aad());
        // A pre-versioning envelope (no format_version on the wire)
        // deserializes as legacy v1, never as current.
        let mut legacy = serde_json::to_value(&env).unwrap();
        legacy.as_object_mut().unwrap().remove("format_version");
        let legacy: RecordEnvelope = serde_json::from_value(legacy).unwrap();
        assert_eq!(legacy.format_version, 1);
        assert!(legacy.aad().starts_with(b"veyhost/record/v1/"));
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
    #[test]
    fn role_rules_table() {
        // Editing: everyone but Viewer.
        assert!(!Role::Viewer.can_edit());
        assert!(Role::Editor.can_edit() && Role::Admin.can_edit() && Role::Owner.can_edit());
        // Owner assigns anything but Owner, never touches the owner slot.
        assert!(Role::Owner.can_assign(None, Role::Admin));
        assert!(Role::Owner.can_assign(Some(Role::Admin), Role::Viewer));
        assert!(!Role::Owner.can_assign(None, Role::Owner));
        assert!(!Role::Owner.can_assign(Some(Role::Owner), Role::Admin));
        // Admin manages Editor/Viewer only.
        assert!(Role::Admin.can_assign(None, Role::Editor));
        assert!(Role::Admin.can_assign(Some(Role::Viewer), Role::Editor));
        assert!(!Role::Admin.can_assign(None, Role::Admin));
        assert!(!Role::Admin.can_assign(Some(Role::Admin), Role::Viewer));
        assert!(!Role::Admin.can_assign(Some(Role::Owner), Role::Viewer));
        // Editor/Viewer manage nobody.
        assert!(!Role::Editor.can_assign(None, Role::Viewer));
        assert!(!Role::Viewer.can_assign(None, Role::Viewer));
        // Removal mirrors assignment; owner is irremovable.
        assert!(Role::Owner.can_remove(Role::Admin));
        assert!(Role::Admin.can_remove(Role::Editor));
        assert!(!Role::Admin.can_remove(Role::Admin));
        assert!(!Role::Owner.can_remove(Role::Owner));
        assert!(!Role::Editor.can_remove(Role::Viewer));
    }
    #[test]
    fn secret_debug_is_redacted() {
        // Issue #58.
        let creds = Credentials {
            email: "a@example.com".into(),
            password: "account-secret".into(),
            totp_code: Some("123456".into()),
        };
        assert!(!format!("{creds:?}").contains("account-secret"));
        let auth = AuthResponse {
            account_id: Uuid::new_v4(),
            token: "bearer-secret".into(),
        };
        assert!(!format!("{auth:?}").contains("bearer-secret"));
        let ticket = PasskeyTicketResponse {
            ticket_id: Uuid::new_v4(),
            poll_secret: "poll-secret".into(),
            browser_url: "/passkey?ticket=abc".into(),
            confirm_code: "123456".into(),
            expires_in_secs: 60,
        };
        let shown = format!("{ticket:?}");
        assert!(!shown.contains("poll-secret"), "{shown}");
        assert!(!shown.contains("ticket=abc"), "{shown}");
        let poll = PasskeyPollRequest {
            poll_secret: "poll-secret".into(),
        };
        assert!(!format!("{poll:?}").contains("poll-secret"));
    }
}
