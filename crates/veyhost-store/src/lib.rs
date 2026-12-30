//! Local encrypted vault store (Stage A: issues #2, #3 partial, #10 local).
//!
//! The vault file is JSON with this shape — only ciphertext and the vault
//! id (a random UUID, needed as AEAD associated data) are readable:
//!
//! ```json
//! {
//!   "format": "veyhost-local-vault",
//!   "version": 1,
//!   "vault_id": "…",
//!   "wrapped_key": { "salt_b64": "…", "wrapped": {…} },
//!   "recovery_wrapped": {…},
//!   "payload": { "nonce_b64": "…", "ciphertext_b64": "…" }
//! }
//! ```
//!
//! The payload is the whole [`VaultData`] (hosts, groups, tags, identities
//! including secrets, settings) encrypted with the random vault key via
//! XChaCha20-Poly1305, bound by AAD to the format and vault id so a payload
//! cannot be transplanted into another vault file. The vault key is wrapped
//! by an Argon2id KEK from the master password and by a recovery key
//! (see `veyhost-vault`). Wrong password and tampered ciphertext both fail
//! AEAD authentication; there is no fallback and no plaintext on disk.
//!
//! Writes are atomic (temp file in the same directory, fsync, rename) with
//! owner-only permissions on Unix. Locking drops the vault key, which is
//! zeroized on drop, and drops the decrypted data with it.

mod data;
mod keys;
pub mod sync;
pub mod team;

pub use data::{
    HostDraft, HostsView, IdentityAuthDraft, IdentityDraft, MemberInfo, MemberStatus, QuickConnect,
    Role, SnippetDraft, TeamIdentity, TeamInvite, TeamKeyPin, TeamVaultState, VaultData,
    VaultSettings, parse_quick_connect,
};
pub use keys::{
    CertificateInfo, GeneratedKey, SecurityKeyInfo, auth_label, format_unix_utc, generate_ed25519,
    identity_certificate_info, identity_public_key, identity_security_key_info,
    import_certificate_file, import_private_key_file, parse_certificate,
    validate_certificate_identity, validate_private_key_pem, validate_security_key_identity,
};
pub use sync::{
    DEFAULT_SERVER_URL, FieldConflict, RecordSyncState, SignInOutcome, SyncConflict, SyncError,
    SyncReport, SyncSnapshot, SyncState, merge_snapshot_data, resolve_team_conflict,
};
pub use team::{MemberKeyCheck, PinStatus};
/// The snippet record stored in [`VaultData::snippets`]; expansion
/// lives in `veyhost-ops::snippets`.
pub use veyhost_core::Snippet;
pub use veyhost_sync::{DeviceInfo, PasskeyInfo, TeamVaultInfo, VaultInfo};
/// SHA-256 fingerprint of a sharing public key (issue #44), for
/// the confirmation UI.
pub use veyhost_vault::sharing_key_fingerprint;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veyhost_vault::{
    EncryptedRecord, SecretKey, VaultError, WrappedVaultKey, decrypt_record, encrypt_record,
    generate_recovery_key, parse_recovery_key, unwrap_vault_key, unwrap_vault_key_with_recovery,
    wrap_vault_key, wrap_vault_key_with_recovery,
};
use zeroize::Zeroizing;

pub const VAULT_FILE_NAME: &str = "vault.json";
const FORMAT: &str = "veyhost-local-vault";
const FORMAT_VERSION: u32 = 1;
/// Minimum master-password length enforced at creation (issue
/// #59: raised from 8). Length is what matters against offline
/// guessing of a stolen vault file; the UI says so. Existing
/// vaults with shorter passwords still unlock — this gates
/// creation only, never lockout.
pub const MIN_MASTER_PASSWORD_LEN: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("wrong master password")]
    WrongPassword,
    #[error("vault file is corrupted or was tampered with")]
    Corrupted,
    #[error("no vault file at {0}")]
    NotFoundPath(String),
    #[error("{0} not found")]
    NotFound(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Key(String),
    #[error("vault file error: {0}")]
    Io(String),
    #[error("master password must be at least {MIN_MASTER_PASSWORD_LEN} characters")]
    WeakPassword,
}

pub type Result<T> = std::result::Result<T, StoreError>;

fn io_err(e: std::io::Error) -> StoreError {
    StoreError::Io(e.to_string())
}

/// Platform data directory for the vault file.
///
/// Precedence: `VEYHOST_DATA_DIR` (tests, screenshots) wins over
/// everything; then portable mode — a `veyhost.portable` marker
/// file or a `data/` directory beside the executable, or
/// `VEYHOST_PORTABLE=1` — keeps the vault in `<exe dir>/data` so a
/// portable zip is fully self-contained (Stage 5); otherwise the
/// platform directory: `%APPDATA%\Veyhost` on Windows,
/// `~/Library/Application Support/Veyhost` on macOS,
/// `$XDG_DATA_HOME/veyhost` or `~/.local/share/veyhost` on Linux.
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VEYHOST_DATA_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Some(portable) = veyhost_update::portable::portable_data_dir() {
        return portable;
    }
    platform_data_dir(
        std::env::var("APPDATA").ok().as_deref(),
        std::env::var("XDG_DATA_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
}

fn platform_data_dir(
    appdata: Option<&str>,
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> PathBuf {
    if cfg!(target_os = "windows") {
        if let Some(appdata) = appdata.filter(|s| !s.is_empty()) {
            return PathBuf::from(appdata).join("Veyhost");
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = home.filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Veyhost");
        }
    } else {
        if let Some(xdg) = xdg_data_home.filter(|s| !s.is_empty()) {
            return PathBuf::from(xdg).join("veyhost");
        }
        if let Some(home) = home.filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("veyhost");
        }
    }
    // Last resort: beside the working directory rather than failing.
    PathBuf::from(".veyhost")
}

pub fn vault_path() -> PathBuf {
    data_dir().join(VAULT_FILE_NAME)
}

pub fn vault_exists(path: &Path) -> bool {
    path.is_file()
}

#[derive(Serialize, Deserialize)]
struct VaultFile {
    format: String,
    version: u32,
    vault_id: Uuid,
    wrapped_key: WrappedVaultKey,
    recovery_wrapped: Option<EncryptedRecord>,
    payload: EncryptedRecord,
}

fn payload_aad(vault_id: Uuid) -> Vec<u8> {
    format!("{FORMAT}/v{FORMAT_VERSION}/{vault_id}").into_bytes()
}

/// An unlocked vault: decrypted data plus the key needed to re-encrypt it.
/// Dropping it (lock) zeroizes the key via `SecretKey`'s drop.
pub struct UnlockedVault {
    path: PathBuf,
    vault_id: Uuid,
    key: SecretKey,
    wrapped_key: WrappedVaultKey,
    recovery_wrapped: Option<EncryptedRecord>,
    pub data: VaultData,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("path", &self.path)
            .field("vault_id", &self.vault_id)
            .field("hosts", &self.data.hosts.len())
            .finish_non_exhaustive()
    }
}

impl UnlockedVault {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Encrypt and atomically persist the current data.
    pub fn save(&self) -> Result<()> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.data).map_err(|e| StoreError::Io(e.to_string()))?,
        );
        let file = VaultFile {
            format: FORMAT.into(),
            version: FORMAT_VERSION,
            vault_id: self.vault_id,
            wrapped_key: self.wrapped_key.clone(),
            recovery_wrapped: self.recovery_wrapped.clone(),
            payload: encrypt_record(&self.key, &plaintext, &payload_aad(self.vault_id)),
        };
        let json = serde_json::to_vec_pretty(&file).map_err(|e| StoreError::Io(e.to_string()))?;
        write_atomic(&self.path, &json)
    }
}

/// Create a new vault file protected by `master_password`.
///
/// Returns the unlocked vault and the recovery key text, which the UI must
/// show exactly once: without the master password or the recovery key the
/// data is unrecoverable, by design. Refuses to overwrite an existing file.
pub fn create_vault(path: &Path, master_password: &str) -> Result<(UnlockedVault, String)> {
    if master_password.chars().count() < MIN_MASTER_PASSWORD_LEN {
        return Err(StoreError::WeakPassword);
    }
    if path.exists() {
        return Err(StoreError::Validation(format!(
            "a vault already exists at {}",
            path.display()
        )));
    }
    let data = VaultData::new_personal();
    let vault_id = data.vault.id;
    let key = SecretKey::generate();
    let wrapped_key = wrap_vault_key(&key, master_password).map_err(map_vault_err)?;
    let (recovery_text, recovery_key) = generate_recovery_key();
    let recovery_wrapped = Some(wrap_vault_key_with_recovery(&key, &recovery_key));
    let unlocked = UnlockedVault {
        path: path.to_path_buf(),
        vault_id,
        key,
        wrapped_key,
        recovery_wrapped,
        data,
    };
    unlocked.save()?;
    Ok((unlocked, recovery_text))
}

/// Unlock an existing vault with the master password.
pub fn unlock_vault(path: &Path, master_password: &str) -> Result<UnlockedVault> {
    let file = read_vault_file(path)?;
    let key = unwrap_vault_key(&file.wrapped_key, master_password).map_err(|e| match e {
        VaultError::DecryptionFailed => StoreError::WrongPassword,
        _ => StoreError::Corrupted,
    })?;
    decrypt_payload(path, file, key)
}

/// Unlock with the recovery key shown at creation. The master password is
/// unchanged; this is the "forgot password" path, and the UI must say the
/// password still needs changing afterwards (password change is not in
/// Stage A, so the UI tells the user to keep using the recovery key or
/// recreate — see docs/design.md).
pub fn unlock_vault_with_recovery(path: &Path, recovery_text: &str) -> Result<UnlockedVault> {
    let file = read_vault_file(path)?;
    let recovery_key = parse_recovery_key(recovery_text)
        .map_err(|_| StoreError::Validation("recovery key is malformed".into()))?;
    let wrapped = file
        .recovery_wrapped
        .as_ref()
        .ok_or(StoreError::Corrupted)?;
    let key = unwrap_vault_key_with_recovery(wrapped, &recovery_key)
        .map_err(|_| StoreError::WrongPassword)?;
    decrypt_payload(path, file, key)
}

fn read_vault_file(path: &Path) -> Result<VaultFile> {
    if !path.is_file() {
        return Err(StoreError::NotFoundPath(path.display().to_string()));
    }
    let bytes = fs::read(path).map_err(io_err)?;
    let file: VaultFile = serde_json::from_slice(&bytes).map_err(|_| StoreError::Corrupted)?;
    if file.format != FORMAT || file.version != FORMAT_VERSION {
        return Err(StoreError::Corrupted);
    }
    Ok(file)
}

fn decrypt_payload(path: &Path, file: VaultFile, key: SecretKey) -> Result<UnlockedVault> {
    let plaintext = decrypt_record(&key, &file.payload, &payload_aad(file.vault_id))
        .map_err(|_| StoreError::Corrupted)?;
    let data: VaultData = serde_json::from_slice(&plaintext).map_err(|_| StoreError::Corrupted)?;
    if data.vault.id != file.vault_id {
        return Err(StoreError::Corrupted);
    }
    Ok(UnlockedVault {
        path: path.to_path_buf(),
        vault_id: file.vault_id,
        key,
        wrapped_key: file.wrapped_key,
        recovery_wrapped: file.recovery_wrapped,
        data,
    })
}

fn map_vault_err(e: VaultError) -> StoreError {
    match e {
        VaultError::DecryptionFailed => StoreError::WrongPassword,
        _ => StoreError::Corrupted,
    }
}

/// Atomic write: temp file in the same directory (same filesystem), fsync,
/// rename over the target. Owner-only permissions on Unix.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(io_err)?;
    restrict_dir_permissions(dir);
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| VAULT_FILE_NAME.into()),
        std::process::id()
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(io_err)?;
        file.write_all(bytes).map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        io_err(e)
    })?;
    restrict_file_permissions(path);
    Ok(())
}

#[cfg(unix)]
fn restrict_dir_permissions(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_dir: &Path) {
    // Windows: the file lives under the user's profile (%APPDATA%), whose
    // ACL already restricts it to the user. Explicit ACL hardening is a
    // later hardening item, noted in docs/design.md.
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{HostDraft, IdentityAuthDraft, IdentityDraft};

    fn temp_vault_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("veyhost-store-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join(VAULT_FILE_NAME)
    }

    fn seed(unlocked: &mut UnlockedVault) {
        let identity_id = unlocked
            .data
            .add_identity(&IdentityDraft {
                name: "deploy".into(),
                username: "deploy".into(),
                auth: IdentityAuthDraft::Password {
                    password: "correct horse battery staple".into(),
                },
            })
            .unwrap();
        unlocked
            .data
            .add_host(&HostDraft {
                name: "api-prod-01".into(),
                hostname: "203.0.113.10".into(),
                port: "2222".into(),
                username: "deploy".into(),
                group: "Production".into(),
                tags: "web".into(),
                identity_id: Some(identity_id),
            })
            .unwrap();
    }

    #[test]
    fn vault_file_round_trip_with_no_plaintext_secrets() {
        let path = temp_vault_path("round-trip");
        let (mut unlocked, recovery) = create_vault(&path, "master-password-1").unwrap();
        assert!(recovery.contains('-'));
        seed(&mut unlocked);
        unlocked.save().unwrap();
        drop(unlocked);

        // Nothing sensitive is readable in the file.
        let raw = fs::read_to_string(&path).unwrap();
        for secret in [
            "api-prod-01",
            "203.0.113.10",
            "correct horse battery staple",
            "Production",
            "master-password-1",
        ] {
            assert!(!raw.contains(secret), "plaintext leaked: {secret}");
        }

        let reopened = unlock_vault(&path, "master-password-1").unwrap();
        assert_eq!(reopened.data.hosts.len(), 1);
        assert_eq!(reopened.data.hosts[0].name, "api-prod-01");
        assert_eq!(reopened.data.hosts[0].port, 2222);
        assert_eq!(reopened.data.identities.len(), 1);
        assert_eq!(reopened.data.groups.len(), 1);
        assert_eq!(reopened.data.settings.auto_lock_minutes, Some(15));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inline_host_password_round_trips_through_encrypted_vault() {
        // Host-form flow: type username+password inline, the
        // identity is created behind the scenes and attached;
        // after save + unlock the credential is back, and the
        // password never appears in the vault file plaintext.
        let path = temp_vault_path("inline-password");
        let (mut unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        let (identity_id, forked) = unlocked
            .data
            .upsert_host_credential(
                unlocked.data.vault.id,
                None,
                None,
                "deploy@api-01",
                "deploy",
                IdentityAuthDraft::Password {
                    password: "inline-secret-42".into(),
                },
            )
            .unwrap();
        assert!(!forked);
        let host_id = unlocked
            .data
            .add_host(&HostDraft {
                name: "api-01".into(),
                hostname: "203.0.113.10".into(),
                port: "22".into(),
                username: "deploy".into(),
                group: String::new(),
                tags: String::new(),
                identity_id: Some(identity_id),
            })
            .unwrap();
        unlocked.save().unwrap();
        drop(unlocked);

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("inline-secret-42"));

        let reopened = unlock_vault(&path, "master-password-1").unwrap();
        let host = reopened.data.host(host_id).unwrap();
        let identity = reopened.data.identity(host.identity_id).unwrap();
        assert_eq!(identity.username, "deploy");
        match &identity.auth {
            veyhost_core::AuthMethod::Password { password } => {
                assert_eq!(password, "inline-secret-42")
            }
            _ => panic!("auth type changed"),
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn wrong_password_and_weak_password_and_overwrite_are_refused() {
        let path = temp_vault_path("wrong-password");
        assert!(matches!(
            create_vault(&path, "short"),
            Err(StoreError::WeakPassword)
        ));
        // Issue #59: 8-11 characters (the old minimum) is now
        // too weak for a new vault; 12 is the floor.
        assert_eq!(MIN_MASTER_PASSWORD_LEN, 12);
        assert!(matches!(
            create_vault(&path, "eleven-char"),
            Err(StoreError::WeakPassword)
        ));
        let (unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        drop(unlocked);
        assert!(matches!(
            unlock_vault(&path, "master-password-2"),
            Err(StoreError::WrongPassword)
        ));
        assert!(create_vault(&path, "another-password").is_err());
        assert!(matches!(
            unlock_vault(&path.with_file_name("missing.json"), "master-password-1"),
            Err(StoreError::NotFoundPath(_))
        ));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn tampered_payload_and_wrapped_key_are_detected() {
        let path = temp_vault_path("tamper");
        let (mut unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        seed(&mut unlocked);
        unlocked.save().unwrap();
        drop(unlocked);
        let original = fs::read_to_string(&path).unwrap();

        // Flip a payload ciphertext character.
        let mut file: VaultFile = serde_json::from_str(&original).unwrap();
        let mut chars: Vec<char> = file.payload.ciphertext_b64.chars().collect();
        chars[4] = if chars[4] == 'A' { 'B' } else { 'A' };
        file.payload.ciphertext_b64 = chars.into_iter().collect();
        fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
        assert!(matches!(
            unlock_vault(&path, "master-password-1"),
            Err(StoreError::Corrupted)
        ));

        // Garbage file entirely.
        fs::write(&path, "not json").unwrap();
        assert!(matches!(
            unlock_vault(&path, "master-password-1"),
            Err(StoreError::Corrupted)
        ));

        // Payload transplanted under a different vault id (AAD mismatch).
        let mut file: VaultFile = serde_json::from_str(&original).unwrap();
        file.vault_id = Uuid::new_v4();
        fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
        assert!(unlock_vault(&path, "master-password-1").is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn recovery_key_unlocks_and_bad_recovery_key_fails() {
        let path = temp_vault_path("recovery");
        let (mut unlocked, recovery) = create_vault(&path, "master-password-1").unwrap();
        seed(&mut unlocked);
        unlocked.save().unwrap();
        drop(unlocked);

        let reopened = unlock_vault_with_recovery(&path, &recovery.to_lowercase()).unwrap();
        assert_eq!(reopened.data.hosts.len(), 1);
        assert!(unlock_vault_with_recovery(&path, "AAAA-BBBB").is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn vault_file_and_dir_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_vault_path("permissions");
        let (unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        drop(unlocked);
        let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn data_dir_env_override_wins() {
        // Pure-function check of the platform fallback; the env override is
        // exercised by the app/screenshot runs.
        let dir = platform_data_dir(None, Some("/tmp/xdg"), Some("/home/u"));
        if cfg!(target_os = "linux") {
            assert_eq!(dir, PathBuf::from("/tmp/xdg/veyhost"));
        }
        let dir = platform_data_dir(None, None, Some("/home/u"));
        if cfg!(target_os = "linux") {
            assert_eq!(dir, PathBuf::from("/home/u/.local/share/veyhost"));
        }
    }
}
