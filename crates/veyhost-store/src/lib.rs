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
//! Writes are atomic (random-named temp file in the same directory
//! opened with `create_new`, fsync, rename, directory fsync) with
//! owner-only permissions on Unix and an explicit owner-only ACL on
//! Windows (issue #81). Locking drops the vault key, which is
//! zeroized on drop, and drops the decrypted data with it.

mod data;
mod drafts;
mod keys;
mod pins;
mod quick_connect;
pub mod sync;
mod sync_adopt;
mod sync_snapshot;
pub mod team;

pub use data::{
    AiSettings, HostsView, MemberInfo, MemberStatus, Role, ScheduledRunSetting, TeamIdentity,
    TeamInvite, TeamKeyPin, TeamVaultState, VaultData, VaultSettings, normalize_pin_hostname,
};
pub use drafts::{HostDraft, IdentityAuthDraft, IdentityDraft, SnippetDraft};
pub use keys::{
    CertificateInfo, GeneratedKey, SecurityKeyInfo, auth_label, format_unix_utc, generate_ed25519,
    generate_rsa, identity_certificate_info, identity_public_key, identity_security_key_info,
    import_certificate_file, import_private_key_file, parse_certificate,
    validate_certificate_identity, validate_private_key_pem, validate_security_key_identity,
};
pub use quick_connect::{QuickConnect, parse_quick_connect};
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
/// Device-secret type + encoding for the biometric slot (#103):
/// the app stores the encoded secret in the OS credential store.
pub use veyhost_vault::{SecretKey, device_secret_from_b64, device_secret_to_b64};

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veyhost_vault::{
    EncryptedRecord, VaultError, WrappedVaultKey, decrypt_record, encrypt_record,
    generate_recovery_key, parse_recovery_key, unwrap_vault_key,
    unwrap_vault_key_with_device_secret, unwrap_vault_key_with_recovery, wrap_vault_key,
    wrap_vault_key_with_device_secret, wrap_vault_key_with_recovery,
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
    /// Biometric/device-secret slot (issue #103). Serde-defaulted
    /// so vault files written before it existed still open; the
    /// device secret itself lives in the OS credential store,
    /// never in this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    biometric_wrapped: Option<EncryptedRecord>,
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
    biometric_wrapped: Option<EncryptedRecord>,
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

/// See [`UnlockedVault::save_snapshot`].
pub struct VaultSaveSnapshot {
    path: PathBuf,
    vault_id: Uuid,
    key: SecretKey,
    wrapped_key: WrappedVaultKey,
    recovery_wrapped: Option<EncryptedRecord>,
    biometric_wrapped: Option<EncryptedRecord>,
    data: VaultData,
}

impl VaultSaveSnapshot {
    pub fn save(self) -> Result<()> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.data).map_err(|e| StoreError::Io(e.to_string()))?,
        );
        let file = VaultFile {
            format: FORMAT.into(),
            version: FORMAT_VERSION,
            vault_id: self.vault_id,
            wrapped_key: self.wrapped_key,
            recovery_wrapped: self.recovery_wrapped,
            biometric_wrapped: self.biometric_wrapped,
            payload: encrypt_record(&self.key, &plaintext, &payload_aad(self.vault_id)),
        };
        // Compact, not pretty (#93): the payload is ciphertext, so
        // indentation only bloats every save.
        let json = serde_json::to_vec(&file).map_err(|e| StoreError::Io(e.to_string()))?;
        write_atomic(&self.path, &json)
    }
}

impl UnlockedVault {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Encrypt and atomically persist the current data.
    pub fn save(&self) -> Result<()> {
        self.save_snapshot().save()
    }

    /// Owned snapshot for saving off the UI thread: cloning the
    /// data is the only UI-thread cost; serialization, encryption
    /// and the fsync'd atomic write happen in
    /// [`VaultSaveSnapshot::save`] on a background worker, so a
    /// connect-time stamp/audit save can never freeze the window.
    pub fn save_snapshot(&self) -> VaultSaveSnapshot {
        VaultSaveSnapshot {
            path: self.path.clone(),
            vault_id: self.vault_id,
            key: self.key.clone(),
            wrapped_key: self.wrapped_key.clone(),
            recovery_wrapped: self.recovery_wrapped.clone(),
            biometric_wrapped: self.biometric_wrapped.clone(),
            data: self.data.clone(),
        }
    }
}

impl UnlockedVault {
    /// True when a biometric/device-secret slot exists (#103).
    pub fn biometric_enabled(&self) -> bool {
        self.biometric_wrapped.is_some()
    }

    /// Create (or replace) the biometric slot. Returns the fresh
    /// device secret, which the caller must store in an OS
    /// credential store gated by the biometric prompt — it is
    /// never written to the vault file. Replacing invalidates
    /// any previously stored device secret. Call `save` after.
    pub fn enable_biometric(&mut self) -> SecretKey {
        let device_secret = SecretKey::generate();
        self.biometric_wrapped = Some(wrap_vault_key_with_device_secret(&self.key, &device_secret));
        device_secret
    }

    /// Remove the biometric slot. The caller must also delete
    /// the device secret from the OS store. Call `save` after.
    pub fn disable_biometric(&mut self) {
        self.biometric_wrapped = None;
    }
}

/// True when the vault file at `path` carries a biometric slot,
/// without unlocking it (the gate decides whether to offer the
/// biometric button). A missing/corrupt file reports false; the
/// password path surfaces the real error.
///
/// Startup calls this before the first frame, so it must not
/// materialize the vault: the old implementation read and
/// parsed the whole file, allocating the encrypted payload
/// string (the entire vault, base64) just to test one field.
/// This streams the JSON and skips every field except the
/// format/version check and the slot itself.
pub fn vault_has_biometric(path: &Path) -> bool {
    #[derive(Deserialize)]
    struct VaultHeader {
        format: String,
        version: u32,
        #[serde(default)]
        biometric_wrapped: Option<EncryptedRecord>,
    }
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let reader = std::io::BufReader::new(file);
    match serde_json::from_reader::<_, VaultHeader>(reader) {
        Ok(header) => {
            header.format == FORMAT
                && header.version == FORMAT_VERSION
                && header.biometric_wrapped.is_some()
        }
        Err(_) => false,
    }
}

/// Unlock with the device secret released by the OS credential
/// store after a biometric prompt (issue #103). A wrong secret
/// (stale store entry, replaced slot) fails like a wrong
/// password; there is no fallback.
pub fn unlock_vault_with_biometric(
    path: &Path,
    device_secret: &SecretKey,
) -> Result<UnlockedVault> {
    let file = read_vault_file(path)?;
    let wrapped = file
        .biometric_wrapped
        .as_ref()
        .ok_or(StoreError::Validation(
            "biometric unlock is not enabled for this vault".into(),
        ))?;
    let key = unwrap_vault_key_with_device_secret(wrapped, device_secret)
        .map_err(|_| StoreError::WrongPassword)?;
    decrypt_payload(path, file, key)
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
        biometric_wrapped: None,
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
        biometric_wrapped: file.biometric_wrapped,
        data,
    })
}

fn map_vault_err(e: VaultError) -> StoreError {
    match e {
        VaultError::DecryptionFailed => StoreError::WrongPassword,
        _ => StoreError::Corrupted,
    }
}

/// Atomic write: temp file in the same directory (same filesystem),
/// fsync, rename over the target, fsync the directory so the rename
/// itself survives a crash. Owner-only permissions on Unix; an
/// explicit owner-only ACL on Windows (issue #81).
///
/// The temp name carries a random UUID and is opened with
/// `create_new`: the old predictable `.{name}.tmp-{pid}` name with
/// truncate could be pre-planted as a symlink by another local
/// user/process in a shared directory, redirecting the vault
/// ciphertext write (and, on rename, replacing the target with the
/// symlink's destination). `create_new` refuses any pre-existing
/// path, symlink or not, and the random name cannot be guessed to
/// squat on.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(io_err)?;
    restrict_dir_permissions(dir);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| VAULT_FILE_NAME.into());
    let mut last_err = None;
    for _ in 0..16 {
        let tmp = dir.join(format!(".{file_name}.tmp-{}", Uuid::new_v4()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(io_err(e)),
        };
        let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(io_err(e));
        }
        // Windows: the temp file inherits the restricted directory
        // ACL, and the final path is restricted after the rename —
        // running icacls on the (random-named) temp file too meant
        // three console spawns per vault save.
        #[cfg(not(windows))]
        restrict_file_permissions(&tmp);
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            io_err(e)
        })?;
        restrict_file_permissions(path);
        sync_dir(dir);
        return Ok(());
    }
    Err(io_err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not create a unique temp file for the vault write",
        )
    })))
}

/// Fsync the containing directory so the rename is durable, not
/// just the file contents (issue #81). Best-effort on platforms
/// without directory fsync.
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(unix)]
fn restrict_dir_permissions(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(windows)]
fn restrict_dir_permissions(dir: &Path) {
    restrict_windows_acl(dir, true);
}

#[cfg(not(any(unix, windows)))]
fn restrict_dir_permissions(_dir: &Path) {}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(windows)]
fn restrict_file_permissions(path: &Path) {
    restrict_windows_acl(path, false);
}

#[cfg(not(any(unix, windows)))]
fn restrict_file_permissions(_path: &Path) {}

/// The app is a GUI-subsystem process (`windows_subsystem =
/// "windows"`), so it owns no console: spawning a console program
/// without `CREATE_NO_WINDOW` makes Windows allocate a brand-new
/// visible cmd window for the child, which flashes open and shut
/// on every call. Every background spawn must set the flag.
fn no_console_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Explicit owner-only ACL on Windows (issue #81): remove
/// inheritance and grant full control to the current user only.
/// The vault normally lives under `%APPDATA%`, but portable mode
/// puts it beside the executable — possibly a shared folder — so
/// inheriting the parent ACL is not enough. `icacls` ships with
/// Windows; failure is non-fatal (the write already succeeded and
/// the data is ciphertext), matching the Unix best-effort chmod.
#[cfg(windows)]
fn restrict_windows_acl(path: &Path, is_dir: bool) {
    let Ok(user) = std::env::var("USERNAME") else {
        return;
    };
    if user.is_empty() || user.contains(['"', '\\', '/']) {
        return;
    }
    let grant = if is_dir {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    // Once per path per process: the directory ACL and the final
    // vault file only need restricting the first time; later saves
    // rename a temp file that already inherited the restricted
    // directory ACL over the target. Without this, every vault
    // save (several happen during one host connect) spawned
    // icacls again — and from a GUI process each spawn flashed a
    // visible cmd window open and shut.
    {
        use std::collections::HashSet;
        use std::sync::Mutex;
        static ACL_DONE: Mutex<Option<HashSet<std::path::PathBuf>>> = Mutex::new(None);
        let mut done = ACL_DONE.lock().unwrap_or_else(|e| e.into_inner());
        let set = done.get_or_insert_with(HashSet::new);
        if !set.insert(path.to_path_buf()) {
            return;
        }
    }
    let mut cmd = std::process::Command::new("icacls");
    no_console_window(&mut cmd);
    let _ = cmd
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drafts::{HostDraft, IdentityAuthDraft, IdentityDraft};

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
    fn biometric_slot_unlocks_and_disables() {
        let path = temp_vault_path("biometric");
        let (mut unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        assert!(!unlocked.biometric_enabled());
        assert!(!vault_has_biometric(&path));
        // No slot yet: biometric unlock refuses, password works.
        assert!(unlock_vault_with_biometric(&path, &SecretKey::generate()).is_err());

        let device_secret = unlocked.enable_biometric();
        unlocked.save().unwrap();
        drop(unlocked);
        assert!(vault_has_biometric(&path));
        // The device secret is not in the vault file.
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&device_secret_to_b64(&device_secret)));

        let reopened = unlock_vault_with_biometric(&path, &device_secret).unwrap();
        assert!(reopened.biometric_enabled());
        drop(reopened);
        // Wrong/stale device secret fails like a wrong password.
        assert!(matches!(
            unlock_vault_with_biometric(&path, &SecretKey::generate()),
            Err(StoreError::WrongPassword)
        ));
        // Password slot is untouched by the biometric slot.
        let mut reopened = unlock_vault(&path, "master-password-1").unwrap();
        reopened.disable_biometric();
        reopened.save().unwrap();
        drop(reopened);
        assert!(!vault_has_biometric(&path));
        assert!(unlock_vault_with_biometric(&path, &device_secret).is_err());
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
    fn atomic_write_leaves_no_temp_files() {
        let path = temp_vault_path("atomic-clean");
        let (mut unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        seed(&mut unlocked);
        unlocked.save().unwrap();
        drop(unlocked);
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_refuses_preplanted_symlink_names() {
        // Issue #81: the old predictable temp name could be
        // pre-planted as a symlink. Plant symlinks at every
        // predictable name shape and prove the write neither
        // follows them nor fails: the real temp name is random
        // and opened with create_new.
        let path = temp_vault_path("atomic-symlink");
        let dir = path.parent().unwrap().to_path_buf();
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        fs::write(&victim, "do not overwrite").unwrap();
        for name in [
            format!(".{VAULT_FILE_NAME}.tmp-{}", std::process::id()),
            format!("{VAULT_FILE_NAME}.tmp"),
            ".vault.json.tmp".to_string(),
        ] {
            std::os::unix::fs::symlink(&victim, dir.join(name)).unwrap();
        }
        let (unlocked, _recovery) = create_vault(&path, "master-password-1").unwrap();
        drop(unlocked);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do not overwrite");
        assert!(unlock_vault(&path, "master-password-1").is_ok());
        let _ = fs::remove_dir_all(&dir);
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
