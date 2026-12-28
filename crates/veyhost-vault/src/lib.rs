//! Vault cryptography for Veyhost.
//!
//! Model (see `docs/design.md`):
//! - Each vault has a random 256-bit **vault key**.
//! - Records are encrypted with the vault key using XChaCha20-Poly1305.
//! - The vault key is **wrapped** (encrypted) with a key-encryption key
//!   derived from the user's master password via Argon2id, and optionally
//!   with a recovery key. Only wrapped keys and ciphertext ever leave the
//!   device; the sync server is zero-knowledge.
//!
//! Wrong passwords and tampered ciphertext fail authentication — there is
//! no fallback path.

use argon2::Argon2;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("decryption failed: wrong password or corrupted data")]
    DecryptionFailed,
    #[error("invalid encoded data: {0}")]
    InvalidEncoding(String),
    #[error("key derivation failed")]
    KdfFailed,
    #[error("recovery key is malformed")]
    MalformedRecoveryKey,
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// A 256-bit key held in memory; zeroized on drop.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SecretKey(pub [u8; KEY_LEN]);

impl SecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&self.0).into())
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([redacted])")
    }
}

/// One encrypted record: random nonce + AEAD ciphertext, base64 for transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedRecord {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Encrypt `plaintext` under `key`, binding it to `aad` (e.g. record id and
/// vault id) so ciphertext cannot be transplanted between records.
pub fn encrypt_record(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> EncryptedRecord {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = key
        .cipher()
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory data");
    EncryptedRecord {
        nonce_b64: BASE64.encode(nonce),
        ciphertext_b64: BASE64.encode(ciphertext),
    }
}

pub fn decrypt_record(
    key: &SecretKey,
    record: &EncryptedRecord,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = BASE64
        .decode(&record.nonce_b64)
        .map_err(|e| VaultError::InvalidEncoding(e.to_string()))?;
    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| VaultError::InvalidEncoding("bad nonce length".into()))?;
    let ciphertext = BASE64
        .decode(&record.ciphertext_b64)
        .map_err(|e| VaultError::InvalidEncoding(e.to_string()))?;
    let plaintext = key
        .cipher()
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Derive a key-encryption key from a master password with Argon2id.
/// Parameters are the argon2 crate defaults (m=19 MiB, t=2, p=1), which
/// follow the OWASP recommendation.
pub fn derive_kek(password: &str, salt: &[u8; SALT_LEN]) -> Result<SecretKey> {
    let mut out = [0u8; KEY_LEN];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(SecretKey(out))
}

pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    salt
}

/// A vault key wrapped for storage/sync: salt + encrypted vault key.
/// Safe to store on the sync server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedVaultKey {
    pub salt_b64: String,
    pub wrapped: EncryptedRecord,
}

const WRAP_AAD: &[u8] = b"veyhost/vault-key-wrap/v1";

/// Wrap `vault_key` under a KEK derived from `master_password`.
pub fn wrap_vault_key(vault_key: &SecretKey, master_password: &str) -> Result<WrappedVaultKey> {
    let salt = generate_salt();
    let kek = derive_kek(master_password, &salt)?;
    Ok(WrappedVaultKey {
        salt_b64: BASE64.encode(salt),
        wrapped: encrypt_record(&kek, &vault_key.0, WRAP_AAD),
    })
}

/// Unwrap a vault key. Fails with [`VaultError::DecryptionFailed`] on a
/// wrong password.
pub fn unwrap_vault_key(wrapped: &WrappedVaultKey, master_password: &str) -> Result<SecretKey> {
    let salt_bytes = BASE64
        .decode(&wrapped.salt_b64)
        .map_err(|e| VaultError::InvalidEncoding(e.to_string()))?;
    let salt: [u8; SALT_LEN] = salt_bytes
        .try_into()
        .map_err(|_| VaultError::InvalidEncoding("bad salt length".into()))?;
    let kek = derive_kek(master_password, &salt)?;
    let bytes = decrypt_record(&kek, &wrapped.wrapped, WRAP_AAD)?;
    let key: [u8; KEY_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::DecryptionFailed)?;
    Ok(SecretKey(key))
}

/// A human-transcribable recovery key: 32 random bytes as grouped hex.
/// Shown once at account creation; wraps the vault key as a second slot.
pub fn generate_recovery_key() -> (String, SecretKey) {
    let key = SecretKey::generate();
    (format_recovery_key(&key), key)
}

fn format_recovery_key(key: &SecretKey) -> String {
    let hex: String = key.0.iter().map(|b| format!("{b:02X}")).collect();
    hex.as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
        .collect::<Vec<_>>()
        .join("-")
}

pub fn parse_recovery_key(text: &str) -> Result<SecretKey> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if cleaned.len() != KEY_LEN * 2 {
        return Err(VaultError::MalformedRecoveryKey);
    }
    let mut bytes = [0u8; KEY_LEN];
    for (i, pair) in cleaned.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(pair).map_err(|_| VaultError::MalformedRecoveryKey)?;
        bytes[i] = u8::from_str_radix(s, 16).map_err(|_| VaultError::MalformedRecoveryKey)?;
    }
    Ok(SecretKey(bytes))
}

/// Wrap the vault key under a recovery key (second unlock slot).
pub fn wrap_vault_key_with_recovery(
    vault_key: &SecretKey,
    recovery_key: &SecretKey,
) -> EncryptedRecord {
    encrypt_record(recovery_key, &vault_key.0, WRAP_AAD)
}

pub fn unwrap_vault_key_with_recovery(
    wrapped: &EncryptedRecord,
    recovery_key: &SecretKey,
) -> Result<SecretKey> {
    let bytes = decrypt_record(recovery_key, wrapped, WRAP_AAD)?;
    let key: [u8; KEY_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::DecryptionFailed)?;
    Ok(SecretKey(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_round_trip() {
        let key = SecretKey::generate();
        let record = encrypt_record(&key, b"host web 10.0.0.1", b"record-1");
        let plain = decrypt_record(&key, &record, b"record-1").unwrap();
        assert_eq!(&*plain, b"host web 10.0.0.1");
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = SecretKey::generate();
        let mut record = encrypt_record(&key, b"secret", b"record-1");
        let mut raw = BASE64.decode(&record.ciphertext_b64).unwrap();
        raw[0] ^= 0xff;
        record.ciphertext_b64 = BASE64.encode(raw);
        assert!(matches!(
            decrypt_record(&key, &record, b"record-1"),
            Err(VaultError::DecryptionFailed)
        ));
    }

    #[test]
    fn wrong_aad_fails() {
        let key = SecretKey::generate();
        let record = encrypt_record(&key, b"secret", b"record-1");
        assert!(decrypt_record(&key, &record, b"record-2").is_err());
    }

    #[test]
    fn vault_key_wrap_unwrap_and_wrong_password() {
        let vault_key = SecretKey::generate();
        let wrapped = wrap_vault_key(&vault_key, "correct horse battery staple").unwrap();
        let unwrapped = unwrap_vault_key(&wrapped, "correct horse battery staple").unwrap();
        assert_eq!(unwrapped.0, vault_key.0);
        assert!(matches!(
            unwrap_vault_key(&wrapped, "wrong password"),
            Err(VaultError::DecryptionFailed)
        ));
    }

    #[test]
    fn recovery_key_round_trip() {
        let vault_key = SecretKey::generate();
        let (text, recovery) = generate_recovery_key();
        assert_eq!(text.matches('-').count(), 7);
        let parsed = parse_recovery_key(&text.to_lowercase()).unwrap();
        assert_eq!(parsed.0, recovery.0);
        let wrapped = wrap_vault_key_with_recovery(&vault_key, &recovery);
        let unwrapped = unwrap_vault_key_with_recovery(&wrapped, &parsed).unwrap();
        assert_eq!(unwrapped.0, vault_key.0);
        assert!(parse_recovery_key("not-a-key").is_err());
    }

    #[test]
    fn same_plaintext_encrypts_differently() {
        let key = SecretKey::generate();
        let a = encrypt_record(&key, b"same", b"r");
        let b = encrypt_record(&key, b"same", b"r");
        assert_ne!(a.ciphertext_b64, b.ciphertext_b64);
    }
}
