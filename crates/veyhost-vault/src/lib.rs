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
//!
//! Team vaults (issue #24) add a per-account X25519 sharing keypair:
//! the team vault key is wrapped for each member with an
//! ephemeral-static X25519 exchange, HKDF-SHA256 and the same AEAD.
//! The account secret lives only inside the encrypted personal vault;
//! the server stores public keys and wrapped team keys (ciphertext).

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

// ---------- team sharing keys (issue #24) ----------

/// Per-account X25519 keypair used to receive wrapped team vault
/// keys. The secret is stored only inside the encrypted personal
/// vault (and syncs between the account's own devices as a record
/// encrypted with the personal vault key); the public half is
/// published to the sync server so teammates can wrap keys for it.
/// Zeroized on drop; `Debug` never prints the secret.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SharingKeypair {
    secret: [u8; KEY_LEN],
}

impl std::fmt::Debug for SharingKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharingKeypair")
            .field("public_key_b64", &self.public_key_b64())
            .finish_non_exhaustive()
    }
}

impl SharingKeypair {
    pub fn generate() -> Self {
        let mut secret = [0u8; KEY_LEN];
        rand::rng().fill_bytes(&mut secret);
        Self { secret }
    }

    /// Restore from the base64 secret stored in the personal vault.
    pub fn from_secret_b64(secret_b64: &str) -> Result<Self> {
        let bytes = BASE64
            .decode(secret_b64)
            .map_err(|e| VaultError::InvalidEncoding(e.to_string()))?;
        let secret: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| VaultError::InvalidEncoding("bad sharing secret length".into()))?;
        Ok(Self { secret })
    }

    pub fn secret_b64(&self) -> String {
        BASE64.encode(self.secret)
    }

    pub fn public_key_b64(&self) -> String {
        let secret = x25519_dalek::StaticSecret::from(self.secret);
        BASE64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
    }

    /// This keypair's own fingerprint, to show the user so they can
    /// read it to teammates who are about to invite them (#44).
    pub fn fingerprint(&self) -> String {
        sharing_key_fingerprint(&self.public_key_b64()).expect("own public key is well-formed")
    }

    fn static_secret(&self) -> x25519_dalek::StaticSecret {
        x25519_dalek::StaticSecret::from(self.secret)
    }
}

/// SHA-256 fingerprint of a sharing public key, for out-of-band
/// comparison before a team key is wrapped for it (issue #44).
/// The sync server hands out public keys, so without this check a
/// malicious server could substitute its own key at invite or
/// rotation time and receive the team vault key. Format:
/// `SHA256:AB12 CD34 …` — the full 256-bit digest as grouped hex,
/// meant to be read aloud / compared character by character with
/// the key owner through a channel the server does not control.
pub fn sharing_key_fingerprint(public_key_b64: &str) -> Result<String> {
    use sha2::Digest;
    let key = parse_public_key(public_key_b64)?;
    let digest = sha2::Sha256::digest(key.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
    let groups: Vec<&str> = hex
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
        .collect();
    Ok(format!("SHA256:{}", groups.join(" ")))
}

fn parse_public_key(public_key_b64: &str) -> Result<x25519_dalek::PublicKey> {
    let bytes = BASE64
        .decode(public_key_b64)
        .map_err(|e| VaultError::InvalidEncoding(e.to_string()))?;
    let bytes: [u8; KEY_LEN] = bytes
        .try_into()
        .map_err(|_| VaultError::InvalidEncoding("bad public key length".into()))?;
    Ok(x25519_dalek::PublicKey::from(bytes))
}

/// A team vault key wrapped for one member: a fresh ephemeral X25519
/// public key plus the AEAD-encrypted vault key. Safe to store on
/// the sync server; only the member's sharing secret opens it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberWrappedKey {
    pub ephemeral_public_b64: String,
    pub wrapped: EncryptedRecord,
}

const MEMBER_WRAP_INFO: &[u8] = b"veyhost/team-vault-key-wrap/v1";

/// Derive the wrapping KEK from an X25519 shared secret. HKDF salt
/// binds both public keys; `context` (vault id + key epoch +
/// recipient account id, built by the caller) is the HKDF info
/// suffix and the AEAD AAD, so a wrapped key cannot be replayed
/// into another vault, epoch or member slot.
fn member_wrap_kek(
    shared: &[u8; KEY_LEN],
    ephemeral_public: &[u8; KEY_LEN],
    recipient_public: &[u8; KEY_LEN],
    context: &[u8],
) -> SecretKey {
    let mut salt = Vec::with_capacity(KEY_LEN * 2);
    salt.extend_from_slice(ephemeral_public);
    salt.extend_from_slice(recipient_public);
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), shared);
    let mut info = Vec::with_capacity(MEMBER_WRAP_INFO.len() + 1 + context.len());
    info.extend_from_slice(MEMBER_WRAP_INFO);
    info.push(b'/');
    info.extend_from_slice(context);
    let mut kek = [0u8; KEY_LEN];
    hkdf.expand(&info, &mut kek)
        .expect("32-byte HKDF output is always valid");
    SecretKey(kek)
}

fn member_wrap_aad(context: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MEMBER_WRAP_INFO.len() + 1 + context.len());
    aad.extend_from_slice(MEMBER_WRAP_INFO);
    aad.push(b'/');
    aad.extend_from_slice(context);
    aad
}

/// Wrap `vault_key` for the member owning `recipient_public_b64`.
/// A fresh ephemeral keypair per wrap means two wraps of the same
/// vault key for the same member share nothing.
pub fn wrap_vault_key_for_member(
    vault_key: &SecretKey,
    recipient_public_b64: &str,
    context: &[u8],
) -> Result<MemberWrappedKey> {
    let recipient = parse_public_key(recipient_public_b64)?;
    let mut ephemeral_secret = [0u8; KEY_LEN];
    rand::rng().fill_bytes(&mut ephemeral_secret);
    let ephemeral = x25519_dalek::StaticSecret::from(ephemeral_secret);
    ephemeral_secret.zeroize();
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&recipient);
    if !shared.was_contributory() {
        // Small-order recipient key: the shared secret would be
        // known to anyone. Refuse rather than wrap under it.
        return Err(VaultError::InvalidEncoding(
            "recipient public key is not contributory".into(),
        ));
    }
    let kek = member_wrap_kek(
        shared.as_bytes(),
        ephemeral_public.as_bytes(),
        recipient.as_bytes(),
        context,
    );
    Ok(MemberWrappedKey {
        ephemeral_public_b64: BASE64.encode(ephemeral_public.as_bytes()),
        wrapped: encrypt_record(&kek, &vault_key.0, &member_wrap_aad(context)),
    })
}

/// Unwrap a team vault key with the member's sharing secret. Fails
/// authentication for the wrong recipient, a tampered blob, or a
/// context (vault/epoch/account) different from the wrap.
pub fn unwrap_vault_key_for_member(
    keypair: &SharingKeypair,
    wrapped: &MemberWrappedKey,
    context: &[u8],
) -> Result<SecretKey> {
    let ephemeral_public = parse_public_key(&wrapped.ephemeral_public_b64)?;
    let recipient_public = x25519_dalek::PublicKey::from(&keypair.static_secret());
    let shared = keypair.static_secret().diffie_hellman(&ephemeral_public);
    if !shared.was_contributory() {
        return Err(VaultError::DecryptionFailed);
    }
    let kek = member_wrap_kek(
        shared.as_bytes(),
        ephemeral_public.as_bytes(),
        recipient_public.as_bytes(),
        context,
    );
    let bytes = decrypt_record(&kek, &wrapped.wrapped, &member_wrap_aad(context))?;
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
    #[test]
    fn member_wrap_round_trip_and_wrong_recipient() {
        let alice = SharingKeypair::generate();
        let bob = SharingKeypair::generate();
        let vault_key = SecretKey::generate();
        let context = b"vault-1/epoch-1/account-a";
        let wrapped =
            wrap_vault_key_for_member(&vault_key, &alice.public_key_b64(), context).unwrap();
        let unwrapped = unwrap_vault_key_for_member(&alice, &wrapped, context).unwrap();
        assert_eq!(unwrapped.0, vault_key.0);
        // Another member's secret cannot open it.
        assert!(matches!(
            unwrap_vault_key_for_member(&bob, &wrapped, context),
            Err(VaultError::DecryptionFailed)
        ));
        // Neither can the right secret under a different context
        // (another vault, epoch or account slot).
        assert!(
            unwrap_vault_key_for_member(&alice, &wrapped, b"vault-1/epoch-2/account-a").is_err()
        );
        assert!(
            unwrap_vault_key_for_member(&alice, &wrapped, b"vault-2/epoch-1/account-a").is_err()
        );
        // Fresh ephemeral per wrap: same key, same member, different blob.
        let again =
            wrap_vault_key_for_member(&vault_key, &alice.public_key_b64(), context).unwrap();
        assert_ne!(wrapped.ephemeral_public_b64, again.ephemeral_public_b64);
        assert_ne!(wrapped.wrapped.ciphertext_b64, again.wrapped.ciphertext_b64);
        // Secret persistence round-trip keeps the same public key.
        let restored = SharingKeypair::from_secret_b64(&alice.secret_b64()).unwrap();
        assert_eq!(restored.public_key_b64(), alice.public_key_b64());
        assert!(SharingKeypair::from_secret_b64("not-base64!!").is_err());
        // Tampering fails authentication.
        let mut tampered = wrapped.clone();
        let mut raw = BASE64.decode(&tampered.wrapped.ciphertext_b64).unwrap();
        raw[0] ^= 0xff;
        tampered.wrapped.ciphertext_b64 = BASE64.encode(raw);
        assert!(unwrap_vault_key_for_member(&alice, &tampered, context).is_err());
        // Debug never prints the secret.
        assert!(!format!("{alice:?}").contains(&alice.secret_b64()));
    }

    #[test]
    fn sharing_key_fingerprint_is_sha256_of_raw_key() {
        use sha2::Digest;
        let alice = SharingKeypair::generate();
        let bob = SharingKeypair::generate();
        let fp = sharing_key_fingerprint(&alice.public_key_b64()).unwrap();
        // Independently computed digest of the raw 32 key bytes.
        let raw = BASE64.decode(alice.public_key_b64()).unwrap();
        let expected: String = sha2::Sha256::digest(&raw)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        assert_eq!(fp.replace([' ', ':'], "").replace("SHA256", ""), expected);
        assert!(fp.starts_with("SHA256:"));
        // Stable for the same key, different for another key, and
        // malformed keys are refused instead of fingerprinted.
        assert_eq!(
            fp,
            sharing_key_fingerprint(&alice.public_key_b64()).unwrap()
        );
        assert_ne!(fp, sharing_key_fingerprint(&bob.public_key_b64()).unwrap());
        assert!(sharing_key_fingerprint("AAAA").is_err());
        assert!(sharing_key_fingerprint("not-base64!!").is_err());
    }

    #[test]
    fn member_wrap_rejects_small_order_public_key() {
        // The all-zero u-coordinate is a small-order point; wrapping
        // for it would use a publicly known shared secret.
        let vault_key = SecretKey::generate();
        let zero_public = BASE64.encode([0u8; KEY_LEN]);
        assert!(wrap_vault_key_for_member(&vault_key, &zero_public, b"ctx").is_err());
        assert!(wrap_vault_key_for_member(&vault_key, "AAAA", b"ctx").is_err());
    }
}
