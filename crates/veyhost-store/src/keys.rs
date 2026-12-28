//! SSH identity key material: Ed25519 generation, private-key file import
//! validation, and public-key derivation.
//!
//! Storage decision (see `docs/design.md`): private key material is
//! **imported into the encrypted vault**, never referenced by path. A path
//! reference would break on another device, leak which key a host uses to
//! anyone who can read the (unencrypted) reference, and silently change
//! meaning if the file is replaced. Inside the vault the key is encrypted
//! with the vault key like every other secret, so it can sync
//! zero-knowledge later. If the imported key is itself passphrase-encrypted
//! we keep it encrypted and store the passphrase beside it in the vault, so
//! connecting needs no second prompt; the vault master password is the one
//! gate. Generated keys follow the same rule.

use std::convert::Infallible;
use std::path::Path;

use rand::RngCore as _;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{LineEnding, PrivateKey};
use veyhost_core::{AuthMethod, Identity};
use zeroize::Zeroizing;

use crate::{Result, StoreError};

/// Adapter so `ssh-key` (rand_core 0.10) can draw from the workspace `rand`
/// CSPRNG without pulling a second OS-randomness stack.
struct WorkspaceRng;

impl rand_core::TryRng for WorkspaceRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        Ok(rand::rng().next_u32())
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        Ok(rand::rng().next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        rand::rng().fill_bytes(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for WorkspaceRng {}

/// A freshly generated Ed25519 keypair in OpenSSH formats.
pub struct GeneratedKey {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` PEM. Zeroized on drop; the
    /// caller moves it into the vault identity and nowhere else.
    pub private_pem: Zeroizing<String>,
    /// `ssh-ed25519 AAAA... comment`, ready for `authorized_keys`.
    pub public_openssh: String,
}

/// Generate an Ed25519 keypair. When `passphrase` is given the private key
/// PEM is additionally encrypted with it (OpenSSH bcrypt KDF), matching an
/// imported passphrase-protected key.
pub fn generate_ed25519(comment: &str, passphrase: Option<&str>) -> Result<GeneratedKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(seed.as_mut());
    let keypair = Ed25519Keypair::from_seed(&seed);
    let mut key = PrivateKey::new(KeypairData::Ed25519(keypair), comment.trim())
        .map_err(|e| StoreError::Key(e.to_string()))?;
    let public_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| StoreError::Key(e.to_string()))?;
    if let Some(pass) = passphrase.filter(|p| !p.is_empty()) {
        key = key
            .encrypt(&mut WorkspaceRng, pass)
            .map_err(|e| StoreError::Key(e.to_string()))?;
    }
    let private_pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| StoreError::Key(e.to_string()))?;
    Ok(GeneratedKey {
        private_pem,
        public_openssh,
    })
}

/// Read and validate a private key file for import into the vault.
///
/// Returns the PEM text to store. Fails with a clear message when the file
/// is missing, is not an OpenSSH private key, or is passphrase-encrypted
/// and the passphrase is missing/wrong — the identity is never saved in a
/// state that cannot authenticate later.
pub fn import_private_key_file(path: &Path, passphrase: Option<&str>) -> Result<Zeroizing<String>> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| StoreError::Key(format!("cannot read key file {}: {e}", path.display())))?;
    validate_private_key_pem(&pem, passphrase)?;
    Ok(Zeroizing::new(pem))
}

/// Validate PEM text (used for file import and for re-checking stored keys).
pub fn validate_private_key_pem(pem: &str, passphrase: Option<&str>) -> Result<()> {
    let key = PrivateKey::from_openssh(pem).map_err(|_| {
        StoreError::Key(
            "not an OpenSSH private key (expected a -----BEGIN OPENSSH PRIVATE KEY----- file)"
                .into(),
        )
    })?;
    if key.is_encrypted() {
        match passphrase.filter(|p| !p.is_empty()) {
            None => {
                return Err(StoreError::Key(
                    "this key is passphrase-protected; enter its passphrase".into(),
                ));
            }
            Some(pass) => {
                key.decrypt(pass)
                    .map_err(|_| StoreError::Key("wrong passphrase for this key".into()))?;
            }
        }
    }
    Ok(())
}

/// The `authorized_keys` line for an identity, when it has key material.
/// `None` for password/agent/interactive identities.
pub fn identity_public_key(identity: &Identity) -> Option<String> {
    let (pem, passphrase) = match &identity.auth {
        AuthMethod::PrivateKey {
            key_pem,
            passphrase,
        } => (key_pem, passphrase.as_deref()),
        AuthMethod::Certificate {
            key_pem,
            passphrase,
            ..
        } => (key_pem, passphrase.as_deref()),
        _ => return None,
    };
    let key = PrivateKey::from_openssh(pem).ok()?;
    let key = if key.is_encrypted() {
        key.decrypt(passphrase?).ok()?
    } else {
        key
    };
    key.public_key().to_openssh().ok()
}

/// Short human label for an identity's auth type, for lists and chips.
pub fn auth_label(identity: &Identity) -> &'static str {
    match &identity.auth {
        AuthMethod::Password { .. } => "Password",
        AuthMethod::PrivateKey { passphrase, .. } => {
            if passphrase.is_some() {
                "Private key · passphrase"
            } else {
                "Private key"
            }
        }
        AuthMethod::Certificate { .. } => "Certificate",
        AuthMethod::Agent => "SSH agent",
        AuthMethod::Interactive => "Ask at connect",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use veyhost_core::Identity;

    #[test]
    fn generated_ed25519_is_a_real_openssh_key() {
        let generated = generate_ed25519("sooz@veyhost", None).unwrap();
        assert!(generated.public_openssh.starts_with("ssh-ed25519 AAAA"));
        assert!(generated.public_openssh.ends_with("sooz@veyhost"));
        assert!(generated.private_pem.contains("BEGIN OPENSSH PRIVATE KEY"));
        // Parses back, and the derived public key matches.
        validate_private_key_pem(&generated.private_pem, None).unwrap();
        let identity = Identity::new(
            Uuid::new_v4(),
            "generated",
            "deploy",
            AuthMethod::PrivateKey {
                key_pem: generated.private_pem.to_string(),
                passphrase: None,
            },
        )
        .unwrap();
        assert_eq!(
            identity_public_key(&identity).as_deref(),
            Some(generated.public_openssh.as_str())
        );
        // Two generations never collide.
        let other = generate_ed25519("sooz@veyhost", None).unwrap();
        assert_ne!(generated.public_openssh, other.public_openssh);
    }

    #[test]
    fn generated_key_with_passphrase_needs_it() {
        let generated = generate_ed25519("locked", Some("key-pass")).unwrap();
        assert!(validate_private_key_pem(&generated.private_pem, None).is_err());
        assert!(validate_private_key_pem(&generated.private_pem, Some("wrong")).is_err());
        validate_private_key_pem(&generated.private_pem, Some("key-pass")).unwrap();
    }

    #[test]
    fn import_rejects_garbage_and_missing_files() {
        assert!(validate_private_key_pem("hello", None).is_err());
        let missing = Path::new("/definitely/not/a/key");
        assert!(import_private_key_file(missing, None).is_err());
    }

    #[test]
    fn password_identity_has_no_public_key() {
        let identity = Identity::new(
            Uuid::new_v4(),
            "pw",
            "root",
            AuthMethod::Password {
                password: "secret".into(),
            },
        )
        .unwrap();
        assert_eq!(identity_public_key(&identity), None);
        assert_eq!(auth_label(&identity), "Password");
    }
}
