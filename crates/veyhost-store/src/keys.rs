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
use ssh_key::certificate::CertType;
use ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::{Algorithm, Certificate, HashAlg, LineEnding, PrivateKey, PublicKey};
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

/// A freshly generated keypair in OpenSSH formats.
pub struct GeneratedKey {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` PEM. Zeroized on drop; the
    /// caller moves it into the vault identity and nowhere else.
    pub private_pem: Zeroizing<String>,
    /// `ssh-ed25519 AAAA... comment`, ready for `authorized_keys`.
    pub public_openssh: String,
}

impl std::fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("private_pem", &"[redacted]")
            .field("public_openssh", &self.public_openssh)
            .finish()
    }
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

/// Generate an RSA keypair (issue #3: Ed25519/RSA generation).
/// 3072 bits is the default size offered by the UI; 2048 is
/// refused as below current practice and anything above 4096 is
/// refused as needlessly slow to generate and use.
pub fn generate_rsa(comment: &str, passphrase: Option<&str>, bits: usize) -> Result<GeneratedKey> {
    if !matches!(bits, 3072 | 4096) {
        return Err(StoreError::Key(format!(
            "RSA key size must be 3072 or 4096 bits, not {bits}"
        )));
    }
    let keypair =
        RsaKeypair::random(&mut WorkspaceRng, bits).map_err(|e| StoreError::Key(e.to_string()))?;
    let mut key = PrivateKey::new(KeypairData::Rsa(keypair), comment.trim())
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

/// Parsed OpenSSH user-certificate facts shown in the UI (issue #3):
/// exactly what `ssh-keygen -L` prints, nothing invented. Validity is
/// Unix seconds; `valid_after == 0` means "always" and
/// `valid_before == u64::MAX` means "forever" in OpenSSH encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    /// Certificate key type, e.g. `ssh-ed25519-cert-v01@openssh.com`.
    pub cert_algorithm: String,
    pub key_id: String,
    pub serial: u64,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    /// SHA-256 fingerprint of the signing CA key.
    pub ca_fingerprint: String,
    pub is_user_cert: bool,
}

impl CertificateInfo {
    /// Validity at `now_unix`: `Ok(())` inside the window, else a
    /// specific message naming the window.
    pub fn check_valid_at(&self, now_unix: u64) -> Result<()> {
        if now_unix < self.valid_after {
            return Err(StoreError::Key(format!(
                "certificate is not valid yet (valid from {})",
                format_unix_utc(self.valid_after)
            )));
        }
        if now_unix > self.valid_before {
            return Err(StoreError::Key(format!(
                "certificate expired {} — ask your CA to re-issue it",
                format_unix_utc(self.valid_before)
            )));
        }
        Ok(())
    }

    /// One-line summary for identity lists:
    /// `cert “key-id” · principals deploy, ops · valid … → …`.
    pub fn summary(&self) -> String {
        let from = if self.valid_after == 0 {
            "always".to_string()
        } else {
            format_unix_utc(self.valid_after)
        };
        let until = if self.valid_before == u64::MAX {
            "forever".to_string()
        } else {
            format_unix_utc(self.valid_before)
        };
        let principals = if self.principals.is_empty() {
            "any principal".to_string()
        } else {
            self.principals.join(", ")
        };
        format!(
            "cert \u{201c}{}\u{201d} · principals {principals} · valid {from} → {until}",
            self.key_id
        )
    }
}

/// `2026-12-28 21:51 UTC` for a Unix timestamp (no local-time guessing).
pub fn format_unix_utc(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|unix| chrono::DateTime::from_timestamp(unix, 0))
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| unix.to_string())
}

/// Parse an OpenSSH certificate line (`*-cert.pub` file content).
pub fn parse_certificate(text: &str) -> Result<CertificateInfo> {
    let cert = Certificate::from_openssh(text.trim()).map_err(|_| {
        StoreError::Key(
            "not an OpenSSH certificate (expected a *-cert.pub line like \
             ssh-ed25519-cert-v01@openssh.com AAAA…)"
                .into(),
        )
    })?;
    Ok(certificate_info(&cert))
}

fn certificate_info(cert: &Certificate) -> CertificateInfo {
    let ca = PublicKey::new(cert.signature_key().clone(), "");
    CertificateInfo {
        cert_algorithm: cert.algorithm().to_certificate_type(),
        key_id: cert.key_id().to_string(),
        serial: cert.serial(),
        principals: cert.valid_principals().to_vec(),
        valid_after: cert.valid_after(),
        valid_before: cert.valid_before(),
        ca_fingerprint: ca.fingerprint(HashAlg::Sha256).to_string(),
        is_user_cert: cert.cert_type() == CertType::User,
    }
}

/// Validate a certificate identity before saving: the private key
/// parses (passphrase checked), the certificate parses, is a *user*
/// certificate, belongs to that exact key, and is inside its validity
/// window now. Saving a certificate that cannot authenticate — wrong
/// key, host cert, expired — is refused with the specific reason
/// instead of failing mysteriously at connect time.
pub fn validate_certificate_identity(
    key_pem: &str,
    passphrase: Option<&str>,
    certificate: &str,
    now_unix: u64,
) -> Result<CertificateInfo> {
    validate_private_key_pem(key_pem, passphrase)?;
    let info = parse_certificate(certificate)?;
    if !info.is_user_cert {
        return Err(StoreError::Key(
            "this is a host certificate; identity login needs a user certificate".into(),
        ));
    }
    let cert = Certificate::from_openssh(certificate.trim())
        .map_err(|e| StoreError::Key(e.to_string()))?;
    let key = decrypted_key(key_pem, passphrase)
        .ok_or_else(|| StoreError::Key("could not read the private key".into()))?;
    if key.public_key().key_data() != cert.public_key() {
        return Err(StoreError::Key(
            "certificate does not belong to this private key (public keys differ)".into(),
        ));
    }
    info.check_valid_at(now_unix)?;
    Ok(info)
}

/// Certificate facts for a stored identity, when it carries one.
pub fn identity_certificate_info(identity: &Identity) -> Option<CertificateInfo> {
    let certificate = match &identity.auth {
        AuthMethod::Certificate { certificate, .. } => Some(certificate.as_str()),
        AuthMethod::SecurityKey { certificate, .. } => certificate.as_deref(),
        _ => None,
    }?;
    parse_certificate(certificate).ok()
}

/// FIDO2 security-key facts parsed from the stored handle file
/// (issue #3). The private key is on the authenticator; this is all
/// the file honestly contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityKeyInfo {
    /// `sk-ssh-ed25519@openssh.com` or
    /// `sk-ecdsa-sha2-nistp256@openssh.com`.
    pub algorithm: String,
    /// FIDO application string, normally `ssh:`.
    pub application: String,
    /// User-presence / user-verification flags from enrollment
    /// (PROTOCOL.u2f: 0x01 presence, 0x04 verification required).
    pub flags: u8,
}

impl SecurityKeyInfo {
    pub fn summary(&self) -> String {
        let mut notes = Vec::new();
        if self.flags & 0x01 != 0 {
            notes.push("touch required");
        }
        if self.flags & 0x04 != 0 {
            notes.push("PIN/verification required");
        }
        if notes.is_empty() {
            format!("{} · application {}", self.algorithm, self.application)
        } else {
            format!(
                "{} · application {} · {}",
                self.algorithm,
                self.application,
                notes.join(" · ")
            )
        }
    }
}

fn decrypted_key(pem: &str, passphrase: Option<&str>) -> Option<PrivateKey> {
    let key = PrivateKey::from_openssh(pem).ok()?;
    if key.is_encrypted() {
        key.decrypt(passphrase?).ok()
    } else {
        Some(key)
    }
}

fn security_key_info_of(key: &PrivateKey) -> Option<SecurityKeyInfo> {
    match key.key_data() {
        KeypairData::SkEd25519(sk) => Some(SecurityKeyInfo {
            algorithm: Algorithm::SkEd25519.to_string(),
            application: sk.public().application().to_string(),
            flags: sk.flags(),
        }),
        KeypairData::SkEcdsaSha2NistP256(sk) => Some(SecurityKeyInfo {
            algorithm: Algorithm::SkEcdsaSha2NistP256.to_string(),
            application: sk.public().application().to_string(),
            flags: sk.flags(),
        }),
        _ => None,
    }
}

/// Validate a security-key handle file before saving: it must parse,
/// the passphrase (if any) must unlock it, and it must actually be an
/// `sk-` key — a plain private key saved as a security key would
/// never prompt for touch and must go through Private key instead.
/// An optional certificate is validated against the key like
/// [`validate_certificate_identity`].
pub fn validate_security_key_identity(
    key_pem: &str,
    passphrase: Option<&str>,
    certificate: Option<&str>,
    now_unix: u64,
) -> Result<SecurityKeyInfo> {
    validate_private_key_pem(key_pem, passphrase)?;
    let key = decrypted_key(key_pem, passphrase)
        .ok_or_else(|| StoreError::Key("could not read the security-key file".into()))?;
    let info = security_key_info_of(&key).ok_or_else(|| {
        StoreError::Key(
            "this is not a FIDO2 security-key file (expected an sk-ssh-ed25519@openssh.com or \
             sk-ecdsa-sha2-nistp256@openssh.com handle like id_ed25519_sk); \
             use Private key file for a regular key"
                .into(),
        )
    })?;
    if let Some(certificate) = certificate.filter(|c| !c.trim().is_empty()) {
        validate_certificate_identity(key_pem, passphrase, certificate, now_unix)?;
    }
    Ok(info)
}

/// Security-key facts for a stored identity, when it is one (also
/// detects an `sk-` key saved through the plain private-key path).
pub fn identity_security_key_info(identity: &Identity) -> Option<SecurityKeyInfo> {
    let (pem, passphrase) = match &identity.auth {
        AuthMethod::SecurityKey {
            key_pem,
            passphrase,
            ..
        }
        | AuthMethod::PrivateKey {
            key_pem,
            passphrase,
        }
        | AuthMethod::Certificate {
            key_pem,
            passphrase,
            ..
        } => (key_pem, passphrase.as_deref()),
        _ => return None,
    };
    security_key_info_of(&decrypted_key(pem, passphrase)?)
}

/// Read a certificate file (`*-cert.pub`) for import into the vault.
/// Certificates are public material; the text is stored beside the
/// key inside the encrypted identity record.
pub fn import_certificate_file(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        StoreError::Key(format!(
            "cannot read certificate file {}: {e}",
            path.display()
        ))
    })?;
    parse_certificate(&text)?;
    Ok(text.trim().to_string())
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
        AuthMethod::SecurityKey {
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
        AuthMethod::SecurityKey { certificate, .. } => {
            if certificate.is_some() {
                "Security key · certificate"
            } else {
                "Security key (FIDO2)"
            }
        }
        AuthMethod::Agent { .. } => "SSH agent",
        AuthMethod::Interactive => "Ask at connect",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use veyhost_core::Identity;

    #[test]
    fn generated_rsa_is_a_real_openssh_key() {
        let generated = generate_rsa("sooz@veyhost", None, 3072).unwrap();
        assert!(generated.public_openssh.starts_with("ssh-rsa AAAA"));
        assert!(generated.public_openssh.ends_with("sooz@veyhost"));
        validate_private_key_pem(&generated.private_pem, None).unwrap();
        let identity = Identity::new(
            Uuid::new_v4(),
            "generated-rsa",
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
        assert!(generate_rsa("x", None, 2048).is_err());
    }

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

    // Throwaway CA-signed fixture (ssh-keygen -s ca -I fixture-key-id
    // -n deploy,ops -z 42 -V 20200101000000:21000101000000), generated
    // for these tests only; the CA key was discarded.
    const FIXTURE_USER_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
        QyNTUxOQAAACAQxQP12E3R5kagc/11VamAhL50VjGHBfRA/GKIbf7vBgAAAJAuQxvxLkMb\n\
        8QAAAAtzc2gtZWQyNTUxOQAAACAQxQP12E3R5kagc/11VamAhL50VjGHBfRA/GKIbf7vBg\n\
        AAAEA8fnFOFi+7eMP9aUrg/2GHsqpz56x6XnPvFW3OzvTr5RDFA/XYTdHmRqBz/XVVqYCE\n\
        vnRWMYcF9ED8Yoht/u8GAAAADGZpeHR1cmUtdXNlcgE=\n\
        -----END OPENSSH PRIVATE KEY-----\n";
    const FIXTURE_CERT: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAID/AHBaX26XX7gQpJmmR/y3smEz/VJVcxING6qeHoY4/AAAAIBDFA/XYTdHmRqBz/XVVqYCEvnRWMYcF9ED8Yoht/u8GAAAAAAAAACoAAAABAAAADmZpeHR1cmUta2V5LWlkAAAAEQAAAAZkZXBsb3kAAAADb3BzAAAAAF4L4QAAAAAA9IZXAAAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIKQe9Uqlq35k7pWOFYpa9FnFzMYFumvyge81n1IK+zFIAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEALZDbs343xFI4ONz42G9aZCAr7ABan8TNSWNKsKNTmOtOtGjfHDJWIk2AYzGK+FwcM71dxyYTER/TAdarO2pgC fixture-user";
    // Same CA, different key, validity 2020-01-01 → 2021-01-01.
    const FIXTURE_EXPIRED_CERT: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAINEHFIqN8ToFc6SgkADbPgDcbDfjzumYdxgldiFDX0klAAAAICzWJ6ffF3NKnPf6mwav8Lv3Plh69vr9FT4em00iJtKsAAAAAAAAAAAAAAABAAAACmV4cGlyZWQtaWQAAAAKAAAABmRlcGxveQAAAABeC+EAAAAAAF/uZgAAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACCkHvVKpat+ZO6VjhWKWvRZxczGBbpr8oHvNZ9SCvsxSAAAAFMAAAALc3NoLWVkMjU1MTkAAABA28hcZbmZbBkXZMBFpRlUuTnl1KvjgjJZunqaykXNwjHtLxsjNX8LbLjU3/0bEVb3TtTN3mpt+wCGMdu/x+Y2Ag== expired";

    #[test]
    fn certificate_fixture_parses_with_validity_principals_key_id() {
        let info = parse_certificate(FIXTURE_CERT).unwrap();
        assert_eq!(info.cert_algorithm, "ssh-ed25519-cert-v01@openssh.com");
        assert_eq!(info.key_id, "fixture-key-id");
        assert_eq!(info.serial, 42);
        assert_eq!(info.principals, ["deploy", "ops"]);
        assert!(info.is_user_cert);
        assert_eq!(
            info.ca_fingerprint,
            "SHA256:KYV3gP099EQgeprbqzTKf++UKD9gPnF7cdx4rF4gxEM"
        );
        assert_eq!(format_unix_utc(info.valid_after), "2020-01-01 00:00 UTC");
        assert_eq!(format_unix_utc(info.valid_before), "2100-01-01 00:00 UTC");
        assert!(info.summary().contains("principals deploy, ops"));
        // Matching key + inside validity validates.
        let now = 1_800_000_000; // 2027
        validate_certificate_identity(FIXTURE_USER_KEY, None, FIXTURE_CERT, now).unwrap();
        // Expired cert (and wrong key) is refused with the reason.
        let err = validate_certificate_identity(FIXTURE_USER_KEY, None, FIXTURE_EXPIRED_CERT, now)
            .unwrap_err();
        assert!(
            err.to_string().contains("do not belong")
                || err.to_string().contains("does not belong")
                || err.to_string().contains("expired"),
            "{err}"
        );
        let expired = parse_certificate(FIXTURE_EXPIRED_CERT).unwrap();
        assert!(expired.check_valid_at(now).is_err());
        assert!(parse_certificate("ssh-ed25519 AAAA not-a-cert").is_err());
    }

    fn sk_ed25519_fixture_pem() -> String {
        use ssh_key::private::SkEd25519;
        use ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};
        // Public half of a throwaway Ed25519 key; handle is fixture
        // bytes. No authenticator exists for this — it only proves
        // parsing/validation, never signing.
        let public = SkEd25519Public::new(Ed25519PublicKey([7u8; 32]), "ssh:");
        let sk = SkEd25519::new(public, 0x01 | 0x04, vec![9u8; 32]).unwrap();
        let key = PrivateKey::new(KeypairData::SkEd25519(sk), "fixture-sk").unwrap();
        key.to_openssh(LineEnding::LF).unwrap().to_string()
    }

    #[test]
    fn security_key_fixture_parses_and_plain_key_is_rejected() {
        let pem = sk_ed25519_fixture_pem();
        let info = validate_security_key_identity(&pem, None, None, 1_800_000_000).unwrap();
        assert_eq!(info.algorithm, "sk-ssh-ed25519@openssh.com");
        assert_eq!(info.application, "ssh:");
        assert!(info.summary().contains("touch required"));
        assert!(info.summary().contains("PIN/verification required"));
        // A plain key must not be saved as a security key.
        let plain = generate_ed25519("plain", None).unwrap();
        let err = validate_security_key_identity(&plain.private_pem, None, None, 0).unwrap_err();
        assert!(err.to_string().contains("not a FIDO2"), "{err}");
        // Identity-level info + label + public line.
        let identity = Identity::new(
            Uuid::new_v4(),
            "yubikey",
            "deploy",
            AuthMethod::SecurityKey {
                key_pem: pem,
                passphrase: None,
                certificate: None,
            },
        )
        .unwrap();
        assert_eq!(auth_label(&identity), "Security key (FIDO2)");
        assert_eq!(
            identity_security_key_info(&identity).unwrap().algorithm,
            "sk-ssh-ed25519@openssh.com"
        );
        assert!(
            identity_public_key(&identity)
                .unwrap()
                .starts_with("sk-ssh-ed25519@openssh.com AAAA")
        );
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
