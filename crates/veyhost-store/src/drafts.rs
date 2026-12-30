//! Form-input drafts (issue #79: slice out of the `data.rs`
//! god object): host/identity/snippet input exactly as typed,
//! with secret zeroization on drop. Validation lives in
//! [`VaultData`]'s add/update methods in `data.rs`; the crate
//! root re-exports these names, so `veyhost_store::HostDraft`
//! and friends are unchanged.

use uuid::Uuid;
use veyhost_core::{Host, Snippet};
use zeroize::Zeroize;

use crate::data::VaultData;

/// Host form input, exactly as typed. Validation happens in
/// [`VaultData::add_host`] / [`VaultData::update_host`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostDraft {
    pub name: String,
    pub hostname: String,
    pub port: String,
    pub username: String,
    /// Group name; empty = ungrouped, unknown name = create the group.
    pub group: String,
    /// Comma-separated tag names; unknown tags are created.
    pub tags: String,
    pub identity_id: Option<Uuid>,
}

impl HostDraft {
    pub fn from_host(data: &VaultData, host: &Host) -> Self {
        Self {
            name: host.name.clone(),
            hostname: host.hostname.clone(),
            port: host.port.to_string(),
            username: host.username.clone().unwrap_or_default(),
            group: data.group_name(host.group_id).unwrap_or_default().into(),
            tags: data.tag_names(host).join(", "),
            identity_id: host.identity_id,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum IdentityAuthDraft {
    Password {
        password: String,
    },
    /// Key material already read/generated; validated before saving.
    PrivateKey {
        key_pem: String,
        passphrase: Option<String>,
    },
    /// Private key + OpenSSH user certificate text (issue #3);
    /// validated (key match, user cert, validity) before saving.
    Certificate {
        key_pem: String,
        certificate: String,
        passphrase: Option<String>,
    },
    /// FIDO2 security-key handle file (+ optional certificate);
    /// validated to really be an `sk-` key before saving.
    SecurityKey {
        key_pem: String,
        passphrase: Option<String>,
        certificate: Option<String>,
    },
    Agent {
        key_fingerprint: Option<String>,
    },
    Interactive,
}

impl std::fmt::Debug for IdentityAuthDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Issue #58: form drafts carry typed secrets.
        match self {
            IdentityAuthDraft::Password { .. } => f
                .debug_struct("Password")
                .field("password", &"[redacted]")
                .finish(),
            IdentityAuthDraft::PrivateKey { passphrase, .. } => f
                .debug_struct("PrivateKey")
                .field("key_pem", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .finish(),
            IdentityAuthDraft::Certificate { passphrase, .. } => f
                .debug_struct("Certificate")
                .field("key_pem", &"[redacted]")
                .field("certificate", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .finish(),
            IdentityAuthDraft::SecurityKey {
                passphrase,
                certificate,
                ..
            } => f
                .debug_struct("SecurityKey")
                .field("key_pem", &"[redacted]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[redacted]"))
                .field("certificate", &certificate.as_ref().map(|_| "[redacted]"))
                .finish(),
            IdentityAuthDraft::Agent { key_fingerprint } => f
                .debug_struct("Agent")
                .field("key_fingerprint", key_fingerprint)
                .finish(),
            IdentityAuthDraft::Interactive => f.write_str("Interactive"),
        }
    }
}

impl Drop for IdentityAuthDraft {
    fn drop(&mut self) {
        match self {
            IdentityAuthDraft::Password { password } => password.zeroize(),
            IdentityAuthDraft::PrivateKey {
                key_pem,
                passphrase,
            }
            | IdentityAuthDraft::Certificate {
                key_pem,
                passphrase,
                ..
            }
            | IdentityAuthDraft::SecurityKey {
                key_pem,
                passphrase,
                ..
            } => {
                key_pem.zeroize();
                if let Some(passphrase) = passphrase {
                    passphrase.zeroize();
                }
            }
            IdentityAuthDraft::Agent { .. } | IdentityAuthDraft::Interactive => {}
        }
        if let IdentityAuthDraft::Certificate { certificate, .. } = self {
            certificate.zeroize();
        }
        if let IdentityAuthDraft::SecurityKey { certificate, .. } = self
            && let Some(certificate) = certificate
        {
            certificate.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IdentityDraft {
    pub name: String,
    pub username: String,
    pub auth: IdentityAuthDraft,
}

impl std::fmt::Debug for IdentityDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityDraft")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .finish()
    }
}

/// Snippet form input, exactly as typed. Validation happens in
/// [`VaultData::add_snippet`] / [`VaultData::update_snippet`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnippetDraft {
    pub name: String,
    /// Command text, may contain `{{name}}` / `{{name=default}}`
    /// placeholders.
    pub command: String,
    pub description: String,
    /// Comma-separated tag names.
    pub tags: String,
}

impl SnippetDraft {
    pub fn from_snippet(snippet: &Snippet) -> Self {
        Self {
            name: snippet.name.clone(),
            command: snippet.command.clone(),
            description: snippet.description.clone(),
            tags: snippet.tags.join(", "),
        }
    }
}
