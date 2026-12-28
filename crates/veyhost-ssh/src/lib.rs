//! SSH connection layer for Veyhost, built on `russh`.
//!
//! One connection per host carries many channels (PTY, SFTP, exec for
//! monitoring/ops, Docker socket forwarding, tunnels). This foundation
//! implements connect + host-key verification + password/key auth + exec.
//! Jump hosts, proxies, PTY, SFTP and forwarding build on the same
//! [`SshConnection`] handle in later issues.
//!
//! Host-key policy is TOFU with an explicit decision callback: the caller
//! (UI) receives the SHA-256 fingerprint and decides. Unknown or changed
//! keys are never accepted silently.

use std::sync::Arc;
use std::time::Duration;

use russh::keys::{HashAlg, PrivateKeyWithHashAlg, decode_secret_key};
use russh::{ChannelMsg, Disconnect, client};
use veyhost_core::{AuthMethod, Host, Identity};

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("ssh transport error: {0}")]
    Transport(#[from] russh::Error),
    #[error("host key rejected by user")]
    HostKeyRejected,
    #[error("authentication failed")]
    AuthFailed,
    #[error("unsupported auth method for this layer: {0}")]
    UnsupportedAuth(&'static str),
    #[error("invalid private key: {0}")]
    InvalidKey(String),
    #[error("command did not report an exit status")]
    NoExitStatus,
}

pub type Result<T> = std::result::Result<T, SshError>;

/// Information shown to the user when a host key must be decided on.
#[derive(Debug, Clone)]
pub struct HostKeyPrompt {
    pub hostname: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    /// Fingerprint previously trusted for this host, if any. When set and
    /// different, the key has changed — the UI must warn loudly.
    pub previously_trusted: Option<String>,
}

/// The caller decides whether to trust a presented host key.
/// Implementations typically check the vault's known-hosts store first and
/// only prompt the user for unknown or changed keys.
pub trait HostKeyVerifier: Send + Sync {
    fn verify(&self, prompt: &HostKeyPrompt) -> bool;
}

/// Verifier that trusts only an exact fingerprint match. Used when the
/// known-hosts store already has an entry; anything else is rejected
/// without prompting.
pub struct PinnedFingerprint(pub String);

impl HostKeyVerifier for PinnedFingerprint {
    fn verify(&self, prompt: &HostKeyPrompt) -> bool {
        prompt.fingerprint_sha256 == self.0
    }
}

struct Handler {
    hostname: String,
    port: u16,
    previously_trusted: Option<String>,
    verifier: Arc<dyn HostKeyVerifier>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let public_key = server_public_key.public_key();
        let prompt = HostKeyPrompt {
            hostname: self.hostname.clone(),
            port: self.port,
            key_type: public_key.algorithm().to_string(),
            fingerprint_sha256: public_key.fingerprint(HashAlg::Sha256).to_string(),
            previously_trusted: self.previously_trusted.clone(),
        };
        Ok(self.verifier.verify(&prompt))
    }
}

/// An authenticated SSH connection to one host.
pub struct SshConnection {
    handle: client::Handle<Handler>,
}

pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: u32,
}

impl SshConnection {
    /// Connect and authenticate. `previously_trusted` is the fingerprint
    /// from the known-hosts store, if this host was seen before.
    pub async fn connect(
        host: &Host,
        identity: &Identity,
        previously_trusted: Option<String>,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<Self> {
        let mut config = client::Config::default();
        if let Some(secs) = host.keepalive_secs {
            config.keepalive_interval = Some(Duration::from_secs(secs as u64));
        }
        let handler = Handler {
            hostname: host.hostname.clone(),
            port: host.port,
            previously_trusted,
            verifier,
        };
        let mut handle = client::connect(
            Arc::new(config),
            (host.hostname.as_str(), host.port),
            handler,
        )
        .await
        .map_err(|e| match e {
            russh::Error::UnknownKey => SshError::HostKeyRejected,
            other => SshError::Transport(other),
        })?;

        let authenticated = match &identity.auth {
            AuthMethod::Password { password } => handle
                .authenticate_password(&identity.username, password)
                .await?
                .success(),
            AuthMethod::PrivateKey {
                key_pem,
                passphrase,
            } => {
                let key = decode_secret_key(key_pem, passphrase.as_deref())
                    .map_err(|e| SshError::InvalidKey(e.to_string()))?;
                let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
                handle
                    .authenticate_publickey(
                        &identity.username,
                        PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                    )
                    .await?
                    .success()
            }
            AuthMethod::Certificate { .. } => {
                return Err(SshError::UnsupportedAuth(
                    "certificate auth lands with the keychain issue",
                ));
            }
            AuthMethod::Agent => {
                return Err(SshError::UnsupportedAuth(
                    "agent auth lands with the keychain issue",
                ));
            }
            AuthMethod::Interactive => {
                return Err(SshError::UnsupportedAuth(
                    "interactive auth needs a UI prompt channel",
                ));
            }
        };
        if !authenticated {
            return Err(SshError::AuthFailed);
        }
        Ok(Self { handle })
    }

    /// Run a command on an exec channel and collect its output.
    /// Used by monitoring collectors and ops actions; interactive shells
    /// use a PTY channel instead.
    pub async fn exec(&mut self, command: &str) -> Result<ExecOutput> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, command).await?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
                _ => {}
            }
        }
        Ok(ExecOutput {
            stdout,
            stderr,
            exit_status: exit_status.ok_or(SshError::NoExitStatus)?,
        })
    }

    pub async fn disconnect(self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_fingerprint_only_accepts_exact_match() {
        let verifier = PinnedFingerprint("SHA256:abc".to_string());
        let prompt = |fp: &str| HostKeyPrompt {
            hostname: "example.com".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            fingerprint_sha256: fp.into(),
            previously_trusted: Some("SHA256:abc".into()),
        };
        assert!(verifier.verify(&prompt("SHA256:abc")));
        assert!(!verifier.verify(&prompt("SHA256:xyz")));
    }
}
