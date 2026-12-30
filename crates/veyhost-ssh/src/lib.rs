//! SSH connection layer for Veyhost, built on `russh`.
//!
//! One connection per host carries many channels (PTY, SFTP, exec for
//! monitoring/ops, Docker socket forwarding, tunnels). This layer
//! implements connect (direct, through jump hosts, and through a proxy inside a jump tunnel) + host-key
//! verification + password / keyboard-interactive / private-key /
//! OpenSSH-certificate / FIDO2 security-key / ssh-agent auth (issue
//! #3) + PTY shell channels + exec channels. SFTP and forwarding build on the
//! same [`SshConnection`] handle in later issues.
//!
//! Host-key policy is TOFU with an explicit asynchronous decision
//! callback: the caller (UI) receives the SHA-256 fingerprint and decides,
//! however long that takes — the handshake timeout pauses while a prompt
//! is outstanding. Unknown or changed keys are never accepted silently;
//! a changed key is reported as its own error so the UI can block with a
//! hard warning instead of a routine prompt.
//!
//! Errors are classified for honest UI surfacing: DNS failure, connection
//! refused, timeout, host-key rejected/changed, authentication failure
//! and invalid key material are distinct variants with user-facing
//! messages ([`SshError::user_message`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod proxy;

use russh::keys::agent::client::AgentClient;
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKeyWithHashAlg, decode_secret_key};
use russh::{ChannelMsg, Disconnect, client};
use veyhost_core::{AuthMethod, Host, Identity, Proxy};
pub mod tunnels;
use zeroize::Zeroizing;

/// Default budget for TCP connect + SSH handshake (excluding time spent
/// waiting for the user's host-key decision) and for authentication.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on collected exec output per stream (issue #60):
/// a hostile/broken server must not OOM the client by streaming
/// forever from a one-shot command.
pub const DEFAULT_EXEC_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Default wall-clock budget for a one-shot exec (#60).
pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("could not resolve {hostname}")]
    Dns { hostname: String, detail: String },
    #[error("connection refused by {hostname}:{port}")]
    ConnectionRefused { hostname: String, port: u16 },
    #[error("timed out connecting to {hostname}:{port}")]
    Timeout { hostname: String, port: u16 },
    #[error("host key rejected by user")]
    HostKeyRejected(Box<HostKeyPrompt>),
    #[error("host key changed for {hostname}:{port}", hostname = .prompt.hostname, port = .prompt.port)]
    HostKeyChanged {
        prompt: Box<HostKeyPrompt>,
        expected_fingerprint: String,
    },
    #[error("authentication failed for {username}@{hostname}")]
    AuthFailed { username: String, hostname: String },
    #[error("unsupported auth method: {0}")]
    UnsupportedAuth(&'static str),
    /// The configured proxy could not be used (issue #80). The
    /// connection is refused outright — a configured proxy is
    /// never bypassed by connecting directly.
    #[error("proxy error: {0}")]
    Proxy(String),
    /// The host record's connection settings are invalid or use a
    /// combination this build cannot honour (issue #80). Refused
    /// before dialling, never silently ignored.
    #[error("invalid connection configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid private key: {0}")]
    InvalidKey(String),
    /// Certificate cannot be used for this login (expired, not yet
    /// valid, wrong principal, key mismatch, host certificate).
    /// Detected locally before any auth attempt, with the specific
    /// reason — never collapsed into a generic auth failure.
    #[error("certificate problem: {0}")]
    Certificate(String),
    /// FIDO2 security-key / ssh-agent signing could not happen:
    /// no agent reachable, key not loaded in the agent, or the
    /// authenticator refused (touch/PIN). The detail says which.
    #[error("security key / agent unavailable: {0}")]
    SecurityKeyUnavailable(String),
    #[error("ssh transport error: {0}")]
    Transport(String),
    #[error("command did not report an exit status")]
    NoExitStatus,
    #[error("command output exceeded the {limit}-byte safety cap")]
    ExecOutputTooLarge { limit: usize },
    #[error("command timed out after {0:?}")]
    ExecTimeout(Duration),
}

impl SshError {
    /// One honest sentence for the UI: what happened, where, and (where it
    /// helps) what to check. Never includes secret material.
    pub fn user_message(&self) -> String {
        match self {
            SshError::Dns { hostname, detail } => {
                format!("Could not resolve {hostname} ({detail}). Check the address and your DNS.")
            }
            SshError::ConnectionRefused { hostname, port } => format!(
                "Connection refused by {hostname}:{port}. Is an SSH server running on that port?"
            ),
            SshError::Timeout { hostname, port } => format!(
                "Timed out connecting to {hostname}:{port}. The host may be down or a firewall is dropping the connection."
            ),
            SshError::HostKeyRejected(prompt) => format!(
                "Connection cancelled: the host key for {}:{} was not trusted.",
                prompt.hostname, prompt.port
            ),
            SshError::HostKeyChanged {
                prompt,
                expected_fingerprint,
            } => format!(
                "Host key for {}:{} changed (pinned {expected_fingerprint}, presented {}). Connection blocked.",
                prompt.hostname, prompt.port, prompt.fingerprint_sha256
            ),
            SshError::AuthFailed { username, hostname } => format!(
                "Authentication failed for {username}@{hostname}. Check the password or key in the identity."
            ),
            SshError::UnsupportedAuth(what) => format!("Unsupported authentication: {what}."),
            SshError::Proxy(detail) => format!(
                "Connection through the configured proxy failed: {detail}. \
                 The host was NOT contacted directly."
            ),
            SshError::InvalidConfig(detail) => {
                format!("This host's connection settings cannot be used: {detail}")
            }
            SshError::InvalidKey(detail) => {
                format!("The stored private key could not be used: {detail}.")
            }
            SshError::Certificate(detail) => {
                format!("The stored certificate cannot log in: {detail}.")
            }
            SshError::SecurityKeyUnavailable(detail) => format!(
                "Security-key signing did not happen: {detail}. \
                 Load the key into ssh-agent (ssh-add) and touch the authenticator when it blinks."
            ),
            SshError::Transport(detail) => format!("SSH transport error: {detail}"),
            SshError::NoExitStatus => "The command did not report an exit status.".into(),
            SshError::ExecOutputTooLarge { limit } => format!(
                "The command produced more than {limit} bytes of output and was stopped.                  Narrow the command (head/tail/grep) and try again."
            ),
            SshError::ExecTimeout(limit) => format!(
                "The command did not finish within {} seconds and was stopped.",
                limit.as_secs()
            ),
        }
    }
}

pub type Result<T> = std::result::Result<T, SshError>;

/// Sink for human-readable connection-progress lines (issue #119:
/// the connecting screen's "Show logs" / error-state connection
/// log). Lines name stages only — resolving, TCP, handshake, host
/// key, authentication method — never secret material. `None`
/// (the default entry points) costs one branch per stage.
pub type ConnectLog = Arc<dyn Fn(String) + Send + Sync>;

fn log_line(log: &Option<ConnectLog>, line: String) {
    if let Some(log) = log {
        log(line);
    }
}

impl From<russh::Error> for SshError {
    fn from(e: russh::Error) -> Self {
        SshError::Transport(e.to_string())
    }
}

/// Information shown to the user when a host key must be decided on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyPrompt {
    pub hostname: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    /// Fingerprint previously trusted for this address, if any. When set
    /// and different from `fingerprint_sha256`, the key has changed — the
    /// UI must warn loudly and block, not offer a routine accept.
    pub previously_trusted: Option<String>,
}

impl HostKeyPrompt {
    pub fn is_changed(&self) -> bool {
        self.previously_trusted
            .as_deref()
            .is_some_and(|trusted| trusted != self.fingerprint_sha256)
    }
}

/// The caller decides whether to trust a presented host key. The future
/// may take as long as the user needs; the handshake timeout pauses while
/// it is pending. Implementations typically auto-trust an exact pin match
/// and prompt otherwise.
pub trait HostKeyVerifier: Send + Sync {
    fn verify(&self, prompt: HostKeyPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>>;
}

/// Verifier that trusts only an exact fingerprint match, without
/// prompting. Used in tests and for non-interactive callers.
pub struct PinnedFingerprint(pub String);

impl HostKeyVerifier for PinnedFingerprint {
    fn verify(&self, prompt: HostKeyPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        let trusted = prompt.fingerprint_sha256 == self.0;
        Box::pin(async move { trusted })
    }
}

/// Verifier that trusts every key. Only for tests against
/// throwaway servers (issue #61): it is not part of the public
/// API of a normal build at all — it exists only under
/// `cfg(test)` or the explicitly-named
/// `insecure-test-verifiers` feature, which only dev-dependencies
/// of test crates enable. The app cannot name it, so it cannot
/// be wired in by accident.
#[cfg(any(test, feature = "insecure-test-verifiers"))]
pub struct TrustAllKeys;

#[cfg(any(test, feature = "insecure-test-verifiers"))]
impl HostKeyVerifier for TrustAllKeys {
    fn verify(&self, _prompt: HostKeyPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        Box::pin(async { true })
    }
}

/// Authentication material, zeroized on drop. Copied out of the vault
/// identity at connect time; the vault copy stays encrypted at rest.
pub enum SshAuth {
    Password(Zeroizing<String>),
    PrivateKey {
        key_pem: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
    },
    /// OpenSSH user certificate + its private key (issue #3).
    Certificate {
        key_pem: Zeroizing<String>,
        certificate: String,
        passphrase: Option<Zeroizing<String>>,
    },
    /// FIDO2 security key (issue #3). `key_pem` is the `sk-` handle
    /// file; the private key stays on the authenticator and signing
    /// is delegated to the local ssh-agent, which drives the device
    /// (touch/PIN). `agent_socket` overrides `SSH_AUTH_SOCK`
    /// (tests, non-standard agents); `None` uses the environment /
    /// platform default (Pageant / OpenSSH named pipe on Windows).
    SecurityKey {
        key_pem: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
        certificate: Option<String>,
        agent_socket: Option<String>,
    },
    /// Sign with identities the local ssh-agent holds (including
    /// security keys loaded into it). No secret stored.
    /// `key_fingerprint` pins the single identity (SHA256
    /// fingerprint) that may be offered (issue #61); `None`
    /// offers identities in agent order up to a small cap.
    Agent {
        agent_socket: Option<String>,
        key_fingerprint: Option<String>,
    },
}

impl SshAuth {
    /// Short method name for the connection log; never the secret.
    fn label(&self) -> &'static str {
        match self {
            SshAuth::Password(_) => "password",
            SshAuth::PrivateKey { .. } => "private key",
            SshAuth::Certificate { .. } => "certificate",
            SshAuth::SecurityKey { .. } => "security key",
            SshAuth::Agent { .. } => "ssh-agent",
        }
    }
}

/// Everything needed to open one SSH connection.
/// X11 forwarding for interactive shells (issue #104). The
/// local display comes from `$DISPLAY` (default `:0`; on Windows
/// that means a local X server such as VcXsrv on localhost:6000).
/// `trusted` mirrors `ssh -Y` (real cookie, full access);
/// untrusted (`-X`) asks `xauth generate` for a SECURITY-
/// extension cookie and refuses if that is unavailable rather
/// than silently upgrading to trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Params {
    pub trusted: bool,
    /// Local display to forward (issue #31 host setting); falls
    /// back to `$DISPLAY` / `:0` when the host setting is empty
    /// or unparseable.
    pub display: X11Display,
}

/// Parsed local X display: host (empty = local) + display number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Display {
    pub host: String,
    pub display: u32,
    pub screen: u32,
}

pub fn parse_x11_display(text: &str) -> Option<X11Display> {
    let text = text.trim();
    let (host, rest) = text.rsplit_once(':')?;
    let mut parts = rest.split('.');
    let display: u32 = parts.next()?.parse().ok()?;
    let screen: u32 = match parts.next() {
        Some(screen) => screen.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        return None;
    }
    Some(X11Display {
        host: host.to_string(),
        display,
        screen,
    })
}

pub fn local_x11_display() -> X11Display {
    std::env::var("DISPLAY")
        .ok()
        .and_then(|d| parse_x11_display(&d))
        .unwrap_or(X11Display {
            host: String::new(),
            display: 0,
            screen: 0,
        })
}

/// Extract the MIT-MAGIC-COOKIE-1 value from `xauth list` output.
pub fn parse_xauth_cookie(output: &str) -> Option<String> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3
            && fields[1] == "MIT-MAGIC-COOKIE-1"
            && fields[2].len() == 32
            && fields[2].chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(fields[2].to_string());
        }
    }
    None
}

fn xauth_display_name(display: &X11Display) -> String {
    if display.host.is_empty() {
        format!(":{}", display.display)
    } else {
        format!("{}:{}", display.host, display.display)
    }
}

fn xauth_list_cookie(display: &X11Display) -> Option<String> {
    let output = std::process::Command::new("xauth")
        .args(["list", &xauth_display_name(display)])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_xauth_cookie(&String::from_utf8_lossy(&output.stdout))
}

/// Cookie to present in the x11-req. Trusted: the real cookie
/// when xauth knows one, else a placeholder for auth-less local
/// servers (VcXsrv default). Untrusted: `xauth generate …
/// untrusted` must succeed, else refuse.
fn x11_cookie(display: &X11Display, trusted: bool) -> Result<String> {
    if trusted {
        if let Some(cookie) = xauth_list_cookie(display) {
            return Ok(cookie);
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mixed = nanos ^ ((std::process::id() as u128) << 64) ^ nanos.rotate_left(37);
        return Ok(format!("{mixed:032x}"));
    }
    let generated = std::process::Command::new("xauth")
        .args([
            "generate",
            &xauth_display_name(display),
            ".",
            "untrusted",
            "timeout",
            "0",
        ])
        .output();
    match generated {
        Ok(output) if output.status.success() => xauth_list_cookie(display).ok_or_else(|| {
            SshError::InvalidConfig(
                "xauth generated an untrusted cookie but listing it failed; \
                 enable trusted X11 for this host or fix xauth"
                    .into(),
            )
        }),
        _ => Err(SshError::InvalidConfig(
            "untrusted X11 needs `xauth generate` (xauth not found or refused); \
             install xauth or enable trusted X11 for this host"
                .into(),
        )),
    }
}

pub struct ConnectParams {
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    /// Pinned fingerprint for this address from the vault, if any.
    pub previously_trusted: Option<String>,
    pub keepalive_secs: Option<u32>,
    pub connect_timeout: Duration,
    pub auth_timeout: Duration,
    /// Proxy to tunnel the TCP connection through (issue #80).
    /// `Some` means the target is *only* reached via this proxy;
    /// any proxy failure refuses the connection.
    pub proxy: Option<Proxy>,
    /// Command typed into each new interactive shell (issue #80).
    pub startup_command: Option<Zeroizing<String>>,
    /// Environment sent with each interactive shell (issue #80).
    /// The server may refuse variables outside its `AcceptEnv`;
    /// a refusal fails the shell open, naming the variable.
    pub environment: Vec<(String, Zeroizing<String>)>,
    /// Forward the local ssh-agent into interactive shells
    /// (issue #80). Off unless the host record explicitly enables
    /// it: anyone with root on the server can then use the agent
    /// for the life of the session.
    pub agent_forwarding: bool,
    /// X11 forwarding for interactive shells (issue #104).
    pub x11: Option<X11Params>,
}

impl ConnectParams {
    /// Direct connection with default timeouts and no proxy,
    /// startup command, environment or agent forwarding.
    pub fn new(
        hostname: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        auth: SshAuth,
    ) -> Self {
        Self {
            hostname: hostname.into(),
            port,
            username: username.into(),
            auth,
            previously_trusted: None,
            keepalive_secs: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            proxy: None,
            startup_command: None,
            environment: Vec::new(),
            agent_forwarding: false,
            x11: None,
        }
    }

    /// Build connect parameters from a vault host + identity pair.
    /// The identity's username wins; `host.username` is only the display
    /// override used when no identity is attached.
    pub fn from_host_identity(
        host: &Host,
        identity: &Identity,
        previously_trusted: Option<String>,
    ) -> Result<Self> {
        let auth = match &identity.auth {
            AuthMethod::Password { password } => {
                SshAuth::Password(Zeroizing::new(password.clone()))
            }
            AuthMethod::PrivateKey {
                key_pem,
                passphrase,
            } => SshAuth::PrivateKey {
                key_pem: Zeroizing::new(key_pem.clone()),
                passphrase: passphrase.clone().map(Zeroizing::new),
            },
            AuthMethod::Certificate {
                key_pem,
                certificate,
                passphrase,
            } => SshAuth::Certificate {
                key_pem: Zeroizing::new(key_pem.clone()),
                certificate: certificate.clone(),
                passphrase: passphrase.clone().map(Zeroizing::new),
            },
            AuthMethod::SecurityKey {
                key_pem,
                passphrase,
                certificate,
            } => SshAuth::SecurityKey {
                key_pem: Zeroizing::new(key_pem.clone()),
                passphrase: passphrase.clone().map(Zeroizing::new),
                certificate: certificate.clone(),
                agent_socket: None,
            },
            AuthMethod::Agent { key_fingerprint } => SshAuth::Agent {
                agent_socket: None,
                key_fingerprint: key_fingerprint.clone(),
            },
            AuthMethod::Interactive => {
                return Err(SshError::UnsupportedAuth(
                    "interactive auth needs a connect-time prompt (issue #4 follow-up); attach a password or key identity",
                ));
            }
        };
        // Issue #80: the whole host record is honoured or the
        // connection is refused — proxy, startup command,
        // environment and agent forwarding included. Validation
        // runs here because a record can arrive via sync from
        // another device or a team member.
        host.validate()
            .map_err(|e| SshError::InvalidConfig(e.to_string()))?;
        Ok(Self {
            hostname: host.hostname.clone(),
            port: host.port,
            username: identity.username.clone(),
            auth,
            previously_trusted,
            keepalive_secs: host.keepalive_secs,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            proxy: host.proxy.clone(),
            startup_command: host.startup_command.clone().map(Zeroizing::new),
            environment: host
                .environment
                .iter()
                .map(|(name, value)| (name.clone(), Zeroizing::new(value.clone())))
                .collect(),
            agent_forwarding: host.agent_forwarding,
            x11: host.x11_forwarding.then(|| X11Params {
                trusted: host.x11_trusted,
                display: parse_x11_display(&host.x11_display).unwrap_or_else(local_x11_display),
            }),
        })
    }
}

/// Registry of remote-forward listeners: (bind address, port) ->
/// channel sink. Unregistered forwarded-tcpip opens are rejected.
pub(crate) type ForwardedRegistry = Arc<
    Mutex<
        std::collections::HashMap<
            (String, u32),
            tokio::sync::mpsc::UnboundedSender<russh::Channel<client::Msg>>,
        >,
    >,
>;

struct Handler {
    forwarded: ForwardedRegistry,
    hostname: String,
    port: u16,
    previously_trusted: Option<String>,
    verifier: Arc<dyn HostKeyVerifier>,
    /// The last prompt presented, so a rejected handshake can be
    /// classified (rejected vs changed) after `connect_stream` errors.
    presented: Arc<Mutex<Option<HostKeyPrompt>>>,
    /// True while the verifier future is pending; pauses the handshake
    /// timeout so reading a fingerprint never times the connection out.
    prompt_pending: Arc<AtomicBool>,
    log: Option<ConnectLog>,
    /// Issue #80: relay server-opened agent channels to the local
    /// ssh-agent. False (the default) rejects them, as before.
    agent_forwarding: bool,
    /// Issue #104: relay server-opened X11 channels to this
    /// local display. `None` rejects them.
    x11_display: Option<X11Display>,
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
        if let Ok(mut slot) = self.presented.lock() {
            *slot = Some(prompt.clone());
        }
        log_line(
            &self.log,
            format!(
                "Host key presented: {} {}",
                prompt.key_type, prompt.fingerprint_sha256
            ),
        );
        self.prompt_pending.store(true, Ordering::SeqCst);
        let trusted = self.verifier.verify(prompt).await;
        self.prompt_pending.store(false, Ordering::SeqCst);
        log_line(
            &self.log,
            if trusted {
                "Host key trusted".into()
            } else {
                "Host key rejected".into()
            },
        );
        Ok(trusted)
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.agent_forwarding {
            // Dropping `reply` rejects the channel.
            return Ok(());
        }
        reply.accept().await;
        // Relay the channel to the local agent. A fresh agent
        // connection per channel, like OpenSSH; if no agent is
        // reachable the channel simply closes.
        tokio::spawn(async move {
            let Ok(agent) = connect_agent(None).await else {
                return;
            };
            let mut agent_stream = agent.into_inner();
            let mut channel_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut channel_stream, &mut agent_stream).await;
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let sink = self.forwarded.lock().ok().and_then(|map| {
            map.get(&(connected_address.to_string(), connected_port))
                .cloned()
        });
        match sink {
            Some(sink) if sink.send(channel).is_ok() => reply.accept().await,
            _ => {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await
            }
        }
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let Some(display) = self.x11_display.clone() else {
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut channel_stream = channel.into_stream();
            #[cfg(unix)]
            if display.host.is_empty() || display.host == "localhost" {
                let socket = format!("/tmp/.X11-unix/X{}", display.display);
                if let Ok(mut stream) = tokio::net::UnixStream::connect(&socket).await {
                    let _ = tokio::io::copy_bidirectional(&mut channel_stream, &mut stream).await;
                    return;
                }
            }
            let host = if display.host.is_empty() {
                "127.0.0.1".to_string()
            } else {
                display.host.clone()
            };
            if let Ok(mut stream) =
                tokio::net::TcpStream::connect((host.as_str(), 6000 + display.display as u16)).await
            {
                let _ = tokio::io::copy_bidirectional(&mut channel_stream, &mut stream).await;
            }
        });
        Ok(())
    }
}

/// An authenticated SSH connection to one host.
pub struct SshConnection {
    handle: client::Handle<Handler>,
    forwarded: ForwardedRegistry,
    agent_forwarding: bool,
    x11: Option<X11Params>,
    /// When reached through a jump host, the jump connection must stay
    /// alive for the tunnelled stream to keep working.
    _jump: Option<Box<SshConnection>>,
    /// Per-shell settings from the host record (issue #80),
    /// applied by `open_pty`.
    startup_command: Option<Zeroizing<String>>,
    environment: Vec<(String, Zeroizing<String>)>,
}

pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: u32,
}

impl SshConnection {
    /// Connect directly over TCP and authenticate.
    pub async fn connect(
        params: ConnectParams,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<Self> {
        Self::connect_with_log(params, verifier, None).await
    }

    /// [`Self::connect`] reporting each stage to `log` (issue #119).
    pub async fn connect_with_log(
        params: ConnectParams,
        verifier: Arc<dyn HostKeyVerifier>,
        log: Option<ConnectLog>,
    ) -> Result<Self> {
        let stream = tcp_connect(&params, &log).await?;
        Self::connect_over_stream(params, verifier, stream, None, log).await
    }

    /// Connect through an already-authenticated jump host connection
    /// (`direct-tcpip` channel + SSH over it, like OpenSSH ProxyJump).
    /// The jump connection is kept alive inside the returned connection.
    /// One jump level is wired here; chains compose by nesting calls.
    pub async fn connect_via_jump(
        jump: SshConnection,
        params: ConnectParams,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<Self> {
        Self::connect_via_jump_with_log(jump, params, verifier, None).await
    }

    /// [`Self::connect_via_jump`] reporting each stage to `log`.
    pub async fn connect_via_jump_with_log(
        jump: SshConnection,
        params: ConnectParams,
        verifier: Arc<dyn HostKeyVerifier>,
        log: Option<ConnectLog>,
    ) -> Result<Self> {
        // Issue #4: a proxy inside the jump tunnel. The jump
        // host dials the proxy (so the proxy only ever sees the
        // jump host), the proxy handshake runs over that channel
        // for the real target, and SSH runs over both. Fail-
        // closed: a refused proxy tunnel never falls back to a
        // direct jump tunnel that would bypass the proxy (#80).
        let (dial_host, dial_port) = match &params.proxy {
            Some(proxy) => {
                let (host, port, _, _) = proxy.endpoint();
                (host.to_string(), port)
            }
            None => (params.hostname.clone(), params.port),
        };
        log_line(
            &log,
            format!("Opening tunnel through jump host to {dial_host}:{dial_port}...",),
        );
        let channel = jump
            .handle
            .channel_open_direct_tcpip(dial_host.clone(), dial_port as u32, "127.0.0.1", 0)
            .await
            .map_err(|e| {
                SshError::Transport(format!(
                    "jump host refused a tunnel to {dial_host}:{dial_port}: {e}"
                ))
            })?;
        let mut stream = channel.into_stream();
        if let Some(proxy) = &params.proxy {
            log_line(
                &log,
                format!(
                    "Connecting to {}:{} via {} proxy {dial_host}:{dial_port} inside the jump tunnel...",
                    params.hostname,
                    params.port,
                    proxy.kind_label()
                ),
            );
            proxy::proxy_handshake(
                &mut stream,
                proxy,
                &params.hostname,
                params.port,
                params.connect_timeout,
            )
            .await
            .map_err(SshError::Proxy)?;
            log_line(&log, "Proxy tunnel established".into());
        }
        Self::connect_over_stream(params, verifier, stream, Some(Box::new(jump)), log).await
    }

    async fn connect_over_stream<S>(
        params: ConnectParams,
        verifier: Arc<dyn HostKeyVerifier>,
        stream: S,
        jump: Option<Box<SshConnection>>,
        log: Option<ConnectLog>,
    ) -> Result<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut config = client::Config::default();
        config.nodelay = true;
        if let Some(secs) = params.keepalive_secs.filter(|s| *s > 0) {
            config.keepalive_interval = Some(Duration::from_secs(secs as u64));
            config.keepalive_max = 3;
        }
        let presented = Arc::new(Mutex::new(None));
        let prompt_pending = Arc::new(AtomicBool::new(false));
        let forwarded: ForwardedRegistry = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let handler = Handler {
            forwarded: forwarded.clone(),
            hostname: params.hostname.clone(),
            port: params.port,
            previously_trusted: params.previously_trusted.clone(),
            verifier,
            presented: presented.clone(),
            prompt_pending: prompt_pending.clone(),
            log: log.clone(),
            agent_forwarding: params.agent_forwarding,
            x11_display: params.x11.as_ref().map(|x| x.display.clone()),
        };
        log_line(
            &log,
            format!(
                "Starting SSH handshake with {}:{}...",
                params.hostname, params.port
            ),
        );

        // Handshake with a timeout that pauses while the user is deciding
        // on a host key: a silent server times out, a slow reader doesn't.
        let connect_fut = client::connect_stream(Arc::new(config), stream, handler);
        tokio::pin!(connect_fut);
        let mut budget = params.connect_timeout;
        let mut handle = loop {
            let tick = Duration::from_millis(100).min(budget);
            tokio::select! {
                result = &mut connect_fut => {
                    break result.map_err(|e| classify_handshake_error(
                        e, &presented, &params,
                    ))?;
                }
                _ = tokio::time::sleep(tick) => {
                    if !prompt_pending.load(Ordering::SeqCst) {
                        budget = budget.saturating_sub(tick);
                        if budget.is_zero() {
                            return Err(SshError::Timeout {
                                hostname: params.hostname.clone(),
                                port: params.port,
                            });
                        }
                    }
                }
            }
        };

        log_line(&log, "SSH handshake complete".into());
        log_line(
            &log,
            format!(
                "Authenticating as {} ({})...",
                params.username,
                params.auth.label()
            ),
        );
        let auth_fut = authenticate(&mut handle, &params);
        match tokio::time::timeout(params.auth_timeout, auth_fut).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(SshError::Timeout {
                    hostname: params.hostname.clone(),
                    port: params.port,
                });
            }
        }
        log_line(&log, "Authentication succeeded".into());
        Ok(Self {
            handle,
            forwarded,
            agent_forwarding: params.agent_forwarding,
            x11: params.x11,
            _jump: jump,
            startup_command: params.startup_command,
            environment: params.environment,
        })
    }

    /// Open an interactive PTY shell channel. Takes `&self`: channels
    /// multiplex over the one connection, so a PTY, the monitoring
    /// collector exec channel and later SFTP/Docker channels coexist.
    pub async fn open_pty(&self, cols: u32, rows: u32) -> Result<PtySession> {
        let mut channel = self.handle.channel_open_session().await?;
        channel
            .request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
            .await?;
        let mut pending = await_channel_success(&mut channel, "PTY request").await?;
        // Issue #80: host-record environment, agent forwarding and
        // startup command are applied, not silently dropped. Env
        // and agent requests ask for a reply so a server refusal
        // (AcceptEnv / AllowAgentForwarding) is an honest error
        // naming what was refused, not a shell that quietly lacks
        // what the user configured.
        for (name, value) in &self.environment {
            channel.set_env(true, name.clone(), value.as_str()).await?;
            pending.extend(
                await_channel_success(&mut channel, &format!("environment variable {name}"))
                    .await
                    .map_err(|_| {
                        SshError::InvalidConfig(format!(
                            "the server refused environment variable {name} \
                             (its AcceptEnv does not allow it); remove it from \
                             this host or allow it on the server"
                        ))
                    })?,
            );
        }
        if self.agent_forwarding {
            channel.agent_forward(true).await?;
            pending.extend(
                await_channel_success(&mut channel, "agent forwarding request")
                    .await
                    .map_err(|_| {
                        SshError::InvalidConfig(
                            "the server refused agent forwarding \
                             (AllowAgentForwarding); disable it for this host \
                             or allow it on the server"
                                .into(),
                        )
                    })?,
            );
        }
        if let Some(x11) = &self.x11 {
            let display = &x11.display;
            let cookie = x11_cookie(display, x11.trusted)?;
            // Untrusted forwarding asks for a single connection
            // window in OpenSSH terms; russh exposes the
            // single-connection flag, the closest honest mapping.
            channel
                .request_x11(
                    true,
                    !x11.trusted,
                    "MIT-MAGIC-COOKIE-1",
                    cookie,
                    display.screen,
                )
                .await?;
            pending.extend(
                await_channel_success(&mut channel, "X11 forwarding request")
                    .await
                    .map_err(|_| {
                        SshError::InvalidConfig(
                            "the server refused X11 forwarding (X11Forwarding / \
                             xauth on the server); disable X11 for this host or \
                             enable it on the server"
                                .into(),
                        )
                    })?,
            );
        }
        channel.request_shell(true).await?;
        pending.extend(await_channel_success(&mut channel, "shell request").await?);
        if let Some(command) = &self.startup_command {
            let mut line = command.as_str().to_string();
            if !line.ends_with('\n') {
                line.push('\n');
            }
            channel.data_bytes(line.into_bytes()).await?;
        }
        let (read, write) = channel.split();
        Ok(PtySession {
            read,
            write,
            pending: pending.into_iter().filter_map(pty_event).collect(),
        })
    }

    /// Open a streaming exec channel: run `command`, then read its
    /// output as events and write its stdin. This is how the agentless
    /// monitoring collector runs — a separate channel on the existing
    /// connection, so no second login and no extra host-key prompt.
    /// Closing the channel (or dropping the connection) ends the
    /// remote process; see `veyhost-monitor` for the collector's side
    /// of that contract.
    pub async fn open_exec(&self, command: &str) -> Result<ExecSession> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, command).await?;
        let pending = await_channel_success(&mut channel, "exec request").await?;
        let (read, write) = channel.split();
        Ok(ExecSession {
            read,
            write,
            pending: pending.into_iter().filter_map(exec_event).collect(),
        })
    }

    /// Open a subsystem channel (e.g. `sftp`) on this connection and
    /// return it as a byte stream. The subsystem protocol itself lives
    /// in its own crate (`veyhost-sftp`); this layer only negotiates
    /// the channel, so SFTP rides the same authenticated connection —
    /// no second login, no extra host-key prompt.
    pub async fn open_subsystem(&self, name: &str) -> Result<russh::ChannelStream<client::Msg>> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, name).await?;
        let buffered = await_channel_success(&mut channel, "subsystem request").await?;
        if !buffered.is_empty() {
            // Subsystem servers speak only after the client (SFTP
            // waits for INIT); bytes before the success reply cannot
            // be pushed back into the stream, so fail honestly
            // instead of silently dropping them.
            return Err(SshError::Transport(format!(
                "server sent data before accepting the {name} subsystem"
            )));
        }
        Ok(channel.into_stream())
    }

    /// Open a `direct-streamlocal@openssh.com` channel to a Unix
    /// socket on the server and return it as a byte stream. This is
    /// how the Docker Engine API is reached (`/var/run/docker.sock`
    /// or a Podman socket) without ever exposing a Docker TCP port:
    /// the socket bytes ride this authenticated connection, jump
    /// hosts included, because the channel is opened on the final
    /// hop's connection. The protocol spoken over the stream lives
    /// in `veyhost-docker`; this layer only negotiates the channel.
    ///
    /// A refusal here is ambiguous by design of the SSH protocol
    /// (missing socket, socket permission, or
    /// `AllowStreamLocalForwarding no` all look alike), so callers
    /// that need to tell those apart probe the socket paths over an
    /// exec channel first (see `veyhost_docker::DISCOVERY_SCRIPT`).
    pub async fn open_streamlocal(
        &self,
        socket_path: &str,
    ) -> Result<russh::ChannelStream<client::Msg>> {
        let channel = self
            .handle
            .channel_open_direct_streamlocal(socket_path.to_string())
            .await
            .map_err(|e| {
                SshError::Transport(format!(
                    "server refused a streamlocal channel to {socket_path}: {e}"
                ))
            })?;
        Ok(channel.into_stream())
    }

    /// Open a `direct-tcpip` channel to `host:port` as seen from
    /// the server (local/dynamic tunnels, jump hops).
    pub async fn open_direct_tcpip(
        &self,
        host: &str,
        port: u16,
    ) -> Result<russh::ChannelStream<client::Msg>> {
        let channel = self
            .handle
            .channel_open_direct_tcpip(host.to_string(), port as u32, "127.0.0.1", 0)
            .await
            .map_err(|e| {
                SshError::Transport(format!("server refused a tunnel to {host}:{port}: {e}"))
            })?;
        Ok(channel.into_stream())
    }

    /// Ask the server to listen on `address:port` and forward
    /// connections back (remote tunnel).
    pub async fn request_remote_forward(
        &self,
        address: &str,
        port: u16,
    ) -> Result<(
        u16,
        tokio::sync::mpsc::UnboundedReceiver<russh::Channel<client::Msg>>,
    )> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        if let Ok(mut map) = self.forwarded.lock() {
            map.insert((address.to_string(), port as u32), tx);
        }
        match self
            .handle
            .tcpip_forward(address.to_string(), port as u32)
            .await
        {
            Ok(bound) => {
                if bound != port as u32
                    && let Ok(mut map) = self.forwarded.lock()
                    && let Some(tx) = map.remove(&(address.to_string(), port as u32))
                {
                    map.insert((address.to_string(), bound), tx);
                }
                Ok((bound as u16, rx))
            }
            Err(e) => {
                if let Ok(mut map) = self.forwarded.lock() {
                    map.remove(&(address.to_string(), port as u32));
                }
                Err(SshError::Transport(format!(
                    "server refused remote forward {address}:{port} (GatewayPorts?): {e}"
                )))
            }
        }
    }

    pub async fn cancel_remote_forward(&self, address: &str, port: u16) {
        if let Ok(mut map) = self.forwarded.lock() {
            map.remove(&(address.to_string(), port as u32));
        }
        let _ = self
            .handle
            .cancel_tcpip_forward(address.to_string(), port as u32)
            .await;
    }

    /// Run a command on an exec channel and collect its output,
    /// bounded by [`DEFAULT_EXEC_MAX_BYTES`] per stream and
    /// [`DEFAULT_EXEC_TIMEOUT`] (issue #60). Used by monitoring
    /// collectors and ops actions; interactive shells use a PTY
    /// channel instead, long-running streams use
    /// [`Self::open_exec`].
    pub async fn exec(&self, command: &str) -> Result<ExecOutput> {
        self.exec_with_limits(command, DEFAULT_EXEC_MAX_BYTES, DEFAULT_EXEC_TIMEOUT)
            .await
    }

    /// [`Self::exec`] with explicit output/time budgets. On
    /// exceeding either, the channel is closed and an error is
    /// returned — partial output is never presented as complete.
    pub async fn exec_with_limits(
        &self,
        command: &str,
        max_bytes_per_stream: usize,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, command).await?;
        let collect = async {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_status = None;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if stdout.len() + data.len() > max_bytes_per_stream {
                            return Err(SshError::ExecOutputTooLarge {
                                limit: max_bytes_per_stream,
                            });
                        }
                        stdout.extend_from_slice(&data);
                    }
                    ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 {
                            if stderr.len() + data.len() > max_bytes_per_stream {
                                return Err(SshError::ExecOutputTooLarge {
                                    limit: max_bytes_per_stream,
                                });
                            }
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
        };
        match tokio::time::timeout(timeout, collect).await {
            Ok(result) => result,
            Err(_) => Err(SshError::ExecTimeout(timeout)),
        }
    }

    pub async fn disconnect(&self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await?;
        Ok(())
    }
}

/// Wait for a channel request's success reply. Data can theoretically
/// arrive first (the shell/collector is clearly running then); buffer
/// it and hand it to the session so no output is ever dropped.
async fn await_channel_success(
    channel: &mut russh::Channel<client::Msg>,
    what: &str,
) -> Result<Vec<ChannelMsg>> {
    let mut buffered = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Success => return Ok(buffered),
            ChannelMsg::Failure => {
                return Err(SshError::Transport(format!("server refused the {what}")));
            }
            ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. } => {
                buffered.push(msg);
                return Ok(buffered);
            }
            ChannelMsg::Close | ChannelMsg::Eof => {
                return Err(SshError::Transport(format!(
                    "connection closed during the {what}"
                )));
            }
            _ => {}
        }
    }
    Err(SshError::Transport(format!(
        "connection closed during the {what}"
    )))
}

fn pty_event(msg: ChannelMsg) -> Option<PtyEvent> {
    match msg {
        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
            Some(PtyEvent::Data(data.to_vec()))
        }
        ChannelMsg::ExitStatus { exit_status } => Some(PtyEvent::ExitStatus(exit_status)),
        ChannelMsg::Eof | ChannelMsg::Close => Some(PtyEvent::Closed),
        _ => None,
    }
}

fn exec_event(msg: ChannelMsg) -> Option<ExecEvent> {
    match msg {
        ChannelMsg::Data { data } => Some(ExecEvent::Data(data.to_vec())),
        ChannelMsg::ExtendedData { data, ext } => {
            if ext == 1 {
                Some(ExecEvent::Stderr(data.to_vec()))
            } else {
                Some(ExecEvent::Data(data.to_vec()))
            }
        }
        ChannelMsg::ExitStatus { exit_status } => Some(ExecEvent::ExitStatus(exit_status)),
        // EOF only means no more output; the exit status and the
        // channel close still follow, and collapsing EOF into
        // Closed would drop the exit code of fast commands.
        ChannelMsg::Eof => Some(ExecEvent::Eof),
        ChannelMsg::Close => Some(ExecEvent::Closed),
        _ => None,
    }
}

/// Resolve + TCP connect with classified errors, so "refused", "DNS" and
/// "timeout" are never collapsed into one vague transport error.
async fn tcp_connect(
    params: &ConnectParams,
    log: &Option<ConnectLog>,
) -> Result<tokio::net::TcpStream> {
    if let Some(proxy) = &params.proxy {
        // Issue #80: a configured proxy is the only route. Any
        // failure refuses the connection; there is deliberately
        // no fall-through to the direct dial below.
        let (proxy_host, proxy_port, _, _) = proxy.endpoint();
        log_line(
            log,
            format!(
                "Connecting to {}:{} via {} proxy {proxy_host}:{proxy_port}...",
                params.hostname,
                params.port,
                proxy.kind_label()
            ),
        );
        let stream =
            proxy::connect_via_proxy(proxy, &params.hostname, params.port, params.connect_timeout)
                .await
                .map_err(SshError::Proxy)?;
        log_line(log, "Proxy tunnel established".into());
        return Ok(stream);
    }
    log_line(log, format!("Resolving {}...", params.hostname));
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((params.hostname.as_str(), params.port))
            .await
            .map_err(|e| SshError::Dns {
                hostname: params.hostname.clone(),
                detail: e.to_string(),
            })?
            .collect();
    if addrs.is_empty() {
        return Err(SshError::Dns {
            hostname: params.hostname.clone(),
            detail: "no addresses returned".into(),
        });
    }
    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        log_line(log, format!("Connecting to {addr}..."));
        match tokio::time::timeout(params.connect_timeout, tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                log_line(log, format!("TCP connection established to {addr}"));
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                return Err(SshError::Timeout {
                    hostname: params.hostname.clone(),
                    port: params.port,
                });
            }
        }
    }
    match last_err {
        Some(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Err(SshError::ConnectionRefused {
                hostname: params.hostname.clone(),
                port: params.port,
            })
        }
        Some(e) if e.kind() == std::io::ErrorKind::TimedOut => Err(SshError::Timeout {
            hostname: params.hostname.clone(),
            port: params.port,
        }),
        Some(e) => Err(SshError::Transport(format!(
            "could not connect to {}:{}: {e}",
            params.hostname, params.port
        ))),
        None => Err(SshError::Transport("no address to connect to".into())),
    }
}

fn classify_handshake_error(
    e: russh::Error,
    presented: &Arc<Mutex<Option<HostKeyPrompt>>>,
    params: &ConnectParams,
) -> SshError {
    if matches!(e, russh::Error::UnknownKey)
        && let Ok(slot) = presented.lock()
        && let Some(prompt) = slot.clone()
    {
        if prompt.is_changed() {
            return SshError::HostKeyChanged {
                expected_fingerprint: prompt.previously_trusted.clone().unwrap_or_default(),
                prompt: Box::new(prompt),
            };
        }
        return SshError::HostKeyRejected(Box::new(prompt));
    }
    match e {
        russh::Error::IO(io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
            SshError::ConnectionRefused {
                hostname: params.hostname.clone(),
                port: params.port,
            }
        }
        russh::Error::ConnectionTimeout | russh::Error::KeepaliveTimeout => SshError::Timeout {
            hostname: params.hostname.clone(),
            port: params.port,
        },
        other => SshError::Transport(other.to_string()),
    }
}

async fn authenticate(handle: &mut client::Handle<Handler>, params: &ConnectParams) -> Result<()> {
    let authenticated = match &params.auth {
        SshAuth::Password(password) => {
            if handle
                .authenticate_password(&params.username, password.as_str())
                .await?
                .success()
            {
                true
            } else {
                // Many servers (OpenSSH + PAM) disable plain password auth
                // and only offer keyboard-interactive; answer its prompts
                // with the stored password, like OpenSSH does.
                keyboard_interactive_password(handle, &params.username, password).await?
            }
        }
        SshAuth::PrivateKey {
            key_pem,
            passphrase,
        } => key_auth(handle, &params.username, key_pem, passphrase, None, None).await?,
        SshAuth::Certificate {
            key_pem,
            certificate,
            passphrase,
        } => {
            key_auth(
                handle,
                &params.username,
                key_pem,
                passphrase,
                Some(certificate),
                None,
            )
            .await?
        }
        SshAuth::SecurityKey {
            key_pem,
            passphrase,
            certificate,
            agent_socket,
        } => {
            key_auth(
                handle,
                &params.username,
                key_pem,
                passphrase,
                certificate.as_deref(),
                Some(agent_socket.as_deref()),
            )
            .await?
        }
        SshAuth::Agent {
            agent_socket,
            key_fingerprint,
        } => {
            agent_auth(
                handle,
                &params.username,
                agent_socket.as_deref(),
                key_fingerprint.as_deref(),
            )
            .await?
        }
    };
    if authenticated {
        Ok(())
    } else {
        Err(SshError::AuthFailed {
            username: params.username.clone(),
            hostname: params.hostname.clone(),
        })
    }
}

fn is_security_key(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
    )
}

/// Parse + locally validate a user certificate for this login:
/// user cert (not host), belongs to the key, inside its validity
/// window, and `username` is one of its principals (empty principal
/// list means any, per OpenSSH). Failing here is a specific
/// [`SshError::Certificate`], not a mysterious server rejection.
fn checked_certificate(
    certificate: &str,
    key: &russh::keys::PrivateKey,
    username: &str,
) -> Result<Certificate> {
    let cert = Certificate::from_openssh(certificate.trim())
        .map_err(|e| SshError::Certificate(format!("cannot parse certificate: {e}")))?;
    if cert.cert_type() != russh::keys::ssh_key::certificate::CertType::User {
        return Err(SshError::Certificate(
            "this is a host certificate, not a user certificate".into(),
        ));
    }
    if key.public_key().key_data() != cert.public_key() {
        return Err(SshError::Certificate(
            "certificate does not belong to the stored private key".into(),
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now < cert.valid_after() {
        return Err(SshError::Certificate(format!(
            "certificate \u{201c}{}\u{201d} is not valid yet (valid from unix {})",
            cert.key_id(),
            cert.valid_after()
        )));
    }
    if now > cert.valid_before() {
        return Err(SshError::Certificate(format!(
            "certificate \u{201c}{}\u{201d} expired (valid until unix {}); ask your CA to re-issue it",
            cert.key_id(),
            cert.valid_before()
        )));
    }
    let principals = cert.valid_principals();
    if !principals.is_empty() && !principals.iter().any(|p| p == username) {
        return Err(SshError::Certificate(format!(
            "certificate \u{201c}{}\u{201d} principals are [{}], which does not include login user {username}",
            cert.key_id(),
            principals.join(", ")
        )));
    }
    Ok(cert)
}

/// Connect to the local ssh-agent. `socket` overrides the platform
/// default (`SSH_AUTH_SOCK` on Unix; OpenSSH named pipe, then
/// Pageant, on Windows). Errors are honest about which step failed:
/// a security key cannot sign without its agent.
async fn connect_agent(
    socket: Option<&str>,
) -> Result<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    #[cfg(unix)]
    {
        let client = match socket {
            Some(path) => AgentClient::connect_uds(path).await,
            None => AgentClient::connect_env().await,
        };
        client.map(|c| c.dynamic()).map_err(|e| {
            SshError::SecurityKeyUnavailable(format!(
                "cannot reach ssh-agent{}: {e}",
                socket
                    .map(|p| format!(" at {p}"))
                    .unwrap_or_else(|| " (SSH_AUTH_SOCK)".into())
            ))
        })
    }
    #[cfg(windows)]
    {
        if let Some(pipe) = socket {
            return AgentClient::connect_named_pipe(pipe)
                .await
                .map(|c| c.dynamic())
                .map_err(|e| {
                    SshError::SecurityKeyUnavailable(format!(
                        "cannot reach ssh-agent pipe {pipe}: {e}"
                    ))
                });
        }
        // Windows OpenSSH agent first (it drives FIDO2 keys), then
        // Pageant. Neither running is reported, not papered over.
        match AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            Ok(client) => Ok(client.dynamic()),
            Err(openssh_err) => AgentClient::connect_pageant()
                .await
                .map(|c| c.dynamic())
                .map_err(|pageant_err| {
                    SshError::SecurityKeyUnavailable(format!(
                        "cannot reach the Windows OpenSSH agent ({openssh_err}) or Pageant ({pageant_err})"
                    ))
                }),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        Err(SshError::SecurityKeyUnavailable(
            "ssh-agent signing is not available on this platform".into(),
        ))
    }
}

/// Key-based auth for plain keys, certificates and security keys.
/// A security key (explicit, or an `sk-` key saved through the plain
/// path) has no private material to sign with locally: signing is
/// delegated to ssh-agent via russh's `Signer` path, which is also
/// what makes the authenticator blink for touch/PIN. `agent` is
/// `Some(socket_override)` when the identity is a security key.
async fn key_auth(
    handle: &mut client::Handle<Handler>,
    username: &str,
    key_pem: &str,
    passphrase: &Option<Zeroizing<String>>,
    certificate: Option<&str>,
    agent: Option<Option<&str>>,
) -> Result<bool> {
    let key = decode_secret_key(key_pem, passphrase.as_deref().map(|p| p.as_str()))
        .map_err(|e| SshError::InvalidKey(e.to_string()))?;
    let cert = certificate
        .map(|text| checked_certificate(text, &key, username))
        .transpose()?;
    let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
    if is_security_key(key.algorithm()) || agent.is_some() {
        if !is_security_key(key.algorithm()) {
            return Err(SshError::InvalidKey(
                "identity is marked as a security key but the stored key is not an sk- key".into(),
            ));
        }
        let mut agent_client = connect_agent(agent.flatten()).await?;
        let result = match cert {
            Some(cert) => {
                handle
                    .authenticate_certificate_with(username, cert, hash_alg, &mut agent_client)
                    .await
            }
            None => {
                handle
                    .authenticate_publickey_with(
                        username,
                        key.public_key().clone(),
                        hash_alg,
                        &mut agent_client,
                    )
                    .await
            }
        };
        return result.map(|r| r.success()).map_err(|e| {
            SshError::SecurityKeyUnavailable(format!(
                "ssh-agent could not sign with the security key ({e}); \
                 is the key loaded (ssh-add) and the authenticator plugged in?"
            ))
        });
    }
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
    let result = match cert {
        Some(cert) => {
            handle
                .authenticate_openssh_cert(username, key, cert)
                .await?
        }
        None => handle.authenticate_publickey(username, key).await?,
    };
    Ok(result.success())
}

/// Maximum agent identities offered to one server when the
/// identity is not pinned to a fingerprint (issue #61). Servers
/// typically allow ~6 auth attempts; offering more only leaks
/// the user's key inventory to a hostile server and can trip
/// lockouts. Pin a fingerprint on the identity to offer exactly
/// one key (OpenSSH `IdentitiesOnly` semantics).
pub const MAX_AGENT_IDENTITIES_OFFERED: usize = 6;

/// SHA256 fingerprint of an agent identity's public key, in the
/// same `SHA256:…` form as host-key fingerprints.
fn agent_identity_fingerprint(identity: &russh::keys::agent::AgentIdentity) -> String {
    use russh::keys::agent::AgentIdentity;
    match identity {
        AgentIdentity::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256).to_string(),
        AgentIdentity::Certificate { certificate, .. } => certificate
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string(),
    }
}

/// Which agent identities may be offered, by index (issue #61).
/// Pinned: only the matching fingerprint (empty = the pinned key
/// is not loaded; the caller errors without offering anything).
/// Unpinned: the first [`MAX_AGENT_IDENTITIES_OFFERED`].
fn select_agent_identities(fingerprints: &[String], pinned: Option<&str>) -> Vec<usize> {
    match pinned {
        Some(pin) => fingerprints
            .iter()
            .position(|fp| fp == pin)
            .into_iter()
            .collect(),
        None => (0..fingerprints.len().min(MAX_AGENT_IDENTITIES_OFFERED)).collect(),
    }
}

/// ssh-agent auth. With a pinned fingerprint only that identity
/// is offered; without one, identities are tried in agent order
/// up to [`MAX_AGENT_IDENTITIES_OFFERED`] (plain keys,
/// certificates and security keys alike — the agent signs,
/// including driving a FIDO2 authenticator). An empty agent, or
/// a pinned key that is not loaded, is a specific error, not an
/// auth failure — and in the pinned case nothing is offered to
/// the server at all.
async fn agent_auth(
    handle: &mut client::Handle<Handler>,
    username: &str,
    socket: Option<&str>,
    key_fingerprint: Option<&str>,
) -> Result<bool> {
    use russh::keys::agent::AgentIdentity;
    let mut agent_client = connect_agent(socket).await?;
    let identities = agent_client.request_identities().await.map_err(|e| {
        SshError::SecurityKeyUnavailable(format!("ssh-agent did not list identities: {e}"))
    })?;
    if identities.is_empty() {
        return Err(SshError::SecurityKeyUnavailable(
            "ssh-agent holds no identities; load a key with ssh-add first".into(),
        ));
    }
    let fingerprints: Vec<String> = identities.iter().map(agent_identity_fingerprint).collect();
    let selected = select_agent_identities(&fingerprints, key_fingerprint);
    if selected.is_empty() {
        return Err(SshError::SecurityKeyUnavailable(format!(
            "the pinned agent key ({}) is not loaded in ssh-agent; load it with ssh-add first",
            key_fingerprint.unwrap_or_default()
        )));
    }
    let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
    let mut identities: Vec<Option<AgentIdentity>> = identities.into_iter().map(Some).collect();
    for index in selected {
        let identity = identities[index].take().expect("selected once");
        let result = match identity {
            AgentIdentity::PublicKey { key, .. } => {
                handle
                    .authenticate_publickey_with(username, key, hash_alg, &mut agent_client)
                    .await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                handle
                    .authenticate_certificate_with(
                        username,
                        certificate,
                        hash_alg,
                        &mut agent_client,
                    )
                    .await
            }
        };
        match result {
            Ok(r) if r.success() => return Ok(true),
            // Server refused this identity; try the next one.
            Ok(_) => continue,
            // Agent refused to sign (e.g. touch timeout): surface it
            // rather than silently moving on.
            Err(e) => {
                return Err(SshError::SecurityKeyUnavailable(format!(
                    "ssh-agent could not sign: {e}"
                )));
            }
        }
    }
    Ok(false)
}

/// May the stored password answer this keyboard-interactive
/// round? (Issue #61.) Only when the server asks exactly one
/// non-echo prompt that names a password, and only once per
/// login. Anything else — multiple prompts (password + OTP),
/// an echo prompt, a "verification code" / "passcode" prompt,
/// or a second round — must not receive the password: a hostile
/// or misconfigured server could otherwise harvest it into a
/// field that is logged, echoed, or meant for a one-time code,
/// and multi-factor logins would silently burn the password as
/// the second factor. Those logins fail honestly instead until
/// interactive prompting exists.
fn should_answer_keyboard_prompt(prompts: &[client::Prompt], already_answered: bool) -> bool {
    if already_answered || prompts.len() != 1 {
        return false;
    }
    let prompt = &prompts[0];
    if prompt.echo {
        return false;
    }
    let text = prompt.prompt.to_lowercase();
    // "password" only: "passcode"/"verification code"/"token"
    // prompts are one-time-code fields, not password fields.
    text.contains("password")
}

async fn keyboard_interactive_password(
    handle: &mut client::Handle<Handler>,
    username: &str,
    password: &str,
) -> Result<bool> {
    use client::KeyboardInteractiveAuthResponse as Response;
    let mut response = handle
        .authenticate_keyboard_interactive_start(username, None::<String>)
        .await?;
    let mut answered = false;
    // Bound the prompt rounds so a hostile server cannot loop us forever.
    for _ in 0..8 {
        match response {
            Response::Success => return Ok(true),
            Response::Failure { .. } => return Ok(false),
            Response::InfoRequest { prompts, .. } => {
                if !should_answer_keyboard_prompt(&prompts, answered) {
                    // Not a plain password prompt (or a repeat):
                    // never send the password here.
                    return Ok(false);
                }
                answered = true;
                response = handle
                    .authenticate_keyboard_interactive_respond(vec![password.to_string()])
                    .await?;
            }
        }
    }
    Ok(false)
}

/// Events from a PTY shell channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    Data(Vec<u8>),
    ExitStatus(u32),
    /// Remote sent EOF/close; no more data will arrive.
    Closed,
}

/// An interactive shell channel, split so the caller can read output and
/// write input concurrently (the app's session worker selects on both).
pub struct PtySession {
    read: russh::ChannelReadHalf,
    write: russh::ChannelWriteHalf<client::Msg>,
    /// Output that arrived before the shell request was confirmed.
    pending: std::collections::VecDeque<PtyEvent>,
}

impl PtySession {
    /// Next output event, or `None` when the channel is fully closed.
    pub async fn next_event(&mut self) -> Option<PtyEvent> {
        if let Some(event) = self.pending.pop_front() {
            return Some(event);
        }
        loop {
            match self.read.wait().await {
                Some(msg) => {
                    if let Some(event) = pty_event(msg) {
                        return Some(event);
                    }
                }
                None => return None,
            }
        }
    }

    pub async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.write.data_bytes(bytes.to_vec()).await?;
        Ok(())
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.write.window_change(cols, rows, 0, 0).await?;
        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        self.write.eof().await?;
        self.write.close().await?;
        Ok(())
    }
}

/// Events from a streaming exec channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecEvent {
    Data(Vec<u8>),
    Stderr(Vec<u8>),
    ExitStatus(u32),
    /// Remote sent EOF; no more output, but the exit status and
    /// channel close may still follow.
    Eof,
    /// Channel closed; nothing more will arrive.
    Closed,
}

/// A streaming exec channel, split so the caller can read output and
/// write stdin concurrently (the monitoring collector is fed its
/// script on stdin, then EOF, then only reads).
pub struct ExecSession {
    read: russh::ChannelReadHalf,
    write: russh::ChannelWriteHalf<client::Msg>,
    pending: std::collections::VecDeque<ExecEvent>,
}

impl ExecSession {
    /// Next output event, or `None` when the channel is fully closed.
    pub async fn next_event(&mut self) -> Option<ExecEvent> {
        if let Some(event) = self.pending.pop_front() {
            return Some(event);
        }
        loop {
            match self.read.wait().await {
                Some(msg) => {
                    if let Some(event) = exec_event(msg) {
                        return Some(event);
                    }
                }
                None => return None,
            }
        }
    }

    pub async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.write.data_bytes(bytes.to_vec()).await?;
        Ok(())
    }

    /// Half-close stdin: the remote process sees EOF but can keep
    /// writing output (how the collector script is delivered).
    pub async fn eof(&self) -> Result<()> {
        self.write.eof().await?;
        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        self.write.eof().await?;
        self.write.close().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x11_display_and_cookie_parsing() {
        assert_eq!(
            parse_x11_display(":0"),
            Some(X11Display {
                host: String::new(),
                display: 0,
                screen: 0
            })
        );
        assert_eq!(
            parse_x11_display("localhost:10.1"),
            Some(X11Display {
                host: "localhost".into(),
                display: 10,
                screen: 1
            })
        );
        assert!(parse_x11_display("nonsense").is_none());
        assert!(parse_x11_display(":x").is_none());
        assert!(parse_x11_display("bad host:0").is_none());
        assert_eq!(
            parse_xauth_cookie(
                "host/unix:0  MIT-MAGIC-COOKIE-1  0123456789abcdef0123456789abcdef\n"
            )
            .as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(parse_xauth_cookie("nothing here").is_none());
    }

    #[tokio::test]
    async fn pinned_fingerprint_only_accepts_exact_match() {
        let verifier = PinnedFingerprint("SHA256:abc".to_string());
        let prompt = |fp: &str| HostKeyPrompt {
            hostname: "example.com".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            fingerprint_sha256: fp.into(),
            previously_trusted: Some("SHA256:abc".into()),
        };
        assert!(verifier.verify(prompt("SHA256:abc")).await);
        assert!(!verifier.verify(prompt("SHA256:xyz")).await);
        assert!(prompt("SHA256:xyz").is_changed());
        assert!(!prompt("SHA256:abc").is_changed());
    }

    #[test]
    fn auth_labels_name_the_method_never_the_secret() {
        let password = SshAuth::Password(Zeroizing::new("hunter2".into()));
        assert_eq!(password.label(), "password");
        assert!(!password.label().contains("hunter2"));
        assert_eq!(
            SshAuth::Agent {
                agent_socket: None,
                key_fingerprint: None
            }
            .label(),
            "ssh-agent"
        );
    }

    #[test]
    fn error_messages_are_specific() {
        let refused = SshError::ConnectionRefused {
            hostname: "db.example.com".into(),
            port: 2222,
        };
        assert!(refused.user_message().contains("db.example.com:2222"));
        assert!(refused.user_message().contains("refused"));
    }
    #[test]
    fn keyboard_interactive_only_answers_single_password_prompt_once() {
        // Issue #61.
        let prompt = |text: &str, echo: bool| client::Prompt {
            prompt: text.into(),
            echo,
        };
        assert!(should_answer_keyboard_prompt(
            &[prompt("Password: ", false)],
            false
        ));
        assert!(should_answer_keyboard_prompt(
            &[prompt("deploy@host's password: ", false)],
            false
        ));
        // Second round: never send it again.
        assert!(!should_answer_keyboard_prompt(
            &[prompt("Password: ", false)],
            true
        ));
        // Multi-prompt (password + OTP): send nothing.
        assert!(!should_answer_keyboard_prompt(
            &[
                prompt("Password: ", false),
                prompt("Verification code: ", false)
            ],
            false
        ));
        // One-time-code fields must not receive the password.
        for text in [
            "Verification code: ",
            "Passcode: ",
            "One-time token: ",
            "PIN: ",
        ] {
            assert!(
                !should_answer_keyboard_prompt(&[prompt(text, false)], false),
                "{text}"
            );
        }
        // Echo prompts and empty rounds: no.
        assert!(!should_answer_keyboard_prompt(
            &[prompt("Password: ", true)],
            false
        ));
        assert!(!should_answer_keyboard_prompt(&[], false));
    }

    #[test]
    fn agent_identity_selection_pins_or_caps() {
        // Issue #61.
        let fps: Vec<String> = (0..10).map(|i| format!("SHA256:fp{i}")).collect();
        assert_eq!(
            select_agent_identities(&fps, Some("SHA256:fp7")),
            vec![7],
            "pinned: exactly the pinned identity, even beyond the cap"
        );
        assert!(
            select_agent_identities(&fps, Some("SHA256:missing")).is_empty(),
            "pinned but not loaded: offer nothing"
        );
        assert_eq!(
            select_agent_identities(&fps, None),
            (0..MAX_AGENT_IDENTITIES_OFFERED).collect::<Vec<_>>(),
            "unpinned: capped, not the whole keyring"
        );
    }
}
