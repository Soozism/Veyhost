//! Docker / Podman Engine API client for Veyhost (Stage E containers
//! issue #16; Stage F images/volumes/networks/Compose issues #17/#18
//! in [`resources`]).
//!
//! Transport: the daemon's Unix socket (`/var/run/docker.sock`, a
//! rootless Docker socket, or a Podman socket) forwarded through the
//! existing SSH connection as a `direct-streamlocal` channel — the
//! Docker TCP port is never exposed and it works through jump hosts
//! because the channel is opened on the final hop. This crate is
//! stream-generic (like `veyhost-sftp`): the caller supplies a
//! [`StreamFactory`] that opens one fresh byte stream per request,
//! which in the app is one SSH channel per request. One request per
//! channel keeps framing trivially correct (no keep-alive pooling to
//! desynchronise) at the cost of a channel open per call — cheap on
//! an established SSH connection.
//!
//! Why not bollard: its custom transport needs a hyper connector
//! over the SSH channel and pulls in the full Engine model surface.
//! The container subset used here (list/stats/inspect/actions/logs/
//! exec/events/info/version) is small and stable, and owning the
//! HTTP framing keeps the three tricky parts explicit and testable:
//! chunked bodies, the multiplexed log stream, and the exec hijack
//! upgrade. Podman speaks the same API on its compat socket, so one
//! client serves both; the engine kind is detected from `/version`.
//!
//! Honest failure states are first-class: no socket at all
//! ([`DockerError::NotInstalled`]), a socket the SSH user cannot
//! write to ([`DockerError::PermissionDenied`], the classic
//! not-in-the-`docker`-group case), and a server that refuses
//! streamlocal forwarding ([`DockerError::ForwardingRefused`],
//! `AllowStreamLocalForwarding no`) are distinct, because each has
//! a different fix. Telling them apart needs the exec-channel probe
//! in [`DISCOVERY_SCRIPT`]: an SSH channel-open refusal alone does
//! not say which of the three happened.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

mod resources;

pub use resources::*;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Default per-request budget. Container stop/restart get a longer
/// one (the daemon waits out the stop grace period).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const ACTION_TIMEOUT: Duration = Duration::from_secs(90);
/// Cap on a buffered response body (inspect of a huge container is
/// well under this; garbage is not).
pub(crate) const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Cap on response headers.
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    /// No Docker/Podman socket exists on the server.
    #[error("no Docker or Podman socket found on the server")]
    NotInstalled,
    /// A socket exists but the SSH user cannot read/write it.
    #[error("permission denied on {paths:?}")]
    PermissionDenied { paths: Vec<String> },
    /// The socket is accessible but SSH streamlocal forwarding was
    /// refused (or the daemon did not answer on it).
    #[error("could not reach {path} through SSH: {detail}")]
    ForwardingRefused { path: String, detail: String },
    /// The daemon answered with an HTTP error; `message` is its own
    /// `{"message": …}` text when present.
    #[error("daemon error {status}: {message}")]
    Api { status: u16, message: String },
    #[error("transport error: {0}")]
    Transport(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl DockerError {
    /// One honest sentence for the UI: what happened and what to
    /// check. Never includes secret material (env values are masked
    /// in the inspect model, and errors never carry them).
    pub fn user_message(&self) -> String {
        match self {
            DockerError::NotInstalled => "No Docker or Podman socket was found on this server. \
                 Install Docker (or start the Podman socket service), then refresh."
                .into(),
            DockerError::PermissionDenied { paths } => format!(
                "The container socket {} exists, but this SSH user cannot use it. \
                 Add the user to the docker group (or use a rootless socket), then reconnect.",
                paths.join(", ")
            ),
            DockerError::ForwardingRefused { path, detail } => format!(
                "Could not reach {path} through SSH ({detail}). The server may set \
                 AllowStreamLocalForwarding no, or the daemon stopped between probe and connect."
            ),
            DockerError::Api { status, message } => {
                format!("The daemon refused the request ({status}): {message}")
            }
            DockerError::Transport(detail) => format!("Connection to the daemon failed: {detail}"),
            DockerError::Protocol(detail) => {
                format!("The daemon sent something Veyhost could not parse: {detail}")
            }
        }
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, DockerError::Api { status: 404, .. })
    }
}

pub type Result<T> = std::result::Result<T, DockerError>;

/// A bidirectional byte stream to the daemon socket.
pub trait DuplexStream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> DuplexStream for T {}

/// One opened byte stream to the daemon socket.
pub type BoxStream = Pin<Box<dyn DuplexStream>>;

/// Opens a fresh stream to the daemon socket per request. In the app
/// each call opens one `direct-streamlocal` channel on the existing
/// SSH connection; in tests it dials a fake daemon.
pub trait StreamFactory: Send + Sync {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send>>;
}

impl<F, Fut> StreamFactory for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<BoxStream>> + Send + 'static,
{
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send>> {
        Box::pin(self())
    }
}

/// Which engine answered on the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Docker,
    Podman,
}

impl EngineKind {
    pub fn label(&self) -> &'static str {
        match self {
            EngineKind::Docker => "Docker",
            EngineKind::Podman => "Podman",
        }
    }
}

/// Daemon identity from `GET /version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineVersion {
    pub kind: EngineKind,
    pub version: String,
    pub api_version: String,
    pub os: String,
    pub arch: String,
}

/// Daemon summary from `GET /info` (issue #16 scope: summary stats;
/// images/volumes/networks management is issue #17).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineInfo {
    pub containers: u64,
    pub running: u64,
    pub paused: u64,
    pub stopped: u64,
    pub images: u64,
    pub server_version: String,
    pub operating_system: String,
    pub architecture: String,
    pub ncpu: u64,
    pub mem_total: u64,
    pub driver: String,
    pub name: String,
}

// ---------- discovery ----------

/// POSIX sh probe run over an exec channel of the same SSH
/// connection. Prints one `path<TAB>ok|denied` line per socket that
/// exists. Candidates, in preference order: system Docker, system
/// Podman, rootless Docker, rootless Podman (via `$XDG_RUNTIME_DIR`,
/// falling back to `/run/user/<uid>` because non-login SSH sessions
/// often lack the variable). Nothing is written on the server.
/// Send [`discovery_script`], not this constant verbatim: a Windows
/// CRLF checkout embeds `\r` in the multiline literal and the
/// server's shell chokes on it (same failure as the monitor
/// collector; see `veyhost_monitor::normalize_script_line_endings`).
pub const DISCOVERY_SCRIPT: &str = r#"uid=$(id -u 2>/dev/null)
runtime=${XDG_RUNTIME_DIR:-/run/user/$uid}
for p in /var/run/docker.sock /run/podman/podman.sock "$runtime/docker.sock" "$runtime/podman/podman.sock"; do
  if [ -S "$p" ]; then
    if [ -r "$p" ] && [ -w "$p" ]; then echo "$p	ok"; else echo "$p	denied"; fi
  fi
done
"#;

/// [`DISCOVERY_SCRIPT`] with carriage returns stripped, ready to
/// send as the exec command whatever line endings the build
/// machine's checkout used. Borrows when already LF-only.
pub fn discovery_script() -> Cow<'static, str> {
    if DISCOVERY_SCRIPT.contains('\r') {
        Cow::Owned(DISCOVERY_SCRIPT.replace('\r', ""))
    } else {
        Cow::Borrowed(DISCOVERY_SCRIPT)
    }
}

/// One socket found by the probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketCandidate {
    pub path: String,
    pub accessible: bool,
}

/// Parse [`DISCOVERY_SCRIPT`] output. Noise lines (shell banners)
/// are ignored; only `path<TAB>ok|denied` lines count.
pub fn parse_discovery(output: &str) -> Vec<SocketCandidate> {
    let mut seen: Vec<SocketCandidate> = Vec::new();
    for line in output.lines() {
        let Some((path, state)) = line.trim().split_once('\t') else {
            continue;
        };
        if !path.starts_with('/') || !matches!(state, "ok" | "denied") {
            continue;
        }
        if seen.iter().any(|c| c.path == path) {
            continue;
        }
        seen.push(SocketCandidate {
            path: path.to_string(),
            accessible: state == "ok",
        });
    }
    seen
}

/// Turn probe results into a connected client: try each accessible
/// socket in order with `GET /version`; classify the failures
/// honestly when none works. `make_factory` builds the stream
/// factory for one socket path (in the app: SSH streamlocal).
pub async fn discover<F>(candidates: &[SocketCandidate], make_factory: F) -> Result<DockerClient>
where
    F: Fn(&str) -> Arc<dyn StreamFactory>,
{
    if candidates.is_empty() {
        return Err(DockerError::NotInstalled);
    }
    let accessible: Vec<&SocketCandidate> = candidates.iter().filter(|c| c.accessible).collect();
    if accessible.is_empty() {
        return Err(DockerError::PermissionDenied {
            paths: candidates.iter().map(|c| c.path.clone()).collect(),
        });
    }
    let mut last_refusal: Option<DockerError> = None;
    for candidate in accessible {
        let client = DockerClient::unversioned(make_factory(&candidate.path), &candidate.path);
        match client.version().await {
            Ok(version) => return Ok(client.with_version(version)),
            Err(e) => {
                last_refusal = Some(DockerError::ForwardingRefused {
                    path: candidate.path.clone(),
                    detail: e.user_message(),
                });
            }
        }
    }
    Err(last_refusal.expect("at least one accessible candidate was tried"))
}

/// A client from [`discover_cached`], with where its socket came
/// from so the caller can persist a newly discovered path.
#[derive(Debug)]
pub struct CachedDiscovery {
    pub client: DockerClient,
    /// The socket path that answered; persist this per host.
    pub socket_path: String,
    /// True when the cached path answered and the probe never ran.
    pub from_cache: bool,
}

/// Why [`discover_cached`] failed, and what the caller should do
/// with its persisted cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryFailure {
    /// User-facing message, already classified.
    pub message: String,
    /// True when the probe ran and no socket answered: the cached
    /// path is stale (daemon removed, socket moved, permissions
    /// changed) and should be cleared from the host record. False
    /// when the probe itself could not run (SSH hiccup, timeout):
    /// that says nothing about the socket, so the cache is kept
    /// and the next reconnect tries it first again.
    pub clear_cached_path: bool,
}

/// Discover with a per-host cached socket path (issue #120).
///
/// Reconnecting used to re-run the whole search — an exec-channel
/// probe plus a `GET /version` per candidate — which is slow on
/// high-latency servers. With a cache, the common case is a single
/// `GET /version` straight to the remembered socket (still verified
/// every time: engine kind and API version are read fresh, never
/// cached). The full probe (`probe`, supplied by the caller because
/// running [`discovery_script`] needs its SSH connection) runs only
/// when there is no cache or the cached socket no longer answers —
/// daemon restarted elsewhere, socket moved, permissions changed —
/// and the path it finds replaces the cache.
///
/// `cached_path` must already be shape-checked by the caller (see
/// `veyhost_core::valid_docker_socket_path`); it is only ever used
/// as a streamlocal target. `cache_timeout` bounds the cached
/// attempt so a socket that accepts but never answers cannot stall
/// the reconnect for a full request timeout before re-discovery.
pub async fn discover_cached<F, P, PF>(
    cached_path: Option<&str>,
    cache_timeout: Duration,
    make_factory: F,
    probe: P,
) -> std::result::Result<CachedDiscovery, DiscoveryFailure>
where
    F: Fn(&str) -> Arc<dyn StreamFactory>,
    P: FnOnce() -> PF,
    PF: Future<Output = std::result::Result<Vec<SocketCandidate>, String>>,
{
    if let Some(path) = cached_path {
        let candidate = [SocketCandidate {
            path: path.to_string(),
            accessible: true,
        }];
        // A refused channel open fails fast; the timeout only
        // guards a daemon that accepts and then hangs.
        if let Ok(Ok(client)) =
            tokio::time::timeout(cache_timeout, discover(&candidate, &make_factory)).await
        {
            return Ok(CachedDiscovery {
                client,
                socket_path: path.to_string(),
                from_cache: true,
            });
        }
        // Cached socket is gone or not answering: fall through to
        // the full probe instead of failing the reconnect.
    }
    let candidates = probe().await.map_err(|message| DiscoveryFailure {
        message,
        clear_cached_path: false,
    })?;
    match discover(&candidates, &make_factory).await {
        Ok(client) => Ok(CachedDiscovery {
            socket_path: client.socket_path().to_string(),
            client,
            from_cache: false,
        }),
        Err(e) => Err(DiscoveryFailure {
            message: e.user_message(),
            // The probe ran and nothing answered: whatever was
            // cached no longer describes this host.
            clear_cached_path: true,
        }),
    }
}

// ---------- container model ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
    Unknown,
}

impl ContainerState {
    pub fn parse(state: &str) -> Self {
        match state {
            "created" => ContainerState::Created,
            "running" => ContainerState::Running,
            "paused" => ContainerState::Paused,
            "restarting" => ContainerState::Restarting,
            "removing" => ContainerState::Removing,
            "exited" => ContainerState::Exited,
            "dead" => ContainerState::Dead,
            _ => ContainerState::Unknown,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ContainerState::Created => "Created",
            ContainerState::Running => "Running",
            ContainerState::Paused => "Paused",
            ContainerState::Restarting => "Restarting",
            ContainerState::Removing => "Removing",
            ContainerState::Exited => "Exited",
            ContainerState::Dead => "Dead",
            ContainerState::Unknown => "Unknown",
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(self, ContainerState::Running | ContainerState::Paused)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Unhealthy,
    Starting,
    None,
}

impl Health {
    pub fn label(&self) -> Option<&'static str> {
        match self {
            Health::Healthy => Some("healthy"),
            Health::Unhealthy => Some("unhealthy"),
            Health::Starting => Some("health: starting"),
            Health::None => None,
        }
    }

    /// The list endpoint only carries health inside the human
    /// `Status` string ("Up 3 days (healthy)"); inspect has the
    /// structured form. Parse the suffix, never guess.
    fn from_status(status: &str) -> Self {
        if status.contains("(healthy)") {
            Health::Healthy
        } else if status.contains("(unhealthy)") {
            Health::Unhealthy
        } else if status.contains("(health: starting)") {
            Health::Starting
        } else {
            Health::None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapping {
    pub private_port: u16,
    pub public_port: Option<u16>,
    pub protocol: String,
    pub ip: Option<String>,
}

impl PortMapping {
    pub fn label(&self) -> String {
        match self.public_port {
            Some(public) => {
                let ip = self.ip.as_deref().unwrap_or("0.0.0.0");
                format!("{ip}:{public}→{}/{}", self.private_port, self.protocol)
            }
            None => format!("{}/{}", self.private_port, self.protocol),
        }
    }
}

/// One row of the container list, with live stats merged in when
/// the container is running.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainerSummary {
    pub id: String,
    pub name: String,
    pub image: String,
    pub command: String,
    /// Unix seconds.
    pub created: i64,
    pub state: ContainerState,
    /// Human status from the daemon, e.g. "Up 3 days (healthy)".
    pub status: String,
    pub health: Health,
    pub ports: Vec<PortMapping>,
    pub labels: BTreeMap<String, String>,
    pub stats: Option<ContainerStats>,
    /// Image id the container was created from (`ImageID` in the
    /// list response; empty when the daemon omits it). This is
    /// what decides whether an image is in use — the tag string
    /// alone does not, because tags move.
    pub image_id: String,
    /// Named volumes mounted by this container (bind mounts have
    /// no name and are not listed).
    pub mount_names: Vec<String>,
    /// Networks this container is attached to.
    pub network_names: Vec<String>,
}

/// First 12 chars of a daemon-reported id (issue #60). Ids are
/// hex in practice, but a hostile daemon can send multi-byte
/// UTF-8; slicing at byte 12 would panic off a char boundary.
pub(crate) fn short_id(id: &str) -> &str {
    match id.char_indices().nth(12) {
        Some((byte, _)) => &id[..byte],
        None => id,
    }
}

impl ContainerSummary {
    pub fn short_id(&self) -> &str {
        short_id(&self.id)
    }

    /// Uptime/exit-age text derived from the daemon's status
    /// string: "Up 3 days" → "3 days", "Exited (0) 2 hours ago" →
    /// "exited 2 hours ago". Falls back to the raw status.
    pub fn uptime_label(&self) -> String {
        let status = self
            .status
            .replace(" (healthy)", "")
            .replace(" (unhealthy)", "")
            .replace(" (health: starting)", "");
        if let Some(rest) = status.strip_prefix("Up ") {
            return rest.trim().to_string();
        }
        if status == "Up" {
            return "just now".into();
        }
        if let Some(rest) = status.strip_prefix("Exited ") {
            // "(0) 2 hours ago" → "exited 2 hours ago"
            let rest = rest.split_once(") ").map(|(_, tail)| tail).unwrap_or(rest);
            return format!("exited {rest}");
        }
        status
    }

    pub fn ports_label(&self) -> String {
        if self.ports.is_empty() {
            return "—".into();
        }
        self.ports
            .iter()
            .map(|p| p.label())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Live per-container resource use from one stats sample.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ContainerStats {
    /// Percent of one core × cores used, Docker's own convention
    /// (can exceed 100). `None` until a second sample exists to
    /// diff against — shown as "collecting…", never as 0.
    pub cpu_percent: Option<f64>,
    pub mem_used_bytes: u64,
    pub mem_limit_bytes: u64,
    pub mem_percent: Option<f64>,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub block_read_bytes: u64,
    pub block_write_bytes: u64,
    pub pids: u64,
}

// ---------- inspect model ----------

/// One environment variable. Secret-looking values are masked in
/// the model itself, so no surface can leak them by accident; the
/// UI reveals one explicitly per row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub key: String,
    pub value: String,
    pub masked: bool,
}

impl EnvVar {
    pub fn display_value(&self, revealed: bool) -> &str {
        if self.masked && !revealed {
            "••••••••"
        } else {
            &self.value
        }
    }
}

/// Whether an env key name looks like it carries a secret. Name
/// based and deliberately broad: a false mask costs one click, a
/// false reveal costs a credential.
pub fn env_key_is_secret(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE",
        "CREDENTIAL",
        "AUTH",
        "_KEY",
        "KEY_",
        "DSN",
        "DATABASE_URL",
        "CONNECTION_STRING",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub read_write: bool,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerNetwork {
    pub name: String,
    pub ip: String,
    pub gateway: String,
    pub mac: String,
    pub aliases: Vec<String>,
}

/// Structured `GET /containers/{id}/json`.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainerInspect {
    pub id: String,
    pub name: String,
    pub image: String,
    pub image_id: String,
    pub created: String,
    pub state: ContainerState,
    pub running: bool,
    pub paused: bool,
    pub restarting: bool,
    pub exit_code: i64,
    pub started_at: String,
    pub finished_at: String,
    pub health: Health,
    pub health_failing_streak: u64,
    pub health_last_output: String,
    pub hostname: String,
    pub user: String,
    pub working_dir: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<EnvVar>,
    pub labels: BTreeMap<String, String>,
    pub tty: bool,
    pub restart_policy: String,
    pub network_mode: String,
    pub privileged: bool,
    pub read_only_rootfs: bool,
    pub memory_limit_bytes: u64,
    pub nano_cpus: u64,
    pub mounts: Vec<Mount>,
    pub networks: Vec<ContainerNetwork>,
    /// "8080/tcp" → host bindings label, e.g. "0.0.0.0:8080".
    pub port_bindings: Vec<(String, String)>,
}

/// Lifecycle actions (issue #16). Destructive ones are confirmed
/// in the UI before they ever reach here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
    Pause,
    Unpause,
    Kill,
    /// Remove; `force` kills a running container first. Volumes
    /// are never removed (`v=0`).
    Remove {
        force: bool,
    },
}

impl ContainerAction {
    pub fn label(&self) -> &'static str {
        match self {
            ContainerAction::Start => "Start",
            ContainerAction::Stop => "Stop",
            ContainerAction::Restart => "Restart",
            ContainerAction::Pause => "Pause",
            ContainerAction::Unpause => "Unpause",
            ContainerAction::Kill => "Kill",
            ContainerAction::Remove { .. } => "Remove",
        }
    }

    fn request(&self, id: &str) -> (&'static str, String) {
        match self {
            ContainerAction::Start => ("POST", format!("/containers/{id}/start")),
            // t = grace seconds before SIGKILL.
            ContainerAction::Stop => ("POST", format!("/containers/{id}/stop?t=10")),
            ContainerAction::Restart => ("POST", format!("/containers/{id}/restart?t=10")),
            ContainerAction::Pause => ("POST", format!("/containers/{id}/pause")),
            ContainerAction::Unpause => ("POST", format!("/containers/{id}/unpause")),
            ContainerAction::Kill => ("POST", format!("/containers/{id}/kill?signal=SIGKILL")),
            ContainerAction::Remove { force } => (
                "DELETE",
                format!("/containers/{id}?v=0&force={}", if *force { 1 } else { 0 }),
            ),
        }
    }
}

/// Log stream options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogOptions {
    pub follow: bool,
    pub tail: u32,
    pub timestamps: bool,
}

impl Default for LogOptions {
    fn default() -> Self {
        Self {
            follow: true,
            tail: 200,
            timestamps: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStreamKind {
    Stdout,
    Stderr,
    /// TTY containers: one merged stream.
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub stream: LogStreamKind,
    pub text: String,
}

/// One daemon event (`GET /events`), trimmed to what the UI shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEvent {
    pub kind: String,
    pub action: String,
    pub actor_name: String,
    pub actor_id: String,
}

impl DaemonEvent {
    pub fn label(&self) -> String {
        if self.actor_name.is_empty() {
            format!("{} {}", self.kind, self.action)
        } else {
            format!("{} {} · {}", self.kind, self.action, self.actor_name)
        }
    }
}

// ---------- HTTP over the socket stream ----------

/// A stream with bytes already read past the response headers
/// (log frames / exec output can share the first packet).
pub struct BufferedStream {
    inner: BoxStream,
    buffer: Vec<u8>,
    pos: usize,
}

impl BufferedStream {
    pub(crate) fn new(inner: BoxStream, buffer: Vec<u8>) -> Self {
        Self {
            inner,
            buffer,
            pos: 0,
        }
    }
}

impl AsyncRead for BufferedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.buffer.len() {
            let available = &self.buffer[self.pos..];
            let take = available.len().min(buf.remaining());
            buf.put_slice(&available[..take]);
            self.pos += take;
            if self.pos == self.buffer.len() {
                self.buffer.clear();
                self.pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BufferedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    /// Bytes read past the header block.
    pub(crate) rest: Vec<u8>,
    pub(crate) stream: BoxStream,
}

impl HttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn is_chunked(&self) -> bool {
        self.header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }

    fn content_length(&self) -> Option<usize> {
        self.header("content-length")?.trim().parse().ok()
    }
}

/// Read until the header terminator, keeping any body bytes that
/// arrived in the same packet.
async fn read_headers(stream: &mut BoxStream) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_subslice(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let rest = buf[end + 4..].to_vec();
            let mut lines = head.lines();
            let status_line = lines.next().unwrap_or_default();
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    DockerError::Protocol(format!("bad status line: {status_line:?}"))
                })?;
            let headers = lines
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    Some((name.trim().to_string(), value.trim().to_string()))
                })
                .collect();
            return Ok((status, headers, rest));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(DockerError::Protocol("response headers too large".into()));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| DockerError::Transport(e.to_string()))?;
        if n == 0 {
            return Err(DockerError::Transport(
                "daemon closed the connection without answering".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Incremental chunked-transfer decoder (pure, unit-tested).
#[derive(Default)]
pub(crate) struct ChunkedDecoder {
    buffer: Vec<u8>,
    /// Bytes left in the current chunk; `None` = expecting a size line.
    remaining: Option<usize>,
    pub(crate) done: bool,
}

impl ChunkedDecoder {
    /// Feed bytes; returns decoded body bytes. `done` once the
    /// terminal 0-chunk (and its trailers) arrived.
    pub(crate) fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.done {
                break;
            }
            match self.remaining {
                None => {
                    let Some(end) = find_subslice(&self.buffer, b"\r\n") else {
                        // No size line yet: cap the buffer so a
                        // daemon streaming endless non-CRLF bytes
                        // cannot grow it without bound (#60).
                        if self.buffer.len() > 8192 {
                            return Err(DockerError::Protocol(
                                "chunk size line too large".into(),
                            ));
                        }
                        break;
                    };
                    let line = String::from_utf8_lossy(&self.buffer[..end]).into_owned();
                    let size_text = line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                        DockerError::Protocol(format!("bad chunk size: {size_text:?}"))
                    })?;
                    self.buffer.drain(..end + 2);
                    if size == 0 {
                        self.done = true;
                        // Trailers end at a blank line; consume what
                        // is already here, ignore the rest (the
                        // channel closes after this response anyway).
                        self.buffer.clear();
                    } else {
                        self.remaining = Some(size);
                    }
                }
                Some(remaining) => {
                    if self.buffer.is_empty() {
                        break;
                    }
                    let take = remaining.min(self.buffer.len());
                    out.extend_from_slice(&self.buffer[..take]);
                    self.buffer.drain(..take);
                    let left = remaining - take;
                    if left == 0 {
                        // Expect the chunk's trailing CRLF; it may
                        // not have arrived yet.
                        if self.buffer.len() < 2 {
                            self.remaining = Some(0);
                            if self.buffer.is_empty() {
                                break;
                            }
                            // One byte of the CRLF: wait for more
                            // unless it is not '\r' (protocol error
                            // surfaces on the next feed).
                            break;
                        }
                        if &self.buffer[..2] != b"\r\n" {
                            return Err(DockerError::Protocol("chunk not followed by CRLF".into()));
                        }
                        self.buffer.drain(..2);
                        self.remaining = None;
                    } else {
                        self.remaining = Some(left);
                    }
                }
            }
        }
        Ok(out)
    }
}

// ---------- client ----------

/// Engine API client over a stream factory. Cloneable; every
/// request opens a fresh stream (one SSH channel in the app).
#[derive(Clone)]
pub struct DockerClient {
    factory: Arc<dyn StreamFactory>,
    socket_path: String,
    /// e.g. "1.43"; empty until `/version` answered (discovery).
    api_version: String,
    engine: Option<EngineVersion>,
}

impl std::fmt::Debug for DockerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerClient")
            .field("socket_path", &self.socket_path)
            .field("api_version", &self.api_version)
            .field("engine", &self.engine)
            .finish()
    }
}

impl DockerClient {
    fn unversioned(factory: Arc<dyn StreamFactory>, socket_path: &str) -> Self {
        Self {
            factory,
            socket_path: socket_path.to_string(),
            api_version: String::new(),
            engine: None,
        }
    }

    fn with_version(mut self, version: EngineVersion) -> Self {
        self.api_version = version.api_version.clone();
        self.engine = Some(version);
        self
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub fn engine(&self) -> Option<&EngineVersion> {
        self.engine.as_ref()
    }

    fn path(&self, suffix: &str) -> String {
        if self.api_version.is_empty() {
            suffix.to_string()
        } else {
            format!("/v{}{suffix}", self.api_version)
        }
    }

    /// One HTTP request, buffered response. Non-2xx becomes
    /// [`DockerError::Api`] with the daemon's own message.
    pub(crate) async fn request(
        &self,
        method: &str,
        suffix: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let response = self.open(method, suffix, body, false, timeout).await?;
        let status = response.status;
        let bytes = read_body(response, timeout).await?;
        if (200..300).contains(&status) || status == 304 {
            Ok((status, bytes))
        } else {
            Err(api_error(status, &bytes))
        }
    }

    pub(crate) async fn request_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        suffix: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        let (_, bytes) = self.request(method, suffix, body, REQUEST_TIMEOUT).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| DockerError::Protocol(format!("{method} {suffix}: {e}")))
    }

    /// Open a request and return the response head + stream
    /// (logs, events, exec hijack).
    pub(crate) async fn open(
        &self,
        method: &str,
        suffix: &str,
        body: Option<&Value>,
        upgrade: bool,
        timeout: Duration,
    ) -> Result<HttpResponse> {
        let path = self.path(suffix);
        let mut stream = tokio::time::timeout(timeout, self.factory.open())
            .await
            .map_err(|_| {
                DockerError::Transport(format!("timed out opening {path} on the daemon socket"))
            })??;
        let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: Veyhost\r\nAccept: application/json\r\n"
        );
        if upgrade {
            head.push_str("Connection: Upgrade\r\nUpgrade: tcp\r\n");
        } else {
            head.push_str("Connection: close\r\n");
        }
        if let Some(bytes) = &body_bytes {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                bytes.len()
            ));
        }
        head.push_str("\r\n");
        let write = async {
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| DockerError::Transport(e.to_string()))?;
            if let Some(bytes) = &body_bytes {
                stream
                    .write_all(bytes)
                    .await
                    .map_err(|e| DockerError::Transport(e.to_string()))?;
            }
            stream
                .flush()
                .await
                .map_err(|e| DockerError::Transport(e.to_string()))
        };
        tokio::time::timeout(timeout, write)
            .await
            .map_err(|_| DockerError::Transport(format!("timed out sending {method} {path}")))??;
        let (status, headers, rest) = tokio::time::timeout(timeout, read_headers(&mut stream))
            .await
            .map_err(|_| {
                DockerError::Transport(format!("daemon did not answer {method} {path} in time"))
            })??;
        Ok(HttpResponse {
            status,
            headers,
            rest,
            stream,
        })
    }

    pub async fn version(&self) -> Result<EngineVersion> {
        let value: Value = self.request_json("GET", "/version", None).await?;
        Ok(parse_version(&value))
    }

    pub async fn info(&self) -> Result<EngineInfo> {
        let value: Value = self.request_json("GET", "/info", None).await?;
        Ok(parse_info(&value))
    }

    /// All containers (running and stopped), running first, then
    /// by name. Stats are merged separately via
    /// [`DockerClient::list_with_stats`].
    pub async fn list_containers(&self) -> Result<Vec<ContainerSummary>> {
        let value: Value = self
            .request_json("GET", "/containers/json?all=1", None)
            .await?;
        let mut containers = parse_container_list(&value)?;
        // Cached keys: to_lowercase once per container, not per
        // comparison (issue #38).
        containers.sort_by_cached_key(|c| (!c.state.is_running(), c.name.to_lowercase()));
        Ok(containers)
    }

    /// List + one stats sample per running container, fetched
    /// concurrently (one SSH channel each). A stats failure for
    /// one container leaves its stats empty instead of failing
    /// the whole list — the container may have just exited.
    pub async fn list_with_stats(&self) -> Result<Vec<ContainerSummary>> {
        let mut containers = self.list_containers().await?;
        // Bounded concurrency (issue #38): one SSH channel per
        // stats call; 45 running containers must not open 45
        // channels every poll.
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
        let mut tasks = tokio::task::JoinSet::new();
        for (index, container) in containers.iter().enumerate() {
            if container.state == ContainerState::Running {
                let client = self.clone();
                let id = container.id.clone();
                let semaphore = semaphore.clone();
                tasks.spawn(async move {
                    let _permit = semaphore.acquire().await;
                    (index, client.stats(&id).await)
                });
            }
        }
        while let Some(joined) = tasks.join_next().await {
            if let Ok((index, Ok(stats))) = joined
                && let Some(container) = containers.get_mut(index)
            {
                container.stats = Some(stats);
            }
        }
        Ok(containers)
    }

    pub async fn stats(&self, id: &str) -> Result<ContainerStats> {
        let value: Value = self
            .request_json(
                "GET",
                &format!("/containers/{}/stats?stream=false", url_segment(id)),
                None,
            )
            .await?;
        Ok(parse_stats(&value))
    }

    pub async fn inspect(&self, id: &str) -> Result<ContainerInspect> {
        let value: Value = self
            .request_json(
                "GET",
                &format!("/containers/{}/json", url_segment(id)),
                None,
            )
            .await?;
        Ok(parse_inspect(&value))
    }

    /// Lifecycle action. 304 (already in that state) is success
    /// with an honest "already …" message from the caller.
    pub async fn action(&self, id: &str, action: ContainerAction) -> Result<u16> {
        let (method, suffix) = action.request(&url_segment(id));
        let (status, _) = self.request(method, &suffix, None, ACTION_TIMEOUT).await?;
        Ok(status)
    }

    /// Open the log stream. The returned reader yields demuxed
    /// lines via [`LogReader::next_line`]; dropping it closes the
    /// channel and ends the follow on the daemon.
    pub async fn logs(&self, id: &str, options: LogOptions) -> Result<LogReader> {
        let suffix = format!(
            "/containers/{}/logs?stdout=1&stderr=1&follow={}&tail={}&timestamps={}",
            url_segment(id),
            u8::from(options.follow),
            options.tail,
            u8::from(options.timestamps)
        );
        let response = self
            .open("GET", &suffix, None, false, REQUEST_TIMEOUT)
            .await?;
        if response.status != 200 {
            let status = response.status;
            let bytes = read_body(response, REQUEST_TIMEOUT).await?;
            return Err(api_error(status, &bytes));
        }
        Ok(LogReader::new(response))
    }

    /// Create + start an exec instance with a TTY and return the
    /// hijacked stream plus the exec id (for resize). The caller
    /// owns the stream; closing it ends the exec session.
    pub async fn exec_shell(
        &self,
        container_id: &str,
        cols: u32,
        rows: u32,
    ) -> Result<(String, BufferedStream)> {
        let create: Value = self
            .request_json(
                "POST",
                &format!("/containers/{}/exec", url_segment(container_id)),
                Some(&json!({
                    "AttachStdin": true,
                    "AttachStdout": true,
                    "AttachStderr": true,
                    "Tty": true,
                    "Cmd": ["/bin/sh"],
                    "ConsoleSize": [rows, cols],
                })),
            )
            .await?;
        let exec_id = create
            .get("Id")
            .and_then(Value::as_str)
            .ok_or_else(|| DockerError::Protocol("exec create returned no Id".into()))?
            .to_string();
        let response = self
            .open(
                "POST",
                &format!("/exec/{}/start", url_segment(&exec_id)),
                Some(&json!({ "Detach": false, "Tty": true, "ConsoleSize": [rows, cols] })),
                true,
                REQUEST_TIMEOUT,
            )
            .await?;
        if response.status != 101 && response.status != 200 {
            let status = response.status;
            let bytes = read_body(response, REQUEST_TIMEOUT).await?;
            return Err(api_error(status, &bytes));
        }
        Ok((exec_id, BufferedStream::new(response.stream, response.rest)))
    }

    pub async fn exec_resize(&self, exec_id: &str, cols: u32, rows: u32) -> Result<()> {
        self.request(
            "POST",
            &format!("/exec/{}/resize?h={rows}&w={cols}", url_segment(exec_id)),
            None,
            REQUEST_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    /// Open the daemon events stream (container/image/volume/
    /// network events, so every Docker sub-view refreshes).
    pub async fn events(&self) -> Result<EventReader> {
        let filters = url_query_value(r#"{"type":["container","image","volume","network"]}"#);
        let response = self
            .open(
                "GET",
                &format!("/events?filters={filters}"),
                None,
                false,
                REQUEST_TIMEOUT,
            )
            .await?;
        if response.status != 200 {
            let status = response.status;
            let bytes = read_body(response, REQUEST_TIMEOUT).await?;
            return Err(api_error(status, &bytes));
        }
        Ok(EventReader::new(response))
    }
}

pub(crate) fn api_error(status: u16, body: &[u8]) -> DockerError {
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
    DockerError::Api {
        status,
        message: if message.is_empty() {
            format!("HTTP {status}")
        } else {
            message
        },
    }
}

/// Read a full buffered body (content-length, chunked, or
/// close-delimited).
pub(crate) async fn read_body(response: HttpResponse, timeout: Duration) -> Result<Vec<u8>> {
    let chunked = response.is_chunked();
    let content_length = response.content_length();
    let HttpResponse {
        rest, mut stream, ..
    } = response;
    let read = async {
        let mut body = Vec::new();
        if chunked {
            let mut decoder = ChunkedDecoder::default();
            body.extend(decoder.feed(&rest)?);
            let mut buf = [0u8; 8192];
            while !decoder.done {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| DockerError::Transport(e.to_string()))?;
                if n == 0 {
                    break;
                }
                body.extend(decoder.feed(&buf[..n])?);
                if body.len() > MAX_BODY_BYTES {
                    return Err(DockerError::Protocol("response body too large".into()));
                }
            }
            return Ok(body);
        }
        body.extend_from_slice(&rest);
        let mut buf = [0u8; 8192];
        loop {
            if let Some(length) = content_length
                && body.len() >= length
            {
                body.truncate(length);
                break;
            }
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| DockerError::Transport(e.to_string()))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
            if body.len() > MAX_BODY_BYTES {
                return Err(DockerError::Protocol("response body too large".into()));
            }
        }
        Ok(body)
    };
    tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| DockerError::Transport("timed out reading the daemon response".into()))?
}

/// Percent-encode one path segment (container ids/names).
pub(crate) fn url_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub(crate) fn url_query_value(value: &str) -> String {
    url_segment(value)
}

// ---------- streaming readers ----------

/// Incremental demuxer for the container log stream. Non-TTY
/// containers multiplex stdout/stderr as 8-byte-header frames
/// (stream byte, 3 reserved, big-endian length); TTY containers
/// send raw bytes. The first frame decides: a plausible header
/// means multiplexed, anything else is raw. Pure and unit-tested;
/// frames and lines may split across packets arbitrarily.
#[derive(Default)]
pub struct LogDemuxer {
    buffer: Vec<u8>,
    mode: Option<bool>, // Some(true) = multiplexed
    partial: Vec<(LogStreamKind, Vec<u8>)>,
}

impl LogDemuxer {
    /// Feed bytes; returns complete lines (without the newline).
    pub fn feed(&mut self, data: &[u8]) -> Vec<LogLine> {
        self.buffer.extend_from_slice(data);
        if self.mode.is_none() {
            if self.buffer.len() < 8 {
                return Vec::new();
            }
            let header = &self.buffer[..8];
            let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            self.mode = Some(
                matches!(header[0], 1 | 2)
                    && header[1] == 0
                    && header[2] == 0
                    && header[3] == 0
                    && length < 16 * 1024 * 1024,
            );
        }
        let mut lines = Vec::new();
        if self.mode == Some(true) {
            loop {
                if self.buffer.len() < 8 {
                    break;
                }
                let kind = if self.buffer[0] == 2 {
                    LogStreamKind::Stderr
                } else {
                    LogStreamKind::Stdout
                };
                let length = u32::from_be_bytes([
                    self.buffer[4],
                    self.buffer[5],
                    self.buffer[6],
                    self.buffer[7],
                ]) as usize;
                if length > 16 * 1024 * 1024 {
                    // Implausible frame (#60): waiting for it
                    // would buffer without bound. Surface what we
                    // have as raw text and stop demuxing frames.
                    self.mode = Some(false);
                    let data = std::mem::take(&mut self.buffer);
                    self.push_payload(LogStreamKind::Raw, &data, &mut lines);
                    break;
                }
                if self.buffer.len() < 8 + length {
                    break;
                }
                let payload: Vec<u8> = self.buffer.drain(..8 + length).skip(8).collect();
                self.push_payload(kind, &payload, &mut lines);
            }
        } else {
            let data = std::mem::take(&mut self.buffer);
            self.push_payload(LogStreamKind::Raw, &data, &mut lines);
        }
        lines
    }

    fn push_payload(&mut self, kind: LogStreamKind, payload: &[u8], lines: &mut Vec<LogLine>) {
        let mut rest = payload;
        loop {
            match rest.iter().position(|b| *b == b'\n') {
                Some(pos) => {
                    let mut line = self.take_partial(kind);
                    line.extend_from_slice(&rest[..pos]);
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    lines.push(LogLine {
                        stream: kind,
                        text: String::from_utf8_lossy(&line).into_owned(),
                    });
                    rest = &rest[pos + 1..];
                }
                None => {
                    if !rest.is_empty() {
                        let mut line = self.take_partial(kind);
                        line.extend_from_slice(rest);
                        // Cap a never-terminated line (#60): emit
                        // it in bounded pieces instead of buffering
                        // a hostile stream forever.
                        if line.len() > 1024 * 1024 {
                            lines.push(LogLine {
                                stream: kind,
                                text: String::from_utf8_lossy(&line).into_owned(),
                            });
                        } else {
                            self.partial.push((kind, line));
                        }
                    }
                    break;
                }
            }
        }
    }

    fn take_partial(&mut self, kind: LogStreamKind) -> Vec<u8> {
        if let Some(pos) = self.partial.iter().position(|(k, _)| *k == kind) {
            self.partial.remove(pos).1
        } else {
            Vec::new()
        }
    }

    /// Flush a trailing partial line at end of stream.
    pub fn finish(&mut self) -> Vec<LogLine> {
        let mut lines = Vec::new();
        // A short raw stream (< 8 bytes total) never decided its
        // mode; it is raw text.
        if self.mode.is_none() && !self.buffer.is_empty() {
            let data = std::mem::take(&mut self.buffer);
            self.push_payload(LogStreamKind::Raw, &data, &mut lines);
        }
        for (kind, bytes) in std::mem::take(&mut self.partial) {
            if !bytes.is_empty() {
                lines.push(LogLine {
                    stream: kind,
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                });
            }
        }
        lines
    }
}

/// Log stream reader over one daemon connection.
pub struct LogReader {
    stream: BufferedStream,
    chunked: Option<ChunkedDecoder>,
    demuxer: LogDemuxer,
    queued: std::collections::VecDeque<LogLine>,
    eof: bool,
}

impl LogReader {
    fn new(response: HttpResponse) -> Self {
        let chunked = response.is_chunked().then(ChunkedDecoder::default);
        Self {
            stream: BufferedStream::new(response.stream, response.rest),
            chunked,
            demuxer: LogDemuxer::default(),
            queued: std::collections::VecDeque::new(),
            eof: false,
        }
    }

    /// Next log line, or `None` at end of stream (container
    /// stopped, follow ended, channel closed).
    pub async fn next_line(&mut self) -> Option<LogLine> {
        loop {
            if let Some(line) = self.queued.pop_front() {
                return Some(line);
            }
            if self.eof {
                return None;
            }
            let mut buf = [0u8; 8192];
            match self.stream.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    self.eof = true;
                    self.queued.extend(self.demuxer.finish());
                }
                Ok(n) => {
                    let data = match &mut self.chunked {
                        Some(decoder) => match decoder.feed(&buf[..n]) {
                            Ok(decoded) => decoded,
                            Err(_) => {
                                self.eof = true;
                                Vec::new()
                            }
                        },
                        None => buf[..n].to_vec(),
                    };
                    if self.chunked.as_ref().is_some_and(|d| d.done) {
                        self.eof = true;
                    }
                    self.queued.extend(self.demuxer.feed(&data));
                    if self.eof {
                        self.queued.extend(self.demuxer.finish());
                    }
                }
            }
        }
    }
}

/// Daemon events reader (newline-delimited JSON, maybe chunked).
pub struct EventReader {
    stream: BufferedStream,
    chunked: Option<ChunkedDecoder>,
    buffer: Vec<u8>,
    eof: bool,
}

impl EventReader {
    fn new(response: HttpResponse) -> Self {
        let chunked = response.is_chunked().then(ChunkedDecoder::default);
        Self {
            stream: BufferedStream::new(response.stream, response.rest),
            chunked,
            buffer: Vec::new(),
            eof: false,
        }
    }

    pub async fn next_event(&mut self) -> Option<DaemonEvent> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=pos).collect();
                if let Some(event) = parse_event(&line) {
                    return Some(event);
                }
                continue;
            }
            if self.eof {
                return None;
            }
            let mut buf = [0u8; 8192];
            match self.stream.read(&mut buf).await {
                Ok(0) | Err(_) => self.eof = true,
                Ok(n) => match &mut self.chunked {
                    Some(decoder) => match decoder.feed(&buf[..n]) {
                        Ok(decoded) => {
                            self.buffer.extend(decoded);
                            if decoder.done {
                                self.eof = true;
                            }
                        }
                        Err(_) => self.eof = true,
                    },
                    None => self.buffer.extend_from_slice(&buf[..n]),
                },
            }
            if self.buffer.len() > MAX_BODY_BYTES {
                self.eof = true;
            }
        }
    }
}

fn parse_event(line: &[u8]) -> Option<DaemonEvent> {
    let value: Value = serde_json::from_slice(line).ok()?;
    let actor = value.get("Actor");
    Some(DaemonEvent {
        kind: value
            .get("Type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        action: value
            .get("Action")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        actor_name: actor
            .and_then(|a| a.get("Attributes"))
            .and_then(|a| a.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        actor_id: actor
            .and_then(|a| a.get("ID"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

// ---------- parsers (pure, fixture-tested) ----------

pub(crate) fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub(crate) fn u64_field(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or_default()
}

pub fn parse_version(value: &Value) -> EngineVersion {
    let version = str_field(value, "Version").to_string();
    let platform = value
        .get("Platform")
        .map(|p| str_field(p, "Name"))
        .unwrap_or_default();
    let components = value
        .get("Components")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|c| str_field(c, "Name"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let is_podman = version.to_lowercase().contains("podman")
        || platform.to_lowercase().contains("podman")
        || components.to_lowercase().contains("podman");
    EngineVersion {
        kind: if is_podman {
            EngineKind::Podman
        } else {
            EngineKind::Docker
        },
        version,
        api_version: {
            let api = str_field(value, "ApiVersion");
            if api.is_empty() { "1.43" } else { api }.to_string()
        },
        os: str_field(value, "Os").to_string(),
        arch: str_field(value, "Arch").to_string(),
    }
}

pub fn parse_info(value: &Value) -> EngineInfo {
    EngineInfo {
        containers: u64_field(value, "Containers"),
        running: u64_field(value, "ContainersRunning"),
        paused: u64_field(value, "ContainersPaused"),
        stopped: u64_field(value, "ContainersStopped"),
        images: u64_field(value, "Images"),
        server_version: str_field(value, "ServerVersion").to_string(),
        operating_system: str_field(value, "OperatingSystem").to_string(),
        architecture: str_field(value, "Architecture").to_string(),
        ncpu: u64_field(value, "NCPU"),
        mem_total: u64_field(value, "MemTotal"),
        driver: str_field(value, "Driver").to_string(),
        name: str_field(value, "Name").to_string(),
    }
}

pub fn parse_container_list(value: &Value) -> Result<Vec<ContainerSummary>> {
    let items = value
        .as_array()
        .ok_or_else(|| DockerError::Protocol("container list is not an array".into()))?;
    Ok(items.iter().map(parse_container_summary).collect())
}

fn parse_container_summary(value: &Value) -> ContainerSummary {
    let name = value
        .get("Names")
        .and_then(Value::as_array)
        .and_then(|names| names.first())
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim_start_matches('/')
        .to_string();
    let status = str_field(value, "Status").to_string();
    let ports = value
        .get("Ports")
        .and_then(Value::as_array)
        .map(|ports| {
            ports
                .iter()
                .map(|port| PortMapping {
                    private_port: u16::try_from(u64_field(port, "PrivatePort")).unwrap_or(0),
                    public_port: port
                        .get("PublicPort")
                        .and_then(Value::as_u64)
                        .filter(|p| *p > 0 && *p <= u64::from(u16::MAX))
                        .map(|p| p as u16),
                    protocol: {
                        let proto = str_field(port, "Type");
                        if proto.is_empty() { "tcp" } else { proto }.to_string()
                    },
                    ip: port
                        .get("IP")
                        .and_then(Value::as_str)
                        .filter(|ip| !ip.is_empty())
                        .map(str::to_string),
                })
                .collect()
        })
        .unwrap_or_default();
    let labels = value
        .get("Labels")
        .and_then(Value::as_object)
        .map(|labels| {
            labels
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let mount_names = value
        .get("Mounts")
        .and_then(Value::as_array)
        .map(|mounts| {
            mounts
                .iter()
                .filter_map(|mount| {
                    mount
                        .get("Name")
                        .and_then(Value::as_str)
                        .filter(|name| !name.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let network_names = value
        .get("NetworkSettings")
        .and_then(|settings| settings.get("Networks"))
        .and_then(Value::as_object)
        .map(|networks| networks.keys().cloned().collect())
        .unwrap_or_default();
    ContainerSummary {
        id: str_field(value, "Id").to_string(),
        name,
        image: str_field(value, "Image").to_string(),
        command: str_field(value, "Command").to_string(),
        created: value
            .get("Created")
            .and_then(Value::as_i64)
            .unwrap_or_default(),
        state: ContainerState::parse(str_field(value, "State")),
        health: Health::from_status(&status),
        status,
        ports,
        labels,
        stats: None,
        image_id: str_field(value, "ImageID").to_string(),
        mount_names,
        network_names,
    }
}

/// Docker's own CPU% formula: (container delta / system delta) ×
/// online CPUs × 100. No previous sample (or a zero system delta)
/// means `None` — "collecting…", never a fake 0%.
pub fn parse_stats(value: &Value) -> ContainerStats {
    let cpu = value.get("cpu_stats").cloned().unwrap_or(Value::Null);
    let precpu = value.get("precpu_stats").cloned().unwrap_or(Value::Null);
    let cpu_total = cpu
        .get("cpu_usage")
        .map(|u| u64_field(u, "total_usage"))
        .unwrap_or_default();
    let precpu_total = precpu
        .get("cpu_usage")
        .map(|u| u64_field(u, "total_usage"))
        .unwrap_or_default();
    let system_total = u64_field(&cpu, "system_cpu_usage");
    let presystem_total = u64_field(&precpu, "system_cpu_usage");
    let online_cpus = cpu
        .get("online_cpus")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .or_else(|| {
            cpu.get("cpu_usage")
                .and_then(|u| u.get("percpu_usage"))
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
        })
        .unwrap_or(1);
    let cpu_percent = if precpu_total > 0 && system_total > presystem_total {
        let cpu_delta = cpu_total.saturating_sub(precpu_total) as f64;
        let system_delta = (system_total - presystem_total) as f64;
        Some(cpu_delta / system_delta * online_cpus as f64 * 100.0)
    } else {
        None
    };

    let memory = value.get("memory_stats").cloned().unwrap_or(Value::Null);
    let mem_limit = u64_field(&memory, "limit");
    let cache = memory
        .get("stats")
        .map(|stats| {
            // cgroup v2 reports inactive_file; v1 reports cache.
            let inactive = u64_field(stats, "inactive_file");
            if inactive > 0 {
                inactive
            } else {
                u64_field(stats, "cache")
            }
        })
        .unwrap_or_default();
    let mem_used = u64_field(&memory, "usage").saturating_sub(cache);
    let mem_percent = if mem_limit > 0 {
        Some(mem_used as f64 / mem_limit as f64 * 100.0)
    } else {
        None
    };

    let (mut net_rx, mut net_tx) = (0u64, 0u64);
    if let Some(networks) = value.get("networks").and_then(Value::as_object) {
        for iface in networks.values() {
            net_rx += u64_field(iface, "rx_bytes");
            net_tx += u64_field(iface, "tx_bytes");
        }
    }
    let (mut block_read, mut block_write) = (0u64, 0u64);
    if let Some(entries) = value
        .get("blkio_stats")
        .and_then(|b| b.get("io_service_bytes_recursive"))
        .and_then(Value::as_array)
    {
        for entry in entries {
            match str_field(entry, "op").to_lowercase().as_str() {
                "read" => block_read += u64_field(entry, "value"),
                "write" => block_write += u64_field(entry, "value"),
                _ => {}
            }
        }
    }
    ContainerStats {
        cpu_percent,
        mem_used_bytes: mem_used,
        mem_limit_bytes: mem_limit,
        mem_percent,
        net_rx_bytes: net_rx,
        net_tx_bytes: net_tx,
        block_read_bytes: block_read,
        block_write_bytes: block_write,
        pids: value
            .get("pids_stats")
            .map(|p| u64_field(p, "current"))
            .unwrap_or_default(),
    }
}

pub(crate) fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(text)) if !text.is_empty() => vec![text.clone()],
        _ => Vec::new(),
    }
}

pub fn parse_inspect(value: &Value) -> ContainerInspect {
    let state = value.get("State").cloned().unwrap_or(Value::Null);
    let config = value.get("Config").cloned().unwrap_or(Value::Null);
    let host_config = value.get("HostConfig").cloned().unwrap_or(Value::Null);
    let health_obj = state.get("Health").cloned().unwrap_or(Value::Null);
    let health = match str_field(&health_obj, "Status") {
        "healthy" => Health::Healthy,
        "unhealthy" => Health::Unhealthy,
        "starting" => Health::Starting,
        _ => Health::None,
    };
    let health_last_output = health_obj
        .get("Log")
        .and_then(Value::as_array)
        .and_then(|log| log.last())
        .map(|entry| str_field(entry, "Output").trim().to_string())
        .unwrap_or_default();
    let env = string_list(config.get("Env"))
        .into_iter()
        .map(|entry| {
            let (key, val) = entry.split_once('=').unwrap_or((entry.as_str(), ""));
            EnvVar {
                masked: env_key_is_secret(key),
                key: key.to_string(),
                value: val.to_string(),
            }
        })
        .collect();
    let labels = config
        .get("Labels")
        .and_then(Value::as_object)
        .map(|labels| {
            labels
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let mounts = value
        .get("Mounts")
        .and_then(Value::as_array)
        .map(|mounts| {
            mounts
                .iter()
                .map(|mount| Mount {
                    kind: str_field(mount, "Type").to_string(),
                    source: str_field(mount, "Source").to_string(),
                    destination: str_field(mount, "Destination").to_string(),
                    read_write: mount.get("RW").and_then(Value::as_bool).unwrap_or(false),
                    mode: str_field(mount, "Mode").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    let network_settings = value.get("NetworkSettings").cloned().unwrap_or(Value::Null);
    let networks = network_settings
        .get("Networks")
        .and_then(Value::as_object)
        .map(|networks| {
            networks
                .iter()
                .map(|(name, net)| ContainerNetwork {
                    name: name.clone(),
                    ip: str_field(net, "IPAddress").to_string(),
                    gateway: str_field(net, "Gateway").to_string(),
                    mac: str_field(net, "MacAddress").to_string(),
                    aliases: string_list(net.get("Aliases")),
                })
                .collect()
        })
        .unwrap_or_default();
    let port_bindings = network_settings
        .get("Ports")
        .and_then(Value::as_object)
        .map(|ports| {
            ports
                .iter()
                .map(|(container_port, bindings)| {
                    let label = bindings
                        .as_array()
                        .map(|bindings| {
                            bindings
                                .iter()
                                .map(|binding| {
                                    format!(
                                        "{}:{}",
                                        str_field(binding, "HostIp"),
                                        str_field(binding, "HostPort")
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .filter(|label| !label.is_empty())
                        .unwrap_or_else(|| "not published".into());
                    (container_port.clone(), label)
                })
                .collect()
        })
        .unwrap_or_default();
    ContainerInspect {
        id: str_field(value, "Id").to_string(),
        name: str_field(value, "Name").trim_start_matches('/').to_string(),
        image: str_field(&config, "Image").to_string(),
        image_id: str_field(value, "Image").to_string(),
        created: str_field(value, "Created").to_string(),
        state: ContainerState::parse(str_field(&state, "Status")),
        running: state
            .get("Running")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        paused: state
            .get("Paused")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        restarting: state
            .get("Restarting")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        exit_code: state
            .get("ExitCode")
            .and_then(Value::as_i64)
            .unwrap_or_default(),
        started_at: str_field(&state, "StartedAt").to_string(),
        finished_at: str_field(&state, "FinishedAt").to_string(),
        health,
        health_failing_streak: u64_field(&health_obj, "FailingStreak"),
        health_last_output,
        hostname: str_field(&config, "Hostname").to_string(),
        user: str_field(&config, "User").to_string(),
        working_dir: str_field(&config, "WorkingDir").to_string(),
        entrypoint: string_list(config.get("Entrypoint")),
        cmd: string_list(config.get("Cmd")),
        env,
        labels,
        tty: config.get("Tty").and_then(Value::as_bool).unwrap_or(false),
        restart_policy: host_config
            .get("RestartPolicy")
            .map(|policy| {
                let name = str_field(policy, "Name");
                if name.is_empty() { "no" } else { name }.to_string()
            })
            .unwrap_or_else(|| "no".into()),
        network_mode: str_field(&host_config, "NetworkMode").to_string(),
        privileged: host_config
            .get("Privileged")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        read_only_rootfs: host_config
            .get("ReadonlyRootfs")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        memory_limit_bytes: u64_field(&host_config, "Memory"),
        nano_cpus: u64_field(&host_config, "NanoCpus"),
        mounts,
        networks,
        port_bindings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_script_sent_to_server_has_no_cr() {
        // A CRLF checkout would embed \r in the multiline literal;
        // what we send must never carry one.
        assert!(!discovery_script().contains('\r'));
        assert!(discovery_script().starts_with("uid=$(id -u"));
    }

    #[test]
    fn discovery_parse_ignores_noise_and_dedupes() {
        let output = "Welcome to Ubuntu\n/var/run/docker.sock\tdenied\n/run/user/1000/podman/podman.sock\tok\n/var/run/docker.sock\tdenied\nrelative\tok\n";
        let candidates = parse_discovery(output);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].path, "/var/run/docker.sock");
        assert!(!candidates[0].accessible);
        assert!(candidates[1].accessible);
        assert!(parse_discovery("").is_empty());
    }

    #[test]
    fn container_list_parses_state_health_ports_uptime() {
        let value: Value = serde_json::from_str(
            r#"[{"Id":"abc123","Names":["/api"],"Image":"ghcr.io/x/api:1","Command":"/bin/api","Created":1700000000,"State":"running","Status":"Up 3 days (healthy)","Ports":[{"IP":"0.0.0.0","PrivatePort":8080,"PublicPort":18080,"Type":"tcp"},{"PrivatePort":9090,"Type":"tcp"}],"Labels":{"app":"api"}},
                {"Id":"def456","Names":["/old"],"Image":"alpine","State":"exited","Status":"Exited (137) 2 hours ago","Ports":[]}]"#,
        )
        .unwrap();
        let containers = parse_container_list(&value).unwrap();
        assert_eq!(containers[0].name, "api");
        assert_eq!(containers[0].health, Health::Healthy);
        assert_eq!(containers[0].uptime_label(), "3 days");
        assert_eq!(
            containers[0].ports_label(),
            "0.0.0.0:18080→8080/tcp, 9090/tcp"
        );
        assert_eq!(containers[1].state, ContainerState::Exited);
        assert_eq!(containers[1].uptime_label(), "exited 2 hours ago");
    }

    #[test]
    fn stats_math_matches_docker_formula_and_honest_none() {
        let value: Value = serde_json::from_str(
            r#"{"cpu_stats":{"cpu_usage":{"total_usage":300},"system_cpu_usage":2000,"online_cpus":4},
                "precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":1000},
                "memory_stats":{"usage":600,"limit":1000,"stats":{"inactive_file":100}},
                "networks":{"eth0":{"rx_bytes":10,"tx_bytes":20}},
                "blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":5},{"op":"Write","value":7}]},
                "pids_stats":{"current":12}}"#,
        )
        .unwrap();
        let stats = parse_stats(&value);
        // (200/1000)*4*100 = 80% of one core.
        assert_eq!(stats.cpu_percent, Some(80.0));
        assert_eq!(stats.mem_used_bytes, 500);
        assert_eq!(stats.mem_percent, Some(50.0));
        assert_eq!(stats.net_rx_bytes, 10);
        assert_eq!(stats.block_write_bytes, 7);
        assert_eq!(stats.pids, 12);

        let first: Value = serde_json::from_str(
            r#"{"cpu_stats":{"cpu_usage":{"total_usage":300},"system_cpu_usage":2000},"precpu_stats":{"cpu_usage":{"total_usage":0},"system_cpu_usage":0},"memory_stats":{"usage":10,"limit":0}}"#,
        )
        .unwrap();
        let stats = parse_stats(&first);
        assert_eq!(stats.cpu_percent, None);
        assert_eq!(stats.mem_percent, None);
    }

    #[test]
    fn inspect_masks_secret_env_and_parses_mounts_networks() {
        let value: Value = serde_json::from_str(
            r#"{"Id":"abc","Name":"/api","Image":"sha256:x","Created":"2026-01-01T00:00:00Z",
                "State":{"Status":"running","Running":true,"ExitCode":0,"StartedAt":"2026-01-01T01:00:00Z","Health":{"Status":"unhealthy","FailingStreak":3,"Log":[{"Output":"boom\n"}]}},
                "Config":{"Image":"api:1","Hostname":"api","User":"app","WorkingDir":"/srv","Cmd":["serve"],"Env":["PATH=/usr/bin","DATABASE_PASSWORD=hunter2","API_TOKEN=tok","PLAIN=visible"],"Labels":{"team":"core"},"Tty":false},
                "HostConfig":{"RestartPolicy":{"Name":"unless-stopped"},"NetworkMode":"bridge","Privileged":false,"Memory":1073741824},
                "Mounts":[{"Type":"volume","Source":"data","Destination":"/data","RW":true,"Mode":""}],
                "NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.2","Gateway":"172.17.0.1","MacAddress":"02:42:ac:11:00:02","Aliases":["api"]}},"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"}]}}}"#,
        )
        .unwrap();
        let inspect = parse_inspect(&value);
        assert_eq!(inspect.health, Health::Unhealthy);
        assert_eq!(inspect.health_last_output, "boom");
        let env = |key: &str| inspect.env.iter().find(|e| e.key == key).unwrap();
        assert!(!env("PATH").masked);
        assert!(env("DATABASE_PASSWORD").masked);
        assert_eq!(env("DATABASE_PASSWORD").display_value(false), "••••••••");
        assert_eq!(env("DATABASE_PASSWORD").display_value(true), "hunter2");
        assert!(env("API_TOKEN").masked);
        assert!(!env("PLAIN").masked);
        assert_eq!(inspect.mounts[0].destination, "/data");
        assert_eq!(inspect.networks[0].ip, "172.17.0.2");
        assert_eq!(
            inspect.port_bindings,
            vec![("8080/tcp".to_string(), "0.0.0.0:18080".to_string())]
        );
        assert_eq!(inspect.restart_policy, "unless-stopped");
    }

    #[test]
    fn version_detects_podman_and_docker() {
        let podman: Value = serde_json::from_str(
            r#"{"Version":"4.9.3","ApiVersion":"1.41","Os":"linux","Arch":"amd64","Components":[{"Name":"Podman Engine"}]}"#,
        )
        .unwrap();
        assert_eq!(parse_version(&podman).kind, EngineKind::Podman);
        let docker: Value = serde_json::from_str(
            r#"{"Version":"27.0.3","ApiVersion":"1.46","Os":"linux","Arch":"amd64","Platform":{"Name":"Docker Engine - Community"}}"#,
        )
        .unwrap();
        assert_eq!(parse_version(&docker).kind, EngineKind::Docker);
        assert_eq!(parse_version(&docker).api_version, "1.46");
    }

    #[test]
    fn chunked_decoder_handles_splits() {
        let mut decoder = ChunkedDecoder::default();
        let mut out = Vec::new();
        for piece in [&b"4\r\nWi"[..], b"ki\r", b"\n5\r\npedia\r\n0\r\n\r\n"] {
            out.extend(decoder.feed(piece).unwrap());
        }
        assert_eq!(out, b"Wikipedia");
        assert!(decoder.done);
    }

    #[test]
    fn log_demuxer_multiplexed_split_frames() {
        let frame = |kind: u8, text: &str| {
            let mut bytes = vec![kind, 0, 0, 0];
            bytes.extend_from_slice(&(text.len() as u32).to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
            bytes
        };
        let mut stream = frame(1, "hello\nwor");
        stream.extend(frame(2, "err line\n"));
        stream.extend(frame(1, "ld\npartial"));
        let mut demuxer = LogDemuxer::default();
        let mut lines = Vec::new();
        // Feed one byte at a time: worst-case packet splits.
        for byte in &stream {
            lines.extend(demuxer.feed(&[*byte]));
        }
        lines.extend(demuxer.finish());
        assert_eq!(
            lines,
            vec![
                LogLine {
                    stream: LogStreamKind::Stdout,
                    text: "hello".into()
                },
                LogLine {
                    stream: LogStreamKind::Stderr,
                    text: "err line".into()
                },
                LogLine {
                    stream: LogStreamKind::Stdout,
                    text: "world".into()
                },
                LogLine {
                    stream: LogStreamKind::Stdout,
                    text: "partial".into()
                },
            ]
        );
    }

    #[test]
    fn log_demuxer_raw_tty_stream() {
        let mut demuxer = LogDemuxer::default();
        let mut lines = demuxer.feed(b"plain output\r\nsecond line\n");
        lines.extend(demuxer.finish());
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].stream, LogStreamKind::Raw);
        assert_eq!(lines[0].text, "plain output");
        // Short raw stream that never reaches 8 bytes.
        let mut demuxer = LogDemuxer::default();
        assert!(demuxer.feed(b"hi\n").is_empty());
        let lines = demuxer.finish();
        assert_eq!(lines[0].text, "hi");
    }

    #[test]
    fn error_messages_are_honest_and_specific() {
        assert!(
            DockerError::NotInstalled
                .user_message()
                .contains("No Docker or Podman socket")
        );
        assert!(
            DockerError::PermissionDenied {
                paths: vec!["/var/run/docker.sock".into()]
            }
            .user_message()
            .contains("docker group")
        );
        assert!(
            DockerError::ForwardingRefused {
                path: "/var/run/docker.sock".into(),
                detail: "refused".into()
            }
            .user_message()
            .contains("AllowStreamLocalForwarding")
        );
    }
    #[test]
    fn hostile_daemon_data_does_not_panic_or_buffer_forever() {
        // Issue #60: multi-byte id slicing, port truncation,
        // endless chunk-size line, oversized log frame/line.
        assert_eq!(short_id("éééééééééééééé"), "éééééééééééé");
        assert_eq!(short_id("abc"), "abc");
        let containers = parse_container_list(&serde_json::json!([{
            "Id": "éééééééééééééé",
            "Names": ["/x"],
            "Ports": [{"PrivatePort": 70000, "PublicPort": 99999, "Type": "tcp"}]
        }]))
        .unwrap();
        assert_eq!(containers[0].short_id(), "éééééééééééé");
        assert_eq!(containers[0].ports[0].private_port, 0);
        assert_eq!(containers[0].ports[0].public_port, None);

        let mut decoder = ChunkedDecoder::default();
        assert!(decoder.feed(&vec![b'a'; 9000]).is_err());

        // A frame claiming >16 MiB is surfaced as raw, not awaited.
        let mut demuxer = LogDemuxer::default();
        let mut frame = vec![1u8, 0, 0, 0];
        frame.extend_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
        frame.extend_from_slice(b"hello\n");
        let lines = demuxer.feed(&frame);
        assert!(!lines.is_empty());
        // A never-terminated raw line is emitted in bounded pieces.
        let mut demuxer = LogDemuxer::default();
        let _ = demuxer.feed(b"12345678");
        let lines = demuxer.feed(&vec![b'x'; 1024 * 1024 + 1]);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].text.len() > 1024 * 1024);
    }

}
