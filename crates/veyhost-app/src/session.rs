//! Real SSH terminal sessions: worker tasks on a dedicated Tokio
//! runtime, events back to the UI thread.
//!
//! Threading contract (rust-ui / gpui skills): all network I/O happens
//! on Tokio worker threads; the UI thread only renders snapshots and
//! applies events. Every session has an operation id; events for a
//! closed/superseded session are ignored by the shell. Dropping a
//! session (tab close, vault lock, demo switch) closes its command
//! channel, which cancels the worker and tears the connection down.
//!
//! Monitoring (Stage C, issues #11/#12) rides the same connection:
//! the shell asks one live session per host to start the agentless
//! collector on a separate exec channel (`exec sh`, script on stdin,
//! JSON lines back). The worker parses samples off the UI thread and
//! forwards them; closing the session, disconnecting or locking the
//! vault closes the exec channel and the connection, which ends the
//! collector on the server (see `veyhost-monitor::collector`).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::channel::{mpsc, oneshot};
use uuid::Uuid;
use veyhost_monitor::{COLLECTOR_COMMAND, COLLECTOR_SCRIPT, ParseError, Sample};
use veyhost_ssh::{
    ConnectParams, ExecEvent, ExecSession, HostKeyPrompt, HostKeyVerifier, PtyEvent, SshConnection,
    SshError,
};
use veyhost_terminal::Terminal;

/// How long the collector may take to produce its first sample before
/// the shell reports an honest error instead of waiting forever
/// (non-Linux server, missing `awk`, a shell that never runs `sh`…).
const COLLECTOR_FIRST_SAMPLE_TIMEOUT: Duration = Duration::from_secs(12);
/// Cap on one unterminated collector line; a process list for a large
/// server is well under this, garbage is not.
const COLLECTOR_MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Commands from the UI to a session worker.
pub enum SessionCmd {
    Input(Vec<u8>),
    Resize(u32, u32),
    /// Start (or restart) the monitoring collector on this session's
    /// connection. The shell sends this to exactly one live session
    /// per host.
    StartMonitor,
    StopMonitor,
    Close,
}

/// Events from a session worker to the UI. `id` is the operation id:
/// the shell ignores events whose session no longer exists.
pub enum SessionEvent {
    /// A host key needs the user's decision. The worker waits on
    /// `reply`; dropping it (vault lock) counts as rejection.
    HostKeyPrompt {
        id: u64,
        prompt: HostKeyPrompt,
        reply: oneshot::Sender<bool>,
    },
    Connected {
        id: u64,
    },
    Output {
        id: u64,
        bytes: Vec<u8>,
    },
    ExitStatus {
        id: u64,
        code: u32,
    },
    /// One parsed collector sample for this session's host.
    MonitorSample {
        id: u64,
        host_id: Uuid,
        sample: Box<Sample>,
    },
    /// The collector could not run or stopped with an error. The
    /// terminal session itself is unaffected.
    MonitorError {
        id: u64,
        host_id: Uuid,
        message: String,
    },
    /// The collector channel ended cleanly after delivering samples
    /// (server closed it); the shell marks the data disconnected.
    MonitorClosed {
        id: u64,
        host_id: Uuid,
        reason: Option<String>,
    },
    /// Remote closed the shell, or the user disconnected.
    Closed {
        id: u64,
        reason: Option<String>,
    },
    /// Connect/auth/PTY setup failed; message is user-facing.
    Failed {
        id: u64,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Connecting,
    Connected,
    /// Shell ended or user disconnected; terminal content is kept.
    Disconnected(Option<String>),
    /// Never connected; message says why.
    Failed(String),
}

impl SessionState {
    pub fn label(&self) -> &'static str {
        match self {
            SessionState::Connecting => "Connecting",
            SessionState::Connected => "Connected",
            SessionState::Disconnected(_) => "Disconnected",
            SessionState::Failed(_) => "Connection failed",
        }
    }
}

/// One terminal session as the UI owns it. The emulator state lives
/// here (UI thread); the worker only moves bytes.
pub struct TermSession {
    pub id: u64,
    pub host_id: Uuid,
    pub host_name: String,
    /// `user@hostname:port` for display.
    pub address_label: String,
    pub state: SessionState,
    pub term: Terminal,
    /// Remote window title (OSC 0/2), shown in the session tab.
    pub title: Option<String>,
    pub exit_status: Option<u32>,
    pub connected_at: Option<Instant>,
    cmd_tx: mpsc::UnboundedSender<SessionCmd>,
}

impl TermSession {
    pub fn send_input(&self, bytes: Vec<u8>) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::Input(bytes));
    }

    pub fn send_resize(&self, cols: u32, rows: u32) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::Resize(cols, rows));
    }

    pub fn start_monitor(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::StartMonitor);
    }

    pub fn stop_monitor(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::StopMonitor);
    }

    pub fn request_close(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::Close);
    }

    pub fn is_live(&self) -> bool {
        matches!(
            self.state,
            SessionState::Connecting | SessionState::Connected
        )
    }
}

/// Host-key verifier bridging the worker to the UI: exact pin matches
/// are trusted silently, everything else becomes a prompt event and
/// waits for the user's decision.
struct UiVerifier {
    session_id: u64,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
}

impl HostKeyVerifier for UiVerifier {
    fn verify(&self, prompt: HostKeyPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        if let Some(trusted) = &prompt.previously_trusted
            && *trusted == prompt.fingerprint_sha256
        {
            return Box::pin(async { true });
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let sent = self.event_tx.unbounded_send(SessionEvent::HostKeyPrompt {
            id: self.session_id,
            prompt,
            reply: reply_tx,
        });
        Box::pin(async move {
            if sent.is_err() {
                return false;
            }
            reply_rx.await.unwrap_or(false)
        })
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("veyhost-ssh")
            .enable_all()
            .build()
            .expect("tokio runtime for SSH workers")
    })
}

/// Start a session worker. `hops` is the connection chain: zero or more
/// jump hosts first, the target last. Returns the UI-side session.
#[allow(clippy::too_many_arguments)]
pub fn spawn_session(
    id: u64,
    host_id: Uuid,
    host_name: String,
    address_label: String,
    hops: Vec<ConnectParams>,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let (cmd_tx, cmd_rx) = mpsc::unbounded::<SessionCmd>();
    let session = TermSession {
        id,
        host_id,
        host_name,
        address_label,
        state: SessionState::Connecting,
        term: Terminal::new(cols as usize, rows as usize),
        title: None,
        exit_status: None,
        connected_at: None,
        cmd_tx,
    };
    runtime().spawn(run_session(id, host_id, hops, cols, rows, cmd_rx, event_tx));
    session
}

/// Collector channel state inside the worker.
struct MonitorChannel {
    exec: ExecSession,
    /// Unterminated stdout bytes (JSON lines can split across packets).
    buffer: Vec<u8>,
    /// Tail of stderr, for an honest error message if it dies.
    stderr_tail: String,
    samples: u64,
    /// Consecutive `{…}` lines that failed to parse.
    bad_lines: u32,
    exit_status: Option<u32>,
    first_sample_deadline: Instant,
}

async fn start_collector(connection: &SshConnection) -> Result<MonitorChannel, String> {
    let exec = connection.open_exec(COLLECTOR_COMMAND).await.map_err(|e| {
        format!(
            "Could not open the monitoring channel: {}",
            e.user_message()
        )
    })?;
    exec.write(COLLECTOR_SCRIPT.as_bytes()).await.map_err(|e| {
        format!(
            "Could not start the monitoring collector: {}",
            e.user_message()
        )
    })?;
    exec.eof().await.map_err(|e| {
        format!(
            "Could not start the monitoring collector: {}",
            e.user_message()
        )
    })?;
    Ok(MonitorChannel {
        exec,
        buffer: Vec::new(),
        stderr_tail: String::new(),
        samples: 0,
        bad_lines: 0,
        exit_status: None,
        first_sample_deadline: Instant::now() + COLLECTOR_FIRST_SAMPLE_TIMEOUT,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    id: u64,
    host_id: Uuid,
    hops: Vec<ConnectParams>,
    cols: u32,
    rows: u32,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCmd>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(UiVerifier {
        session_id: id,
        event_tx: event_tx.clone(),
    });

    // Connect hop by hop; each jump connection is kept alive inside the
    // next one by connect_via_jump.
    let mut connection: Option<SshConnection> = None;
    let mut connect_error: Option<SshError> = None;
    for params in hops {
        let result = match connection.take() {
            None => SshConnection::connect(params, verifier.clone()).await,
            Some(jump) => SshConnection::connect_via_jump(jump, params, verifier.clone()).await,
        };
        match result {
            Ok(conn) => connection = Some(conn),
            Err(e) => {
                connect_error = Some(e);
                break;
            }
        }
    }
    let connection = match (connection, connect_error) {
        (Some(conn), _) => conn,
        (None, Some(e)) => {
            let _ = event_tx.unbounded_send(SessionEvent::Failed {
                id,
                message: e.user_message(),
            });
            return;
        }
        (None, None) => {
            let _ = event_tx.unbounded_send(SessionEvent::Failed {
                id,
                message: "No connection parameters.".into(),
            });
            return;
        }
    };

    let mut pty = match connection.open_pty(cols, rows).await {
        Ok(pty) => pty,
        Err(e) => {
            let _ = event_tx.unbounded_send(SessionEvent::Failed {
                id,
                message: format!(
                    "Connected, but the shell could not start: {}",
                    e.user_message()
                ),
            });
            let _ = connection.disconnect().await;
            return;
        }
    };
    let _ = event_tx.unbounded_send(SessionEvent::Connected { id });

    use futures::StreamExt as _;
    let mut exit_status: Option<u32> = None;
    let mut monitor: Option<MonitorChannel> = None;
    let close_reason: Option<String>;
    'session: loop {
        // First-sample deadline for a starting collector; far future
        // when no collector is starting so the branch never fires.
        let deadline = monitor
            .as_ref()
            .filter(|m| m.samples == 0)
            .map(|m| m.first_sample_deadline)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        tokio::select! {
            event = pty.next_event() => match event {
                Some(PtyEvent::Data(bytes)) => {
                    if event_tx.unbounded_send(SessionEvent::Output { id, bytes }).is_err() {
                        close_reason = None;
                        break 'session;
                    }
                }
                Some(PtyEvent::ExitStatus(code)) => {
                    exit_status = Some(code);
                    let _ = event_tx.unbounded_send(SessionEvent::ExitStatus { id, code });
                }
                Some(PtyEvent::Closed) | None => {
                    close_reason = Some(match exit_status {
                        Some(0) => "Shell exited.".to_string(),
                        Some(code) => format!("Shell exited with status {code}."),
                        None => "Connection closed by the remote host.".to_string(),
                    });
                    break 'session;
                }
            },
            monitor_event = async {
                match &mut monitor {
                    Some(channel) => channel.exec.next_event().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(mut channel) = monitor.take() else { continue 'session };
                let mut keep_channel = true;
                match monitor_event {
                    Some(ExecEvent::Data(bytes)) => {
                        channel.buffer.extend_from_slice(&bytes);
                        if channel.buffer.len() > COLLECTOR_MAX_LINE_BYTES
                            && !channel.buffer.contains(&b'\n')
                        {
                            let _ = event_tx.unbounded_send(SessionEvent::MonitorError {
                                id,
                                host_id,
                                message: "Monitoring collector sent an oversized line; stopped it.".into(),
                            });
                            let _ = channel.exec.close().await;
                            continue 'session;
                        }
                        // Drain complete JSON lines; shell startup noise
                        // (lines not starting with '{') is ignored.
                        while let Some(pos) = channel.buffer.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = channel.buffer.drain(..=pos).collect();
                            let text = String::from_utf8_lossy(&line);
                            let text = text.trim();
                            if !text.starts_with('{') {
                                continue;
                            }
                            match veyhost_monitor::parse_sample_line(text) {
                                Ok(sample) => {
                                    channel.samples += 1;
                                    channel.bad_lines = 0;
                                    if event_tx.unbounded_send(SessionEvent::MonitorSample {
                                        id,
                                        host_id,
                                        sample: Box::new(sample),
                                    }).is_err() {
                                        close_reason = None;
                                        break 'session;
                                    }
                                }
                                Err(ParseError::Collector(message)) => {
                                    let _ = event_tx.unbounded_send(SessionEvent::MonitorError {
                                        id,
                                        host_id,
                                        message: format!("Monitoring unavailable: {message}"),
                                    });
                                    let _ = channel.exec.close().await;
                                    keep_channel = false;
                                    break;
                                }
                                Err(_) => {
                                    channel.bad_lines += 1;
                                    if channel.bad_lines >= 3 {
                                        let _ = event_tx.unbounded_send(SessionEvent::MonitorError {
                                            id,
                                            host_id,
                                            message: "Monitoring collector sent data Veyhost could not parse; stopped it. The server may not be Linux or may lack awk.".into(),
                                        });
                                        let _ = channel.exec.close().await;
                                        keep_channel = false;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Some(ExecEvent::Stderr(bytes)) => {
                        channel.stderr_tail.push_str(&String::from_utf8_lossy(&bytes));
                        if channel.stderr_tail.len() > 1000 {
                            let cut = channel.stderr_tail.len() - 1000;
                            channel.stderr_tail.drain(..cut);
                        }
                    }
                    Some(ExecEvent::ExitStatus(code)) => {
                        channel.exit_status = Some(code);
                    }
                    Some(ExecEvent::Closed) | None => {
                        keep_channel = false;
                        if channel.samples == 0 || channel.exit_status.is_some_and(|c| c != 0) {
                            let detail = channel.stderr_tail.trim();
                            let message = if detail.is_empty() {
                                format!(
                                    "Monitoring collector exited{} before delivering data. Agentless monitoring needs a Linux server with sh, awk and df.",
                                    channel.exit_status.map(|c| format!(" with status {c}")).unwrap_or_default()
                                )
                            } else {
                                format!("Monitoring collector failed: {detail}")
                            };
                            let _ = event_tx.unbounded_send(SessionEvent::MonitorError {
                                id,
                                host_id,
                                message,
                            });
                        } else {
                            let _ = event_tx.unbounded_send(SessionEvent::MonitorClosed {
                                id,
                                host_id,
                                reason: Some("Collector channel closed by the server.".into()),
                            });
                        }
                    }
                }
                if keep_channel {
                    monitor = Some(channel);
                }
            },
            _ = tokio::time::sleep_until(deadline.into()) => {
                if let Some(channel) = monitor.take() {
                    let detail = channel.stderr_tail.trim().to_string();
                    let _ = channel.exec.close().await;
                    let _ = event_tx.unbounded_send(SessionEvent::MonitorError {
                        id,
                        host_id,
                        message: if detail.is_empty() {
                            "No monitoring data arrived. Agentless monitoring needs a Linux server with sh, awk and df; the terminal is unaffected.".into()
                        } else {
                            format!("Monitoring collector did not start: {detail}")
                        },
                    });
                }
            },
            cmd = cmd_rx.next() => match cmd {
                Some(SessionCmd::Input(bytes)) => {
                    if pty.write(&bytes).await.is_err() {
                        close_reason = Some("Connection lost while sending input.".into());
                        break 'session;
                    }
                }
                Some(SessionCmd::Resize(cols, rows)) => {
                    let _ = pty.resize(cols, rows).await;
                }
                Some(SessionCmd::StartMonitor) => {
                    if let Some(old) = monitor.take() {
                        let _ = old.exec.close().await;
                    }
                    match start_collector(&connection).await {
                        Ok(channel) => monitor = Some(channel),
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::MonitorError {
                                id,
                                host_id,
                                message,
                            });
                        }
                    }
                }
                Some(SessionCmd::StopMonitor) => {
                    if let Some(old) = monitor.take() {
                        let _ = old.exec.close().await;
                    }
                }
                Some(SessionCmd::Close) | None => {
                    // Tab closed / vault locked / user disconnect:
                    // tear down promptly and say so. Closing the exec
                    // channel and the connection ends the collector
                    // process on the server.
                    if let Some(old) = monitor.take() {
                        let _ = old.exec.close().await;
                    }
                    let _ = pty.close().await;
                    close_reason = None;
                    break 'session;
                }
            },
        }
    }
    if let Some(old) = monitor.take() {
        let _ = old.exec.close().await;
    }
    let _ = connection.disconnect().await;
    let _ = event_tx.unbounded_send(SessionEvent::Closed {
        id,
        reason: close_reason,
    });
}
