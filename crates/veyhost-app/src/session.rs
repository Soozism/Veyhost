//! Real SSH terminal sessions: worker tasks on a dedicated Tokio
//! runtime, events back to the UI thread.
//!
//! Threading contract (rust-ui / gpui skills): all network I/O happens
//! on Tokio worker threads; the UI thread only renders snapshots and
//! applies events. Every session has an operation id; events for a
//! closed/superseded session are ignored by the shell. Dropping a
//! session (tab close, vault lock) closes its command
//! channel, which cancels the worker and tears the connection down.
//!
//! Docker (Stage E containers issue #16; Stage F images/volumes/
//! networks/Compose issues #17/#18) also rides the same
//! connection: the daemon's Unix socket is forwarded through a
//! `direct-streamlocal` channel per Engine API request (see
//! `veyhost-docker`), so no Docker TCP port is ever opened and
//! jump hosts work unchanged. Container exec opens a terminal
//! tab whose input/output is forwarded to the owner session's
//! worker. Pull progress and aggregated Compose logs stream back
//! as events; nothing blocks the UI thread.
//!
//! Ops pages (Services #14, Logs #15, Network #19), the Files/Git
//! tab (#122, server git over exec channels) and snippet runs
//! (#8) also ride the same connection: one exec channel per fetch /
//! action / run, scripts on stdin via `exec sh` exactly like the
//! collector, parsing on the worker task. Log follow is a streaming
//! exec channel the shell can stop; nothing here installs or writes
//! anything on the server.
//!
//! Local terminal (Stage 4, issue #5): the system shell in a real
//! PTY (`veyhost_terminal::local`, ConPTY on Windows). It uses the
//! same session/tab/pane machinery as SSH shells — input, resize,
//! splits, broadcast, search and recording all work identically —
//! but has no host, no connection and no monitor/files/docker
//! channels; `host_id` is `Uuid::nil()` and never matches a host.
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
use veyhost_docker::{
    BoxStream, ComposeAction, ContainerAction, ContainerInspect, ContainerSummary, DockerClient,
    DockerError, EngineInfo, EngineVersion, ImageInspect, ImageSummary, LogOptions, NetworkSummary,
    PrefixedLogLine, PullProgress, StreamFactory, VolumeSummary, discover_cached, discovery_script,
    mark_image_usage, mark_network_usage, mark_volume_usage, parse_discovery,
};
use veyhost_monitor::{COLLECTOR_COMMAND, ParseError, Sample, collector_script_bytes};
use veyhost_ops::git::{GitAction, GitDiscovery, GitSnapshot};
use veyhost_ops::logs::{LogEntry, LogFailure, LogQuery};
use veyhost_ops::network::NetworkSnapshot;
use veyhost_ops::services::{ServiceAction, ServicesSnapshot};
use veyhost_sftp::{
    ConflictDecision, ConflictInfo, ConflictResolver, Direction, FileEntry, SftpClient,
    TransferControl, TransferOutcome, TransferProgress, TransferSpec,
};
use veyhost_ssh::{
    ConnectLog, ConnectParams, ExecEvent, ExecSession, HostKeyPrompt, HostKeyVerifier, PtyEvent,
    SshConnection, SshError,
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
    /// Open the SFTP subsystem (first use) and list the remote
    /// home directory. `op` is the files operation id; stale
    /// listings are ignored by the shell.
    FilesOpen {
        op: u64,
    },
    /// List one remote directory.
    FilesList {
        op: u64,
        path: String,
    },
    /// One remote mutation (mkdir/rename/delete/chmod).
    FilesOp {
        kind: FilesOpKind,
    },
    /// Run a transfer job on its own task over the SFTP session;
    /// terminal and monitoring stay responsive. Pause/cancel ride
    /// the shared control; conflicts come back as events.
    TransferStart {
        job: u64,
        spec: TransferSpec,
        control: Arc<TransferControl>,
    },
    /// Hand out a clone of this session's SFTP client (opening
    /// the subsystem on first use) so a server->server transfer
    /// (issue #124) can stream between two sessions' clients.
    /// The client is a multiplexed handle; the session keeps
    /// owning the connection and its teardown.
    SftpClient {
        reply: oneshot::Sender<Result<SftpClient, String>>,
    },
    /// Download a remote file to a temp copy, open it in the
    /// system editor, re-upload on every save.
    EditStart {
        edit: u64,
        remote_path: String,
    },
    EditStop {
        edit: u64,
    },
    /// In-app editor (issue #123): download a remote file as
    /// capped text over SFTP. `op` is the files operation id;
    /// the shell routes the result by op (the workspace may be
    /// using this host as its SFTP peer).
    EditorLoad {
        op: u64,
        remote_path: String,
    },
    /// In-app editor save: write the buffer back over SFTP
    /// (truncate-in-place, preserving mode/symlink target).
    EditorSave {
        op: u64,
        remote_path: String,
        contents: String,
    },
    /// Fetch daemon info + container list/stats. `op` is the
    /// docker operation id; stale snapshots are ignored.
    DockerRefresh {
        op: u64,
    },
    DockerAction {
        op: u64,
        container_id: String,
        container_name: String,
        action: ContainerAction,
    },
    DockerInspect {
        op: u64,
        container_id: String,
    },
    /// Fetch images + volumes + networks with in-use marking
    /// (Stage F). Separate from the 2s container poll: resource
    /// lists change rarely and each is its own SSH channel.
    DockerResourcesRefresh {
        op: u64,
    },
    /// One Stage F mutation (remove/prune/create/Compose
    /// lifecycle). The shell confirmed destructive ones already.
    DockerResourceAction {
        op: u64,
        action: DockerResourceAction,
    },
    /// Inspect one image/volume/network for the inspector pane.
    DockerInspectResource {
        op: u64,
        kind: DockerInspectKind,
        resource_id: String,
    },
    /// Pull one image, streaming progress events.
    DockerPullImage {
        op: u64,
        reference: String,
    },
    /// Pull every distinct image of a Compose project/service.
    DockerComposePull {
        op: u64,
        label: String,
        containers: Vec<ContainerSummary>,
    },
    /// Start streaming logs (replaces any current log stream on
    /// this connection). Targets are `(container_id, prefix)`;
    /// one target with an empty prefix is a plain container log,
    /// several are aggregated Compose logs.
    DockerLogs {
        op: u64,
        targets: Vec<(String, String)>,
        options: LogOptions,
    },
    DockerLogsStop,
    /// Open `/bin/sh` inside a container as terminal session
    /// `exec_session` (the shell created that tab already).
    DockerExecOpen {
        exec_session: u64,
        container_id: String,
        container_name: String,
        cols: u32,
        rows: u32,
    },
    DockerExecInput {
        exec_session: u64,
        bytes: Vec<u8>,
    },
    DockerExecResize {
        exec_session: u64,
        cols: u32,
        rows: u32,
    },
    DockerExecClose {
        exec_session: u64,
    },
    /// Fetch one ops page (Logs/Network/Services) over an exec
    /// channel. A `follow: true` log query replaces any current
    /// log stream on this connection and streams entries as
    /// events; the others are one-shot captures parsed on the
    /// worker. `op` is the ops operation id; stale results are
    /// ignored by the shell.
    OpsFetch {
        op: u64,
        kind: OpsFetchKind,
    },
    /// Stop the log follow stream on this connection, if any.
    OpsLogsStop,
    /// One systemctl action (the shell confirmed it already,
    /// with the consequence named).
    ServiceAction {
        op: u64,
        action: ServiceAction,
        unit: String,
    },
    /// Run one expanded snippet command, capturing stdout,
    /// stderr and the exit code (bounded, with a timeout).
    SnippetRun {
        op: u64,
        command: String,
    },
    /// Git tab read (issue #122): discover repositories under a
    /// folder, or snapshot one repository. Scripts on stdin via
    /// `exec sh -s -- '<path>'`, parsed on the worker.
    GitFetch {
        op: u64,
        kind: GitFetchKind,
    },
    /// One mutating Git action (the shell confirmed the
    /// destructive ones already, with the consequence named).
    GitRun {
        op: u64,
        action: GitAction,
    },
    /// Start a saved tunnel rule over this connection.
    TunnelStart {
        rule: veyhost_core::TunnelRule,
    },
    TunnelStop {
        rule_id: Uuid,
    },
    /// Report live traffic counters for running tunnels.
    TunnelStatsPoll,
    Close,
}

/// Which ops page an [`SessionCmd::OpsFetch`] loads.
pub enum OpsFetchKind {
    Logs(LogQuery),
    Network,
    Services,
}

/// Which Git read an [`SessionCmd::GitFetch`] runs (issue #122).
pub enum GitFetchKind {
    Discover { root: String },
    Snapshot { repo: String },
}

/// One finished (non-follow) journal query: the entries plus the
/// classified failure when there were none worth showing
/// (`NoEntries` is an empty success, not an error).
pub struct LogsOutcome {
    pub entries: Vec<LogEntry>,
    pub failure: Option<LogFailure>,
    /// journalctl stderr worth showing beside partial entries
    /// (e.g. "not seeing messages from other users").
    pub hint: Option<String>,
}

/// One finished snippet run. Output is capped; `truncated` says
/// the cap cut it, `timed_out` that the timeout killed the wait
/// (partial output is still shown, labelled).
pub struct SnippetOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
}

/// One daemon snapshot for the Docker tab.
pub struct DockerSnapshot {
    pub engine: EngineVersion,
    pub socket_path: String,
    pub info: EngineInfo,
    pub containers: Vec<ContainerSummary>,
}

/// Images/volumes/networks with in-use marking (Stage F).
pub struct DockerResources {
    pub images: Vec<ImageSummary>,
    pub volumes: Vec<VolumeSummary>,
    pub networks: Vec<NetworkSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerInspectKind {
    Image,
    Volume,
    Network,
}

pub enum DockerInspectPayload {
    Image(Box<ImageInspect>),
    Volume(Box<VolumeSummary>),
    Network(Box<NetworkSummary>),
}

/// Stage F mutations executed on the session worker. Destructive
/// ones were confirmed in the UI with their consequences named;
/// prune previews were shown before this is ever sent.
pub enum DockerResourceAction {
    RemoveImage {
        reference: String,
        label: String,
    },
    PruneImages {
        all_unused: bool,
    },
    CreateVolume {
        name: String,
        driver: String,
    },
    RemoveVolume {
        name: String,
    },
    PruneVolumes,
    CreateNetwork {
        name: String,
        driver: String,
        internal: bool,
        subnet: Option<String>,
    },
    RemoveNetwork {
        id: String,
        name: String,
    },
    PruneNetworks,
    /// Compose up/down/restart over existing containers.
    /// `project_networks` are `(id, name)` pairs removed after a
    /// project-level down (volumes are always kept).
    Compose {
        label: String,
        containers: Vec<ContainerSummary>,
        action: ComposeAction,
        project_networks: Vec<(String, String)>,
    },
}

/// Remote file mutations, executed off the UI thread.
pub enum FilesOpKind {
    Mkdir { path: String },
    Rename { old: String, new: String },
    Delete { paths: Vec<String> },
    Chmod { path: String, mode: u32 },
}

/// Local file operations, executed on a blocking worker via
/// [`run_local_files_op`] (the local pane works even while the
/// host is disconnected).
pub enum LocalFilesOp {
    List { path: String },
    Mkdir { path: String },
    Rename { old: String, new: String },
    Delete { paths: Vec<String> },
    Chmod { path: String, mode: u32 },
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
    /// One connection-progress line for the connecting screen's
    /// log (issue #119). Stages only, never secrets.
    ConnectLog {
        id: u64,
        line: String,
    },
    Connected {
        id: u64,
    },
    /// Tunnel started (Ok(listen)) / failed / stopped (Err) /
    /// traffic counters, for the Tunnels page.
    TunnelState {
        rule_id: Uuid,
        result: Result<String, String>,
    },
    TunnelStats {
        rule_id: Uuid,
        bytes_up: u64,
        bytes_down: u64,
        connections: u64,
        active: u64,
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
    /// Remote directory listing (also the FilesOpen home listing).
    FilesList {
        id: u64,
        host_id: Uuid,
        op: u64,
        path: String,
        result: Result<Vec<FileEntry>, String>,
    },
    /// A remote mutation finished; `message` is the success
    /// summary or the classified error. The shell refreshes the
    /// remote pane either way, so partial effects are visible.
    FilesOpDone {
        id: u64,
        host_id: Uuid,
        message: Result<String, String>,
    },
    /// Local listing/mutation finished (no session id: the local
    /// pane is independent of the connection).
    LocalFilesList {
        host_id: Uuid,
        op: u64,
        path: String,
        result: Result<Vec<FileEntry>, String>,
    },
    LocalFilesOpDone {
        host_id: Uuid,
        message: Result<String, String>,
    },
    TransferProgress {
        job: u64,
        progress: TransferProgress,
    },
    /// The transfer worker waits on `reply`; dropping it (vault
    /// lock, disconnect) counts as Skip, the safe decision.
    TransferConflict {
        job: u64,
        info: ConflictInfo,
        reply: oneshot::Sender<(ConflictDecision, bool)>,
    },
    TransferDone {
        host_id: Uuid,
        job: u64,
        outcome: TransferOutcome,
    },
    /// Remote-edit lifecycle: opened, saved back, failed, stopped.
    EditStatus {
        host_id: Uuid,
        edit: u64,
        message: String,
        finished: bool,
    },
    /// In-app editor load finished (issue #123): the capped
    /// text, or why it was refused (too large / binary / …).
    EditorLoaded {
        op: u64,
        path: String,
        result: Result<String, String>,
    },
    /// In-app editor save finished (issue #123).
    EditorSaved {
        op: u64,
        path: String,
        result: Result<(), String>,
    },
    DockerSnapshot {
        id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<DockerSnapshot>, String>,
    },
    /// The Docker socket path for this host changed (issue #120):
    /// `Some(path)` after a re-discovery found a new socket,
    /// `None` when re-discovery found nothing answering and the
    /// cached path is stale. The shell records it in the encrypted
    /// vault (saving only on an actual change) so the next
    /// reconnect goes straight to the socket. Never sent when the
    /// cached path simply answered again.
    DockerSocketPath {
        host_id: Uuid,
        path: Option<String>,
    },
    DockerActionDone {
        id: u64,
        host_id: Uuid,
        op: u64,
        message: Result<String, String>,
    },
    DockerInspect {
        id: u64,
        host_id: Uuid,
        op: u64,
        container_id: String,
        result: Result<Box<ContainerInspect>, String>,
    },
    DockerResources {
        id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<DockerResources>, String>,
    },
    DockerResourceDone {
        id: u64,
        host_id: Uuid,
        op: u64,
        message: Result<String, String>,
    },
    DockerInspectResource {
        id: u64,
        host_id: Uuid,
        op: u64,
        kind: DockerInspectKind,
        resource_id: String,
        result: Result<Box<DockerInspectPayload>, String>,
    },
    DockerPullProgress {
        id: u64,
        host_id: Uuid,
        op: u64,
        label: String,
        progress: PullProgress,
    },
    DockerPullDone {
        id: u64,
        host_id: Uuid,
        op: u64,
        message: Result<String, String>,
    },
    DockerLogLine {
        id: u64,
        host_id: Uuid,
        op: u64,
        line: PrefixedLogLine,
    },
    DockerLogsEnded {
        id: u64,
        host_id: Uuid,
        op: u64,
        error: Option<String>,
    },
    /// One daemon event (container start/die/…), shown as the
    /// last-event chip and used to refresh the list promptly.
    DockerDaemonEvent {
        id: u64,
        host_id: Uuid,
        label: String,
    },
    /// One finished (non-follow) journal query.
    OpsLogs {
        id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<LogsOutcome>, String>,
    },
    /// One entry from a following journal stream (backlog first,
    /// then live entries as journalctl emits them).
    OpsLogEntry {
        id: u64,
        host_id: Uuid,
        op: u64,
        entry: LogEntry,
    },
    /// The follow stream ended (server closed it, journalctl
    /// exited, or it failed to start). `failure` classifies an
    /// empty/failed start; a user stop aborts the task and
    /// produces no event.
    OpsLogStreamEnded {
        id: u64,
        host_id: Uuid,
        op: u64,
        failure: Option<LogFailure>,
        error: Option<String>,
    },
    OpsNetwork {
        id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<NetworkSnapshot>, String>,
    },
    OpsServices {
        id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<ServicesSnapshot>, String>,
    },
    ServiceActionDone {
        id: u64,
        host_id: Uuid,
        op: u64,
        unit: String,
        action: ServiceAction,
        message: Result<String, String>,
    },
    SnippetRunDone {
        id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<SnippetOutput>, String>,
    },
    /// Discovered repositories under a folder (issue #122).
    GitDiscovery {
        id: u64,
        host_id: Uuid,
        op: u64,
        root: String,
        result: Result<Box<GitDiscovery>, String>,
    },
    /// One repository snapshot (issue #122). `repo` is the folder
    /// that was probed; the snapshot's `root` is the worktree top.
    GitSnapshot {
        id: u64,
        host_id: Uuid,
        op: u64,
        repo: String,
        result: Result<Box<GitSnapshot>, String>,
    },
    /// A Git action finished; `message` is git's own summary or
    /// the classified failure. The shell refreshes the snapshot
    /// either way, so partial effects are visible.
    GitActionDone {
        id: u64,
        host_id: Uuid,
        op: u64,
        action: GitAction,
        message: Result<String, String>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// A real SSH shell on its own connection (owns monitor,
    /// files and docker channels for its host).
    Shell,
    /// `/bin/sh` inside a container, forwarded through the owner
    /// shell session's connection. Never an owner itself.
    ContainerExec,
    /// The system shell in a local PTY. No host, no connection.
    Local,
}

/// One terminal session as the UI owns it. The emulator state lives
/// here (UI thread); the worker only moves bytes.
pub struct TermSession {
    pub kind: SessionKind,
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
    /// Connection-progress lines for the connecting screen
    /// (issue #119), oldest first, elapsed-prefixed, capped.
    pub connect_log: Vec<String>,
    /// When this attempt started; drives the progress line and
    /// the log's elapsed prefixes.
    pub connect_started: Instant,
    /// "Show logs" expanded on the connecting screen. The error
    /// state always shows the log regardless.
    pub show_connect_logs: bool,
    /// Output bytes waiting to be fed to the emulator. The shell
    /// feeds at most 256 KiB per frame (audit section 2.3) so a
    /// flooding remote cannot lock input; the rest drains on the
    /// ticker. Bounded by the worker channel in practice; a hard
    /// cap drops oldest scrollback-bound bytes rather than OOM.
    pub pending_output: Vec<u8>,
    /// OSC 133 shell integration state (prompt/command marks).
    pub osc133: veyhost_terminal::osc133::Osc133Scanner,
    pub shell_integration: veyhost_terminal::osc133::ShellIntegration,
    cmd_tx: mpsc::UnboundedSender<SessionCmd>,
}

/// Cap on stored connection-log lines: a handful of stages per
/// hop is normal; the cap only guards a pathological server.
pub(crate) const MAX_CONNECT_LOG_LINES: usize = 100;

impl TermSession {
    /// Append one connection-log line with its elapsed prefix,
    /// dropping the oldest lines past the cap.
    pub fn push_connect_log(&mut self, line: &str) {
        let elapsed = self.connect_started.elapsed().as_secs_f32();
        self.connect_log.push(format!("[{elapsed:>5.1}s] {line}"));
        if self.connect_log.len() > MAX_CONNECT_LOG_LINES {
            let excess = self.connect_log.len() - MAX_CONNECT_LOG_LINES;
            self.connect_log.drain(..excess);
        }
    }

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

    pub fn files_open(&self, op: u64) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::FilesOpen { op });
    }

    pub fn files_list(&self, op: u64, path: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::FilesList { op, path });
    }

    pub fn files_op(&self, kind: FilesOpKind) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::FilesOp { kind });
    }

    pub fn transfer_start(&self, job: u64, spec: TransferSpec, control: Arc<TransferControl>) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::TransferStart { job, spec, control });
    }

    /// Ask the worker for its SFTP client handle (issue #124
    /// peer transfer). Resolves Err when the session is gone or
    /// the server has no SFTP subsystem.
    pub fn request_sftp_client(&self) -> oneshot::Receiver<Result<SftpClient, String>> {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .unbounded_send(SessionCmd::SftpClient { reply })
            .is_err()
        {
            // Receiver resolves as cancelled; caller reports it.
        }
        rx
    }

    pub fn edit_start(&self, edit: u64, remote_path: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::EditStart { edit, remote_path });
    }

    pub fn edit_stop(&self, edit: u64) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::EditStop { edit });
    }

    pub fn editor_load(&self, op: u64, remote_path: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::EditorLoad { op, remote_path });
    }

    pub fn editor_save(&self, op: u64, remote_path: String, contents: String) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::EditorSave {
            op,
            remote_path,
            contents,
        });
    }

    pub fn docker_refresh(&self, op: u64) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::DockerRefresh { op });
    }

    pub fn docker_action(
        &self,
        op: u64,
        container_id: String,
        container_name: String,
        action: ContainerAction,
    ) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::DockerAction {
            op,
            container_id,
            container_name,
            action,
        });
    }

    pub fn docker_inspect(&self, op: u64, container_id: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::DockerInspect { op, container_id });
    }

    pub fn docker_resources_refresh(&self, op: u64) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::DockerResourcesRefresh { op });
    }

    pub fn docker_resource_action(&self, op: u64, action: DockerResourceAction) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::DockerResourceAction { op, action });
    }

    pub fn docker_inspect_resource(&self, op: u64, kind: DockerInspectKind, resource_id: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::DockerInspectResource {
                op,
                kind,
                resource_id,
            });
    }

    pub fn docker_pull_image(&self, op: u64, reference: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::DockerPullImage { op, reference });
    }

    pub fn docker_compose_pull(&self, op: u64, label: String, containers: Vec<ContainerSummary>) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::DockerComposePull {
            op,
            label,
            containers,
        });
    }

    pub fn docker_logs(&self, op: u64, targets: Vec<(String, String)>, options: LogOptions) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::DockerLogs {
            op,
            targets,
            options,
        });
    }

    pub fn docker_logs_stop(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::DockerLogsStop);
    }

    pub fn ops_fetch(&self, op: u64, kind: OpsFetchKind) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::OpsFetch { op, kind });
    }

    pub fn ops_logs_stop(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::OpsLogsStop);
    }

    pub fn service_action(&self, op: u64, action: ServiceAction, unit: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::ServiceAction { op, action, unit });
    }

    pub fn snippet_run(&self, op: u64, command: String) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::SnippetRun { op, command });
    }

    pub fn git_fetch(&self, op: u64, kind: GitFetchKind) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::GitFetch { op, kind });
    }

    pub fn git_run(&self, op: u64, action: GitAction) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::GitRun { op, action });
    }

    pub fn tunnel_start(&self, rule: veyhost_core::TunnelRule) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::TunnelStart { rule });
    }

    pub fn tunnel_stop(&self, rule_id: Uuid) {
        let _ = self
            .cmd_tx
            .unbounded_send(SessionCmd::TunnelStop { rule_id });
    }

    pub fn tunnel_stats_poll(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::TunnelStatsPoll);
    }

    pub fn request_close(&self) {
        let _ = self.cmd_tx.unbounded_send(SessionCmd::Close);
    }

    pub fn cmd_sender(&self) -> mpsc::UnboundedSender<SessionCmd> {
        self.cmd_tx.clone()
    }

    pub fn is_shell(&self) -> bool {
        self.kind == SessionKind::Shell
    }

    pub fn is_local(&self) -> bool {
        self.kind == SessionKind::Local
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

pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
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
/// jump hosts first, the target last. `docker_socket_path` is the
/// host record's cached Docker/Podman socket (issue #120), tried
/// before any discovery probe. Returns the UI-side session.
#[allow(clippy::too_many_arguments)]
pub fn spawn_session(
    id: u64,
    host_id: Uuid,
    host_name: String,
    address_label: String,
    hops: Vec<ConnectParams>,
    docker_socket_path: Option<String>,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let (cmd_tx, cmd_rx) = mpsc::unbounded::<SessionCmd>();
    let mut session = TermSession {
        kind: SessionKind::Shell,
        id,
        host_id,
        host_name,
        address_label: address_label.clone(),
        state: SessionState::Connecting,
        term: Terminal::new(cols as usize, rows as usize),
        title: None,
        exit_status: None,
        connected_at: None,
        connect_log: Vec::new(),
        connect_started: Instant::now(),
        show_connect_logs: false,
        pending_output: Vec::new(),
        osc133: veyhost_terminal::osc133::Osc133Scanner::new(),
        shell_integration: veyhost_terminal::osc133::ShellIntegration::default(),
        cmd_tx,
    };
    session.push_connect_log(&format!("Connecting to {address_label}..."));
    runtime().spawn(run_session(
        id,
        host_id,
        hops,
        docker_socket_path,
        cols,
        rows,
        cmd_rx,
        event_tx,
    ));
    session
}

/// Start a container-exec terminal tab. The tab itself has no
/// connection: a forwarder task translates its input/resize/close
/// into owner-session commands, and the owner worker streams the
/// exec output back as ordinary session events for `id`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_exec_session(
    id: u64,
    host_id: Uuid,
    host_name: String,
    container_id: String,
    container_name: String,
    owner_cmd_tx: mpsc::UnboundedSender<SessionCmd>,
    cols: u32,
    rows: u32,
) -> TermSession {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded::<SessionCmd>();
    let session = TermSession {
        kind: SessionKind::ContainerExec,
        id,
        host_id,
        host_name,
        address_label: format!("container {container_name}"),
        state: SessionState::Connecting,
        term: Terminal::new(cols as usize, rows as usize),
        title: Some(format!("{container_name} · sh")),
        exit_status: None,
        connected_at: None,
        connect_log: Vec::new(),
        connect_started: Instant::now(),
        show_connect_logs: false,
        pending_output: Vec::new(),
        osc133: veyhost_terminal::osc133::Osc133Scanner::new(),
        shell_integration: veyhost_terminal::osc133::ShellIntegration::default(),
        cmd_tx,
    };
    let _ = owner_cmd_tx.unbounded_send(SessionCmd::DockerExecOpen {
        exec_session: id,
        container_id,
        container_name,
        cols,
        rows,
    });
    runtime().spawn(async move {
        use futures::StreamExt as _;
        while let Some(cmd) = cmd_rx.next().await {
            let forwarded = match cmd {
                SessionCmd::Input(bytes) => SessionCmd::DockerExecInput {
                    exec_session: id,
                    bytes,
                },
                SessionCmd::Resize(cols, rows) => SessionCmd::DockerExecResize {
                    exec_session: id,
                    cols,
                    rows,
                },
                SessionCmd::Close => SessionCmd::DockerExecClose { exec_session: id },
                _ => continue,
            };
            if owner_cmd_tx.unbounded_send(forwarded).is_err() {
                break;
            }
        }
        let _ = owner_cmd_tx.unbounded_send(SessionCmd::DockerExecClose { exec_session: id });
    });
    session
}

/// Start a local terminal session: system shell in a PTY, output
/// pumped by a blocking reader thread, input/resize/close handled
/// on the session runtime like every other session. A spawn failure
/// lands as a `Failed` event on the tab (honest state, content
/// preserved), never a panic or a silent dead tab.
pub fn spawn_local_session(
    id: u64,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded::<SessionCmd>();
    let (_, shell_name) = veyhost_terminal::local::default_shell();
    let session = TermSession {
        kind: SessionKind::Local,
        id,
        host_id: Uuid::nil(),
        host_name: "Local terminal".to_string(),
        address_label: format!("local · {shell_name}"),
        state: SessionState::Connecting,
        term: Terminal::new(cols as usize, rows as usize),
        title: None,
        exit_status: None,
        connected_at: None,
        connect_log: Vec::new(),
        connect_started: Instant::now(),
        show_connect_logs: false,
        pending_output: Vec::new(),
        osc133: veyhost_terminal::osc133::Osc133Scanner::new(),
        shell_integration: veyhost_terminal::osc133::ShellIntegration::default(),
        cmd_tx,
    };
    runtime().spawn(async move {
        use futures::StreamExt as _;
        use std::io::{Read as _, Write as _};
        let mut pty = match veyhost_terminal::local::spawn_local_shell(cols, rows) {
            Ok(pty) => pty,
            Err(message) => {
                let _ = event_tx.unbounded_send(SessionEvent::Failed { id, message });
                return;
            }
        };
        let _ = event_tx.unbounded_send(SessionEvent::Connected { id });
        // Blocking PTY reads live on their own thread; the runtime
        // task only forwards commands and the EOF/exit signal.
        let (output_tx, mut output_rx) = mpsc::unbounded::<Vec<u8>>();
        let mut reader = std::mem::replace(
            &mut pty.reader,
            Box::new(std::io::empty()) as Box<dyn std::io::Read + Send>,
        );
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if output_tx.unbounded_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut writer = std::mem::replace(
            &mut pty.writer,
            Box::new(std::io::sink()) as Box<dyn std::io::Write + Send>,
        );
        let reason = loop {
            tokio::select! {
                output = output_rx.next() => match output {
                    Some(bytes) => {
                        if event_tx
                            .unbounded_send(SessionEvent::Output { id, bytes })
                            .is_err()
                        {
                            break None;
                        }
                    }
                    None => break Some("Local shell exited.".to_string()),
                },
                cmd = cmd_rx.next() => match cmd {
                    Some(SessionCmd::Input(bytes)) => {
                        if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                            break Some("Local shell exited.".to_string());
                        }
                    }
                    Some(SessionCmd::Resize(cols, rows)) => pty.resize(cols, rows),
                    Some(SessionCmd::Close) | None => break None,
                    // Monitor/files/docker/ops commands never target a
                    // local session (no host); ignore defensively.
                    Some(_) => {}
                },
            }
        };
        pty.kill();
        if let Some(reason) = reason {
            let _ = event_tx.unbounded_send(SessionEvent::Closed {
                id,
                reason: Some(reason),
            });
        }
    });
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

/// Make collector stderr safe to show in the UI: drop carriage
/// returns and other control characters (a stray `\r` in rendered
/// text overlaps the line it sits on — exactly what the CRLF
/// collector failure produced), keep line breaks for the Monitor
/// error card, and trim blank edges. The status bar additionally
/// collapses this to one truncated line.
/// Keep only the last `max` bytes of a remote stderr tail
/// (issue #60). The cut must land on a char boundary: stderr is
/// attacker/server-controlled UTF-8 (via `from_utf8_lossy`), and
/// draining at a raw byte offset inside a multi-byte char panics.
fn trim_stderr_tail(tail: &mut String, max: usize) {
    if tail.len() > max {
        let mut cut = tail.len() - max;
        while cut < tail.len() && !tail.is_char_boundary(cut) {
            cut += 1;
        }
        tail.drain(..cut);
    }
}

fn sanitize_collector_stderr(raw: &str) -> String {
    raw.chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

async fn start_collector(connection: &SshConnection) -> Result<MonitorChannel, String> {
    let exec = connection.open_exec(COLLECTOR_COMMAND).await.map_err(|e| {
        format!(
            "Could not open the monitoring channel: {}",
            e.user_message()
        )
    })?;
    // Normalized bytes, never the raw embed: a CRLF checkout would
    // otherwise send \r to the server's sh and kill the collector.
    exec.write(&collector_script_bytes()).await.map_err(|e| {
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
    docker_socket_path: Option<String>,
    cols: u32,
    rows: u32,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCmd>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(UiVerifier {
        session_id: id,
        event_tx: event_tx.clone(),
    });
    // Connection log (issue #119): stage lines from the SSH layer
    // ride the same event channel, so ordering against Failed /
    // Connected is exact.
    let log_tx = event_tx.clone();
    let connect_log: ConnectLog = Arc::new(move |line| {
        let _ = log_tx.unbounded_send(SessionEvent::ConnectLog { id, line });
    });
    let log = |line: String| connect_log(line);

    // Connect hop by hop; each jump connection is kept alive inside the
    // next one by connect_via_jump.
    let hop_total = hops.len();
    let mut connection: Option<SshConnection> = None;
    let mut connect_error: Option<SshError> = None;
    for (hop_index, params) in hops.into_iter().enumerate() {
        if hop_total > 1 {
            log(format!(
                "Hop {}/{}: {}@{}:{}",
                hop_index + 1,
                hop_total,
                params.username,
                params.hostname,
                params.port
            ));
        }
        let result = match connection.take() {
            None => {
                SshConnection::connect_with_log(params, verifier.clone(), Some(connect_log.clone()))
                    .await
            }
            Some(jump) => {
                SshConnection::connect_via_jump_with_log(
                    jump,
                    params,
                    verifier.clone(),
                    Some(connect_log.clone()),
                )
                .await
            }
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
            let message = e.user_message();
            log(format!("Error: {message}"));
            let _ = event_tx.unbounded_send(SessionEvent::Failed { id, message });
            return;
        }
        (None, None) => {
            let message = "No connection parameters.".to_string();
            log(format!("Error: {message}"));
            let _ = event_tx.unbounded_send(SessionEvent::Failed { id, message });
            return;
        }
    };

    // Shared: docker tasks open streamlocal channels on the same
    // connection while the PTY/monitor/SFTP keep running.
    let connection = Arc::new(connection);
    log("Opening shell channel...".into());
    let mut pty = match connection.open_pty(cols, rows).await {
        Ok(pty) => pty,
        Err(e) => {
            let message = format!(
                "Connected, but the shell could not start: {}",
                e.user_message()
            );
            log(format!("Error: {message}"));
            let _ = event_tx.unbounded_send(SessionEvent::Failed { id, message });
            let _ = connection.disconnect().await;
            return;
        }
    };
    log("Shell ready".into());
    let _ = event_tx.unbounded_send(SessionEvent::Connected { id });

    use futures::StreamExt as _;
    let mut exit_status: Option<u32> = None;
    let mut monitor: Option<MonitorChannel> = None;
    // SFTP subsystem, opened lazily on first Files use and shared
    // by listings, transfers and edits (requests multiplex by id).
    let mut sftp: Option<SftpClient> = None;
    let mut transfer_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut edit_tasks: std::collections::HashMap<u64, tokio::task::JoinHandle<()>> =
        std::collections::HashMap::new();
    // Docker client, discovered lazily on first Docker use and
    // shared by refresh/action/inspect/logs/exec tasks. The host
    // record's cached socket path (issue #120) is tried first, so
    // a reconnect normally skips the discovery probe entirely;
    // the client is cleared after a failed snapshot so the next
    // refresh re-verifies the cached socket and only re-discovers
    // when it no longer answers (daemon restarted, socket moved,
    // permissions fixed).
    let docker_client: DockerSlot = Arc::new(std::sync::Mutex::new(DockerState {
        client: None,
        info_cache: None,
        cached_socket_path: docker_socket_path,
        host_id,
        event_tx: event_tx.clone(),
    }));
    let mut docker_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut docker_logs_task: Option<tokio::task::JoinHandle<()>> = None;
    // Ops fetches/actions/snippet runs, plus the one log-follow
    // stream this connection may carry.
    let mut ops_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut ops_logs_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut docker_events_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut tunnels: std::collections::HashMap<Uuid, veyhost_ssh::tunnels::TunnelHandle> =
        std::collections::HashMap::new();
    let mut exec_inputs: std::collections::HashMap<u64, mpsc::UnboundedSender<ExecInput>> =
        std::collections::HashMap::new();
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
                        trim_stderr_tail(&mut channel.stderr_tail, 1000);
                    }
                    Some(ExecEvent::ExitStatus(code)) => {
                        channel.exit_status = Some(code);
                    }
                    Some(ExecEvent::Eof) => {}
                    Some(ExecEvent::Closed) | None => {
                        keep_channel = false;
                        if channel.samples == 0 || channel.exit_status.is_some_and(|c| c != 0) {
                            let detail = sanitize_collector_stderr(&channel.stderr_tail);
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
                    let detail = sanitize_collector_stderr(&channel.stderr_tail);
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
                Some(SessionCmd::FilesOpen { op }) => {
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            tokio::spawn(async move {
                                let result = async {
                                    let home = client.home().await?;
                                    let entries = client.list(&home).await?;
                                    Ok::<_, veyhost_sftp::SftpError>((home, entries))
                                }
                                .await;
                                let (path, result) = match result {
                                    Ok((home, entries)) => (home, Ok(entries)),
                                    Err(e) => (String::new(), Err(e.user_message())),
                                };
                                let _ = event_tx.unbounded_send(SessionEvent::FilesList {
                                    id,
                                    host_id,
                                    op,
                                    path,
                                    result,
                                });
                            });
                        }
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::FilesList {
                                id,
                                host_id,
                                op,
                                path: String::new(),
                                result: Err(message),
                            });
                        }
                    }
                }
                Some(SessionCmd::FilesList { op, path }) => {
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            tokio::spawn(async move {
                                let result = client
                                    .list(&path)
                                    .await
                                    .map_err(|e| e.user_message());
                                let _ = event_tx.unbounded_send(SessionEvent::FilesList {
                                    id,
                                    host_id,
                                    op,
                                    path,
                                    result,
                                });
                            });
                        }
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::FilesList {
                                id,
                                host_id,
                                op,
                                path,
                                result: Err(message),
                            });
                        }
                    }
                }
                Some(SessionCmd::FilesOp { kind }) => {
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            tokio::spawn(async move {
                                let message = run_files_op(&client, kind).await;
                                let _ = event_tx.unbounded_send(SessionEvent::FilesOpDone {
                                    id,
                                    host_id,
                                    message,
                                });
                            });
                        }
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::FilesOpDone {
                                id,
                                host_id,
                                message: Err(message),
                            });
                        }
                    }
                }
                Some(SessionCmd::TransferStart { job, spec, control }) => {
                    transfer_tasks.retain(|task| !task.is_finished());
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            transfer_tasks.push(tokio::spawn(async move {
                                run_transfer_job(id, host_id, job, client, spec, control, event_tx)
                                    .await;
                            }));
                        }
                        Err(message) => {
                            let mut outcome = TransferOutcome::default();
                            outcome.errors.push(veyhost_sftp::TransferFileError {
                                path: spec.dest_dir.clone(),
                                message,
                            });
                            let _ = event_tx.unbounded_send(SessionEvent::TransferDone {
                                host_id,
                                job,
                                outcome,
                            });
                        }
                    }
                }
                Some(SessionCmd::SftpClient { reply }) => {
                    let result = ensure_sftp(&connection, &mut sftp).await;
                    let _ = reply.send(result);
                }
                Some(SessionCmd::EditStart { edit, remote_path }) => {
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            if let Some(old) = edit_tasks.remove(&edit) {
                                old.abort();
                            }
                            edit_tasks.insert(
                                edit,
                                tokio::spawn(async move {
                                    run_remote_edit(
                                        id,
                                        host_id,
                                        edit,
                                        client,
                                        remote_path,
                                        event_tx,
                                    )
                                    .await;
                                }),
                            );
                        }
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::EditStatus {
                                host_id,
                                edit,
                                message,
                                finished: true,
                            });
                        }
                    }
                }
                Some(SessionCmd::EditStop { edit }) => {
                    if let Some(task) = edit_tasks.remove(&edit) {
                        task.abort();
                    }
                }
                Some(SessionCmd::EditorLoad { op, remote_path }) => {
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            tokio::spawn(async move {
                                let result = client
                                    .read_editor_text(&remote_path)
                                    .await
                                    .map_err(|e| e.user_message());
                                let _ = event_tx.unbounded_send(SessionEvent::EditorLoaded {
                                                                        op,
                                    path: remote_path,
                                    result,
                                });
                            });
                        }
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::EditorLoaded {
                                                                op,
                                path: remote_path,
                                result: Err(message),
                            });
                        }
                    }
                }
                Some(SessionCmd::EditorSave {
                    op,
                    remote_path,
                    contents,
                }) => {
                    match ensure_sftp(&connection, &mut sftp).await {
                        Ok(client) => {
                            let event_tx = event_tx.clone();
                            tokio::spawn(async move {
                                let result = client
                                    .write_editor_text(&remote_path, &contents)
                                    .await
                                    .map_err(|e| e.user_message());
                                let _ = event_tx.unbounded_send(SessionEvent::EditorSaved {
                                                                        op,
                                    path: remote_path,
                                    result,
                                });
                            });
                        }
                        Err(message) => {
                            let _ = event_tx.unbounded_send(SessionEvent::EditorSaved {
                                                                op,
                                path: remote_path,
                                result: Err(message),
                            });
                        }
                    }
                }
                Some(SessionCmd::DockerRefresh { op }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    if docker_events_task.as_ref().is_some_and(|t| t.is_finished()) {
                        docker_events_task = None;
                    }
                    let snapshot_connection = connection.clone();
                    let snapshot_slot = docker_client.clone();
                    let snapshot_event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let result = docker_snapshot(&snapshot_connection, &snapshot_slot).await;
                        let _ = snapshot_event_tx.unbounded_send(SessionEvent::DockerSnapshot {
                            id,
                            host_id,
                            op,
                            result,
                        });
                    }));
                    // Daemon events stream, started once the client
                    // exists; refreshes the list on container
                    // start/die without waiting for the poll.
                    if docker_events_task.is_none() {
                        let connection = connection.clone();
                        let slot = docker_client.clone();
                        let event_tx = event_tx.clone();
                        docker_events_task = Some(tokio::spawn(async move {
                            // Wait briefly for discovery from the
                            // refresh above; if it never succeeds
                            // this task just ends.
                            for _ in 0..50 {
                                let client = slot.lock().unwrap().client.clone();
                                if let Some(client) = client {
                                    if let Ok(mut events) = client.events().await {
                                        while let Some(event) = events.next_event().await {
                                            if event_tx
                                                .unbounded_send(SessionEvent::DockerDaemonEvent {
                                                    id,
                                                    host_id,
                                                    label: event.label(),
                                                })
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    return;
                                }
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            let _ = connection;
                        }));
                    }
                }
                Some(SessionCmd::DockerAction {
                    op,
                    container_id,
                    container_name,
                    action,
                }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let message = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            let status = client
                                .action(&container_id, action)
                                .await
                                .map_err(|e| e.user_message())?;
                            Ok::<_, String>(if status == 304 {
                                format!("{container_name} was already in that state")
                            } else {
                                format!("{} {container_name}", action.label())
                            })
                        }
                        .await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerActionDone {
                            id,
                            host_id,
                            op,
                            message,
                        });
                    }));
                }
                Some(SessionCmd::DockerInspect { op, container_id }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let result = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            client
                                .inspect(&container_id)
                                .await
                                .map(Box::new)
                                .map_err(|e| e.user_message())
                        }
                        .await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerInspect {
                            id,
                            host_id,
                            op,
                            container_id,
                            result,
                        });
                    }));
                }
                Some(SessionCmd::DockerResourcesRefresh { op }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let result = docker_resources(&connection, &slot).await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerResources {
                            id,
                            host_id,
                            op,
                            result,
                        });
                    }));
                }
                Some(SessionCmd::DockerResourceAction { op, action }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let message = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            run_docker_resource_action(&client, action).await
                        }
                        .await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerResourceDone {
                            id,
                            host_id,
                            op,
                            message,
                        });
                    }));
                }
                Some(SessionCmd::DockerInspectResource {
                    op,
                    kind,
                    resource_id,
                }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let result = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            let payload = match kind {
                                DockerInspectKind::Image => DockerInspectPayload::Image(Box::new(
                                    client
                                        .inspect_image(&resource_id)
                                        .await
                                        .map_err(|e| e.user_message())?,
                                )),
                                DockerInspectKind::Volume => {
                                    DockerInspectPayload::Volume(Box::new(
                                        client
                                            .inspect_volume(&resource_id)
                                            .await
                                            .map_err(|e| e.user_message())?,
                                    ))
                                }
                                DockerInspectKind::Network => {
                                    DockerInspectPayload::Network(Box::new(
                                        client
                                            .inspect_network(&resource_id)
                                            .await
                                            .map_err(|e| e.user_message())?,
                                    ))
                                }
                            };
                            Ok::<_, String>(Box::new(payload))
                        }
                        .await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerInspectResource {
                            id,
                            host_id,
                            op,
                            kind,
                            resource_id,
                            result,
                        });
                    }));
                }
                Some(SessionCmd::DockerPullImage { op, reference }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let message = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            let progress_tx = event_tx.clone();
                            let label = reference.clone();
                            client
                                .pull_image_to_completion(&reference, |progress| {
                                    let _ = progress_tx.unbounded_send(
                                        SessionEvent::DockerPullProgress {
                                            id,
                                            host_id,
                                            op,
                                            label: label.clone(),
                                            progress,
                                        },
                                    );
                                })
                                .await
                                .map_err(|e| e.user_message())?;
                            Ok::<_, String>(format!("Pulled {reference}"))
                        }
                        .await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerPullDone {
                            id,
                            host_id,
                            op,
                            message,
                        });
                    }));
                }
                Some(SessionCmd::DockerComposePull {
                    op,
                    label,
                    containers,
                }) => {
                    docker_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.push(tokio::spawn(async move {
                        let message = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            let progress_tx = event_tx.clone();
                            let results = client
                                .compose_pull(&containers, |image, progress| {
                                    let _ = progress_tx.unbounded_send(
                                        SessionEvent::DockerPullProgress {
                                            id,
                                            host_id,
                                            op,
                                            label: image,
                                            progress,
                                        },
                                    );
                                })
                                .await;
                            Ok::<_, String>(compose_results_summary(
                                &format!("Pull {label}"),
                                &results,
                            ))
                        }
                        .await;
                        let _ = event_tx.unbounded_send(SessionEvent::DockerPullDone {
                            id,
                            host_id,
                            op,
                            message,
                        });
                    }));
                }
                Some(SessionCmd::DockerLogs {
                    op,
                    targets,
                    options,
                }) => {
                    if let Some(old) = docker_logs_task.take() {
                        old.abort();
                    }
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_logs_task = Some(tokio::spawn(async move {
                        let error = async {
                            let client = ensure_docker(&connection, &slot).await?;
                            let mut reader = client.compose_logs(&targets, options).await;
                            while let Some(line) = reader.next_line().await {
                                if event_tx
                                    .unbounded_send(SessionEvent::DockerLogLine {
                                        id,
                                        host_id,
                                        op,
                                        line,
                                    })
                                    .is_err()
                                {
                                    return Ok(());
                                }
                            }
                            Ok::<_, String>(())
                        }
                        .await
                        .err();
                        let _ = event_tx.unbounded_send(SessionEvent::DockerLogsEnded {
                            id,
                            host_id,
                            op,
                            error,
                        });
                    }));
                }
                Some(SessionCmd::DockerLogsStop) => {
                    if let Some(old) = docker_logs_task.take() {
                        old.abort();
                    }
                }
                Some(SessionCmd::DockerExecOpen {
                    exec_session,
                    container_id,
                    container_name,
                    cols,
                    rows,
                }) => {
                    let (input_tx, input_rx) = mpsc::unbounded::<ExecInput>();
                    exec_inputs.insert(exec_session, input_tx);
                    let connection = connection.clone();
                    let slot = docker_client.clone();
                    let event_tx = event_tx.clone();
                    docker_tasks.retain(|task| !task.is_finished());
                    docker_tasks.push(tokio::spawn(async move {
                        run_container_exec(
                            exec_session,
                            container_id,
                            container_name,
                            cols,
                            rows,
                            connection,
                            slot,
                            input_rx,
                            event_tx,
                        )
                        .await;
                    }));
                }
                Some(SessionCmd::DockerExecInput {
                    exec_session,
                    bytes,
                }) => {
                    if let Some(tx) = exec_inputs.get(&exec_session) {
                        let _ = tx.unbounded_send(ExecInput::Bytes(bytes));
                    }
                }
                Some(SessionCmd::DockerExecResize {
                    exec_session,
                    cols,
                    rows,
                }) => {
                    if let Some(tx) = exec_inputs.get(&exec_session) {
                        let _ = tx.unbounded_send(ExecInput::Resize(cols, rows));
                    }
                }
                Some(SessionCmd::DockerExecClose { exec_session }) => {
                    if let Some(tx) = exec_inputs.remove(&exec_session) {
                        let _ = tx.unbounded_send(ExecInput::Close);
                    }
                }
                Some(SessionCmd::OpsFetch { op, kind }) => {
                    ops_tasks.retain(|task| !task.is_finished());
                    match kind {
                        OpsFetchKind::Logs(query) if query.follow => {
                            if let Some(old) = ops_logs_task.take() {
                                old.abort();
                            }
                            let connection = connection.clone();
                            let event_tx = event_tx.clone();
                            ops_logs_task = Some(tokio::spawn(async move {
                                run_log_follow(id, host_id, op, connection, query, event_tx)
                                    .await;
                            }));
                        }
                        kind => {
                            // A one-shot fetch supersedes a follow
                            // stream only for logs; network/services
                            // fetches leave the stream running.
                            if matches!(kind, OpsFetchKind::Logs(_))
                                && let Some(old) = ops_logs_task.take()
                            {
                                old.abort();
                            }
                            let connection = connection.clone();
                            let event_tx = event_tx.clone();
                            ops_tasks.push(tokio::spawn(async move {
                                run_ops_fetch(id, host_id, op, kind, connection, event_tx)
                                    .await;
                            }));
                        }
                    }
                }
                Some(SessionCmd::OpsLogsStop) => {
                    if let Some(old) = ops_logs_task.take() {
                        old.abort();
                    }
                }
                Some(SessionCmd::ServiceAction { op, action, unit }) => {
                    ops_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let event_tx = event_tx.clone();
                    ops_tasks.push(tokio::spawn(async move {
                        let message = run_service_action(&connection, action, &unit).await;
                        let _ = event_tx.unbounded_send(SessionEvent::ServiceActionDone {
                            id,
                            host_id,
                            op,
                            unit,
                            action,
                            message,
                        });
                    }));
                }
                Some(SessionCmd::SnippetRun { op, command }) => {
                    ops_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let event_tx = event_tx.clone();
                    ops_tasks.push(tokio::spawn(async move {
                        let result = run_snippet(&connection, &command).await;
                        let _ = event_tx.unbounded_send(SessionEvent::SnippetRunDone {
                            id,
                            host_id,
                            op,
                            result,
                        });
                    }));
                }
                Some(SessionCmd::GitFetch { op, kind }) => {
                    ops_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let event_tx = event_tx.clone();
                    ops_tasks.push(tokio::spawn(async move {
                        run_git_fetch(id, host_id, op, kind, connection, event_tx).await;
                    }));
                }
                Some(SessionCmd::GitRun { op, action }) => {
                    ops_tasks.retain(|task| !task.is_finished());
                    let connection = connection.clone();
                    let event_tx = event_tx.clone();
                    ops_tasks.push(tokio::spawn(async move {
                        let message = run_git_action(&connection, &action).await;
                        let _ = event_tx.unbounded_send(SessionEvent::GitActionDone {
                            id,
                            host_id,
                            op,
                            action,
                            message,
                        });
                    }));
                }
                Some(SessionCmd::TunnelStart { rule }) => {
                    let rule_id = rule.id;
                    if let Some(old) = tunnels.remove(&rule_id) {
                        old.stop().await;
                    }
                    match veyhost_ssh::tunnels::start_tunnel(connection.clone(), &rule).await {
                        Ok(handle) => {
                            let listen = handle.listen.clone();
                            tunnels.insert(rule_id, handle);
                            let _ = event_tx.unbounded_send(SessionEvent::TunnelState {
                                rule_id,
                                result: Ok(listen),
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.unbounded_send(SessionEvent::TunnelState {
                                rule_id,
                                result: Err(e.user_message()),
                            });
                        }
                    }
                }
                Some(SessionCmd::TunnelStop { rule_id }) => {
                    if let Some(handle) = tunnels.remove(&rule_id) {
                        handle.stop().await;
                    }
                    let _ = event_tx.unbounded_send(SessionEvent::TunnelState {
                        rule_id,
                        result: Err("stopped".into()),
                    });
                }
                Some(SessionCmd::TunnelStatsPoll) => {
                    for (rule_id, handle) in &tunnels {
                        let (bytes_up, bytes_down, connections, active) =
                            handle.stats.snapshot();
                        let _ = event_tx.unbounded_send(SessionEvent::TunnelStats {
                            rule_id: *rule_id,
                            bytes_up,
                            bytes_down,
                            connections,
                            active,
                        });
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
    // Transfers and edits die with the connection; the shell marks
    // their jobs failed/disconnected honestly instead of spinning.
    for task in transfer_tasks {
        task.abort();
    }
    for (_, task) in edit_tasks {
        task.abort();
    }
    for task in docker_tasks {
        task.abort();
    }
    if let Some(task) = docker_logs_task {
        task.abort();
    }
    if let Some(task) = docker_events_task {
        task.abort();
    }
    for task in ops_tasks {
        task.abort();
    }
    if let Some(task) = ops_logs_task {
        task.abort();
    }
    // Exec tabs die with the owner connection; their Closed event
    // comes from the exec task being aborted, so tell the shell
    // directly for any that were still open.
    for exec_session in exec_inputs.keys() {
        let _ = event_tx.unbounded_send(SessionEvent::Closed {
            id: *exec_session,
            reason: Some("Host connection closed.".into()),
        });
    }
    // Tunnels die with the connection; stop listeners and cancel
    // remote forwards before disconnecting.
    for (_, handle) in tunnels.drain() {
        handle.stop().await;
    }
    let _ = connection.disconnect().await;
    let _ = event_tx.unbounded_send(SessionEvent::Closed {
        id,
        reason: close_reason,
    });
}

// ---------- ops (Services / Logs / Network / snippets) ----------

/// Bounds for ops exec captures: a page fetch may not hang the
/// tab forever, and output caps keep a hostile/broken server from
/// flooding memory. Truncation is reported, never silent.
const OPS_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const OPS_ACTION_TIMEOUT: Duration = Duration::from_secs(30);
const SNIPPET_TIMEOUT: Duration = Duration::from_secs(60);
const OPS_CAPTURE_CAP: usize = 8 * 1024 * 1024;
const SNIPPET_CAPTURE_CAP: usize = 256 * 1024;

struct Captured {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_code: Option<i32>,
    truncated: bool,
    timed_out: bool,
}

/// Run one exec command to completion (or timeout), feeding
/// `stdin` then EOF when given — the script-delivery pattern the
/// collector uses. Output past `cap` per stream is drained and
/// discarded so the remote process still finishes and its exit
/// code stays real; `truncated` records the cut.
async fn run_exec_capture(
    connection: &SshConnection,
    command: &str,
    stdin: Option<&[u8]>,
    timeout: Duration,
    cap: usize,
) -> Result<Captured, String> {
    let mut exec = connection
        .open_exec(command)
        .await
        .map_err(|e| format!("Could not open an exec channel: {}", e.user_message()))?;
    if let Some(bytes) = stdin {
        exec.write(bytes)
            .await
            .map_err(|e| format!("Could not send the script: {}", e.user_message()))?;
    }
    let _ = exec.eof().await;
    let mut captured = Captured {
        stdout: Vec::new(),
        stderr: Vec::new(),
        exit_code: None,
        truncated: false,
        timed_out: false,
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::select! {
            event = exec.next_event() => match event {
                Some(ExecEvent::Data(bytes)) => {
                    push_capped(&mut captured.stdout, &bytes, cap, &mut captured.truncated);
                }
                Some(ExecEvent::Stderr(bytes)) => {
                    push_capped(&mut captured.stderr, &bytes, cap, &mut captured.truncated);
                }
                Some(ExecEvent::ExitStatus(code)) => {
                    captured.exit_code = Some(code as i32);
                }
                // EOF precedes the exit status on fast commands;
                // only the channel close ends the capture.
                Some(ExecEvent::Eof) => {}
                Some(ExecEvent::Closed) | None => break,
            },
            _ = tokio::time::sleep_until(deadline) => {
                captured.timed_out = true;
                let _ = exec.close().await;
                break;
            }
        }
    }
    Ok(captured)
}

fn push_capped(buffer: &mut Vec<u8>, bytes: &[u8], cap: usize, truncated: &mut bool) {
    let room = cap.saturating_sub(buffer.len());
    if bytes.len() > room {
        *truncated = true;
    }
    buffer.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

fn captured_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// One ops page fetch: build the command/script, capture, parse
/// here on the worker, send the typed result. A timeout or a
/// refused channel is an `Err` the page shows as-is.
async fn run_ops_fetch(
    id: u64,
    host_id: Uuid,
    op: u64,
    kind: OpsFetchKind,
    connection: Arc<SshConnection>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    match kind {
        OpsFetchKind::Logs(query) => {
            let result = async {
                let command =
                    veyhost_ops::logs::build_log_command(&query).map_err(|e| e.to_string())?;
                let captured = run_exec_capture(
                    &connection,
                    &command,
                    None,
                    OPS_FETCH_TIMEOUT,
                    OPS_CAPTURE_CAP,
                )
                .await?;
                if captured.timed_out {
                    return Err(format!(
                        "journalctl did not finish within {} seconds.",
                        OPS_FETCH_TIMEOUT.as_secs()
                    ));
                }
                let stdout = captured_text(&captured.stdout);
                let stderr = captured_text(&captured.stderr);
                let entries = veyhost_ops::logs::parse_log_lines(&stdout).entries;
                let failure =
                    veyhost_ops::logs::classify_log_result(&stdout, &stderr, captured.exit_code);
                let mut hint = if entries.is_empty() {
                    None
                } else {
                    let detail = sanitize_collector_stderr(&stderr);
                    (!detail.is_empty()).then_some(detail)
                };
                if captured.truncated {
                    let note = "Output was truncated at 8 MiB; narrow the filters.";
                    hint = Some(match hint {
                        Some(existing) => format!("{existing}\n{note}"),
                        None => note.to_string(),
                    });
                }
                Ok::<_, String>(Box::new(LogsOutcome {
                    entries,
                    failure,
                    hint,
                }))
            }
            .await;
            let _ = event_tx.unbounded_send(SessionEvent::OpsLogs {
                id,
                host_id,
                op,
                result,
            });
        }
        OpsFetchKind::Network => {
            let result = async {
                let captured = run_exec_capture(
                    &connection,
                    veyhost_ops::SH_EXEC_COMMAND,
                    Some(&veyhost_ops::network::network_script_bytes()),
                    OPS_FETCH_TIMEOUT,
                    OPS_CAPTURE_CAP,
                )
                .await?;
                if captured.timed_out {
                    return Err(format!(
                        "The network snapshot did not finish within {} seconds.",
                        OPS_FETCH_TIMEOUT.as_secs()
                    ));
                }
                Ok::<_, String>(Box::new(veyhost_ops::network::parse_network_output(
                    &captured_text(&captured.stdout),
                )))
            }
            .await;
            let _ = event_tx.unbounded_send(SessionEvent::OpsNetwork {
                id,
                host_id,
                op,
                result,
            });
        }
        OpsFetchKind::Services => {
            let result = async {
                let captured = run_exec_capture(
                    &connection,
                    veyhost_ops::SH_EXEC_COMMAND,
                    Some(&veyhost_ops::services::services_script_bytes()),
                    OPS_FETCH_TIMEOUT,
                    OPS_CAPTURE_CAP,
                )
                .await?;
                if captured.timed_out {
                    return Err(format!(
                        "The services snapshot did not finish within {} seconds.",
                        OPS_FETCH_TIMEOUT.as_secs()
                    ));
                }
                Ok::<_, String>(Box::new(veyhost_ops::services::parse_services_output(
                    &captured_text(&captured.stdout),
                )))
            }
            .await;
            let _ = event_tx.unbounded_send(SessionEvent::OpsServices {
                id,
                host_id,
                op,
                result,
            });
        }
    }
}

/// Streaming journal follow: backlog lines first, then live
/// entries as journalctl emits them, parsed line by line here.
/// Aborting the task (stop / tab switch / disconnect) drops the
/// exec channel, which ends journalctl on the server.
async fn run_log_follow(
    id: u64,
    host_id: Uuid,
    op: u64,
    connection: Arc<SshConnection>,
    query: LogQuery,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let mut failure: Option<LogFailure> = None;
    let mut error: Option<String> = None;
    let command = match veyhost_ops::logs::build_log_command(&query) {
        Ok(command) => command,
        Err(e) => {
            let _ = event_tx.unbounded_send(SessionEvent::OpsLogStreamEnded {
                id,
                host_id,
                op,
                failure: None,
                error: Some(e.to_string()),
            });
            return;
        }
    };
    let mut exec = match connection.open_exec(&command).await {
        Ok(exec) => exec,
        Err(e) => {
            let _ = event_tx.unbounded_send(SessionEvent::OpsLogStreamEnded {
                id,
                host_id,
                op,
                failure: None,
                error: Some(format!(
                    "Could not open the journal stream: {}",
                    e.user_message()
                )),
            });
            return;
        }
    };
    let _ = exec.eof().await;
    let mut buffer: Vec<u8> = Vec::new();
    let mut stderr_tail = String::new();
    let mut exit_code: Option<i32> = None;
    let mut sent: u64 = 0;
    loop {
        match exec.next_event().await {
            Some(ExecEvent::Data(bytes)) => {
                buffer.extend_from_slice(&bytes);
                if buffer.len() > COLLECTOR_MAX_LINE_BYTES && !buffer.contains(&b'\n') {
                    error = Some("journalctl sent an oversized line; stream stopped.".into());
                    let _ = exec.close().await;
                    break;
                }
                while let Some(pos) = buffer.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = buffer.drain(..=pos).collect();
                    let text = String::from_utf8_lossy(&line);
                    if let Some(entry) = veyhost_ops::logs::parse_log_line(&text) {
                        sent += 1;
                        if event_tx
                            .unbounded_send(SessionEvent::OpsLogEntry {
                                id,
                                host_id,
                                op,
                                entry,
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            Some(ExecEvent::Stderr(bytes)) => {
                stderr_tail.push_str(&String::from_utf8_lossy(&bytes));
                trim_stderr_tail(&mut stderr_tail, 2000);
            }
            Some(ExecEvent::ExitStatus(code)) => exit_code = Some(code as i32),
            Some(ExecEvent::Eof) => {}
            Some(ExecEvent::Closed) | None => break,
        }
    }
    if sent == 0 && error.is_none() {
        failure = veyhost_ops::logs::classify_log_result("", &stderr_tail, exit_code);
    } else if error.is_none() && exit_code.is_some_and(|code| code != 0) {
        let detail = sanitize_collector_stderr(&stderr_tail);
        error = Some(if detail.is_empty() {
            format!(
                "journalctl follow ended with status {}.",
                exit_code.unwrap_or_default()
            )
        } else {
            format!("journalctl follow ended: {detail}")
        });
    }
    let _ = event_tx.unbounded_send(SessionEvent::OpsLogStreamEnded {
        id,
        host_id,
        op,
        failure,
        error,
    });
}

/// One systemctl action. Exit 0 is reported as accepted, not as
/// proof of the final state — the shell refreshes the snapshot
/// right after, which is where the truth is read back.
async fn run_service_action(
    connection: &SshConnection,
    action: ServiceAction,
    unit: &str,
) -> Result<String, String> {
    let command = veyhost_ops::services::build_service_action_command(action, unit)
        .map_err(|e| e.to_string())?;
    let captured =
        run_exec_capture(connection, &command, None, OPS_ACTION_TIMEOUT, 64 * 1024).await?;
    if captured.timed_out {
        return Err(format!(
            "did not finish within {} seconds; check the service state before retrying",
            OPS_ACTION_TIMEOUT.as_secs()
        ));
    }
    let stderr = captured_text(&captured.stderr);
    match veyhost_ops::services::classify_service_result(&stderr, captured.exit_code) {
        None => Ok(format!(
            "{} {unit}",
            match action {
                ServiceAction::Start => "Started",
                ServiceAction::Stop => "Stopped",
                ServiceAction::Restart => "Restarted",
                ServiceAction::Enable => "Enabled",
                ServiceAction::Disable => "Disabled",
            }
        )),
        Some(veyhost_ops::services::ServiceFailure::NotSystemd) => {
            Err("systemd is not running on this host".into())
        }
        Some(veyhost_ops::services::ServiceFailure::NoPermission) => Err(
            "this login lacks permission (polkit refused); Veyhost never silently uses sudo".into(),
        ),
        Some(veyhost_ops::services::ServiceFailure::UnitNotFound(_)) => {
            Err("unit not found on this host".into())
        }
        Some(veyhost_ops::services::ServiceFailure::Unknown(message)) => Err(message),
    }
}

/// One snippet run: the user's own expanded command on an exec
/// channel, stdout/stderr/exit captured with bounds. A timeout
/// keeps the partial output and says so.
async fn run_snippet(
    connection: &SshConnection,
    command: &str,
) -> Result<Box<SnippetOutput>, String> {
    let captured = run_exec_capture(
        connection,
        command,
        None,
        SNIPPET_TIMEOUT,
        SNIPPET_CAPTURE_CAP,
    )
    .await?;
    Ok(Box::new(SnippetOutput {
        stdout: captured_text(&captured.stdout),
        stderr: captured_text(&captured.stderr),
        exit_code: captured.exit_code,
        timed_out: captured.timed_out,
        truncated: captured.truncated,
    }))
}

// ---------- Git tab (issue #122) ----------

/// Discovery walks a folder tree; a snapshot is a handful of git
/// reads. Neither may hang the tab.
const GIT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Clone/pull/push talk to a remote and move data; local actions
/// (commit/stage/switch) are fast but a huge index can crawl.
const GIT_REMOTE_TIMEOUT: Duration = Duration::from_secs(180);
const GIT_LOCAL_TIMEOUT: Duration = Duration::from_secs(60);
const GIT_SNAPSHOT_CAP: usize = 2 * 1024 * 1024;
const GIT_ACTION_CAP: usize = 256 * 1024;

/// One Git read: build the `exec sh -s -- '<path>'` command, feed
/// the script on stdin, parse here on the worker. A timeout is an
/// `Err` the tab shows as-is; git-missing / not-a-repository are
/// typed snapshot states, not errors.
async fn run_git_fetch(
    id: u64,
    host_id: Uuid,
    op: u64,
    kind: GitFetchKind,
    connection: Arc<SshConnection>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    match kind {
        GitFetchKind::Discover { root } => {
            let result = async {
                let command =
                    veyhost_ops::git::build_discover_command(&root).map_err(|e| e.to_string())?;
                let captured = run_exec_capture(
                    &connection,
                    &command,
                    Some(&veyhost_ops::git::discover_script_bytes()),
                    GIT_FETCH_TIMEOUT,
                    GIT_SNAPSHOT_CAP,
                )
                .await?;
                if captured.timed_out {
                    return Err(format!(
                        "Repository discovery under {root} did not finish within {} seconds.",
                        GIT_FETCH_TIMEOUT.as_secs()
                    ));
                }
                Ok::<_, String>(Box::new(veyhost_ops::git::parse_discover_output(
                    &captured_text(&captured.stdout),
                )))
            }
            .await;
            let _ = event_tx.unbounded_send(SessionEvent::GitDiscovery {
                id,
                host_id,
                op,
                root,
                result,
            });
        }
        GitFetchKind::Snapshot { repo } => {
            let result = async {
                let command =
                    veyhost_ops::git::build_snapshot_command(&repo).map_err(|e| e.to_string())?;
                let captured = run_exec_capture(
                    &connection,
                    &command,
                    Some(&veyhost_ops::git::snapshot_script_bytes()),
                    GIT_FETCH_TIMEOUT,
                    GIT_SNAPSHOT_CAP,
                )
                .await?;
                if captured.timed_out {
                    return Err(format!(
                        "Reading the repository at {repo} did not finish within {} seconds.",
                        GIT_FETCH_TIMEOUT.as_secs()
                    ));
                }
                Ok::<_, String>(Box::new(veyhost_ops::git::parse_snapshot_output(
                    &captured_text(&captured.stdout),
                    &repo,
                )))
            }
            .await;
            let _ = event_tx.unbounded_send(SessionEvent::GitSnapshot {
                id,
                host_id,
                op,
                repo,
                result,
            });
        }
    }
}

/// One Git action. Exit 0 is reported with git's own summary; the
/// shell refreshes the snapshot right after either way, which is
/// where the truth is read back.
async fn run_git_action(connection: &SshConnection, action: &GitAction) -> Result<String, String> {
    let command = veyhost_ops::git::build_git_action_command(action).map_err(|e| e.to_string())?;
    let timeout = match action {
        GitAction::Pull { .. }
        | GitAction::Push { .. }
        | GitAction::Fetch { .. }
        | GitAction::Clone { .. } => GIT_REMOTE_TIMEOUT,
        _ => GIT_LOCAL_TIMEOUT,
    };
    let captured = run_exec_capture(connection, &command, None, timeout, GIT_ACTION_CAP).await?;
    if captured.timed_out {
        return Err(format!(
            "{} did not finish within {} seconds; the channel was closed,              so check the repository state before retrying",
            action.label(),
            timeout.as_secs()
        ));
    }
    veyhost_ops::git::classify_git_result(
        &captured_text(&captured.stdout),
        &captured_text(&captured.stderr),
        captured.exit_code,
    )
}

/// Open the SFTP subsystem on first use. A server without SFTP
/// (subsystem refused) or a failed handshake is a classified,
/// user-facing error; the terminal/monitor are unaffected.
async fn ensure_sftp(
    connection: &SshConnection,
    slot: &mut Option<SftpClient>,
) -> Result<SftpClient, String> {
    if let Some(client) = slot {
        return Ok(client.clone());
    }
    let stream = connection.open_subsystem("sftp").await.map_err(|e| {
        format!(
            "Could not open the SFTP subsystem on this server: {}",
            e.user_message()
        )
    })?;
    let client = SftpClient::connect(stream)
        .await
        .map_err(|e| format!("SFTP handshake failed: {}", e.user_message()))?;
    *slot = Some(client.clone());
    Ok(client)
}

/// Input forwarded from a container-exec tab to its owner worker.
enum ExecInput {
    Bytes(Vec<u8>),
    Resize(u32, u32),
    Close,
}

/// Stream factory that opens one `direct-streamlocal` channel to
/// `socket_path` on the existing SSH connection per request.
fn ssh_docker_factory(
    connection: Arc<SshConnection>,
    socket_path: String,
) -> Arc<dyn StreamFactory> {
    Arc::new(move || {
        let connection = connection.clone();
        let socket_path = socket_path.clone();
        Box::pin(async move {
            let stream = connection
                .open_streamlocal(&socket_path)
                .await
                .map_err(|e| DockerError::Transport(e.user_message()))?;
            Ok(Box::pin(stream) as BoxStream)
        }) as Pin<Box<dyn Future<Output = Result<BoxStream, DockerError>> + Send>>
    })
}

/// Per-connection Docker state shared by the refresh/action/
/// inspect/logs/exec tasks. `cached_socket_path` starts as the
/// host record's persisted path (issue #120) and tracks what the
/// shell has been told to persist, so a change is reported exactly
/// once; `client` is the verified client for this connection.
struct DockerState {
    client: Option<DockerClient>,
    /// Cached `GET /info` (audit section 2.2): daemon info changes
    /// rarely, so polls reuse it for 60 s instead of opening a
    /// fresh SSH channel for it every poll.
    info_cache: Option<(Instant, veyhost_docker::EngineInfo)>,
    cached_socket_path: Option<String>,
    host_id: Uuid,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
}

type DockerSlot = Arc<std::sync::Mutex<DockerState>>;

impl DockerState {
    /// Drop the verified client after a failed fetch. The cached
    /// socket path is kept: the next `ensure_docker` re-verifies
    /// it with one `/version` and only re-discovers if that fails.
    fn invalidate_client(slot: &DockerSlot) {
        let mut state = slot.lock().unwrap();
        state.client = None;
        state.info_cache = None;
    }

    /// Record a newly discovered (or cleared) socket path in
    /// memory and tell the shell to persist it in the vault.
    /// A no-op when nothing changed, so steady-state reconnects
    /// never touch the vault.
    fn report_socket_path(slot: &DockerSlot, path: Option<String>) {
        let (event_tx, event) = {
            let mut state = slot.lock().unwrap();
            if state.cached_socket_path == path {
                return;
            }
            state.cached_socket_path = path.clone();
            (
                state.event_tx.clone(),
                SessionEvent::DockerSocketPath {
                    host_id: state.host_id,
                    path,
                },
            )
        };
        let _ = event_tx.unbounded_send(event);
    }
}

/// Get the Docker/Podman client for this connection, discovering
/// it on first use. The host's cached socket path (issue #120) is
/// verified with one `/version` over streamlocal and normally
/// answers, so a reconnect skips the exec-channel probe entirely;
/// the probe runs only with no cache or when the cached socket no
/// longer answers, and the path it finds (or its failure to find
/// one) is reported to the shell for the vault. Missing daemon,
/// permission denied and refused forwarding are distinct,
/// user-facing errors from `veyhost-docker`.
async fn ensure_docker(
    connection: &Arc<SshConnection>,
    slot: &DockerSlot,
) -> Result<DockerClient, String> {
    let cached = {
        let state = slot.lock().unwrap();
        if let Some(client) = &state.client {
            return Ok(client.clone());
        }
        state.cached_socket_path.clone()
    };
    // A cached value that is not even path-shaped (synced from
    // another device, hand-edited record) is never dialled; it is
    // treated as no cache and overwritten/cleared by the outcome.
    let cached_valid = cached
        .as_deref()
        .filter(|path| veyhost_core::valid_docker_socket_path(path));
    let probe_connection = connection.clone();
    let factory_connection = connection.clone();
    let outcome = discover_cached(
        cached_valid,
        Duration::from_secs(10),
        |path| ssh_docker_factory(factory_connection.clone(), path.to_string()),
        || async move {
            let probe_output = async {
                let mut exec = probe_connection
                    .open_exec(&discovery_script())
                    .await
                    .map_err(|e| {
                        format!(
                            "Could not probe for a Docker socket on this server: {}",
                            e.user_message()
                        )
                    })?;
                let _ = exec.eof().await;
                let mut stdout = Vec::new();
                while let Some(event) = exec.next_event().await {
                    match event {
                        ExecEvent::Data(bytes) => stdout.extend_from_slice(&bytes),
                        ExecEvent::Closed => break,
                        _ => {}
                    }
                    if stdout.len() > 64 * 1024 {
                        break;
                    }
                }
                Ok::<_, String>(stdout)
            };
            let probe_output = tokio::time::timeout(Duration::from_secs(10), probe_output)
                .await
                .map_err(|_| "Docker socket probe timed out on this server.".to_string())??;
            Ok(parse_discovery(&String::from_utf8_lossy(&probe_output)))
        },
    )
    .await;
    match outcome {
        Ok(found) => {
            if !found.from_cache {
                DockerState::report_socket_path(slot, Some(found.socket_path.clone()));
            }
            slot.lock().unwrap().client = Some(found.client.clone());
            Ok(found.client)
        }
        Err(failure) => {
            // Clear the persisted cache when re-discovery proved
            // it stale, or when it was malformed to begin with. A
            // probe that could not run keeps a well-formed cache.
            if failure.clear_cached_path || cached_valid.is_none() && cached.is_some() {
                DockerState::report_socket_path(slot, None);
            }
            Err(failure.message)
        }
    }
}

async fn docker_snapshot(
    connection: &Arc<SshConnection>,
    slot: &DockerSlot,
) -> Result<Box<DockerSnapshot>, String> {
    let client = ensure_docker(connection, slot).await?;
    let cached_info = {
        let state = slot.lock().unwrap();
        state
            .info_cache
            .as_ref()
            .filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
            .map(|(_, info)| info.clone())
    };
    let result = async {
        match cached_info {
            Some(info) => {
                let containers = client.list_with_stats().await?;
                Ok::<_, DockerError>((info, containers))
            }
            None => {
                // Concurrent: one round-trip of latency, not two.
                let (info, containers) = tokio::join!(client.info(), client.list_with_stats());
                Ok((info?, containers?))
            }
        }
    }
    .await;
    if let Ok((info, _)) = &result {
        slot.lock().unwrap().info_cache = Some((Instant::now(), info.clone()));
    }
    match result {
        Ok((info, containers)) => Ok(Box::new(DockerSnapshot {
            engine: client
                .engine()
                .cloned()
                .unwrap_or_else(|| veyhost_docker::EngineVersion {
                    kind: veyhost_docker::EngineKind::Docker,
                    version: String::new(),
                    api_version: String::new(),
                    os: String::new(),
                    arch: String::new(),
                }),
            socket_path: client.socket_path().to_string(),
            info,
            containers,
        })),
        Err(e) => {
            // Daemon may have restarted or the socket moved;
            // re-verify (and if needed re-discover) on the next
            // refresh instead of failing forever on a stale client.
            DockerState::invalidate_client(slot);
            Err(e.user_message())
        }
    }
}

/// Images + volumes + networks with in-use marking from a fresh
/// container list (Stage F). Any failure fails the whole fetch:
/// a half-marked list would misstate what prune would delete.
async fn docker_resources(
    connection: &Arc<SshConnection>,
    slot: &DockerSlot,
) -> Result<Box<DockerResources>, String> {
    let client = ensure_docker(connection, slot).await?;
    let result = async {
        let containers = client.list_containers().await?;
        let mut images = client.list_images().await?;
        let mut volumes = client.list_volumes().await?;
        let mut networks = client.list_networks().await?;
        mark_image_usage(&mut images, &containers);
        mark_volume_usage(&mut volumes, &containers);
        mark_network_usage(&mut networks, &containers);
        Ok::<_, DockerError>(Box::new(DockerResources {
            images,
            volumes,
            networks,
        }))
    }
    .await;
    match result {
        Ok(resources) => Ok(resources),
        Err(e) => {
            DockerState::invalidate_client(slot);
            Err(e.user_message())
        }
    }
}

fn compose_results_summary(title: &str, results: &[veyhost_docker::ComposeActionResult]) -> String {
    if results.is_empty() {
        return format!("{title}: nothing to do (no containers).");
    }
    let mut lines = vec![format!("{title}:")];
    for result in results {
        lines.push(format!(
            "{} {} — {}",
            if result.ok { "✓" } else { "✕" },
            result.container,
            result.message
        ));
    }
    lines.join("\n")
}

/// Execute one Stage F mutation; the returned message is the
/// exact report shown to the user (prune lists what the daemon
/// deleted, Compose lists every container's outcome).
async fn run_docker_resource_action(
    client: &DockerClient,
    action: DockerResourceAction,
) -> Result<String, String> {
    let fmt = crate::monitor::fmt_bytes;
    match action {
        DockerResourceAction::RemoveImage { reference, label } => {
            let deleted = client
                .remove_image(&reference)
                .await
                .map_err(|e| e.user_message())?;
            let mut parts = Vec::new();
            for entry in &deleted {
                if let Some(untagged) = &entry.untagged {
                    parts.push(format!("untagged {untagged}"));
                }
                if let Some(id) = &entry.deleted {
                    let short: String = id.chars().take(19).collect();
                    parts.push(format!("deleted {short}"));
                }
            }
            Ok(format!(
                "Removed image {label}: {}",
                if parts.is_empty() {
                    "done".into()
                } else {
                    parts.join(", ")
                }
            ))
        }
        DockerResourceAction::PruneImages { all_unused } => {
            let report = client
                .prune_images(all_unused)
                .await
                .map_err(|e| e.user_message())?;
            Ok(report.summary(fmt))
        }
        DockerResourceAction::CreateVolume { name, driver } => {
            let volume = client
                .create_volume(&name, &driver)
                .await
                .map_err(|e| e.user_message())?;
            Ok(format!(
                "Created volume {} ({}) at {}",
                volume.name, volume.driver, volume.mountpoint
            ))
        }
        DockerResourceAction::RemoveVolume { name } => {
            client
                .remove_volume(&name)
                .await
                .map_err(|e| e.user_message())?;
            Ok(format!("Removed volume {name} and its data"))
        }
        DockerResourceAction::PruneVolumes => {
            let report = client.prune_volumes().await.map_err(|e| e.user_message())?;
            Ok(report.summary(fmt))
        }
        DockerResourceAction::CreateNetwork {
            name,
            driver,
            internal,
            subnet,
        } => {
            let id = client
                .create_network(&name, &driver, internal, subnet.as_deref())
                .await
                .map_err(|e| e.user_message())?;
            let short: String = id.chars().take(12).collect();
            Ok(format!(
                "Created network {name} ({driver}{}) · {short}",
                if internal { ", internal" } else { "" }
            ))
        }
        DockerResourceAction::RemoveNetwork { id, name } => {
            client
                .remove_network(&id)
                .await
                .map_err(|e| e.user_message())?;
            Ok(format!("Removed network {name}"))
        }
        DockerResourceAction::PruneNetworks => {
            let report = client
                .prune_networks()
                .await
                .map_err(|e| e.user_message())?;
            Ok(report.summary(fmt))
        }
        DockerResourceAction::Compose {
            label,
            containers,
            action,
            project_networks,
        } => {
            let results = client.compose_action(&containers, action).await;
            let mut summary =
                compose_results_summary(&format!("{} {label}", action.label()), &results);
            if action == ComposeAction::Down {
                // Project networks go with down (compose semantics);
                // volumes never do. A network still in use by
                // something else is reported, not forced.
                for (id, name) in project_networks {
                    match client.remove_network(&id).await {
                        Ok(()) => summary.push_str(&format!("\n✓ network {name} — removed")),
                        Err(e) => summary
                            .push_str(&format!("\n✕ network {name} — kept: {}", e.user_message())),
                    }
                }
                summary.push_str("\nVolumes were kept.");
            }
            Ok(summary)
        }
    }
}

/// One container exec session: hijacked stream <-> terminal tab
/// events. Resize goes through the Engine API; close drops the
/// stream, which ends the exec on the daemon.
#[allow(clippy::too_many_arguments)]
async fn run_container_exec(
    exec_session: u64,
    container_id: String,
    container_name: String,
    cols: u32,
    rows: u32,
    connection: Arc<SshConnection>,
    slot: DockerSlot,
    mut input_rx: mpsc::UnboundedReceiver<ExecInput>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    use futures::StreamExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let opened = async {
        let client = ensure_docker(&connection, &slot).await?;
        let (exec_id, stream) = client
            .exec_shell(&container_id, cols, rows)
            .await
            .map_err(|e| {
                format!(
                    "Could not open a shell in {container_name}: {}. The container may have no /bin/sh (distroless/scratch image) or may have stopped.",
                    e.user_message()
                )
            })?;
        Ok::<_, String>((client, exec_id, stream))
    }
    .await;
    let (client, exec_id, mut stream) = match opened {
        Ok(opened) => opened,
        Err(message) => {
            let _ = event_tx.unbounded_send(SessionEvent::Failed {
                id: exec_session,
                message,
            });
            return;
        }
    };
    let _ = event_tx.unbounded_send(SessionEvent::Connected { id: exec_session });
    let mut buf = [0u8; 8192];
    let reason = loop {
        tokio::select! {
            read = stream.read(&mut buf) => match read {
                Ok(0) | Err(_) => break Some(format!("Shell in {container_name} exited.")),
                Ok(n) => {
                    if event_tx
                        .unbounded_send(SessionEvent::Output {
                            id: exec_session,
                            bytes: buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        break None;
                    }
                }
            },
            input = input_rx.next() => match input {
                Some(ExecInput::Bytes(bytes)) => {
                    if stream.write_all(&bytes).await.is_err() {
                        break Some(format!("Shell in {container_name} exited."));
                    }
                    let _ = stream.flush().await;
                }
                Some(ExecInput::Resize(cols, rows)) => {
                    let client = client.clone();
                    let exec_id = exec_id.clone();
                    tokio::spawn(async move {
                        let _ = client.exec_resize(&exec_id, cols, rows).await;
                    });
                }
                Some(ExecInput::Close) | None => break None,
            },
        }
    };
    let _ = stream.shutdown().await;
    let _ = event_tx.unbounded_send(SessionEvent::Closed {
        id: exec_session,
        reason,
    });
}

async fn run_files_op(client: &SftpClient, kind: FilesOpKind) -> Result<String, String> {
    match kind {
        FilesOpKind::Mkdir { path } => client
            .mkdir(&path)
            .await
            .map(|()| format!("Created folder {path}"))
            .map_err(|e| e.user_message()),
        FilesOpKind::Rename { old, new } => client
            .rename(&old, &new)
            .await
            .map(|()| format!("Renamed to {new}"))
            .map_err(|e| e.user_message()),
        FilesOpKind::Delete { paths } => {
            let mut removed = 0usize;
            for path in &paths {
                match client.remove_recursive(path).await {
                    Ok(count) => removed += count,
                    Err(e) => {
                        return Err(format!(
                            "Deleted {removed} item(s), then failed: {}",
                            e.user_message()
                        ));
                    }
                }
            }
            Ok(format!(
                "Deleted {removed} item{} from the server",
                if removed == 1 { "" } else { "s" }
            ))
        }
        FilesOpKind::Chmod { path, mode } => client
            .chmod(&path, mode)
            .await
            .map(|()| format!("Permissions of {path} set to {mode:03o}"))
            .map_err(|e| e.user_message()),
    }
}

/// Progress sink for one transfer job: throttled to ~10/s plus
/// file boundaries.
fn transfer_progress_sink(
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    job: u64,
) -> impl FnMut(&TransferProgress) + Send {
    let mut last_sent = Instant::now() - Duration::from_secs(1);
    let mut last_file = String::new();
    move |p: &TransferProgress| {
        let boundary = p.current_file != last_file || p.file_done >= p.file_total;
        if boundary || last_sent.elapsed() >= Duration::from_millis(100) {
            last_sent = Instant::now();
            last_file = p.current_file.clone();
            let _ = event_tx.unbounded_send(SessionEvent::TransferProgress {
                job,
                progress: p.clone(),
            });
        }
    }
}

/// Conflict resolver bridged to the UI dialog. A dropped reply
/// (lock/disconnect) resolves as Skip, the safe decision.
fn transfer_conflict_resolver(
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    job: u64,
) -> ConflictResolver {
    Box::new(move |info: ConflictInfo| {
        let conflict_tx = event_tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            let sent = conflict_tx.unbounded_send(SessionEvent::TransferConflict {
                job,
                info,
                reply: reply_tx,
            });
            if sent.is_err() {
                return (ConflictDecision::Skip, false);
            }
            reply_rx.await.unwrap_or((ConflictDecision::Skip, false))
        })
    })
}

fn send_transfer_outcome(
    event_tx: &mpsc::UnboundedSender<SessionEvent>,
    host_id: Uuid,
    job: u64,
    dest_dir: &str,
    outcome: Result<TransferOutcome, veyhost_sftp::SftpError>,
) {
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(e) => {
            let mut outcome = TransferOutcome::default();
            outcome.errors.push(veyhost_sftp::TransferFileError {
                path: dest_dir.to_string(),
                message: e.user_message(),
            });
            outcome
        }
    };
    let _ = event_tx.unbounded_send(SessionEvent::TransferDone {
        host_id,
        job,
        outcome,
    });
}

/// One transfer job on this session's SFTP client.
async fn run_transfer_job(
    _id: u64,
    host_id: Uuid,
    job: u64,
    client: SftpClient,
    spec: TransferSpec,
    control: Arc<TransferControl>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let mut progress = transfer_progress_sink(event_tx.clone(), job);
    let mut resolver = transfer_conflict_resolver(event_tx.clone(), job);
    let outcome =
        veyhost_sftp::run_transfer(&client, &spec, &control, &mut progress, &mut resolver).await;
    send_transfer_outcome(&event_tx, host_id, job, &spec.dest_dir, outcome);
}

/// Server->server transfer (issue #124): wait for both sessions'
/// SFTP clients, then stream source -> dest on the session
/// runtime. Neither session worker is blocked; if either session
/// dies mid-transfer the SFTP requests fail and the job reports
/// per-file errors with partials kept for resume. `host_id` is
/// the primary (workspace) host the queue row belongs to.
#[allow(clippy::too_many_arguments)]
pub fn spawn_peer_transfer(
    host_id: Uuid,
    job: u64,
    source: oneshot::Receiver<Result<SftpClient, String>>,
    dest: oneshot::Receiver<Result<SftpClient, String>>,
    spec: TransferSpec,
    control: Arc<TransferControl>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    runtime().spawn(async move {
        let clients = async {
            let source = source
                .await
                .map_err(|_| "Source session closed before the transfer started".to_string())??;
            let dest = dest.await.map_err(|_| {
                "Destination session closed before the transfer started".to_string()
            })??;
            Ok::<_, String>((source, dest))
        }
        .await;
        let (source, dest) = match clients {
            Ok(pair) => pair,
            Err(message) => {
                let mut outcome = TransferOutcome::default();
                outcome.errors.push(veyhost_sftp::TransferFileError {
                    path: spec.dest_dir.clone(),
                    message,
                });
                let _ = event_tx.unbounded_send(SessionEvent::TransferDone {
                    host_id,
                    job,
                    outcome,
                });
                return;
            }
        };
        let mut progress = transfer_progress_sink(event_tx.clone(), job);
        let mut resolver = transfer_conflict_resolver(event_tx.clone(), job);
        let outcome = veyhost_sftp::run_remote_transfer(
            &source,
            &dest,
            &spec,
            &control,
            &mut progress,
            &mut resolver,
        )
        .await;
        send_transfer_outcome(&event_tx, host_id, job, &spec.dest_dir, outcome);
    });
}

/// Remote edit: download to a private temp copy, open the system
/// editor, poll the copy's mtime/size every second and re-upload
/// (overwrite) on change. Polling instead of an OS watcher keeps
/// one code path on Windows/macOS/Linux; the 1 s cadence is
/// documented in design.md. Stopping (or disconnecting) aborts
/// the task; the temp copy stays on disk and its path was named
/// in the status message, so unsaved work is never silently lost.
async fn run_remote_edit(
    id: u64,
    host_id: Uuid,
    edit: u64,
    client: SftpClient,
    remote_path: String,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let send = |message: String, _failed: bool, finished: bool| {
        let _ = event_tx.unbounded_send(SessionEvent::EditStatus {
            host_id,
            edit,
            message,
            finished,
        });
    };
    let name = veyhost_sftp::base_name_remote(&remote_path);
    let dir = std::env::temp_dir()
        .join("veyhost-edit")
        .join(format!("{id}-{edit}"));
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        send(
            format!("Could not create the edit temp folder: {e}"),
            true,
            true,
        );
        return;
    }
    let control = TransferControl::new();
    let mut resolver: ConflictResolver =
        Box::new(|_| Box::pin(async { (ConflictDecision::Overwrite, true) }));
    let download = TransferSpec {
        direction: Direction::Download,
        sources: vec![remote_path.clone()],
        dest_dir: dir.display().to_string(),
    };
    match veyhost_sftp::run_transfer(&client, &download, &control, &mut |_| {}, &mut resolver).await
    {
        Ok(outcome) if outcome.errors.is_empty() && outcome.files_done == 1 => {}
        Ok(outcome) => {
            let detail = outcome
                .errors
                .first()
                .map(|e| e.message.clone())
                .unwrap_or_else(|| "download did not complete".into());
            send(
                format!("Could not download {remote_path} for editing: {detail}"),
                true,
                true,
            );
            return;
        }
        Err(e) => {
            send(
                format!(
                    "Could not download {remote_path} for editing: {}",
                    e.user_message()
                ),
                true,
                true,
            );
            return;
        }
    }
    let local_path = dir.join(&name);
    match open_in_editor(&local_path) {
        Ok(editor) => send(
            format!(
                "Editing {remote_path} in {editor} — saves upload automatically (temp copy: {})",
                local_path.display()
            ),
            false,
            false,
        ),
        Err(message) => {
            send(message, true, true);
            return;
        }
    }
    let stamp = |path: &std::path::Path| {
        std::fs::metadata(path)
            .ok()
            .map(|m| (m.modified().ok(), m.len()))
    };
    let mut last = stamp(&local_path);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let current = stamp(&local_path);
        if current.is_none() {
            send(
                format!(
                    "Edit temp copy of {remote_path} disappeared; stopped watching. The server file is unchanged since the last save."
                ),
                true,
                true,
            );
            return;
        }
        if current != last {
            // Let the editor finish writing before uploading.
            tokio::time::sleep(Duration::from_millis(300)).await;
            last = stamp(&local_path);
            let parent = veyhost_sftp::parent_remote(&remote_path);
            let upload = TransferSpec {
                direction: Direction::Upload,
                sources: vec![local_path.display().to_string()],
                dest_dir: parent,
            };
            let mut resolver: ConflictResolver =
                Box::new(|_| Box::pin(async { (ConflictDecision::Overwrite, true) }));
            match veyhost_sftp::run_transfer(&client, &upload, &control, &mut |_| {}, &mut resolver)
                .await
            {
                Ok(outcome) if outcome.errors.is_empty() => {
                    send(
                        format!("Saved {remote_path} back to the server"),
                        false,
                        false,
                    );
                }
                Ok(outcome) => {
                    let detail = outcome
                        .errors
                        .first()
                        .map(|e| e.message.clone())
                        .unwrap_or_else(|| "upload did not complete".into());
                    send(
                        format!("Could not save {remote_path} back: {detail}"),
                        true,
                        false,
                    );
                }
                Err(e) => send(
                    format!("Could not save {remote_path} back: {}", e.user_message()),
                    true,
                    false,
                ),
            }
        }
    }
}

/// Open a file in the user's editor: `$VISUAL`, then `$EDITOR`
/// (split on whitespace — no shell quoting, documented), else the
/// platform default opener. Returns the editor name for display.
fn open_in_editor(path: &std::path::Path) -> Result<String, String> {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(editor) = std::env::var(var)
            && !editor.trim().is_empty()
        {
            let mut parts = editor.split_whitespace();
            let program = parts.next().unwrap_or_default();
            let args: Vec<&str> = parts.collect();
            return std::process::Command::new(program)
                .args(&args)
                .arg(path)
                .spawn()
                .map(|_| editor.clone())
                .map_err(|e| format!("Could not start editor {editor}: {e}"));
        }
    }
    #[cfg(target_os = "windows")]
    let (program, args): (&str, Vec<&str>) = ("cmd", vec!["/C", "start", ""]);
    #[cfg(target_os = "macos")]
    let (program, args): (&str, Vec<&str>) = ("open", vec![]);
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let (program, args): (&str, Vec<&str>) = ("xdg-open", vec![]);
    std::process::Command::new(program)
        .args(&args)
        .arg(path)
        .spawn()
        .map(|_| "the system editor".to_string())
        .map_err(|e| format!("Could not open the system editor: {e}"))
}

/// Run one local filesystem operation on a blocking worker and
/// report through the same event channel as session events.
pub fn run_local_files_op(
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    host_id: Uuid,
    op: u64,
    kind: LocalFilesOp,
) {
    runtime().spawn_blocking(move || match kind {
        LocalFilesOp::List { path } => {
            let result = veyhost_sftp::list_local(&path).map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesList {
                host_id,
                op,
                path,
                result,
            });
        }
        LocalFilesOp::Mkdir { path } => {
            let message = veyhost_sftp::mkdir_local(&path)
                .map(|()| format!("Created folder {path}"))
                .map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
        LocalFilesOp::Rename { old, new } => {
            let message = veyhost_sftp::rename_local(&old, &new)
                .map(|()| format!("Renamed to {new}"))
                .map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
        LocalFilesOp::Delete { paths } => {
            let mut removed = 0usize;
            let mut message = None;
            for path in &paths {
                match veyhost_sftp::delete_local(path) {
                    Ok(count) => removed += count,
                    Err(e) => {
                        message = Some(Err(format!(
                            "Deleted {removed} item(s), then failed: {}",
                            e.user_message()
                        )));
                        break;
                    }
                }
            }
            let message = message.unwrap_or_else(|| {
                Ok(format!(
                    "Deleted {removed} item{} from this computer",
                    if removed == 1 { "" } else { "s" }
                ))
            });
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
        LocalFilesOp::Chmod { path, mode } => {
            let message = veyhost_sftp::chmod_local(&path, mode)
                .map(|()| format!("Permissions of {path} set to {mode:03o}"))
                .map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_CONNECT_LOG_LINES, SessionKind, SessionState, TermSession, sanitize_collector_stderr,
        trim_stderr_tail,
    };
    use std::time::Instant;

    #[test]
    fn connect_log_is_elapsed_prefixed_and_capped() {
        let (cmd_tx, _cmd_rx) = futures::channel::mpsc::unbounded();
        let mut session = TermSession {
            kind: SessionKind::Shell,
            id: 1,
            host_id: uuid::Uuid::nil(),
            host_name: "api-01".into(),
            address_label: "deploy@api-01:22".into(),
            state: SessionState::Connecting,
            term: veyhost_terminal::Terminal::new(80, 24),
            title: None,
            exit_status: None,
            connected_at: None,
            connect_log: Vec::new(),
            connect_started: Instant::now(),
            show_connect_logs: false,
            pending_output: Vec::new(),
            osc133: veyhost_terminal::osc133::Osc133Scanner::new(),
            shell_integration: veyhost_terminal::osc133::ShellIntegration::default(),
            cmd_tx,
        };
        session.push_connect_log("Resolving api-01...");
        assert!(session.connect_log[0].ends_with("Resolving api-01..."));
        assert!(session.connect_log[0].starts_with('['));
        for i in 0..MAX_CONNECT_LOG_LINES + 5 {
            session.push_connect_log(&format!("line {i}"));
        }
        assert_eq!(session.connect_log.len(), MAX_CONNECT_LOG_LINES);
        // Oldest dropped, newest kept.
        assert!(
            session
                .connect_log
                .last()
                .unwrap()
                .ends_with(&format!("line {}", MAX_CONNECT_LOG_LINES + 4))
        );
    }

    #[test]
    fn sanitize_strips_cr_and_controls_keeps_lines() {
        // The exact stderr of the CRLF collector failure on dash.
        let raw =
            "trap: PIPE\r: bad trap\nsh: 11: Syntax error: newline unexpected (expecting \")\")\n";
        assert_eq!(
            sanitize_collector_stderr(raw),
            "trap: PIPE: bad trap\nsh: 11: Syntax error: newline unexpected (expecting \")\")"
        );
        assert_eq!(sanitize_collector_stderr("\u{1b}[31mred\u{7}\n"), "[31mred");
        assert_eq!(sanitize_collector_stderr("  \r\n "), "");
    }
    #[test]
    fn stderr_tail_trim_respects_char_boundaries() {
        // Issue #60: a multi-byte char straddling the cut used to
        // panic in `drain(..cut)`.
        let mut tail = "é".repeat(600); // 1200 bytes
        trim_stderr_tail(&mut tail, 1000);
        assert!(tail.len() <= 1000);
        assert!(tail.chars().all(|c| c == 'é'));
        let mut tail = format!("{}tail", "x".repeat(2000));
        trim_stderr_tail(&mut tail, 100);
        assert_eq!(tail.len(), 100);
        assert!(tail.ends_with("tail"));
        let mut short = "ok".to_string();
        trim_stderr_tail(&mut short, 1000);
        assert_eq!(short, "ok");
    }
}
