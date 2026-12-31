//! SFTP side of a session (issue #79 slice out of the
//! `session.rs` god object, following `session_docker.rs`):
//! opening the SFTP subsystem, one-shot file operations,
//! transfer jobs (local and server-to-server) with progress /
//! conflict reporting, and remote-edit polling. Runs on the
//! session worker / runtime; results return as `SessionEvent`s.
//! `session.rs` re-exports `spawn_peer_transfer`, so the Files
//! page call site is unchanged.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::channel::{mpsc, oneshot};
use uuid::Uuid;
use veyhost_sftp::{
    ConflictDecision, ConflictInfo, ConflictResolver, Direction, SftpClient, TransferControl,
    TransferOutcome, TransferProgress, TransferSpec,
};
use veyhost_ssh::SshConnection;

use crate::session::{FilesOpKind, SessionEvent, runtime};
use crate::session_local::open_in_editor;

/// Open the SFTP subsystem on first use. A server without SFTP
/// (subsystem refused) or a failed handshake is a classified,
/// user-facing error; the terminal/monitor are unaffected.
pub(crate) async fn ensure_sftp(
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

pub(crate) async fn run_files_op(client: &SftpClient, kind: FilesOpKind) -> Result<String, String> {
    match kind {
        FilesOpKind::CreateFile { path } => client
            .create_empty_file(&path)
            .await
            .map(|()| format!("Created file {path}"))
            .map_err(|e| e.user_message()),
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
pub(crate) async fn run_transfer_job(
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
pub(crate) async fn run_remote_edit(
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
