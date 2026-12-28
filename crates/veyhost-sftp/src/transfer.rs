//! Recursive transfers with progress, pause/cancel, conflict
//! decisions and resume.
//!
//! One call = one queue job (one or more selected sources into one
//! destination directory). The job first *plans*: it walks every
//! source tree so the UI can show honest totals (files and bytes)
//! before the first byte moves. Then it transfers file by file:
//! a per-file error is recorded and the job continues; only
//! cancellation or a fatal planning failure stops it.
//!
//! Conflict contract: when a destination file already exists the
//! caller's resolver decides — overwrite (restart), skip, rename,
//! or resume (append at the existing size, assuming the existing
//! bytes are the start of the same file; the UI says exactly
//! that). Directories merge without prompting. A decision may be
//! marked apply-to-all for the rest of the job.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::client::SftpClient;
use crate::local::join_local;
use crate::{EntryKind, Result, SftpError, base_name_remote, join_remote};

const CHUNK: usize = 128 * 1024;
/// Recursion cap so a symlink cycle errors per-file instead of
/// walking forever.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

/// One queue job: sources (local paths for upload, remote paths
/// for download) into one destination directory (remote for
/// upload, local for download).
#[derive(Debug, Clone)]
pub struct TransferSpec {
    pub direction: Direction,
    pub sources: Vec<String>,
    pub dest_dir: String,
}

/// Pause/resume/cancel shared between the UI and the worker.
/// Cancellation is checked between chunks, so it lands within one
/// chunk of work; the partial destination file is left in place
/// (that is what makes resume possible) and the outcome says so.
#[derive(Debug, Default)]
pub struct TransferControl {
    state: AtomicU8, // 0 running, 1 paused, 2 cancelled
}

impl TransferControl {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pause(&self) {
        let _ = self
            .state
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst);
    }
    pub fn resume(&self) {
        let _ = self
            .state
            .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
    pub fn cancel(&self) {
        self.state.store(2, Ordering::SeqCst);
    }
    pub fn is_paused(&self) -> bool {
        self.state.load(Ordering::SeqCst) == 1
    }
    pub fn is_cancelled(&self) -> bool {
        self.state.load(Ordering::SeqCst) == 2
    }

    async fn wait_if_paused(&self) -> Result<()> {
        loop {
            match self.state.load(Ordering::SeqCst) {
                2 => return Err(SftpError::Cancelled),
                1 => tokio::time::sleep(Duration::from_millis(100)).await,
                _ => return Ok(()),
            }
        }
    }
}

/// What the resolver is asked about. Sizes let the UI offer resume
/// only when it can mean something (destination smaller than, or
/// equal to, the source).
#[derive(Debug, Clone)]
pub struct ConflictInfo {
    pub file_name: String,
    pub dest_path: String,
    pub source_size: u64,
    pub dest_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictDecision {
    /// Restart the file from zero, replacing the destination.
    Overwrite,
    Skip,
    /// Write to this name instead (one component, same directory).
    Rename(String),
    /// Append from the existing destination size.
    Resume,
}

/// Async conflict decision: `(decision, apply_to_all_remaining)`.
/// The app bridges this to a dialog; tests answer directly.
pub type ConflictResolver = Box<
    dyn FnMut(ConflictInfo) -> Pin<Box<dyn Future<Output = (ConflictDecision, bool)> + Send>>
        + Send,
>;

/// Progress snapshot; the UI derives speed from `bytes_done`
/// deltas and overall percent from the totals.
#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub current_file: String,
    pub file_done: u64,
    pub file_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub paused: bool,
}

#[derive(Debug, Clone)]
pub struct TransferFileError {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Default, Clone)]
pub struct TransferOutcome {
    pub files_done: usize,
    pub files_skipped: usize,
    pub bytes_done: u64,
    pub errors: Vec<TransferFileError>,
    pub cancelled: bool,
}

impl TransferOutcome {
    /// One honest sentence for the status center.
    pub fn summary(&self, direction: Direction) -> String {
        let verb = match direction {
            Direction::Upload => "Uploaded",
            Direction::Download => "Downloaded",
        };
        let mut parts = vec![format!(
            "{verb} {} file{} ({})",
            self.files_done,
            if self.files_done == 1 { "" } else { "s" },
            crate::format_size(self.bytes_done)
        )];
        if self.files_skipped > 0 {
            parts.push(format!("{} skipped", self.files_skipped));
        }
        if !self.errors.is_empty() {
            parts.push(format!(
                "{} failed: {}",
                self.errors.len(),
                self.errors[0].message
            ));
        }
        if self.cancelled {
            parts.push("cancelled — partial files kept for resume".into());
        }
        parts.join(" · ")
    }
}

/// One planned file: where it comes from, where it goes.
struct PlannedFile {
    source_path: String,
    dest_path: String,
    name: String,
    size: u64,
    mode: Option<u32>,
    modified_unix: Option<i64>,
}

/// Run one transfer job to completion (or cancellation).
pub async fn run_transfer(
    client: &SftpClient,
    spec: &TransferSpec,
    control: &TransferControl,
    progress: &mut (dyn FnMut(&TransferProgress) + Send),
    conflict: &mut ConflictResolver,
) -> Result<TransferOutcome> {
    let mut outcome = TransferOutcome::default();
    let mut plan: Vec<PlannedFile> = Vec::new();
    let mut dirs_to_create: Vec<String> = Vec::new();

    // ---- plan: walk sources, collect files + directories ----
    for source in &spec.sources {
        let planned = match spec.direction {
            Direction::Upload => {
                plan_upload(source, &spec.dest_dir, 0, &mut plan, &mut dirs_to_create)
            }
            Direction::Download => {
                plan_download(
                    client,
                    source,
                    &spec.dest_dir,
                    0,
                    &mut plan,
                    &mut dirs_to_create,
                )
                .await
            }
        };
        if let Err(e) = planned {
            outcome.errors.push(TransferFileError {
                path: source.clone(),
                message: e.user_message(),
            });
        }
    }

    let files_total = plan.len();
    let bytes_total: u64 = plan.iter().map(|f| f.size).sum();
    let mut bytes_done: u64 = 0;
    let mut applied: Option<ConflictDecision> = None;

    let report = |progress: &mut (dyn FnMut(&TransferProgress) + Send),
                  current: &PlannedFile,
                  file_done: u64,
                  files_done: usize,
                  bytes_done: u64| {
        progress(&TransferProgress {
            current_file: current.name.clone(),
            file_done,
            file_total: current.size,
            files_done,
            files_total,
            bytes_done,
            bytes_total,
            paused: control.is_paused(),
        });
    };

    // ---- create destination directories (merge semantics) ----
    for dir in &dirs_to_create {
        if control.is_cancelled() {
            outcome.cancelled = true;
            return Ok(outcome);
        }
        let created = match spec.direction {
            Direction::Upload => match client.mkdir(dir).await {
                Ok(()) | Err(SftpError::AlreadyExists { .. }) => Ok(()),
                // Some servers answer plain Failure for existing
                // dirs; verify existence before believing it.
                Err(e) => match client.exists(dir).await {
                    Ok(Some(entry)) if entry.is_dir() => Ok(()),
                    _ => Err(e),
                },
            },
            Direction::Download => match tokio::fs::create_dir(dir).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(e) => Err(SftpError::local(dir, &e)),
            },
        };
        if let Err(e) = created {
            outcome.errors.push(TransferFileError {
                path: dir.clone(),
                message: e.user_message(),
            });
        }
    }

    // ---- transfer file by file ----
    for file in &plan {
        if control.wait_if_paused().await.is_err() {
            outcome.cancelled = true;
            break;
        }
        report(progress, file, 0, outcome.files_done, bytes_done);

        // Conflict check against the live destination.
        let existing = match spec.direction {
            Direction::Upload => client.exists(&file.dest_path).await,
            Direction::Download => match crate::stat_local(&file.dest_path) {
                Ok(entry) => Ok(Some(entry)),
                Err(SftpError::NoSuchFile { .. }) => Ok(None),
                Err(e) => Err(e),
            },
        };
        let mut dest_path = file.dest_path.clone();
        let mut resume_from: u64 = 0;
        match existing {
            Ok(Some(entry)) if entry.is_dir() => {
                outcome.errors.push(TransferFileError {
                    path: file.dest_path.clone(),
                    message: format!(
                        "destination {} is a directory; file not transferred",
                        file.dest_path
                    ),
                });
                continue;
            }
            Ok(Some(entry)) => {
                let decision = match &applied {
                    Some(decision) => (decision.clone(), true),
                    None => {
                        let info = ConflictInfo {
                            file_name: file.name.clone(),
                            dest_path: file.dest_path.clone(),
                            source_size: file.size,
                            dest_size: entry.size,
                        };
                        let (decision, apply_all) = conflict(info).await;
                        if apply_all && !matches!(decision, ConflictDecision::Rename(_)) {
                            applied = Some(decision.clone());
                        }
                        (decision, apply_all)
                    }
                };
                match decision.0 {
                    ConflictDecision::Skip => {
                        outcome.files_skipped += 1;
                        bytes_done += file.size;
                        report(progress, file, file.size, outcome.files_done, bytes_done);
                        continue;
                    }
                    ConflictDecision::Overwrite => {}
                    ConflictDecision::Resume => {
                        if entry.size > file.size {
                            outcome.errors.push(TransferFileError {
                                path: file.dest_path.clone(),
                                message: format!(
                                    "cannot resume {}: destination ({}) is larger than source ({}); overwrite to restart",
                                    file.name,
                                    crate::format_size(entry.size),
                                    crate::format_size(file.size)
                                ),
                            });
                            continue;
                        }
                        resume_from = entry.size;
                    }
                    ConflictDecision::Rename(new_name) => {
                        let parent = match spec.direction {
                            Direction::Upload => crate::parent_remote(&file.dest_path),
                            Direction::Download => Path::new(&file.dest_path)
                                .parent()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default(),
                        };
                        dest_path = match spec.direction {
                            Direction::Upload => join_remote(&parent, &new_name),
                            Direction::Download => join_local(&parent, &new_name),
                        };
                        // Renaming onto another existing file is a
                        // fresh conflict, not a silent overwrite.
                        let clash = match spec.direction {
                            Direction::Upload => client.exists(&dest_path).await,
                            Direction::Download => match crate::stat_local(&dest_path) {
                                Ok(entry) => Ok(Some(entry)),
                                Err(SftpError::NoSuchFile { .. }) => Ok(None),
                                Err(e) => Err(e),
                            },
                        };
                        if let Ok(Some(_)) = clash {
                            outcome.errors.push(TransferFileError {
                                path: dest_path.clone(),
                                message: format!(
                                    "{dest_path} already exists; file not transferred"
                                ),
                            });
                            continue;
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                outcome.errors.push(TransferFileError {
                    path: file.dest_path.clone(),
                    message: e.user_message(),
                });
                continue;
            }
        }

        if resume_from == file.size && file.size > 0 {
            // Already complete by size (resume of a finished file).
            outcome.files_done += 1;
            bytes_done += file.size;
            report(progress, file, file.size, outcome.files_done, bytes_done);
            continue;
        }

        let mut file_progress = |done: u64| {
            report(progress, file, done, outcome.files_done, bytes_done + done);
        };
        let transferred = match spec.direction {
            Direction::Upload => {
                upload_one(
                    client,
                    file,
                    &dest_path,
                    resume_from,
                    control,
                    &mut file_progress,
                )
                .await
            }
            Direction::Download => {
                download_one(
                    client,
                    file,
                    &dest_path,
                    resume_from,
                    control,
                    &mut file_progress,
                )
                .await
            }
        };
        match transferred {
            Ok(()) => {
                outcome.files_done += 1;
                outcome.bytes_done += file.size - resume_from;
                bytes_done += file.size;
                report(progress, file, file.size, outcome.files_done, bytes_done);
            }
            Err(SftpError::Cancelled) => {
                outcome.cancelled = true;
                break;
            }
            Err(e) => {
                outcome.errors.push(TransferFileError {
                    path: file.source_path.clone(),
                    message: e.user_message(),
                });
            }
        }
    }
    Ok(outcome)
}

async fn upload_one(
    client: &SftpClient,
    file: &PlannedFile,
    dest_path: &str,
    resume_from: u64,
    control: &TransferControl,
    progress: &mut (dyn FnMut(u64) + Send),
) -> Result<()> {
    let mut local = tokio::fs::File::open(&file.source_path)
        .await
        .map_err(|e| SftpError::local(&file.source_path, &e))?;
    if resume_from > 0 {
        local
            .seek(std::io::SeekFrom::Start(resume_from))
            .await
            .map_err(|e| SftpError::local(&file.source_path, &e))?;
    }
    let mut remote = client.open_write(dest_path, resume_from == 0).await?;
    if resume_from > 0 {
        remote
            .seek(std::io::SeekFrom::Start(resume_from))
            .await
            .map_err(|e| SftpError::Failed {
                operation: "resume upload".into(),
                path: dest_path.to_string(),
                detail: e.to_string(),
            })?;
    }
    let mut done = resume_from;
    let mut buffer = vec![0u8; CHUNK];
    loop {
        control.wait_if_paused().await?;
        let read = local
            .read(&mut buffer)
            .await
            .map_err(|e| SftpError::local(&file.source_path, &e))?;
        if read == 0 {
            break;
        }
        remote
            .write_all(&buffer[..read])
            .await
            .map_err(|e| SftpError::Failed {
                operation: "upload".into(),
                path: dest_path.to_string(),
                detail: e.to_string(),
            })?;
        done += read as u64;
        progress(done);
    }
    remote.flush().await.map_err(|e| SftpError::Failed {
        operation: "upload".into(),
        path: dest_path.to_string(),
        detail: e.to_string(),
    })?;
    let _ = remote.shutdown().await;
    // Preserve mode + mtime best-effort; the bytes are the contract.
    if let Some(mode) = file.mode {
        let _ = client.chmod(dest_path, mode & 0o7777).await;
    }
    if let Some(mtime) = file.modified_unix {
        let _ = client.set_mtime(dest_path, mtime).await;
    }
    Ok(())
}

async fn download_one(
    client: &SftpClient,
    file: &PlannedFile,
    dest_path: &str,
    resume_from: u64,
    control: &TransferControl,
    progress: &mut (dyn FnMut(u64) + Send),
) -> Result<()> {
    let mut remote = client.open_read(&file.source_path).await?;
    if resume_from > 0 {
        remote
            .seek(std::io::SeekFrom::Start(resume_from))
            .await
            .map_err(|e| SftpError::Failed {
                operation: "resume download".into(),
                path: file.source_path.clone(),
                detail: e.to_string(),
            })?;
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true);
    if resume_from == 0 {
        options.truncate(true);
    } else {
        options.append(true);
    }
    let mut local = options
        .open(dest_path)
        .await
        .map_err(|e| SftpError::local(dest_path, &e))?;
    let mut done = resume_from;
    let mut buffer = vec![0u8; CHUNK];
    loop {
        control.wait_if_paused().await?;
        let read = remote
            .read(&mut buffer)
            .await
            .map_err(|e| SftpError::Failed {
                operation: "download".into(),
                path: file.source_path.clone(),
                detail: e.to_string(),
            })?;
        if read == 0 {
            break;
        }
        local
            .write_all(&buffer[..read])
            .await
            .map_err(|e| SftpError::local(dest_path, &e))?;
        done += read as u64;
        progress(done);
    }
    local
        .flush()
        .await
        .map_err(|e| SftpError::local(dest_path, &e))?;
    drop(local);
    if let Some(mode) = file.mode {
        let _ = crate::chmod_local(dest_path, mode & 0o7777);
    }
    Ok(())
}

// ---------- planning ----------

fn plan_upload(
    source: &str,
    dest_dir: &str,
    depth: usize,
    plan: &mut Vec<PlannedFile>,
    dirs: &mut Vec<String>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(SftpError::Failed {
            operation: "plan upload".into(),
            path: source.to_string(),
            detail: "directory nesting too deep (symlink cycle?)".into(),
        });
    }
    // metadata follows symlinks: a link to a file/dir transfers
    // its content, documented in the crate docs.
    let meta = std::fs::metadata(source).map_err(|e| SftpError::local(source, &e))?;
    let name = Path::new(source)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| source.to_string());
    if meta.is_dir() {
        let dest = join_remote(dest_dir, &name);
        dirs.push(dest.clone());
        let mut children: Vec<PathBuf> = std::fs::read_dir(source)
            .map_err(|e| SftpError::local(source, &e))?
            .filter_map(|item| item.ok().map(|i| i.path()))
            .collect();
        children.sort();
        for child in children {
            plan_upload(&child.display().to_string(), &dest, depth + 1, plan, dirs)?;
        }
        Ok(())
    } else if meta.is_file() {
        let entry = crate::stat_local(source)?;
        plan.push(PlannedFile {
            source_path: source.to_string(),
            dest_path: join_remote(dest_dir, &name),
            name,
            size: meta.len(),
            mode: entry.mode,
            modified_unix: entry.modified_unix,
        });
        Ok(())
    } else {
        Err(SftpError::Unsupported {
            detail: format!("{source} is not a regular file or directory"),
        })
    }
}

async fn plan_download(
    client: &SftpClient,
    source: &str,
    dest_dir: &str,
    depth: usize,
    plan: &mut Vec<PlannedFile>,
    dirs: &mut Vec<String>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(SftpError::Failed {
            operation: "plan download".into(),
            path: source.to_string(),
            detail: "directory nesting too deep (symlink cycle?)".into(),
        });
    }
    let entry = client.stat(source).await?;
    let name = base_name_remote(source);
    if entry.kind == EntryKind::Dir {
        let dest = join_local(dest_dir, &name);
        dirs.push(dest.clone());
        let mut children = client.list(source).await?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for child in children {
            Box::pin(plan_download(
                client,
                &child.path,
                &dest,
                depth + 1,
                plan,
                dirs,
            ))
            .await?;
        }
        Ok(())
    } else if entry.kind == EntryKind::File || entry.kind == EntryKind::Symlink {
        plan.push(PlannedFile {
            source_path: source.to_string(),
            dest_path: join_local(dest_dir, &name),
            name,
            size: entry.size,
            mode: entry.mode,
            modified_unix: entry.modified_unix,
        });
        Ok(())
    } else {
        Err(SftpError::Unsupported {
            detail: format!("{source} is not a regular file or directory"),
        })
    }
}
