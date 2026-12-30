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
//! Download containment (audit #46 item 5): the server is not
//! trusted to name local files. Every remote name must be one
//! safe local component (no `/`, `\`, drive/UNC/ADS forms, `.` /
//! `..`, trailing dot/space or Windows device names — checked on
//! every platform, not just Windows), destinations are built by
//! joining that component under the chosen directory, an existing
//! parent directory that resolves (via symlink) outside the
//! chosen root is refused, overwriting replaces a symlink itself
//! instead of following it, and setuid/setgid/sticky bits from
//! the remote mode are stripped.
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
use crate::{EntryKind, FileEntry, Result, SftpError, base_name_remote, join_remote};

const CHUNK: usize = 128 * 1024;
/// Recursion cap so a symlink cycle errors per-file instead of
/// walking forever.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Local PC -> remote host.
    Upload,
    /// Remote host -> local PC.
    Download,
    /// Remote host -> another remote host (issue #124 peer
    /// picker). Bytes stream through this machine in chunks
    /// (never a temp file); see [`run_remote_transfer`].
    RemoteToRemote,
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
            Direction::RemoteToRemote => "Transferred",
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

// ---------- download containment (audit #46 item 5) ----------

fn unsafe_download_name(name: &str) -> SftpError {
    SftpError::Failed {
        operation: "download".into(),
        path: name.to_string(),
        detail: "unsafe file name from server; refusing to write it locally".into(),
    }
}

/// One safe local file-name component, or refusal. The remote
/// name is attacker-controlled when the server is malicious, so
/// this rejects — on every platform, so a name that is harmless
/// on Unix cannot traverse on Windows — anything that is not a
/// single plain component: empty, `.`/`..`, either separator
/// (`../x`, `..\..\x`, `/x`, `\x`, `\\server\share`), a drive or
/// NTFS alternate-stream colon (`C:\x`, `C:x`, `file:stream`),
/// Windows-invalid characters and control characters, a trailing
/// dot or space (Windows strips them, turning `.. ` / `...` into
/// traversal aliases), and Windows device names (`CON`, `NUL`,
/// `COM1`, … with any extension).
fn validate_download_name(name: &str) -> Result<String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
    {
        return Err(unsafe_download_name(name));
    }
    let stem = name.split('.').next().unwrap_or_default();
    let stem_upper = stem.to_ascii_uppercase();
    let reserved = matches!(stem_upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem_upper.len() == 4
            && (stem_upper.starts_with("COM") || stem_upper.starts_with("LPT"))
            && stem_upper.as_bytes()[3].is_ascii_digit()
            && stem_upper.as_bytes()[3] != b'0');
    if reserved {
        return Err(unsafe_download_name(name));
    }
    Ok(name.to_string())
}

/// Join a validated name under `parent`. The result's parent is
/// exactly `parent` by construction — a validated component can
/// never reset or climb out of the destination directory.
fn contained_child(parent: &Path, name: &str) -> Result<PathBuf> {
    let name = validate_download_name(name)?;
    let dest = parent.join(&name);
    debug_assert_eq!(dest.parent(), Some(parent));
    Ok(dest)
}

/// Remote mode bits that may land on a local file: permissions
/// only. Setuid/setgid (and sticky) from a malicious or careless
/// server must not be planted locally.
fn download_mode(mode: u32) -> u32 {
    mode & 0o777
}

/// Canonical destination root for a download job. The directory
/// is the user's local choice and must already exist; everything
/// written must resolve inside this root.
fn canonical_download_root(dest_dir: &str) -> Result<PathBuf> {
    let root = std::fs::canonicalize(dest_dir).map_err(|e| SftpError::local(dest_dir, &e))?;
    if !root.is_dir() {
        return Err(SftpError::Failed {
            operation: "download".into(),
            path: dest_dir.to_string(),
            detail: "destination is not a directory".into(),
        });
    }
    Ok(root)
}

/// Refuse when `dir` (an existing destination directory) resolves
/// outside `root` — e.g. a pre-planted symlink `dest/sub -> /etc`
/// merging a downloaded tree into a system directory. A symlink
/// that resolves *inside* the root stays allowed.
fn ensure_dir_contained(root: &Path, dir: &Path) -> Result<()> {
    let canonical =
        std::fs::canonicalize(dir).map_err(|e| SftpError::local(&dir.display().to_string(), &e))?;
    if !canonical.is_dir() || !canonical.starts_with(root) {
        return Err(SftpError::Failed {
            operation: "download".into(),
            path: dir.display().to_string(),
            detail: "destination directory resolves outside the chosen download folder; refusing"
                .into(),
        });
    }
    Ok(())
}

fn ensure_parent_contained(root: &Path, dest: &Path) -> Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir_contained(root, parent)
}

/// True when the destination's parent already exists and resolves
/// outside the root (checked before prompting about conflicts;
/// `open_download_dest` re-checks at write time).
fn parent_escapes(root: &Path, dest: &Path) -> bool {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    match std::fs::canonicalize(parent) {
        Ok(canonical) => !canonical.starts_with(root),
        Err(_) => false,
    }
}

/// Open the local destination for a download without ever
/// following a symlink at `dest`:
///
/// - parent must resolve inside `root` (see above);
/// - resume appends only to an existing regular file (a symlink
///   is refused, and on Unix the opened file's dev/inode must
///   match the lstat, so a swap between check and open is caught
///   before any byte is written);
/// - overwrite unlinks whatever regular file or symlink is there
///   and creates a fresh file with `create_new`, so neither a
///   symlink target nor a hardlinked file is written through,
///   and a symlink swapped in after the check makes the create
///   fail instead of being followed;
/// - directories and non-regular files (devices, FIFOs, sockets)
///   are refused.
fn open_download_dest(root: &Path, dest: &Path, resume_from: u64) -> Result<std::fs::File> {
    ensure_parent_contained(root, dest)?;
    let dest_str = dest.display().to_string();
    let create_new = |dest: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)
            .map_err(|e| SftpError::local(&dest.display().to_string(), &e))
    };
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if resume_from > 0 {
                return Err(SftpError::Failed {
                    operation: "download".into(),
                    path: dest_str,
                    detail: "destination is a symlink; refusing to resume through it \
                             (overwrite replaces the link itself)"
                        .into(),
                });
            }
            std::fs::remove_file(dest).map_err(|e| SftpError::local(&dest_str, &e))?;
            create_new(dest)
        }
        Ok(meta) if meta.is_dir() => Err(SftpError::Failed {
            operation: "download".into(),
            path: dest_str,
            detail: "destination is a directory".into(),
        }),
        Ok(meta) if !meta.is_file() => Err(SftpError::Failed {
            operation: "download".into(),
            path: dest_str,
            detail: "destination is not a regular file; refusing to write to it".into(),
        }),
        Ok(meta) => {
            if resume_from > 0 {
                let file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(dest)
                    .map_err(|e| SftpError::local(&dest_str, &e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let opened = file
                        .metadata()
                        .map_err(|e| SftpError::local(&dest_str, &e))?;
                    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
                        return Err(SftpError::Failed {
                            operation: "download".into(),
                            path: dest_str,
                            detail: "destination changed while opening; refusing to resume".into(),
                        });
                    }
                }
                #[cfg(not(unix))]
                let _ = &meta;
                Ok(file)
            } else {
                std::fs::remove_file(dest).map_err(|e| SftpError::local(&dest_str, &e))?;
                create_new(dest)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if resume_from > 0 {
                return Err(SftpError::Failed {
                    operation: "download".into(),
                    path: dest_str,
                    detail: "cannot resume: destination file no longer exists".into(),
                });
            }
            create_new(dest)
        }
        Err(e) => Err(SftpError::local(&dest_str, &e)),
    }
}

/// Run one local<->remote transfer job to completion (or
/// cancellation).
pub async fn run_transfer(
    client: &SftpClient,
    spec: &TransferSpec,
    control: &TransferControl,
    progress: &mut (dyn FnMut(&TransferProgress) + Send),
    conflict: &mut ConflictResolver,
) -> Result<TransferOutcome> {
    run_transfer_inner(client, client, spec, control, progress, conflict).await
}

/// Run one remote->remote transfer job (issue #124): sources on
/// `source`, destination directory on `dest`. The same planning,
/// progress, pause/cancel, conflict and resume contract as
/// [`run_transfer`]; bytes are relayed through this machine in
/// bounded chunks and never land in a local temp file, so a
/// cancelled job leaves only the partial destination file (which
/// resume can continue). `spec.direction` is forced to
/// [`Direction::RemoteToRemote`]. Special mode bits
/// (setuid/setgid/sticky) from the source server are stripped,
/// exactly as on download: one server must not plant them on
/// another through us.
pub async fn run_remote_transfer(
    source: &SftpClient,
    dest: &SftpClient,
    spec: &TransferSpec,
    control: &TransferControl,
    progress: &mut (dyn FnMut(&TransferProgress) + Send),
    conflict: &mut ConflictResolver,
) -> Result<TransferOutcome> {
    let spec = TransferSpec {
        direction: Direction::RemoteToRemote,
        sources: spec.sources.clone(),
        dest_dir: spec.dest_dir.clone(),
    };
    run_transfer_inner(source, dest, &spec, control, progress, conflict).await
}

async fn run_transfer_inner(
    client: &SftpClient,
    dest_client: &SftpClient,
    spec: &TransferSpec,
    control: &TransferControl,
    progress: &mut (dyn FnMut(&TransferProgress) + Send),
    conflict: &mut ConflictResolver,
) -> Result<TransferOutcome> {
    let mut outcome = TransferOutcome::default();
    let mut plan: Vec<PlannedFile> = Vec::new();
    let mut dirs_to_create: Vec<String> = Vec::new();
    // Downloads are contained under the canonical destination
    // root (audit #46 item 5); uploads have no local destination.
    let download_root = match spec.direction {
        Direction::Download => Some(canonical_download_root(&spec.dest_dir)?),
        Direction::Upload | Direction::RemoteToRemote => None,
    };

    // ---- plan: walk sources, collect files + directories ----
    for source in &spec.sources {
        let planned = match spec.direction {
            Direction::Upload => {
                plan_upload(source, &spec.dest_dir, 0, &mut plan, &mut dirs_to_create)
            }
            Direction::Download => {
                let mut sink = DownloadPlan {
                    plan: &mut plan,
                    dirs: &mut dirs_to_create,
                    errors: &mut outcome.errors,
                };
                plan_download(
                    client,
                    source,
                    Path::new(&spec.dest_dir),
                    None,
                    0,
                    None,
                    &mut sink,
                )
                .await
            }
            Direction::RemoteToRemote => {
                let mut sink = DownloadPlan {
                    plan: &mut plan,
                    dirs: &mut dirs_to_create,
                    errors: &mut outcome.errors,
                };
                plan_remote(client, source, &spec.dest_dir, None, 0, None, &mut sink).await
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
    if matches!(
        spec.direction,
        Direction::Upload | Direction::RemoteToRemote
    ) {
        // Remote mkdir is a round-trip per directory; a tree of
        // hundreds of folders paid them sequentially. Directories
        // at the same depth are independent (parents are shallower
        // and complete first), so create each depth level
        // concurrently, bounded. Errors keep plan order.
        let mut dirs: Vec<&String> = dirs_to_create.iter().collect();
        dirs.sort_by_key(|dir| dir.matches('/').count());
        let mut level_start = 0;
        while level_start < dirs.len() {
            if control.is_cancelled() {
                outcome.cancelled = true;
                return Ok(outcome);
            }
            let depth = dirs[level_start].matches('/').count();
            let level_end = dirs[level_start..]
                .iter()
                .position(|dir| dir.matches('/').count() != depth)
                .map_or(dirs.len(), |rel| level_start + rel);
            let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
            let mut tasks = tokio::task::JoinSet::new();
            for (offset, dir) in dirs[level_start..level_end].iter().enumerate() {
                let client = dest_client.clone();
                let dir = (*dir).clone();
                let semaphore = std::sync::Arc::clone(&semaphore);
                tasks.spawn(async move {
                    let _permit = semaphore.acquire().await;
                    let created = match client.mkdir(&dir).await {
                        Ok(()) | Err(SftpError::AlreadyExists { .. }) => Ok(()),
                        // Some servers answer plain Failure for
                        // existing dirs; verify before believing it.
                        Err(e) => match client.exists(&dir).await {
                            Ok(Some(entry)) if entry.is_dir() => Ok(()),
                            _ => Err(e),
                        },
                    };
                    (offset, dir, created)
                });
            }
            let mut results: Vec<Option<(String, Result<()>)>> =
                (0..level_end - level_start).map(|_| None).collect();
            while let Some(joined) = tasks.join_next().await {
                if let Ok((offset, dir, created)) = joined {
                    results[offset] = Some((dir, created));
                }
            }
            for (dir, created) in results.into_iter().flatten() {
                if let Err(e) = created {
                    outcome.errors.push(TransferFileError {
                        path: dir,
                        message: e.user_message(),
                    });
                }
            }
            level_start = level_end;
        }
    } else {
        for dir in &dirs_to_create {
            if control.is_cancelled() {
                outcome.cancelled = true;
                return Ok(outcome);
            }
            let created = {
                let created = match tokio::fs::create_dir(dir).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                    Err(e) => Err(SftpError::local(dir, &e)),
                };
                // An existing entry here may be a symlink out of
                // the download root; merging into it is refused
                // (and the per-file open re-checks the parent).
                created.and_then(|()| {
                    let root = download_root.as_deref().unwrap_or_else(|| Path::new("."));
                    ensure_dir_contained(root, Path::new(dir))
                })
            };
            if let Err(e) = created {
                outcome.errors.push(TransferFileError {
                    path: dir.clone(),
                    message: e.user_message(),
                });
            }
        }
    }

    // ---- transfer file by file ----
    // One chunk buffer for the whole job: allocating and zeroing
    // 128 KiB per file dominated many-small-files transfers.
    let mut buffer: Vec<u8> = Vec::new();
    for file in &plan {
        if control.wait_if_paused().await.is_err() {
            outcome.cancelled = true;
            break;
        }
        report(progress, file, 0, outcome.files_done, bytes_done);

        // A destination parent that already resolves outside the
        // download root (planted symlink) is refused before any
        // conflict prompt; open_download_dest re-checks at write.
        if let Some(root) = &download_root
            && parent_escapes(root, Path::new(&file.dest_path))
        {
            outcome.errors.push(TransferFileError {
                path: file.dest_path.clone(),
                message: format!(
                    "destination {} resolves outside the chosen download folder; file not transferred",
                    file.dest_path
                ),
            });
            continue;
        }

        // Conflict check against the live destination.
        let existing = match spec.direction {
            Direction::Upload | Direction::RemoteToRemote => {
                dest_client.exists(&file.dest_path).await
            }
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
                        dest_path = match spec.direction {
                            Direction::Upload | Direction::RemoteToRemote => {
                                join_remote(&crate::parent_remote(&file.dest_path), &new_name)
                            }
                            Direction::Download => {
                                // The rename target is a local name
                                // too: same containment validation
                                // as a server-supplied name, so
                                // `..\x`, `C:\x` etc. cannot move
                                // the download out of its folder.
                                let parent = Path::new(&file.dest_path)
                                    .parent()
                                    .unwrap_or_else(|| Path::new("."));
                                match contained_child(parent, &new_name) {
                                    Ok(path) => path.display().to_string(),
                                    Err(e) => {
                                        outcome.errors.push(TransferFileError {
                                            path: file.dest_path.clone(),
                                            message: e.user_message(),
                                        });
                                        continue;
                                    }
                                }
                            }
                        };
                        // Renaming onto another existing file is a
                        // fresh conflict, not a silent overwrite.
                        let clash = match spec.direction {
                            Direction::Upload | Direction::RemoteToRemote => {
                                dest_client.exists(&dest_path).await
                            }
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
                    dest_client,
                    file,
                    &dest_path,
                    resume_from,
                    control,
                    &mut buffer,
                    &mut file_progress,
                )
                .await
            }
            Direction::Download => {
                download_one(
                    client,
                    file,
                    download_root.as_deref().unwrap_or_else(|| Path::new(".")),
                    &dest_path,
                    resume_from,
                    control,
                    &mut buffer,
                    &mut file_progress,
                )
                .await
            }
            Direction::RemoteToRemote => {
                copy_remote_one(
                    client,
                    dest_client,
                    file,
                    &dest_path,
                    resume_from,
                    control,
                    &mut buffer,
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

/// Mode + mtime in one setstat round-trip; if the server
/// refuses the combined form, fall back to the individual
/// best-effort calls so one refusal does not lose both.
async fn preserve_mode_mtime(
    client: &SftpClient,
    path: &str,
    mode: Option<u32>,
    mtime: Option<i64>,
) {
    if mode.is_none() && mtime.is_none() {
        return;
    }
    if client.set_mode_mtime(path, mode, mtime).await.is_err() {
        if let Some(mode) = mode {
            let _ = client.chmod(path, mode & 0o7777).await;
        }
        if let Some(mtime) = mtime {
            let _ = client.set_mtime(path, mtime).await;
        }
    }
}

async fn upload_one(
    client: &SftpClient,
    file: &PlannedFile,
    dest_path: &str,
    resume_from: u64,
    control: &TransferControl,
    buffer: &mut Vec<u8>,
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
    if buffer.len() < CHUNK {
        buffer.resize(CHUNK, 0);
    }
    loop {
        control.wait_if_paused().await?;
        let read = local
            .read(&mut buffer[..])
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
    preserve_mode_mtime(client, dest_path, file.mode, file.modified_unix).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn download_one(
    client: &SftpClient,
    file: &PlannedFile,
    download_root: &Path,
    dest_path: &str,
    resume_from: u64,
    control: &TransferControl,
    buffer: &mut Vec<u8>,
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
    // Contained, symlink-safe open (audit #46 item 5): never
    // truncates through a symlink or writes outside the root.
    let local = open_download_dest(download_root, Path::new(dest_path), resume_from)?;
    let mut local = tokio::fs::File::from_std(local);
    let mut done = resume_from;
    if buffer.len() < CHUNK {
        buffer.resize(CHUNK, 0);
    }
    loop {
        control.wait_if_paused().await?;
        let read = remote
            .read(&mut buffer[..])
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
        // Permissions only: setuid/setgid/sticky from the server
        // are stripped, never planted locally.
        let _ = crate::chmod_local(dest_path, download_mode(mode));
    }
    Ok(())
}

/// Stream one file source-server -> dest-server (issue #124).
/// Chunked relay through this machine; no local temp file.
#[allow(clippy::too_many_arguments)]
async fn copy_remote_one(
    source: &SftpClient,
    dest: &SftpClient,
    file: &PlannedFile,
    dest_path: &str,
    resume_from: u64,
    control: &TransferControl,
    buffer: &mut Vec<u8>,
    progress: &mut (dyn FnMut(u64) + Send),
) -> Result<()> {
    let mut remote_src = source.open_read(&file.source_path).await?;
    if resume_from > 0 {
        remote_src
            .seek(std::io::SeekFrom::Start(resume_from))
            .await
            .map_err(|e| SftpError::Failed {
                operation: "resume transfer".into(),
                path: file.source_path.clone(),
                detail: e.to_string(),
            })?;
    }
    let mut remote_dst = dest.open_write(dest_path, resume_from == 0).await?;
    if resume_from > 0 {
        remote_dst
            .seek(std::io::SeekFrom::Start(resume_from))
            .await
            .map_err(|e| SftpError::Failed {
                operation: "resume transfer".into(),
                path: dest_path.to_string(),
                detail: e.to_string(),
            })?;
    }
    let mut done = resume_from;
    if buffer.len() < CHUNK {
        buffer.resize(CHUNK, 0);
    }
    loop {
        control.wait_if_paused().await?;
        let read = remote_src
            .read(&mut buffer[..])
            .await
            .map_err(|e| SftpError::Failed {
                operation: "transfer (read source)".into(),
                path: file.source_path.clone(),
                detail: e.to_string(),
            })?;
        if read == 0 {
            break;
        }
        remote_dst
            .write_all(&buffer[..read])
            .await
            .map_err(|e| SftpError::Failed {
                operation: "transfer (write destination)".into(),
                path: dest_path.to_string(),
                detail: e.to_string(),
            })?;
        done += read as u64;
        progress(done);
    }
    remote_dst.flush().await.map_err(|e| SftpError::Failed {
        operation: "transfer (write destination)".into(),
        path: dest_path.to_string(),
        detail: e.to_string(),
    })?;
    let _ = remote_dst.shutdown().await;
    // Preserve permissions + mtime best-effort, special bits
    // stripped (see run_remote_transfer docs).
    preserve_mode_mtime(
        dest,
        dest_path,
        file.mode.map(download_mode),
        file.modified_unix,
    )
    .await;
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
        // Mode/mtime from the metadata already fetched: the old
        // extra stat_local re-stat'ed (and re-resolved symlinks)
        // for every file in the tree.
        let (mode, modified_unix) = crate::local::metadata_mode_mtime(&meta);
        plan.push(PlannedFile {
            source_path: source.to_string(),
            dest_path: join_remote(dest_dir, &name),
            name,
            size: meta.len(),
            mode,
            modified_unix,
        });
        Ok(())
    } else {
        Err(SftpError::Unsupported {
            detail: format!("{source} is not a regular file or directory"),
        })
    }
}

/// Accumulators for download planning: files to transfer,
/// directories to create, and per-child errors (one bad child
/// never kills its siblings).
struct DownloadPlan<'a> {
    plan: &'a mut Vec<PlannedFile>,
    dirs: &'a mut Vec<String>,
    errors: &'a mut Vec<TransferFileError>,
}

async fn plan_download(
    client: &SftpClient,
    source: &str,
    dest_parent: &Path,
    dest_name: Option<String>,
    depth: usize,
    known: Option<FileEntry>,
    sink: &mut DownloadPlan<'_>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(SftpError::Failed {
            operation: "plan download".into(),
            path: source.to_string(),
            detail: "directory nesting too deep (symlink cycle?)".into(),
        });
    }
    // Children arrive with their listing entry (kind/size/mode/
    // mtime already known): stat'ing each one again was a
    // round-trip per file in the tree. Symlinks still stat —
    // the listing describes the link, the plan needs the
    // target's size/mode/mtime.
    let entry = match known {
        Some(entry) if entry.kind != EntryKind::Symlink => entry,
        _ => client.stat(source).await?,
    };
    // The local name is validated before it ever touches a path:
    // for a child it was validated from the listing entry (not
    // derived from a server-built path), for a top-level source
    // its basename must pass the same check.
    let name = match dest_name {
        Some(name) => name,
        None => validate_download_name(&base_name_remote(source))?,
    };
    if entry.kind == EntryKind::Dir {
        let dest = contained_child(dest_parent, &name)?;
        sink.dirs.push(dest.display().to_string());
        let mut children = client.list(source).await?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for child in children {
            // One malicious or broken child is a per-file error;
            // its siblings still download.
            let child_name = match validate_download_name(&child.name) {
                Ok(name) => name,
                Err(e) => {
                    sink.errors.push(TransferFileError {
                        path: child.path.clone(),
                        message: e.user_message(),
                    });
                    continue;
                }
            };
            let child_path = child.path.clone();
            if let Err(e) = Box::pin(plan_download(
                client,
                &child_path,
                &dest,
                Some(child_name),
                depth + 1,
                Some(child),
                sink,
            ))
            .await
            {
                sink.errors.push(TransferFileError {
                    path: child_path,
                    message: e.user_message(),
                });
            }
        }
        Ok(())
    } else if entry.kind == EntryKind::File || entry.kind == EntryKind::Symlink {
        sink.plan.push(PlannedFile {
            source_path: source.to_string(),
            dest_path: contained_child(dest_parent, &name)?.display().to_string(),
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

/// One safe remote path component from a (possibly malicious)
/// source-server listing: a single name that cannot climb out of
/// the chosen destination directory on the dest server. Unlike
/// the local-download rule, backslashes/colons are legitimate
/// remote names and stay allowed.
fn validate_remote_component(name: &str) -> Result<String> {
    if name.is_empty() || name == "." || name == ".." || name.chars().any(|c| c == '/' || c == '\0')
    {
        return Err(SftpError::Failed {
            operation: "transfer".into(),
            path: name.to_string(),
            detail: "unsafe file name from source server; refusing to write it on the destination"
                .into(),
        });
    }
    Ok(name.to_string())
}

/// Plan a remote->remote source tree: mirror of
/// [`plan_download`] with a remote destination directory.
async fn plan_remote(
    client: &SftpClient,
    source: &str,
    dest_parent: &str,
    dest_name: Option<String>,
    depth: usize,
    known: Option<FileEntry>,
    sink: &mut DownloadPlan<'_>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(SftpError::Failed {
            operation: "plan transfer".into(),
            path: source.to_string(),
            detail: "directory nesting too deep (symlink cycle?)".into(),
        });
    }
    // Children arrive with their listing entry (kind/size/mode/
    // mtime already known): stat'ing each one again was a
    // round-trip per file in the tree. Symlinks still stat —
    // the listing describes the link, the plan needs the
    // target's size/mode/mtime.
    let entry = match known {
        Some(entry) if entry.kind != EntryKind::Symlink => entry,
        _ => client.stat(source).await?,
    };
    let name = match dest_name {
        Some(name) => name,
        None => validate_remote_component(&base_name_remote(source))?,
    };
    let dest = join_remote(dest_parent, &name);
    if entry.kind == EntryKind::Dir {
        sink.dirs.push(dest.clone());
        let mut children = client.list(source).await?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for child in children {
            let child_name = match validate_remote_component(&child.name) {
                Ok(name) => name,
                Err(e) => {
                    sink.errors.push(TransferFileError {
                        path: child.path.clone(),
                        message: e.user_message(),
                    });
                    continue;
                }
            };
            let child_path = child.path.clone();
            if let Err(e) = Box::pin(plan_remote(
                client,
                &child_path,
                &dest,
                Some(child_name),
                depth + 1,
                Some(child),
                sink,
            ))
            .await
            {
                sink.errors.push(TransferFileError {
                    path: child_path,
                    message: e.user_message(),
                });
            }
        }
        Ok(())
    } else if entry.kind == EntryKind::File || entry.kind == EntryKind::Symlink {
        sink.plan.push(PlannedFile {
            source_path: source.to_string(),
            dest_path: dest,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "veyhost-transfer-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Audit #46 item 5, adversarial names: every traversal or
    /// Windows-alias form a malicious server can put in a listing
    /// is refused, on every platform.
    #[test]
    fn download_names_reject_traversal_and_windows_forms() {
        for name in [
            "",
            ".",
            "..",
            "../evil",
            "..\\evil",
            "..\\..\\evil",
            "../../etc/passwd",
            "/etc/passwd",
            "\\evil",
            "\\\\server\\share\\evil",
            "C:\\evil",
            "C:/evil",
            "C:evil",
            "c:..\\evil",
            "a/b",
            "a\\b",
            "file:stream",
            ".. ",
            "...",
            "evil.",
            "evil ",
            "CON",
            "con.txt",
            "PRN",
            "AUX",
            "NUL",
            "COM1",
            "lpt9.txt",
            "a\0b",
            "a<b",
            "a|b",
            "a?b",
            "a*b",
            "a\"b",
        ] {
            assert!(
                validate_download_name(name).is_err(),
                "must reject {name:?}"
            );
        }
        for name in [
            "hello.txt",
            ".hidden",
            "..hidden",
            "a..b",
            "file name.txt",
            "C.txt",
            "COM10.txt",
            "console.log",
            "résumé.pdf",
        ] {
            assert_eq!(validate_download_name(name).unwrap(), name);
        }
    }

    #[test]
    fn remote_component_rejects_traversal_only() {
        for name in ["", ".", "..", "../evil", "a/b", "/etc/passwd"] {
            assert!(validate_remote_component(name).is_err(), "{name:?}");
        }
        // Legitimate remote names the local rule would refuse.
        for name in ["hello.txt", ".hidden", "a..b", "file:stream", "back\\slash"] {
            assert_eq!(validate_remote_component(name).unwrap(), name);
        }
    }

    #[test]
    fn contained_child_stays_under_parent() {
        let parent = Path::new("/chosen/downloads");
        assert_eq!(
            contained_child(parent, "ok.txt").unwrap(),
            parent.join("ok.txt")
        );
        for name in ["..", "../x", "..\\x", "C:\\x", "/x"] {
            assert!(contained_child(parent, name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn download_mode_strips_special_bits() {
        assert_eq!(download_mode(0o104755), 0o755);
        assert_eq!(download_mode(0o102777), 0o777);
        assert_eq!(download_mode(0o101777), 0o777);
        assert_eq!(download_mode(0o107777), 0o777);
        assert_eq!(download_mode(0o100644), 0o644);
        assert_eq!(download_mode(0o40755), 0o755);
    }

    #[test]
    fn open_download_dest_creates_and_overwrites_regular_file() {
        let root = temp_root("regular");
        let canonical = canonical_download_root(&root.display().to_string()).unwrap();
        let dest = root.join("file.txt");
        let mut file = open_download_dest(&canonical, &dest, 0).unwrap();
        file.write_all(b"one").unwrap();
        drop(file);
        // Overwrite replaces the file; resume appends to it.
        let mut file = open_download_dest(&canonical, &dest, 0).unwrap();
        file.write_all(b"two").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&dest).unwrap(), b"two");
        let mut file = open_download_dest(&canonical, &dest, 3).unwrap();
        file.write_all(b"!").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&dest).unwrap(), b"two!");
        // Resume of a missing file is refused, not fabricated.
        assert!(open_download_dest(&canonical, &root.join("gone.txt"), 5).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Overwrite must replace the symlink itself, never write
    /// through it to the target; resume through a symlink is
    /// refused outright.
    #[cfg(unix)]
    #[test]
    fn open_download_dest_never_follows_symlink() {
        let root = temp_root("symlink");
        let outside = temp_root("symlink-outside");
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();
        let dest = root.join("file.txt");
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        let canonical = canonical_download_root(&root.display().to_string()).unwrap();

        // Resume through the link: refused, target untouched.
        assert!(open_download_dest(&canonical, &dest, 4).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");

        // Overwrite: the link is replaced by a regular file.
        let mut file = open_download_dest(&canonical, &dest, 0).unwrap();
        file.write_all(b"downloaded").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert_eq!(std::fs::read(&dest).unwrap(), b"downloaded");
        assert!(
            !std::fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// A pre-planted symlinked subdirectory pointing outside the
    /// download root must not receive downloaded files.
    #[cfg(unix)]
    #[test]
    fn open_download_dest_rejects_escaping_parent() {
        let root = temp_root("escape");
        let outside = temp_root("escape-outside");
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        let canonical = canonical_download_root(&root.display().to_string()).unwrap();
        let dest = root.join("sub/evil.txt");
        assert!(parent_escapes(&canonical, &dest));
        assert!(open_download_dest(&canonical, &dest, 0).is_err());
        assert!(!outside.join("evil.txt").exists());
        assert!(ensure_dir_contained(&canonical, &root.join("sub")).is_err());

        // A symlink that resolves inside the root is fine.
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
        let dest = root.join("alias/ok.txt");
        assert!(!parent_escapes(&canonical, &dest));
        let mut file = open_download_dest(&canonical, &dest, 0).unwrap();
        file.write_all(b"ok").unwrap();
        drop(file);
        assert_eq!(std::fs::read(root.join("real/ok.txt")).unwrap(), b"ok");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
