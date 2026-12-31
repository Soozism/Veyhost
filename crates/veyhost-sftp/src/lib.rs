//! SFTP file-manager core for Veyhost (issue #6).
//!
//! One SSH connection per host carries many channels; this crate is
//! the SFTP subsystem channel's client. The stream comes from
//! `veyhost_ssh::SshConnection::open_subsystem("sftp")` — same
//! authenticated connection as the terminal and the monitoring
//! collector, no second login. The protocol implementation is
//! `russh-sftp` (stream-generic, so it does not pin the russh
//! version); everything product-shaped lives here: entry model,
//! classified errors, recursive transfers with progress / pause /
//! cancel / resume, conflict decisions, and the local-filesystem
//! side of the dual pane.
//!
//! Honesty rules, same as the rest of the product:
//! - Errors are classified (permission denied and no-such-file are
//!   distinct, with the path and operation named), never collapsed
//!   into one vague failure.
//! - A transfer reports per-file errors and keeps going; one bad
//!   file never kills the queue.
//! - Resume appends at the existing destination size and says so:
//!   it assumes the existing bytes are the start of the same file
//!   (the standard SFTP resume contract — there is no checksum in
//!   the protocol to prove otherwise). Restart (overwrite) is
//!   always offered next to it.
//! - Symlinks are followed for transfer content (a link to a file
//!   transfers the file), with a depth cap so a link cycle errors
//!   per-file instead of looping forever. The link itself is shown
//!   with its target in listings.

mod client;
pub mod editor;
mod local;
mod transfer;

pub use client::SftpClient;
pub use local::{
    chmod_local, create_file_local, delete_local, list_local, local_home, mkdir_local,
    rename_local, stat_local,
};
pub use transfer::{
    ConflictDecision, ConflictInfo, ConflictResolver, Direction, TransferControl,
    TransferFileError, TransferOutcome, TransferProgress, TransferSpec, run_remote_transfer,
    run_transfer,
};

use russh_sftp::client::error::Error as ProtoError;
use russh_sftp::protocol::StatusCode;

/// What a directory entry is. Symlinks keep their own kind in
/// listings (with the target resolved separately) so the UI can
/// show the link, not pretend it is the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
    Symlink,
    Other,
}

/// One row of a pane, local or remote — the same shape both sides
/// so sorting, selection and rendering share code. `path` is the
/// full path (POSIX-style remote, OS-style local); `mode` is the
/// raw Unix mode bits when the side reports them (remote always,
/// local on Unix; `None` on Windows local files).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    /// For symlinks: whether the target is a directory (navigation
    /// follows it). `false` for non-links and broken links.
    pub link_to_dir: bool,
    pub link_target: Option<String>,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl FileEntry {
    /// Navigable as a directory (real dir or link to one).
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir || (self.kind == EntryKind::Symlink && self.link_to_dir)
    }

    pub fn is_hidden(&self) -> bool {
        self.name.starts_with('.')
    }

    /// `drwxr-xr-x` style, or `—` when the side reports no mode
    /// (Windows local files).
    pub fn permissions_string(&self) -> String {
        format_permissions(self.mode, self.kind)
    }

    /// Octal permission bits (`755`), or `—`.
    pub fn permissions_octal(&self) -> String {
        match self.mode {
            Some(mode) => format!("{:o}", mode & 0o7777),
            None => "—".into(),
        }
    }
}

/// Render Unix mode bits the way `ls -l` does, including
/// setuid/setgid/sticky letters.
pub fn format_permissions(mode: Option<u32>, kind: EntryKind) -> String {
    let Some(mode) = mode else {
        return "—".into();
    };
    let type_char = match kind {
        EntryKind::Dir => 'd',
        EntryKind::Symlink => 'l',
        EntryKind::File => '-',
        EntryKind::Other => match mode & 0o170000 {
            0o010000 => 'p',
            0o020000 => 'c',
            0o060000 => 'b',
            0o140000 => 's',
            _ => '?',
        },
    };
    let mut out = String::with_capacity(10);
    out.push(type_char);
    let triples = [
        (0o400, 0o200, 0o100, 0o4000, 's', 'S'),
        (0o040, 0o020, 0o010, 0o2000, 's', 'S'),
        (0o004, 0o002, 0o001, 0o1000, 't', 'T'),
    ];
    for (r, w, x, special, special_on, special_off) in triples {
        out.push(if mode & r != 0 { 'r' } else { '-' });
        out.push(if mode & w != 0 { 'w' } else { '-' });
        out.push(match (mode & x != 0, mode & special != 0) {
            (true, true) => special_on,
            (false, true) => special_off,
            (true, false) => 'x',
            (false, false) => '-',
        });
    }
    out
}

/// Sort keys shared by both panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Size,
    Modified,
    Permissions,
}

/// Sort a listing in place: directories first (both directions —
/// the RustyFiles/Explorer convention), then the key. Name sort is
/// case-insensitive with a case-sensitive tiebreak so ordering is
/// stable and predictable.
pub fn sort_entries(entries: &mut [FileEntry], key: SortKey, descending: bool) {
    // Cached keys: the old comparator allocated two lowercase
    // Strings per comparison (~2 x n log n allocations for a
    // large directory, on every listing/sort toggle). Keys are
    // computed once per entry; `Reverse` carries the descending
    // direction so directories stay first either way, exactly
    // as the comparator ordered them.
    use std::cmp::Reverse;
    match (key, descending) {
        (SortKey::Name, false) => {
            entries.sort_by_cached_key(|e| (!e.is_dir(), e.name.to_lowercase(), e.name.clone()))
        }
        (SortKey::Name, true) => entries.sort_by_cached_key(|e| {
            (
                !e.is_dir(),
                Reverse(e.name.to_lowercase()),
                Reverse(e.name.clone()),
            )
        }),
        (SortKey::Size, false) => {
            entries.sort_by_cached_key(|e| (!e.is_dir(), e.size, e.name.to_lowercase()))
        }
        (SortKey::Size, true) => entries
            .sort_by_cached_key(|e| (!e.is_dir(), Reverse(e.size), Reverse(e.name.to_lowercase()))),
        (SortKey::Modified, false) => entries.sort_by_cached_key(|e| {
            (
                !e.is_dir(),
                e.modified_unix.unwrap_or(i64::MIN),
                e.name.to_lowercase(),
            )
        }),
        (SortKey::Modified, true) => entries.sort_by_cached_key(|e| {
            (
                !e.is_dir(),
                Reverse(e.modified_unix.unwrap_or(i64::MIN)),
                Reverse(e.name.to_lowercase()),
            )
        }),
        (SortKey::Permissions, false) => entries.sort_by_cached_key(|e| {
            (
                !e.is_dir(),
                e.mode.unwrap_or(0) & 0o7777,
                e.name.to_lowercase(),
            )
        }),
        (SortKey::Permissions, true) => entries.sort_by_cached_key(|e| {
            (
                !e.is_dir(),
                Reverse(e.mode.unwrap_or(0) & 0o7777),
                Reverse(e.name.to_lowercase()),
            )
        }),
    }
}

// ---------- remote (POSIX) path helpers ----------

/// Join a remote directory and a name with exactly one `/`.
pub fn join_remote(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir == "." {
        return name.to_string();
    }
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Parent of a remote path (`/a/b` → `/a`, `/a` → `/`, `/` → `/`).
pub fn parent_remote(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => trimmed[..i].to_string(),
        None => ".".into(),
    }
}

/// Last component of a remote path.
pub fn base_name_remote(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => trimmed[i + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

/// Lexically normalize a remote path the user typed: collapse
/// duplicate slashes and `.`/`..` without touching the server.
/// `~` is *not* expanded here — the caller resolves it against the
/// known home directory so the result is never a guess.
pub fn normalize_remote(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

/// A name the user typed for create/rename: one component, no
/// separators, not `.`/`..`. Returns the trimmed name or why not.
pub fn validate_entry_name(name: &str) -> std::result::Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Name cannot be empty".into());
    }
    if name == "." || name == ".." {
        return Err("Name cannot be . or ..".into());
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err("Name cannot contain a path separator".into());
    }
    Ok(name.to_string())
}

/// Parse an octal permission string (`755`, `0644`, `4755`).
pub fn parse_octal_mode(text: &str) -> std::result::Result<u32, String> {
    let text = text.trim();
    if text.is_empty() || text.len() > 4 || !text.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err("Permissions must be 3–4 octal digits, e.g. 755".into());
    }
    u32::from_str_radix(text, 8).map_err(|_| "Permissions must be octal, e.g. 755".to_string())
}

/// Human size with binary units, tabular-friendly (`1.5 MiB`).
/// Bytes stay exact (`512 B`) so small files never round to 0.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Transfer speed (`12.4 MiB/s`); `—` until there is a real sample.
pub fn format_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "—".into();
    }
    format!("{}/s", format_size(bytes_per_sec as u64))
}

// ---------- errors ----------

/// Classified SFTP failure. The UI shows [`SftpError::user_message`]
/// with the operation and path; tests match on the kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SftpError {
    #[error("permission denied: {path}")]
    PermissionDenied { path: String },
    #[error("no such file or directory: {path}")]
    NoSuchFile { path: String },
    #[error("already exists: {path}")]
    AlreadyExists { path: String },
    #[error("operation not supported by the server: {detail}")]
    Unsupported { detail: String },
    #[error("connection lost: {detail}")]
    ConnectionLost { detail: String },
    #[error("{operation} failed for {path}: {detail}")]
    Failed {
        operation: String,
        path: String,
        detail: String,
    },
    #[error("local file error for {path}: {detail}")]
    Local { path: String, detail: String },
    #[error("transfer cancelled")]
    Cancelled,
}

impl SftpError {
    pub fn user_message(&self) -> String {
        match self {
            SftpError::PermissionDenied { path } => {
                format!("Permission denied: {path}. The SSH user cannot access it.")
            }
            SftpError::NoSuchFile { path } => format!("No such file or directory: {path}"),
            SftpError::AlreadyExists { path } => format!("Already exists: {path}"),
            SftpError::Unsupported { detail } => {
                format!("The server does not support this operation ({detail}).")
            }
            SftpError::ConnectionLost { detail } => {
                format!("SFTP connection lost: {detail}. Reconnect to continue.")
            }
            SftpError::Failed {
                operation,
                path,
                detail,
            } => format!("{operation} failed for {path}: {detail}"),
            SftpError::Local { path, detail } => {
                format!("Local file error for {path}: {detail}")
            }
            SftpError::Cancelled => "Transfer cancelled.".into(),
        }
    }

    pub(crate) fn from_proto(operation: &str, path: &str, error: ProtoError) -> Self {
        match error {
            ProtoError::Status(status) => match status.status_code {
                StatusCode::PermissionDenied => SftpError::PermissionDenied {
                    path: path.to_string(),
                },
                StatusCode::NoSuchFile => SftpError::NoSuchFile {
                    path: path.to_string(),
                },
                StatusCode::OpUnsupported => SftpError::Unsupported {
                    detail: status.error_message,
                },
                StatusCode::NoConnection | StatusCode::ConnectionLost => {
                    SftpError::ConnectionLost {
                        detail: status.error_message,
                    }
                }
                _ => SftpError::Failed {
                    operation: operation.to_string(),
                    path: path.to_string(),
                    detail: if status.error_message.is_empty() {
                        status.status_code.to_string()
                    } else {
                        status.error_message
                    },
                },
            },
            ProtoError::Timeout => SftpError::ConnectionLost {
                detail: "the server stopped answering SFTP requests".into(),
            },
            other => SftpError::Failed {
                operation: operation.to_string(),
                path: path.to_string(),
                detail: other.to_string(),
            },
        }
    }

    pub(crate) fn local(path: &str, error: &std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => SftpError::PermissionDenied {
                path: path.to_string(),
            },
            std::io::ErrorKind::NotFound => SftpError::NoSuchFile {
                path: path.to_string(),
            },
            std::io::ErrorKind::AlreadyExists => SftpError::AlreadyExists {
                path: path.to_string(),
            },
            _ => SftpError::Local {
                path: path.to_string(),
                detail: error.to_string(),
            },
        }
    }
}

pub type Result<T> = std::result::Result<T, SftpError>;

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, kind: EntryKind, size: u64) -> FileEntry {
        FileEntry {
            name: name.into(),
            path: format!("/{name}"),
            kind,
            link_to_dir: false,
            link_target: None,
            size,
            modified_unix: None,
            mode: Some(0o100644),
            uid: None,
            gid: None,
        }
    }

    #[test]
    fn permissions_render_like_ls() {
        assert_eq!(
            format_permissions(Some(0o40755), EntryKind::Dir),
            "drwxr-xr-x"
        );
        assert_eq!(
            format_permissions(Some(0o100644), EntryKind::File),
            "-rw-r--r--"
        );
        assert_eq!(
            format_permissions(Some(0o120777), EntryKind::Symlink),
            "lrwxrwxrwx"
        );
        assert_eq!(
            format_permissions(Some(0o104755), EntryKind::File),
            "-rwsr-xr-x"
        );
        assert_eq!(
            format_permissions(Some(0o41777), EntryKind::Dir),
            "drwxrwxrwt"
        );
        assert_eq!(format_permissions(None, EntryKind::File), "—");
    }

    #[test]
    fn remote_paths_join_parent_normalize() {
        assert_eq!(join_remote("/home/deploy", "a.txt"), "/home/deploy/a.txt");
        assert_eq!(join_remote("/", "a.txt"), "/a.txt");
        assert_eq!(parent_remote("/home/deploy/a.txt"), "/home/deploy");
        assert_eq!(parent_remote("/home"), "/");
        assert_eq!(parent_remote("/"), "/");
        assert_eq!(base_name_remote("/home/deploy/"), "deploy");
        assert_eq!(normalize_remote("/home//deploy/./x/../y"), "/home/deploy/y");
        assert_eq!(normalize_remote("/../../etc"), "/etc");
        assert_eq!(normalize_remote("a/b/.."), "a");
    }

    #[test]
    fn names_and_octal_are_validated() {
        assert_eq!(validate_entry_name("  notes.txt ").unwrap(), "notes.txt");
        assert!(validate_entry_name("").is_err());
        assert!(validate_entry_name("a/b").is_err());
        assert!(validate_entry_name("..").is_err());
        assert_eq!(parse_octal_mode("755").unwrap(), 0o755);
        assert_eq!(parse_octal_mode("0644").unwrap(), 0o644);
        assert_eq!(parse_octal_mode("4755").unwrap(), 0o4755);
        assert!(parse_octal_mode("888").is_err());
        assert!(parse_octal_mode("").is_err());
    }

    #[test]
    fn sorting_keeps_directories_first_both_directions() {
        let mut entries = vec![
            entry("zebra.txt", EntryKind::File, 10),
            entry("apple", EntryKind::Dir, 0),
            entry("Banana.txt", EntryKind::File, 5),
            entry("zoo", EntryKind::Dir, 0),
        ];
        sort_entries(&mut entries, SortKey::Name, false);
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["apple", "zoo", "Banana.txt", "zebra.txt"]);
        sort_entries(&mut entries, SortKey::Name, true);
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["zoo", "apple", "zebra.txt", "Banana.txt"]);
        sort_entries(&mut entries, SortKey::Size, false);
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["apple", "zoo", "Banana.txt", "zebra.txt"]);
    }

    #[test]
    fn sizes_are_exact_for_bytes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(format_rate(0.0), "—");
    }
}
