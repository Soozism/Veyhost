//! Local side of the dual pane: listing and file operations on
//! this machine, in the same [`FileEntry`] shape as the remote.
//!
//! These are synchronous `std::fs` calls; the app runs them on a
//! blocking worker thread, never the UI thread. Paths are strings
//! (lossy for non-UTF-8 names — a documented v1 limitation; the
//! entry is still listed and shown, operations on it may fail
//! with a classified error instead of touching the wrong file).

use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::{EntryKind, FileEntry, Result, SftpError};

/// The user's home directory, or the filesystem root when the
/// platform does not report one.
pub fn local_home() -> String {
    std::env::home_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/".into())
}

fn entry_from_metadata(name: String, path: &Path, meta: &std::fs::Metadata) -> FileEntry {
    let file_type = meta.file_type();
    let kind = if file_type.is_dir() {
        EntryKind::Dir
    } else if file_type.is_symlink() {
        EntryKind::Symlink
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    };
    let mut entry = FileEntry {
        name,
        path: path.display().to_string(),
        kind,
        link_to_dir: false,
        link_target: None,
        size: meta.len(),
        modified_unix: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64),
        mode: local_mode(meta),
        uid: local_uid(meta),
        gid: local_gid(meta),
    };
    if kind == EntryKind::Symlink {
        if let Ok(target) = std::fs::read_link(path) {
            entry.link_target = Some(target.display().to_string());
        }
        if let Ok(target_meta) = std::fs::metadata(path) {
            entry.link_to_dir = target_meta.is_dir();
            if entry.size == 0 {
                entry.size = target_meta.len();
            }
        }
    }
    entry
}

#[cfg(unix)]
fn local_mode(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.mode())
}
#[cfg(not(unix))]
fn local_mode(_meta: &std::fs::Metadata) -> Option<u32> {
    // Windows has no Unix mode bits; the pane shows "—" instead of
    // inventing permissions.
    None
}

#[cfg(unix)]
fn local_uid(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.uid())
}
#[cfg(not(unix))]
fn local_uid(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

#[cfg(unix)]
fn local_gid(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.gid())
}
#[cfg(not(unix))]
fn local_gid(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

/// List a local directory (one level).
/// Mode + mtime from already-fetched metadata (transfer
/// planning: one stat per file, not two).
pub(crate) fn metadata_mode_mtime(meta: &std::fs::Metadata) -> (Option<u32>, Option<i64>) {
    (
        local_mode(meta),
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64),
    )
}

pub fn list_local(path: &str) -> Result<Vec<FileEntry>> {
    let read_dir = std::fs::read_dir(path).map_err(|e| SftpError::local(path, &e))?;
    let mut entries = Vec::new();
    for item in read_dir {
        let item = item.map_err(|e| SftpError::local(path, &e))?;
        let item_path = item.path();
        // DirEntry::metadata is symlink_metadata without
        // re-walking the path.
        let meta = item
            .metadata()
            .map_err(|e| SftpError::local(&item_path.display().to_string(), &e))?;
        entries.push(entry_from_metadata(
            item.file_name().to_string_lossy().into_owned(),
            &item_path,
            &meta,
        ));
    }
    Ok(entries)
}

/// Stat a local path without following symlinks.
pub fn stat_local(path: &str) -> Result<FileEntry> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| SftpError::local(path, &e))?;
    let name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    Ok(entry_from_metadata(name, Path::new(path), &meta))
}

/// Create an empty local file without truncating an
/// existing one (`create_new` is exclusive).
pub fn create_file_local(path: &str) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map(|_| ())
        .map_err(|e| SftpError::local(path, &e))
}

pub fn mkdir_local(path: &str) -> Result<()> {
    std::fs::create_dir(path).map_err(|e| SftpError::local(path, &e))
}

pub fn rename_local(old: &str, new: &str) -> Result<()> {
    std::fs::rename(old, new).map_err(|e| SftpError::local(old, &e))
}

/// Delete a local file, symlink or directory tree; returns the
/// number of entries removed. Symlinks are unlinked, never
/// followed. Stops at the first error and names the path.
pub fn delete_local(path: &str) -> Result<usize> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| SftpError::local(path, &e))?;
    if !meta.is_dir() {
        std::fs::remove_file(path).map_err(|e| SftpError::local(path, &e))?;
        return Ok(1);
    }
    delete_dir_contents(Path::new(path))
}

/// Recursive delete from directory entries directly: the old
/// walk built a full listing (stat + symlink resolution per
/// entry) and then re-stat'ed every child to delete it.
fn delete_dir_contents(dir: &Path) -> Result<usize> {
    let mut removed = 0;
    let read_dir =
        std::fs::read_dir(dir).map_err(|e| SftpError::local(&dir.display().to_string(), &e))?;
    for item in read_dir {
        let item = item.map_err(|e| SftpError::local(&dir.display().to_string(), &e))?;
        let item_path = item.path();
        let file_type = item
            .file_type()
            .map_err(|e| SftpError::local(&item_path.display().to_string(), &e))?;
        if file_type.is_dir() {
            removed += delete_dir_contents(&item_path)?;
        } else {
            std::fs::remove_file(&item_path)
                .map_err(|e| SftpError::local(&item_path.display().to_string(), &e))?;
            removed += 1;
        }
    }
    std::fs::remove_dir(dir).map_err(|e| SftpError::local(&dir.display().to_string(), &e))?;
    Ok(removed + 1)
}

/// Change local permission bits. Unix only; on Windows this is an
/// honest unsupported error rather than a fake chmod.
pub fn chmod_local(path: &str, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| SftpError::local(path, &e))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        Err(SftpError::Unsupported {
            detail: format!("chmod is not available for local files on this platform ({path})"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_listing_and_delete_round_trip() {
        let dir = std::env::temp_dir().join(format!("veyhost-local-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir");
        std::fs::write(dir.join("a.txt"), b"hello").expect("write");
        std::fs::write(dir.join("sub/b.txt"), b"world!").expect("write");
        let entries = list_local(&dir.display().to_string()).expect("list");
        assert_eq!(entries.len(), 2);
        let file = entries.iter().find(|e| e.name == "a.txt").expect("a.txt");
        assert_eq!(file.size, 5);
        assert_eq!(file.kind, EntryKind::File);
        let removed = delete_local(&dir.display().to_string()).expect("delete tree");
        assert_eq!(removed, 4);
        assert!(!dir.exists());
    }
}
