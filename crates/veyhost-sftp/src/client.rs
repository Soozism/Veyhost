//! Remote side: one SFTP subsystem session over the existing SSH
//! connection, wrapped in product types with classified errors.

use std::sync::Arc;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{EntryKind, FileEntry, Result, SftpError, join_remote};

/// Cloneable handle to the SFTP session. `russh-sftp` multiplexes
/// requests by id, so listing, transfers and edits can share one
/// subsystem channel concurrently — the same one-connection model
/// as the terminal and monitoring channels.
#[derive(Clone)]
pub struct SftpClient {
    inner: Arc<SftpSession>,
}

impl SftpClient {
    /// Start SFTP over a subsystem stream (from
    /// `veyhost_ssh::SshConnection::open_subsystem("sftp")`).
    /// Performs the version handshake; a server without the SFTP
    /// subsystem fails here with a classified error, not a hang
    /// (request timeout is bounded by the protocol client).
    pub async fn connect<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = SftpSession::new(stream)
            .await
            .map_err(|e| SftpError::from_proto("open SFTP subsystem", "sftp", e))?;
        Ok(Self {
            inner: Arc::new(session),
        })
    }

    /// The remote home directory (canonicalized `.`).
    pub async fn home(&self) -> Result<String> {
        self.canonicalize(".").await
    }

    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        self.inner
            .canonicalize(path.to_string())
            .await
            .map(|p| p.to_string())
            .map_err(|e| SftpError::from_proto("resolve path", path, e))
    }

    /// List a remote directory. Symlink targets are resolved
    /// (readlink + stat-follow) so the UI can show where a link
    /// points and navigate into link-to-directory entries; a
    /// broken link stays listed as a link with no target kind.
    pub async fn list(&self, path: &str) -> Result<Vec<FileEntry>> {
        self.list_inner(path, true).await
    }

    /// Listing without symlink resolution, for callers that only
    /// need kind/path (recursive delete): resolving every link
    /// there cost two extra round-trips per symlink for data
    /// that was thrown away.
    pub(crate) async fn list_raw(&self, path: &str) -> Result<Vec<FileEntry>> {
        self.list_inner(path, false).await
    }

    async fn list_inner(&self, path: &str, resolve_links: bool) -> Result<Vec<FileEntry>> {
        let read_dir = self
            .inner
            .read_dir(path.to_string())
            .await
            .map_err(|e| SftpError::from_proto("list directory", path, e))?;
        let mut entries: Vec<FileEntry> = read_dir
            .into_iter()
            .map(|entry| {
                let name = entry.file_name().to_string();
                let attrs = entry.metadata();
                let full = join_remote(path, &name);
                entry_from_attrs(name, full, &attrs)
            })
            .collect();
        if resolve_links {
            // Resolve symlinks concurrently (bounded): each one
            // was two sequential round-trips, so a directory of
            // links (node_modules/.bin, /etc/alternatives) took
            // 2 x links RTTs to list. Order is preserved.
            let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
            let mut tasks = tokio::task::JoinSet::new();
            for (index, entry) in entries.iter().enumerate() {
                if entry.kind != EntryKind::Symlink {
                    continue;
                }
                let inner = Arc::clone(&self.inner);
                let full = entry.path.clone();
                let semaphore = Arc::clone(&semaphore);
                tasks.spawn(async move {
                    let _permit = semaphore.acquire().await;
                    let target = inner.read_link(full.clone()).await.ok();
                    let target_attrs = inner.metadata(full).await.ok();
                    (index, target, target_attrs)
                });
            }
            while let Some(joined) = tasks.join_next().await {
                if let Ok((index, target, target_attrs)) = joined
                    && let Some(entry) = entries.get_mut(index)
                {
                    if let Some(target) = target {
                        entry.link_target = Some(target.to_string());
                    }
                    if let Some(target_attrs) = target_attrs {
                        entry.link_to_dir = target_attrs.is_dir();
                        if entry.size == 0 {
                            entry.size = target_attrs.len();
                        }
                    }
                }
            }
        }
        Ok(entries)
    }

    /// Stat following symlinks.
    pub async fn stat(&self, path: &str) -> Result<FileEntry> {
        let attrs = self
            .inner
            .metadata(path.to_string())
            .await
            .map_err(|e| SftpError::from_proto("stat", path, e))?;
        Ok(entry_from_attrs(
            crate::base_name_remote(path),
            path.to_string(),
            &attrs,
        ))
    }

    /// Stat without following symlinks (the link itself).
    pub async fn lstat(&self, path: &str) -> Result<FileEntry> {
        let attrs = self
            .inner
            .symlink_metadata(path.to_string())
            .await
            .map_err(|e| SftpError::from_proto("stat", path, e))?;
        let mut entry = entry_from_attrs(crate::base_name_remote(path), path.to_string(), &attrs);
        if entry.kind == EntryKind::Symlink {
            if let Ok(target) = self.inner.read_link(path.to_string()).await {
                entry.link_target = Some(target.to_string());
            }
            if let Ok(target_attrs) = self.inner.metadata(path.to_string()).await {
                entry.link_to_dir = target_attrs.is_dir();
            }
        }
        Ok(entry)
    }

    /// `Ok(Some(entry))` if the path exists (lstat), `Ok(None)` if
    /// it definitively does not; other errors (permission) stay
    /// errors so a conflict check never guesses. Deliberately
    /// lighter than [`Self::lstat`]: no readlink round-trip —
    /// this runs per destination file in a transfer. A symlink
    /// still gets one stat-follow so `is_dir`/`size` describe
    /// the target a conflict decision is about.
    pub async fn exists(&self, path: &str) -> Result<Option<FileEntry>> {
        let attrs = match self.inner.symlink_metadata(path.to_string()).await {
            Ok(attrs) => attrs,
            Err(e) => {
                let error = SftpError::from_proto("stat", path, e);
                return match error {
                    SftpError::NoSuchFile { .. } => Ok(None),
                    other => Err(other),
                };
            }
        };
        let mut entry = entry_from_attrs(crate::base_name_remote(path), path.to_string(), &attrs);
        if entry.kind == EntryKind::Symlink
            && let Ok(target_attrs) = self.inner.metadata(path.to_string()).await
        {
            entry.link_to_dir = target_attrs.is_dir();
            if entry.size == 0 {
                entry.size = target_attrs.len();
            }
        }
        Ok(Some(entry))
    }

    /// Create an empty file, refusing to truncate an existing
    /// one (explorer New File must never clobber). Existence
    /// is checked first; the open itself carries no TRUNCATE.
    pub async fn create_empty_file(&self, path: &str) -> Result<()> {
        if self.exists(path).await?.is_some() {
            return Err(SftpError::Failed {
                operation: "create file".into(),
                path: path.to_string(),
                detail: "a file or folder with that name already exists".into(),
            });
        }
        let mut file = self
            .inner
            .open_with_flags(path.to_string(), OpenFlags::CREATE | OpenFlags::WRITE)
            .await
            .map_err(|e| SftpError::from_proto("create file", path, e))?;
        let _ = file.shutdown().await;
        Ok(())
    }

    pub async fn mkdir(&self, path: &str) -> Result<()> {
        self.inner
            .create_dir(path.to_string())
            .await
            .map_err(|e| SftpError::from_proto("create directory", path, e))
    }

    /// Rename/move. Uses `posix-rename@openssh.com` when the server
    /// offers it (atomic replace); otherwise plain SFTP rename,
    /// which OpenSSH refuses when the destination exists — that
    /// refusal is reported, never worked around by deleting first.
    pub async fn rename(&self, old: &str, new: &str) -> Result<()> {
        match self
            .inner
            .posix_rename(old.to_string(), new.to_string())
            .await
        {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => return Err(SftpError::from_proto("rename", old, e)),
        }
        self.inner
            .rename(old.to_string(), new.to_string())
            .await
            .map_err(|e| SftpError::from_proto("rename", old, e))
    }

    pub async fn remove_file(&self, path: &str) -> Result<()> {
        self.inner
            .remove_file(path.to_string())
            .await
            .map_err(|e| SftpError::from_proto("delete file", path, e))
    }

    /// Remove an empty directory.
    pub async fn remove_dir(&self, path: &str) -> Result<()> {
        self.inner
            .remove_dir(path.to_string())
            .await
            .map_err(|e| SftpError::from_proto("delete directory", path, e))
    }

    /// Delete a file, symlink or directory tree. Returns how many
    /// entries were removed. Stops at the first error and reports
    /// it with the path — a half-deleted tree is named as such by
    /// the caller refreshing the listing afterwards. Symlinks are
    /// unlinked, never followed into their target tree.
    pub async fn remove_recursive(&self, path: &str) -> Result<usize> {
        // Root needs one lstat (its kind is unknown); children
        // come from the listing with kinds attached, so the walk
        // costs one list per directory + one remove per entry —
        // not an extra lstat (plus readlink/stat for links) per
        // child.
        let entry = self.lstat(path).await?;
        self.remove_entry(path, entry.kind).await
    }

    fn remove_entry<'a>(
        &'a self,
        path: &'a str,
        kind: EntryKind,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            if kind != EntryKind::Dir {
                self.remove_file(path).await?;
                return Ok(1);
            }
            let mut removed = 0;
            for child in self.list_raw(path).await? {
                removed += self.remove_entry(&child.path, child.kind).await?;
            }
            self.remove_dir(path).await?;
            Ok(removed + 1)
        })
    }

    /// Change permission bits (chmod). Only the permission field is
    /// sent; ownership and times are untouched.
    pub async fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..Default::default()
        };
        self.inner
            .set_metadata(path.to_string(), attrs)
            .await
            .map_err(|e| SftpError::from_proto("change permissions", path, e))
    }

    /// Best-effort mtime preservation after a transfer. Failure is
    /// not a transfer failure (some servers refuse setstat), so
    /// callers ignore the result deliberately.
    pub async fn set_mtime(&self, path: &str, mtime_unix: i64) -> Result<()> {
        let attrs = FileAttributes {
            mtime: Some(mtime_unix.clamp(0, i64::from(u32::MAX)) as u32),
            atime: Some(mtime_unix.clamp(0, i64::from(u32::MAX)) as u32),
            ..Default::default()
        };
        self.inner
            .set_metadata(path.to_string(), attrs)
            .await
            .map_err(|e| SftpError::from_proto("set modification time", path, e))
    }

    /// Mode + mtime in one setstat (transfer finish): two
    /// sequential round-trips per file became one. Callers fall
    /// back to the individual calls if a server refuses the
    /// combined form.
    pub(crate) async fn set_mode_mtime(
        &self,
        path: &str,
        mode: Option<u32>,
        mtime_unix: Option<i64>,
    ) -> Result<()> {
        let attrs = FileAttributes {
            permissions: mode.map(|mode| mode & 0o7777),
            mtime: mtime_unix.map(|t| t.clamp(0, i64::from(u32::MAX)) as u32),
            atime: mtime_unix.map(|t| t.clamp(0, i64::from(u32::MAX)) as u32),
            ..Default::default()
        };
        self.inner
            .set_metadata(path.to_string(), attrs)
            .await
            .map_err(|e| SftpError::from_proto("set permissions/time", path, e))
    }

    /// Open a remote file for reading (transfer/edit download).
    pub(crate) async fn open_read(&self, path: &str) -> Result<russh_sftp::client::fs::File> {
        self.inner
            .open_with_flags(path.to_string(), OpenFlags::READ)
            .await
            .map_err(|e| SftpError::from_proto("open file", path, e))
    }

    /// Open a remote file for writing. `truncate` restarts from
    /// zero; without it the caller seeks to the resume offset.
    pub(crate) async fn open_write(
        &self,
        path: &str,
        truncate: bool,
    ) -> Result<russh_sftp::client::fs::File> {
        let mut flags = OpenFlags::CREATE | OpenFlags::WRITE;
        if truncate {
            flags |= OpenFlags::TRUNCATE;
        }
        self.inner
            .open_with_flags(path.to_string(), flags)
            .await
            .map_err(|e| SftpError::from_proto("open file for writing", path, e))
    }
    /// Read a remote file as editor text (issue #123): stat
    /// first so an oversized file is refused before download,
    /// then a capped read (the file may grow between stat and
    /// read), then the binary/UTF-8/line guard. Directories
    /// are refused by name.
    pub async fn read_editor_text(&self, path: &str) -> Result<String> {
        let entry = self.stat(path).await?;
        if entry.is_dir() {
            return Err(SftpError::Failed {
                operation: "open in editor".into(),
                path: path.to_string(),
                detail: "it is a directory".into(),
            });
        }
        crate::editor::check_editor_size(entry.size, path).map_err(|detail| SftpError::Failed {
            operation: "open in editor".into(),
            path: path.to_string(),
            detail,
        })?;
        let file = self.open_read(path).await?;
        let mut bytes =
            Vec::with_capacity((entry.size as usize).min(crate::editor::MAX_EDITOR_BYTES + 1));
        file.take((crate::editor::MAX_EDITOR_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| SftpError::Failed {
                operation: "read file".into(),
                path: path.to_string(),
                detail: e.to_string(),
            })?;
        crate::editor::decode_editor_text(&bytes, path).map_err(|detail| SftpError::Failed {
            operation: "open in editor".into(),
            path: path.to_string(),
            detail,
        })
    }

    /// Write editor text back over SFTP (issue #123).
    /// Truncate-in-place on purpose: the inode, permissions,
    /// ownership and any symlink target are preserved, unlike
    /// a temp-file rename. The trade-off is no atomicity — a
    /// connection drop mid-write can leave a partial file,
    /// which the error names.
    pub async fn write_editor_text(&self, path: &str, text: &str) -> Result<()> {
        crate::editor::check_editor_size(text.len() as u64, path).map_err(|detail| {
            SftpError::Failed {
                operation: "save from editor".into(),
                path: path.to_string(),
                detail,
            }
        })?;
        let mut file = self.open_write(path, true).await?;
        let write = async {
            file.write_all(text.as_bytes()).await?;
            file.flush().await
        }
        .await;
        // Close either way so the server sees a clean handle;
        // the write result decides the outcome.
        let _ = file.shutdown().await;
        write.map_err(|e| SftpError::Failed {
            operation: "save file".into(),
            path: path.to_string(),
            detail: format!("{e} (the remote file may be partially written)"),
        })
    }
}

pub(crate) fn entry_from_attrs(name: String, path: String, attrs: &FileAttributes) -> FileEntry {
    let kind = match attrs.file_type() {
        FileType::Dir => EntryKind::Dir,
        FileType::File => EntryKind::File,
        FileType::Symlink => EntryKind::Symlink,
        FileType::Other => EntryKind::Other,
    };
    FileEntry {
        name,
        path,
        kind,
        link_to_dir: false,
        link_target: None,
        size: attrs.len(),
        modified_unix: attrs.mtime.map(|t| t as i64),
        mode: attrs.permissions,
        uid: attrs.uid,
        gid: attrs.gid,
    }
}
