//! Integration: real SSH (in-process russh server) + real SFTP
//! subsystem handler backed by a temp directory, driven through
//! the product client and transfer engine. The same flows are
//! additionally live-verified against OpenSSH by hand (design.md).

use std::collections::HashMap;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Component, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use russh::server::{Auth, Config as ServerConfig, Msg, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use ssh_key::PrivateKey;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use veyhost_sftp::{
    ConflictDecision, ConflictResolver, Direction, SftpClient, SftpError, TransferControl,
    TransferSpec, run_remote_transfer, run_transfer,
};
use veyhost_ssh::{ConnectParams, SshAuth, SshConnection, TrustAllKeys};
use zeroize::Zeroizing;

const USER: &str = "deploy";
const PASSWORD: &str = "correct-horse-battery";

// ---------- SFTP filesystem handler (server side) ----------

enum OpenHandle {
    File(std::fs::File),
    Dir(Vec<File>),
}

struct FsHandler {
    root: PathBuf,
    handles: HashMap<String, OpenHandle>,
    next: u64,
}

impl FsHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            handles: HashMap::new(),
            next: 0,
        }
    }

    fn resolve(&self, path: &str) -> Result<PathBuf, StatusCode> {
        if path == "." || path == "/" || path.is_empty() {
            return Ok(self.root.clone());
        }
        let mut out = self.root.clone();
        for part in path.trim_start_matches('/').split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                return Err(StatusCode::PermissionDenied);
            }
            out.push(part);
        }
        Ok(out)
    }

    fn remote_name(&self, local: &std::path::Path) -> String {
        match local.strip_prefix(&self.root) {
            Ok(rel) if rel.as_os_str().is_empty() => "/".into(),
            // Remote paths always use `/`, even when the test
            // server runs on Windows.
            Ok(rel) => format!(
                "/{}",
                rel.components()
                    .filter_map(|c| match c {
                        Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            ),
            Err(_) => "/".into(),
        }
    }

    fn new_handle(&mut self, handle: OpenHandle) -> SftpHandle {
        self.next += 1;
        let id = self.next.to_string();
        self.handles.insert(id.clone(), handle);
        SftpHandle::from(id)
    }
}

fn attrs_of(meta: &std::fs::Metadata) -> FileAttributes {
    // uid/gid/mode/timestamps are Unix metadata; on Windows report
    // only the size (the client treats the rest as unknown).
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        FileAttributes {
            size: Some(meta.len()),
            uid: Some(meta.uid()),
            user: None,
            gid: Some(meta.gid()),
            group: None,
            permissions: Some(meta.mode()),
            atime: Some(meta.atime().max(0) as u32),
            mtime: Some(meta.mtime().max(0) as u32),
        }
    }
    #[cfg(not(unix))]
    {
        // No POSIX modes on Windows, but SFTP file type is carried
        // in the permission bits; synthesize them so clients can
        // tell files from directories (a real Windows SFTP server
        // does the same).
        let permissions = if meta.is_dir() {
            0o40755
        } else if meta.file_type().is_symlink() {
            0o120777
        } else {
            0o100644
        };
        FileAttributes {
            size: Some(meta.len()),
            uid: None,
            user: None,
            gid: None,
            group: None,
            permissions: Some(permissions),
            atime: None,
            mtime: None,
        }
    }
}

fn status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

fn map_io(e: &std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

impl russh_sftp::server::Handler for FsHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles
            .remove(&String::from_utf8_lossy(handle.as_bytes()).into_owned());
        Ok(status(id))
    }

    async fn open(
        &mut self,
        id: u32,
        path: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let local = self.resolve(&path)?;
        let mut options = std::fs::OpenOptions::new();
        options
            .read(pflags.contains(OpenFlags::READ))
            .write(pflags.contains(OpenFlags::WRITE))
            .create(pflags.contains(OpenFlags::CREATE))
            .truncate(pflags.contains(OpenFlags::TRUNCATE))
            .append(pflags.contains(OpenFlags::APPEND));
        let file = options.open(&local).map_err(|e| map_io(&e))?;
        Ok(Handle {
            id,
            handle: self.new_handle(OpenHandle::File(file)),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.handles.get_mut(&key) {
            Some(OpenHandle::File(file)) => {
                file.seek(SeekFrom::Start(offset)).map_err(|e| map_io(&e))?;
                let mut buffer = vec![0u8; (len as usize).min(1024 * 1024)];
                let read = file.read(&mut buffer).map_err(|e| map_io(&e))?;
                if read == 0 {
                    return Err(StatusCode::Eof);
                }
                buffer.truncate(read);
                Ok(Data { id, data: buffer })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.handles.get_mut(&key) {
            Some(OpenHandle::File(file)) => {
                file.seek(SeekFrom::Start(offset)).map_err(|e| map_io(&e))?;
                file.write_all(&data).map_err(|e| map_io(&e))?;
                Ok(status(id))
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let local = self.resolve(&path)?;
        let meta = std::fs::symlink_metadata(&local).map_err(|e| map_io(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_of(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.handles.get(&key) {
            Some(OpenHandle::File(file)) => {
                let meta = file.metadata().map_err(|e| map_io(&e))?;
                Ok(Attrs {
                    id,
                    attrs: attrs_of(&meta),
                })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let local = self.resolve(&path)?;
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&local, std::fs::Permissions::from_mode(mode))
                .map_err(|e| map_io(&e))?;
        }
        #[cfg(not(unix))]
        let _ = (&local, attrs.permissions); // no POSIX modes on Windows
        Ok(status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let local = self.resolve(&path)?;
        let mut files = Vec::new();
        for item in std::fs::read_dir(&local).map_err(|e| map_io(&e))? {
            let item = item.map_err(|e| map_io(&e))?;
            let meta = std::fs::symlink_metadata(item.path()).map_err(|e| map_io(&e))?;
            files.push(File::new(
                item.file_name().to_string_lossy().into_owned(),
                attrs_of(&meta),
            ));
        }
        Ok(Handle {
            id,
            handle: self.new_handle(OpenHandle::Dir(files)),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.handles.get_mut(&key) {
            Some(OpenHandle::Dir(files)) if !files.is_empty() => Ok(Name {
                id,
                files: std::mem::take(files),
            }),
            _ => Err(StatusCode::Eof),
        }
    }

    async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let local = self.resolve(&path)?;
        std::fs::remove_file(&local).map_err(|e| map_io(&e))?;
        Ok(status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        // Test double for permission denial: this VM runs as
        // root, where mode bits do not deny anything, so the
        // handler refuses /denied explicitly. The real
        // permission-denied path is live-verified against
        // OpenSSH as a non-root user (design.md).
        if path.starts_with("/denied") {
            return Err(StatusCode::PermissionDenied);
        }
        let local = self.resolve(&path)?;
        std::fs::create_dir(&local).map_err(|e| map_io(&e))?;
        Ok(status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let local = self.resolve(&path)?;
        std::fs::remove_dir(&local).map_err(|e| map_io(&e))?;
        Ok(status(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let local = self.resolve(&path)?;
        let canonical = std::fs::canonicalize(&local).unwrap_or(local);
        // The temp root itself may be a symlink (macOS); map by
        // stripping the canonical root when needed.
        let canonical_root =
            std::fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        let name = match canonical.strip_prefix(&canonical_root) {
            Ok(rel) if rel.as_os_str().is_empty() => "/".to_string(),
            Ok(rel) => format!(
                "/{}",
                rel.components()
                    .filter_map(|c| match c {
                        Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            ),
            Err(_) => self.remote_name(&canonical),
        };
        Ok(Name {
            id,
            files: vec![File::dummy(name)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let local = self.resolve(&path)?;
        let meta = std::fs::metadata(&local).map_err(|e| map_io(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_of(&meta),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let old = self.resolve(&oldpath)?;
        let new = self.resolve(&newpath)?;
        std::fs::rename(&old, &new).map_err(|e| map_io(&e))?;
        Ok(status(id))
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let local = self.resolve(&path)?;
        let target = std::fs::read_link(&local).map_err(|e| map_io(&e))?;
        Ok(Name {
            id,
            files: vec![File::dummy(target.display().to_string())],
        })
    }

    async fn symlink(
        &mut self,
        id: u32,
        linkpath: SftpString,
        targetpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let link = self.resolve(&linkpath)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&*targetpath, &link).map_err(|e| map_io(&e))?;
        #[cfg(not(unix))]
        {
            // Windows symlinks need a privilege CI runners may not
            // grant; report unsupported instead of failing to build.
            let _ = (id, &link, &targetpath);
            return Err(StatusCode::OpUnsupported);
        }
        #[cfg(unix)]
        Ok(status(id))
    }
}

// ---------- SSH server ----------

struct SshSession {
    root: PathBuf,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl russh::server::Handler for SshSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == USER && password == PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            if let Some(channel) = self.channels.remove(&channel_id) {
                session.channel_success(channel_id)?;
                let root = self.root.clone();
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), FsHandler::new(root)).await;
                });
            } else {
                session.channel_failure(channel_id)?;
            }
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

async fn start_server(root: PathBuf) -> u16 {
    let mut seed = [0u8; 32];
    seed[0] = 42;
    let host_key = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed)),
        "host",
    )
    .unwrap();
    let mut config = ServerConfig::default();
    config.keys.push(host_key);
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(10));
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let config = config.clone();
            let handler = SshSession {
                root: root.clone(),
                channels: HashMap::new(),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

async fn connect_client(port: u16) -> SftpClient {
    let conn = SshConnection::connect(
        {
            let mut params = ConnectParams::new(
                "127.0.0.1",
                port,
                USER,
                SshAuth::Password(Zeroizing::new(PASSWORD.to_string())),
            );
            params.keepalive_secs = Some(30);
            params.connect_timeout = Duration::from_secs(5);
            params.auth_timeout = Duration::from_secs(10);
            params
        },
        Arc::new(TrustAllKeys),
    )
    .await
    .expect("ssh connect");
    let stream = conn.open_subsystem("sftp").await.expect("sftp subsystem");
    // Keep the SSH connection alive for the test process; the
    // subsystem stream owns its channel.
    std::mem::forget(conn);
    SftpClient::connect(stream).await.expect("sftp handshake")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "veyhost-sftp-test-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn checksum(bytes: &[u8]) -> u64 {
    // FNV-1a; equality is the point, not cryptography.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn resolver(decision: ConflictDecision) -> ConflictResolver {
    Box::new(move |_info| {
        let decision = decision.clone();
        Box::pin(async move { (decision, false) })
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_download_rename_chmod_delete_round_trip() {
    let root = temp_dir("root");
    let local = temp_dir("local");
    let back = temp_dir("back");
    let port = start_server(root.clone()).await;
    let client = connect_client(port).await;

    assert_eq!(client.home().await.unwrap(), "/");

    // Local tree: nested dirs, a 300 KiB deterministic file.
    let tree = local.join("tree");
    std::fs::create_dir_all(tree.join("nested/deep")).unwrap();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(tree.join("big.bin"), &big).unwrap();
    std::fs::write(tree.join("nested/hello.txt"), b"hello sftp").unwrap();
    std::fs::write(tree.join("nested/deep/note.md"), b"# note").unwrap();

    let control = TransferControl::new();
    let mut progress_events = 0usize;
    let mut progress = |_p: &veyhost_sftp::TransferProgress| progress_events += 1;
    let outcome = run_transfer(
        &client,
        &TransferSpec {
            direction: Direction::Upload,
            sources: vec![tree.display().to_string()],
            dest_dir: "/".into(),
        },
        &control,
        &mut progress,
        &mut resolver(ConflictDecision::Overwrite),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 3, "errors: {:?}", outcome.errors);
    assert!(outcome.errors.is_empty());
    assert!(progress_events > 3, "progress reported per chunk");

    let listing = client.list("/tree/nested").await.unwrap();
    let names: Vec<&str> = listing.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"hello.txt") && names.contains(&"deep"));

    // Download back and compare checksums.
    let outcome = run_transfer(
        &client,
        &TransferSpec {
            direction: Direction::Download,
            sources: vec!["/tree".into()],
            dest_dir: back.display().to_string(),
        },
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Overwrite),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 3, "errors: {:?}", outcome.errors);
    let downloaded = std::fs::read(back.join("tree/big.bin")).unwrap();
    assert_eq!(checksum(&downloaded), checksum(&big));
    assert_eq!(
        std::fs::read(back.join("tree/nested/hello.txt")).unwrap(),
        b"hello sftp"
    );

    // Rename + chmod + stat.
    client
        .rename("/tree/nested/hello.txt", "/tree/nested/renamed.txt")
        .await
        .unwrap();
    client
        .chmod("/tree/nested/renamed.txt", 0o640)
        .await
        .unwrap();
    let entry = client.lstat("/tree/nested/renamed.txt").await.unwrap();
    #[cfg(unix)]
    {
        assert_eq!(entry.mode.map(|m| m & 0o777), Some(0o640));
        assert_eq!(entry.permissions_string(), "-rw-r-----");
    }
    #[cfg(not(unix))]
    {
        // Windows has no POSIX modes; chmod is accepted and the
        // synthesized file-type bits still identify a regular file.
        assert_eq!(entry.mode.map(|m| m & 0o170000), Some(0o100000));
    }

    // Recursive delete removes the tree and reports the count.
    let removed = client.remove_recursive("/tree").await.unwrap();
    assert_eq!(removed, 6); // tree, big, nested, renamed, deep, note
    assert!(client.exists("/tree").await.unwrap().is_none());

    // Permission-denied is classified, not a generic failure
    // (handler refuses /denied; see mkdir above).
    let err = client.mkdir("/denied/child").await.unwrap_err();
    assert!(
        matches!(err, SftpError::PermissionDenied { .. }),
        "expected PermissionDenied, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn conflict_skip_resume_and_cancel() {
    let root = temp_dir("root2");
    let local = temp_dir("local2");
    let port = start_server(root.clone()).await;
    let client = connect_client(port).await;
    let control = TransferControl::new();

    let content: Vec<u8> = (0..500_000u32).map(|i| (i % 241) as u8).collect();
    let source = local.join("data.bin");
    std::fs::write(&source, &content).unwrap();
    let upload = TransferSpec {
        direction: Direction::Upload,
        sources: vec![source.display().to_string()],
        dest_dir: "/".into(),
    };
    let outcome = run_transfer(
        &client,
        &upload,
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Overwrite),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 1);

    // Skip leaves the destination untouched.
    let outcome = run_transfer(
        &client,
        &upload,
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Skip),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_skipped, 1);
    assert_eq!(outcome.files_done, 0);

    // Resume a partial download: local file holds the first bytes.
    let dest = temp_dir("dest2");
    std::fs::write(dest.join("data.bin"), &content[..123_456]).unwrap();
    let outcome = run_transfer(
        &client,
        &TransferSpec {
            direction: Direction::Download,
            sources: vec!["/data.bin".into()],
            dest_dir: dest.display().to_string(),
        },
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Resume),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 1, "errors: {:?}", outcome.errors);
    assert_eq!(outcome.bytes_done, 500_000 - 123_456);
    let downloaded = std::fs::read(dest.join("data.bin")).unwrap();
    assert_eq!(checksum(&downloaded), checksum(&content));

    // Cancel mid-transfer keeps a partial file; resume finishes it.
    let big_local = local.join("big.bin");
    let big: Vec<u8> = (0..8_000_000u32).map(|i| (i % 239) as u8).collect();
    std::fs::write(&big_local, &big).unwrap();
    let cancel_control = Arc::new(TransferControl::new());
    let cancel_in_progress = cancel_control.clone();
    let mut cancelled_once = false;
    let mut progress = move |p: &veyhost_sftp::TransferProgress| {
        if p.file_done > 0 && !cancelled_once {
            cancelled_once = true;
            cancel_in_progress.cancel();
        }
    };
    let spec = TransferSpec {
        direction: Direction::Upload,
        sources: vec![big_local.display().to_string()],
        dest_dir: "/".into(),
    };
    let outcome = run_transfer(
        &client,
        &spec,
        &cancel_control,
        &mut progress,
        &mut resolver(ConflictDecision::Overwrite),
    )
    .await
    .unwrap();
    assert!(outcome.cancelled);
    let partial = client.lstat("/big.bin").await.unwrap();
    assert!(partial.size > 0 && partial.size < big.len() as u64);

    let outcome = run_transfer(
        &client,
        &spec,
        &TransferControl::new(),
        &mut |_| {},
        &mut resolver(ConflictDecision::Resume),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 1, "errors: {:?}", outcome.errors);
    let remote_bytes = std::fs::read(root.join("big.bin")).unwrap();
    assert_eq!(checksum(&remote_bytes), checksum(&big));
}

/// Audit #46 item 5, adversarial server: a tree whose listing
/// contains Windows-traversal names and a setuid file. The good
/// file downloads (special bits stripped); the malicious names
/// are per-file errors and nothing lands outside the destination.
/// A pre-planted symlink at the destination is replaced, not
/// followed.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn download_from_malicious_server_is_contained() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = temp_dir("evil-root");
    let dest = temp_dir("evil-dest");
    let outside = temp_dir("evil-outside");
    let tree = root.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("good.txt"), b"good").unwrap();
    std::fs::set_permissions(
        tree.join("good.txt"),
        std::fs::Permissions::from_mode(0o4755),
    )
    .unwrap();
    // Names that are plain components on this Unix server but
    // traversal / drive paths on Windows.
    std::fs::write(tree.join("..\\..\\evil.txt"), b"evil").unwrap();
    std::fs::write(tree.join("C:\\evil.txt"), b"evil").unwrap();
    std::fs::write(tree.join("..\\evil2.txt"), b"evil").unwrap();

    // Pre-planted symlink where good.txt will land.
    let victim = outside.join("victim.txt");
    std::fs::write(&victim, b"original").unwrap();
    std::fs::create_dir_all(dest.join("tree")).unwrap();
    std::os::unix::fs::symlink(&victim, dest.join("tree/good.txt")).unwrap();

    let port = start_server(root.clone()).await;
    let client = connect_client(port).await;
    let outcome = run_transfer(
        &client,
        &TransferSpec {
            direction: Direction::Download,
            sources: vec!["/tree".into()],
            dest_dir: dest.display().to_string(),
        },
        &TransferControl::new(),
        &mut |_| {},
        &mut resolver(ConflictDecision::Overwrite),
    )
    .await
    .unwrap();

    assert_eq!(outcome.files_done, 1, "errors: {:?}", outcome.errors);
    assert_eq!(outcome.errors.len(), 3, "errors: {:?}", outcome.errors);
    // Good file landed as a regular file, setuid stripped.
    let landed = dest.join("tree/good.txt");
    assert_eq!(std::fs::read(&landed).unwrap(), b"good");
    assert!(
        !std::fs::symlink_metadata(&landed)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let mode = std::fs::metadata(&landed).unwrap().permissions().mode();
    assert_eq!(mode & 0o7000, 0, "special bits must be stripped: {mode:o}");
    assert_eq!(mode & 0o777, 0o755);
    // Symlink target untouched; nothing escaped the destination.
    assert_eq!(std::fs::read(&victim).unwrap(), b"original");
    assert!(!dest.join("evil.txt").exists());
    assert!(!dest.join("evil2.txt").exists());
    assert!(!outside.join("evil.txt").exists());
    let names: Vec<String> = std::fs::read_dir(dest.join("tree"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["good.txt"]);
}

/// Issue #124: server -> server transfer between two real
/// (in-process) SFTP servers: recursive copy with checksum,
/// conflict skip, and resume of a partial destination.
#[tokio::test(flavor = "multi_thread")]
async fn remote_to_remote_copy_skip_and_resume() {
    let src_root = temp_dir("peer-src");
    let dst_root = temp_dir("peer-dst");
    std::fs::create_dir_all(src_root.join("tree/nested")).unwrap();
    std::fs::create_dir_all(dst_root.join("inbox")).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(src_root.join("tree/big.bin"), &big).unwrap();
    std::fs::write(src_root.join("tree/nested/hello.txt"), b"peer hello").unwrap();

    let src = connect_client(start_server(src_root.clone()).await).await;
    let dst = connect_client(start_server(dst_root.clone()).await).await;
    let control = TransferControl::new();
    let spec = TransferSpec {
        direction: Direction::RemoteToRemote,
        sources: vec!["/tree".into()],
        dest_dir: "/inbox".into(),
    };
    let outcome = run_remote_transfer(
        &src,
        &dst,
        &spec,
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Overwrite),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 2, "errors: {:?}", outcome.errors);
    assert!(outcome.errors.is_empty());
    assert_eq!(
        checksum(&std::fs::read(dst_root.join("inbox/tree/big.bin")).unwrap()),
        checksum(&big)
    );
    assert_eq!(
        std::fs::read(dst_root.join("inbox/tree/nested/hello.txt")).unwrap(),
        b"peer hello"
    );
    assert_eq!(
        outcome.summary(Direction::RemoteToRemote).split(' ').next(),
        Some("Transferred")
    );

    // Conflict + Skip leaves the destination untouched.
    std::fs::write(src_root.join("tree/nested/hello.txt"), b"changed").unwrap();
    let outcome = run_remote_transfer(
        &src,
        &dst,
        &spec,
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Skip),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_skipped, 2, "errors: {:?}", outcome.errors);
    assert_eq!(
        std::fs::read(dst_root.join("inbox/tree/nested/hello.txt")).unwrap(),
        b"peer hello"
    );

    // Resume appends at the partial size instead of restarting.
    let partial = &big[..50_000];
    std::fs::write(dst_root.join("inbox/tree/big.bin"), partial).unwrap();
    let outcome = run_remote_transfer(
        &src,
        &dst,
        &TransferSpec {
            direction: Direction::RemoteToRemote,
            sources: vec!["/tree/big.bin".into()],
            dest_dir: "/inbox/tree".into(),
        },
        &control,
        &mut |_| {},
        &mut resolver(ConflictDecision::Resume),
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_done, 1, "errors: {:?}", outcome.errors);
    assert_eq!(
        checksum(&std::fs::read(dst_root.join("inbox/tree/big.bin")).unwrap()),
        checksum(&big)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn editor_read_write_round_trip_and_guards() {
    let root = temp_dir("editor-root");
    std::fs::write(root.join("app.toml"), "port = 8080\n").unwrap();
    std::fs::write(root.join("blob.bin"), [0u8, 1, 2, 0, 3]).unwrap();
    let big = vec![b'x'; veyhost_sftp::editor::MAX_EDITOR_BYTES + 1];
    std::fs::write(root.join("big.log"), &big).unwrap();
    let port = start_server(root.clone()).await;
    let client = connect_client(port).await;

    // Open, edit, save back: the server file changes in place.
    let text = client.read_editor_text("/app.toml").await.unwrap();
    assert_eq!(text, "port = 8080\n");
    client
        .write_editor_text("/app.toml", "port = 9090\n")
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("app.toml")).unwrap(),
        "port = 9090\n"
    );

    // Guards refuse binary and oversized files by name.
    let err = client.read_editor_text("/blob.bin").await.unwrap_err();
    assert!(err.user_message().contains("binary"), "{err:?}");
    let err = client.read_editor_text("/big.log").await.unwrap_err();
    assert!(err.user_message().contains("in-app editor"), "{err:?}");
    // A save past the cap is refused before writing.
    let err = client
        .write_editor_text(
            "/app.toml",
            &"y".repeat(veyhost_sftp::editor::MAX_EDITOR_BYTES + 1),
        )
        .await
        .unwrap_err();
    assert!(err.user_message().contains("in-app editor"), "{err:?}");
    assert_eq!(
        std::fs::read_to_string(root.join("app.toml")).unwrap(),
        "port = 9090\n",
        "refused save left the file untouched"
    );
}
