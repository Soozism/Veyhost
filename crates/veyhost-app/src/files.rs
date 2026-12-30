//! Stage D (issue #6): real dual-pane SFTP file manager.
//!
//! Issue #124: the Files tab is a small workspace of its own
//! with SFTP / Git / Editor sub-tabs. SFTP is the dual pane
//! below, generalized: the right pane is always this host, the
//! left ("peer") pane is picked by the user — this computer
//! (default, the original Stage D layout) or another saved
//! server, browsed over that server's own SSH connection and
//! transferred server->server streamed through this machine.
//! Git (issue #122) is a lightweight repository UI over the
//! server's own git (`crate::git_ui` + `veyhost_ops::git`):
//! discovery, status/branch/diff/log, pull/push/commit/clone/
//! checkout. Editor (issue #123) is a lightweight in-app code
//! editor over SFTP — see editor.rs — with the system-editor
//! flow kept next to it.
//!
//! RustyFiles language: local pane | remote pane, breadcrumb path
//! bars, dense sortable tables with tabular sizes/dates, multi-
//! select, keyboard navigation (Tab/F6 switch pane, arrows, Enter,
//! Backspace), drag between panes plus explicit transfer buttons,
//! a transfer queue / status center with pause/resume/cancel and
//! conflict decisions, and remote edit in the system editor.
//!
//! Honesty rules (same as every stage): the local pane is this
//! computer's real filesystem, the remote pane is the real SFTP
//! subsystem of the host's SSH connection; nothing is simulated.
//! Disconnected = the remote pane says so and the local pane keeps
//! working. Destructive actions confirm with the consequence
//! named. Every element id is explicit and unique per instance —
//! never derived from a label (see components.rs; that was the
//! Windows "Add host" crash).
//!
//! All I/O is off the UI thread: remote work rides the session
//! worker (`session.rs`), local work a blocking worker; operation
//! ids make stale listings ignorable.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use gpui::{
    Context, Div, FontWeight, MouseButton, MouseDownEvent, Role, SharedString, Window, div,
    prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_sftp::{
    ConflictDecision, ConflictInfo, Direction, EntryKind, FileEntry, SortKey, TransferControl,
    TransferOutcome, TransferProgress, TransferSpec, format_rate, format_size, join_remote,
    local_home, normalize_remote, parent_remote, sort_entries,
};

use crate::components::*;
use crate::session::{FilesOpKind, LocalFilesOp, SessionState, run_local_files_op};
use crate::shell::{Shell, Tab};
use crate::theme::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PaneSide {
    Local,
    Remote,
}

impl PaneSide {
    pub(crate) fn other(self) -> Self {
        match self {
            PaneSide::Local => PaneSide::Remote,
            PaneSide::Remote => PaneSide::Local,
        }
    }
    fn key(self) -> &'static str {
        match self {
            PaneSide::Local => "local",
            PaneSide::Remote => "remote",
        }
    }
}

/// Files sub-tabs (issue #124). Per host, like the panes: each
/// host workspace remembers which sub-tab it was left on.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum FilesSubTab {
    #[default]
    Sftp,
    Git,
    Editor,
}

impl FilesSubTab {
    pub(crate) const ALL: [FilesSubTab; 3] =
        [FilesSubTab::Sftp, FilesSubTab::Git, FilesSubTab::Editor];

    pub(crate) fn label(self) -> &'static str {
        match self {
            FilesSubTab::Sftp => "SFTP",
            FilesSubTab::Git => "Git",
            FilesSubTab::Editor => "Editor",
        }
    }

    pub(crate) fn icon(self) -> IconName {
        match self {
            FilesSubTab::Sftp => IconName::HardDriveUpload,
            FilesSubTab::Git => IconName::Waypoints,
            FilesSubTab::Editor => IconName::FileCode,
        }
    }

    pub(crate) fn key(self) -> &'static str {
        match self {
            FilesSubTab::Sftp => "sftp",
            FilesSubTab::Git => "git",
            FilesSubTab::Editor => "editor",
        }
    }

    pub(crate) fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.key() == key)
    }
}

/// What the left (peer) SFTP pane shows (issue #124): this
/// computer, or another saved server. The right pane is always
/// the workspace host itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum PeerRef {
    #[default]
    Local,
    Host(Uuid),
}

impl PeerRef {
    pub(crate) fn host_id(self) -> Option<Uuid> {
        match self {
            PeerRef::Local => None,
            PeerRef::Host(id) => Some(id),
        }
    }

    /// A host cannot be its own peer: both panes would be the
    /// same SFTP session and every transfer a self-copy.
    pub(crate) fn is_valid_for(self, primary: Uuid) -> bool {
        self.host_id() != Some(primary)
    }
}

/// What a pane is backed by, derived from its side + peer pick.
/// `PaneSide` stays the *position* (left/right, focus, keyboard);
/// `PaneKind` decides path syntax and which session/filesystem
/// an operation rides.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PaneKind {
    LocalFs,
    Remote,
}

/// Git sub-tab state (issue #122; the #124 shell pinned the
/// folder). `repo_path: None` follows the SFTP remote pane's
/// current folder. Snapshot/discovery are the last data read
/// from the server — kept (and labelled) across a disconnect,
/// never invented. Operation ids make stale results ignorable,
/// like every other page.
#[derive(Default)]
pub(crate) struct GitTabState {
    pub repo_path: Option<String>,
    pub discovery: Option<veyhost_ops::git::GitDiscovery>,
    /// Root the current/last discovery searched.
    pub discover_root: Option<String>,
    pub discovering: bool,
    pub discover_op: u64,
    pub discover_error: Option<String>,
    pub snapshot: Option<veyhost_ops::git::GitSnapshot>,
    /// Folder the current/last snapshot probed.
    pub snapshot_repo: Option<String>,
    pub loading: bool,
    pub load_op: u64,
    pub error: Option<String>,
    /// Label of the mutating action in flight, if any (one at a
    /// time per host, like service actions).
    pub action_busy: Option<String>,
    pub action_op: u64,
    /// Last finished action's full result (ok?, git's message
    /// with any hint) — the status bar only fits one line.
    pub action_result: Option<(bool, String)>,
    pub commit_message: String,
    pub commit_cursor: usize,
    pub clone_url: String,
    pub clone_cursor: usize,
    pub clone_dir: String,
    pub clone_dir_cursor: usize,
    pub new_branch: String,
    pub new_branch_cursor: usize,
    pub show_diff: bool,
    pub show_log: bool,
}

impl GitTabState {
    pub(crate) fn new() -> Self {
        Self {
            show_diff: true,
            show_log: true,
            ..Self::default()
        }
    }
}

/// Editor sub-tab state lives in editor.rs (issue #123);
/// live system-editor sessions are `HostFiles::edits`, shared
/// with the SFTP toolbar chips.
pub(crate) use crate::editor::EditorTabState;

/// (list_op, entries len, show_hidden, sort, sort_desc) + view.
type VisibleCache = ((u64, usize, bool, SortKey, bool), Rc<Vec<FileEntry>>);

/// One pane's browsing state.
pub(crate) struct PaneState {
    pub path: String,
    pub entries: Vec<FileEntry>,
    /// Selected entry paths (multi-select).
    pub selected: HashSet<String>,
    /// Cursor index into the visible (filtered, sorted) entries.
    pub cursor: usize,
    /// Shift-selection anchor index.
    pub anchor: Option<usize>,
    pub sort: SortKey,
    pub sort_desc: bool,
    pub loading: bool,
    pub error: Option<String>,
    /// Latest listing operation id; older results are dropped.
    pub list_op: u64,
    /// The pane has received at least one listing.
    pub loaded: bool,
    /// Cached filtered+sorted view (issue #38): keyed by
    /// (list_op, entries len, show_hidden, sort, sort_desc) so
    /// renders and keystrokes stop cloning+sorting the whole
    /// listing several times per frame.
    visible_cache: RefCell<Option<VisibleCache>>,
}

impl PaneState {
    fn new(path: String) -> Self {
        Self {
            path,
            entries: Vec::new(),
            selected: HashSet::new(),
            cursor: 0,
            anchor: None,
            sort: SortKey::Name,
            sort_desc: false,
            loading: false,
            error: None,
            list_op: 0,
            loaded: false,
            visible_cache: RefCell::new(None),
        }
    }

    /// Entries as shown: hidden filter + sort. Directories first.
    /// Cached behind Rc; recomputed only when the listing or the
    /// view parameters change.
    pub fn visible(&self, show_hidden: bool) -> Rc<Vec<FileEntry>> {
        let key = (
            self.list_op,
            self.entries.len(),
            show_hidden,
            self.sort,
            self.sort_desc,
        );
        if let Some((cached_key, entries)) = &*self.visible_cache.borrow()
            && *cached_key == key
        {
            return entries.clone();
        }
        let mut entries: Vec<FileEntry> = self
            .entries
            .iter()
            .filter(|e| show_hidden || !e.is_hidden())
            .cloned()
            .collect();
        sort_entries(&mut entries, self.sort, self.sort_desc);
        let entries = Rc::new(entries);
        *self.visible_cache.borrow_mut() = Some((key, entries.clone()));
        entries
    }

    pub(crate) fn cursor_entry(&self, show_hidden: bool) -> Option<FileEntry> {
        self.visible(show_hidden).get(self.cursor).cloned()
    }

    /// Selected entries in visible order; falls back to the cursor
    /// entry so toolbar actions always have a target.
    fn targets(&self, show_hidden: bool) -> Vec<FileEntry> {
        let visible = self.visible(show_hidden);
        let selected: Vec<FileEntry> = visible
            .iter()
            .filter(|e| self.selected.contains(&e.path))
            .cloned()
            .collect();
        if !selected.is_empty() {
            return selected;
        }
        visible.get(self.cursor).cloned().into_iter().collect()
    }
}

/// Per-host files state. The remote side is carried by one live
/// session (like monitoring); the local side is independent.
pub(crate) struct HostFiles {
    pub owner_session: Option<u64>,
    pub local: PaneState,
    pub remote: PaneState,
    pub active: PaneSide,
    pub show_hidden: bool,
    pub remote_home: Option<String>,
    /// Issue #124 sub-tab + peer pick, per host.
    pub sub_tab: FilesSubTab,
    pub peer: PeerRef,
    pub peer_picker_open: bool,
    /// Peer-server pane state (used when `peer` is a host; the
    /// local pane state is kept untouched meanwhile, so picking
    /// "This computer" again returns to the same folder).
    pub peer_pane: PaneState,
    pub peer_owner_session: Option<u64>,
    pub peer_home: Option<String>,
    pub git: GitTabState,
    pub editor: EditorTabState,
    /// Path bar being edited (Ctrl+L or click), with its text.
    pub editing_path: Option<(PaneSide, String)>,
    /// Cursor byte index into the editing path text.
    pub editing_path_cursor: usize,
    /// Active remote edits (edit id, remote path, pane side —
    /// a peer-server edit rides the peer session, not the owner's).
    pub edits: Vec<(u64, String, PaneSide)>,
}

impl HostFiles {
    fn new() -> Self {
        Self {
            owner_session: None,
            local: PaneState::new(local_home()),
            remote: PaneState::new(String::new()),
            active: PaneSide::Remote,
            show_hidden: false,
            remote_home: None,
            // Screenshot affordance, like VEYHOST_DOCKER_VIEW.
            sub_tab: std::env::var("VEYHOST_FILES_VIEW")
                .ok()
                .and_then(|v| FilesSubTab::from_key(&v))
                .unwrap_or_default(),
            peer: PeerRef::default(),
            peer_picker_open: false,
            peer_pane: PaneState::new(String::new()),
            peer_owner_session: None,
            peer_home: None,
            git: GitTabState::new(),
            editor: EditorTabState::default(),
            editing_path: None,
            editing_path_cursor: 0,
            edits: Vec::new(),
        }
    }

    pub fn pane(&self, side: PaneSide) -> &PaneState {
        match side {
            PaneSide::Local if self.peer.host_id().is_some() => &self.peer_pane,
            PaneSide::Local => &self.local,
            PaneSide::Remote => &self.remote,
        }
    }

    pub fn pane_mut(&mut self, side: PaneSide) -> &mut PaneState {
        match side {
            PaneSide::Local if self.peer.host_id().is_some() => &mut self.peer_pane,
            PaneSide::Local => &mut self.local,
            PaneSide::Remote => &mut self.remote,
        }
    }

    pub fn pane_kind(&self, side: PaneSide) -> PaneKind {
        match side {
            PaneSide::Remote => PaneKind::Remote,
            PaneSide::Local if self.peer.host_id().is_some() => PaneKind::Remote,
            PaneSide::Local => PaneKind::LocalFs,
        }
    }

    /// Session carrying a remote pane (`None` for the local pane
    /// or a disconnected remote/peer).
    pub fn session_for(&self, side: PaneSide) -> Option<u64> {
        match side {
            PaneSide::Remote => self.owner_session,
            PaneSide::Local => self.peer_owner_session,
        }
    }

    pub fn home_for(&self, side: PaneSide) -> Option<String> {
        match (side, self.pane_kind(side)) {
            (_, PaneKind::LocalFs) => Some(local_home()),
            (PaneSide::Remote, _) => self.remote_home.clone(),
            (PaneSide::Local, _) => self.peer_home.clone(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobState {
    Running,
    Paused,
    Done,
    Cancelled,
    Failed,
}

/// One transfer queue job as the status center shows it.
pub(crate) struct TransferJob {
    pub id: u64,
    pub host_id: Uuid,
    pub host_name: String,
    pub direction: Direction,
    /// Pane refreshed when the job lands (the destination side;
    /// direction alone no longer implies it for peer transfers).
    pub dest_side: PaneSide,
    /// e.g. "3 items → /home/deploy" / "report.pdf → Downloads".
    pub label: String,
    pub control: Arc<TransferControl>,
    pub state: JobState,
    pub progress: Option<TransferProgress>,
    pub speed_bps: f64,
    last_bytes: u64,
    last_at: Instant,
    pub summary: Option<String>,
    pub errors: Vec<String>,
}

impl TransferJob {
    pub fn is_active(&self) -> bool {
        matches!(self.state, JobState::Running | JobState::Paused)
    }
}

/// A conflict decision waiting on the user.
pub(crate) struct PendingConflict {
    pub job: u64,
    pub info: ConflictInfo,
    pub reply: futures::channel::oneshot::Sender<(ConflictDecision, bool)>,
    pub apply_all: bool,
    /// Some(text) while the rename choice is being typed.
    pub rename_input: Option<String>,
    pub rename_cursor: usize,
}

/// Files dialogs. Text inputs ride the shell's key routing.
pub(crate) enum FilesDialog {
    NewFolder {
        host_id: Uuid,
        side: PaneSide,
        input: String,
        cursor: usize,
        error: Option<String>,
    },
    Rename {
        host_id: Uuid,
        side: PaneSide,
        path: String,
        input: String,
        cursor: usize,
        error: Option<String>,
    },
    Chmod {
        host_id: Uuid,
        side: PaneSide,
        path: String,
        name: String,
        input: String,
        cursor: usize,
        error: Option<String>,
    },
    Delete {
        host_id: Uuid,
        side: PaneSide,
        /// (path, name, is_dir)
        targets: Vec<(String, String, bool)>,
    },
    ContextMenu {
        host_id: Uuid,
        side: PaneSide,
        path: String,
        name: String,
        is_dir: bool,
        x: f32,
        y: f32,
    },
}

/// Drag payload between panes.
#[derive(Clone)]
pub(crate) struct DraggedFiles {
    pub host_id: Uuid,
    pub side: PaneSide,
    pub paths: Vec<String>,
    pub label: String,
}

/// A session carrying the editor document went away: clear
/// in-flight load/save so the editor never spins forever, and
/// say plainly that unsaved changes survive in the buffer.
fn release_editor_side(files: &mut HostFiles, side: PaneSide) {
    let editor = &mut files.editor;
    if editor.side != Some(side) {
        return;
    }
    if editor.loading {
        editor.loading = false;
        editor.error = Some("Connection closed while loading — reconnect and retry".into());
    }
    if editor.saving {
        editor.saving = false;
        editor.saving_text = None;
        editor.error = Some(
            "Connection closed while saving — the remote file may be partially written;              your changes are still in the editor"
                .into(),
        );
    }
}

impl Shell {
    pub(crate) fn next_files_op(&mut self) -> u64 {
        self.next_files_op += 1;
        self.next_files_op
    }

    /// The host the Files tab is showing, if it is a real host.
    pub(crate) fn files_host_id(&self) -> Option<Uuid> {
        self.host().and_then(|h| h.id)
    }

    pub(crate) fn live_shell_session(&self, host_id: Uuid) -> Option<u64> {
        self.term_sessions
            .iter()
            .rev()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
            .map(|s| s.id)
    }

    /// Make sure files state exists for the host and both panes
    /// are loading/loaded. Called when the Files tab is shown and
    /// when a session connects while it is shown. Remote panes
    /// (this host and a peer server, issue #124) open SFTP lazily
    /// on their own sessions; a disconnected peer stays honestly
    /// disconnected until the user connects it.
    pub(crate) fn ensure_files(&mut self, host_id: Uuid) {
        let live_session = self.live_shell_session(host_id);
        let peer_id = self
            .files
            .get(&host_id)
            .and_then(|f| f.peer.host_id())
            .filter(|peer| *peer != host_id);
        let peer_session = peer_id.and_then(|peer| self.live_shell_session(peer));
        let files = self.files.entry(host_id).or_insert_with(HostFiles::new);
        if files.owner_session.is_none() {
            files.owner_session = live_session;
        }
        if files.peer_owner_session.is_none() {
            files.peer_owner_session = peer_session;
        }
        let owner = files.owner_session;
        let peer_owner = files.peer_owner_session;
        let need_local =
            files.peer.host_id().is_none() && !files.local.loaded && !files.local.loading;
        let need_remote = owner.is_some() && !files.remote.loaded && !files.remote.loading;
        let need_peer = peer_owner.is_some() && !files.peer_pane.loaded && !files.peer_pane.loading;
        if need_local {
            let path = files.local.path.clone();
            self.files_list_local(host_id, path);
        }
        if need_remote && let Some(session_id) = owner {
            self.files_open_remote(host_id, PaneSide::Remote, session_id);
        }
        if need_peer && let Some(session_id) = peer_owner {
            self.files_open_remote(host_id, PaneSide::Local, session_id);
        }
    }

    /// First listing of a remote pane: resolve its home, then list.
    fn files_open_remote(&mut self, host_id: Uuid, side: PaneSide, session_id: u64) {
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            let pane = files.pane_mut(side);
            pane.loading = true;
            pane.list_op = op;
            pane.error = None;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            session.files_open(op);
        }
    }

    /// Switch the Files sub-tab for a host (issue #124).
    pub(crate) fn files_set_sub_tab(&mut self, host_id: Uuid, sub_tab: FilesSubTab) {
        if let Some(files) = self.files.get_mut(&host_id) {
            files.sub_tab = sub_tab;
            files.peer_picker_open = false;
        }
        if sub_tab == FilesSubTab::Sftp {
            self.ensure_files(host_id);
        }
        if sub_tab == FilesSubTab::Git {
            self.ensure_git(host_id);
        }
    }

    /// Pick the SFTP peer pane endpoint (issue #124): this
    /// computer or another saved server. The previous peer's
    /// listing is dropped (it belonged to that server); the
    /// local pane state survives a round-trip to a peer.
    pub(crate) fn files_set_peer(&mut self, host_id: Uuid, peer: PeerRef) {
        if !peer.is_valid_for(host_id) {
            self.status_message =
                Some("A host cannot be its own peer — pick another server or this computer".into());
            return;
        }
        let peer_session = peer
            .host_id()
            .and_then(|peer_id| self.live_shell_session(peer_id));
        if let Some(files) = self.files.get_mut(&host_id) {
            if files.peer == peer {
                files.peer_picker_open = false;
                return;
            }
            files.peer = peer;
            files.peer_picker_open = false;
            files.peer_owner_session = peer_session;
            files.peer_home = None;
            files.peer_pane = PaneState::new(String::new());
            files.active = PaneSide::Local;
            if files
                .editing_path
                .as_ref()
                .is_some_and(|(side, _)| *side == PaneSide::Local)
            {
                files.editing_path = None;
            }
            // Edits on the old peer keep running on its session;
            // only the pane changes.
        }
        self.ensure_files(host_id);
    }

    /// A session went away: panes it carried (its own host's
    /// remote pane, and any workspace using it as peer) become
    /// honestly disconnected, running jobs for those workspaces
    /// fail, edits on that session stop.
    pub(crate) fn release_files(&mut self, session_id: u64) {
        let mut affected: Vec<Uuid> = Vec::new();
        for (host_id, files) in self.files.iter_mut() {
            let mut hit = false;
            if files.owner_session == Some(session_id) {
                files.owner_session = None;
                files.remote.loading = false;
                // Git reads/actions rode this session too; the
                // last snapshot stays, labelled disconnected.
                files.git.loading = false;
                files.git.discovering = false;
                files.git.action_busy = None;
                files.edits.retain(|(_, _, side)| *side != PaneSide::Remote);
                release_editor_side(files, PaneSide::Remote);
                hit = true;
            }
            if files.peer_owner_session == Some(session_id) {
                files.peer_owner_session = None;
                files.peer_pane.loading = false;
                files.edits.retain(|(_, _, side)| *side != PaneSide::Local);
                release_editor_side(files, PaneSide::Local);
                hit = true;
            }
            if hit {
                affected.push(*host_id);
            }
        }
        for host_id in affected {
            for job in self.transfer_jobs.iter_mut() {
                if job.host_id == host_id && job.is_active() {
                    job.state = JobState::Failed;
                    job.summary = Some(
                        "Connection closed during transfer — partial files were kept; reconnect and resume to continue".into(),
                    );
                }
            }
            if self.pending_conflict.as_ref().is_some_and(|c| {
                self.transfer_jobs
                    .iter()
                    .any(|j| j.id == c.job && j.host_id == host_id)
            }) {
                // Dropping the reply resolves as Skip in the worker.
                self.pending_conflict = None;
            }
        }
    }

    fn files_list_local(&mut self, host_id: Uuid, path: String) {
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.local.loading = true;
            files.local.list_op = op;
            files.local.error = None;
        }
        run_local_files_op(
            self.session_event_tx.clone(),
            host_id,
            op,
            LocalFilesOp::List { path },
        );
    }

    fn files_list_remote(&mut self, host_id: Uuid, side: PaneSide, path: String) {
        let Some(session_id) = self.files.get(&host_id).and_then(|f| f.session_for(side)) else {
            self.status_message = Some(match side {
                PaneSide::Remote => "Not connected — connect to browse remote files".into(),
                PaneSide::Local => {
                    "Peer server not connected — connect it to browse its files".into()
                }
            });
            return;
        };
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            let pane = files.pane_mut(side);
            pane.loading = true;
            pane.list_op = op;
            pane.error = None;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            session.files_list(op, path);
        }
    }

    pub(crate) fn files_refresh(&mut self, host_id: Uuid, side: PaneSide) {
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let path = files.pane(side).path.clone();
        match files.pane_kind(side) {
            PaneKind::LocalFs => self.files_list_local(host_id, path),
            PaneKind::Remote => {
                if files.home_for(side).is_none() && path.is_empty() {
                    self.ensure_files(host_id);
                } else {
                    self.files_list_remote(host_id, side, path);
                }
            }
        }
    }

    /// Navigate a pane to a directory path (breadcrumb, path entry,
    /// Enter on a folder, Backspace/up).
    pub(crate) fn files_navigate(&mut self, host_id: Uuid, side: PaneSide, path: String) {
        let kind = self.files.get(&host_id).map(|f| f.pane_kind(side));
        if let Some(files) = self.files.get_mut(&host_id) {
            files.active = side;
            let pane = files.pane_mut(side);
            pane.path = path.clone();
            pane.selected.clear();
            pane.cursor = 0;
            pane.anchor = None;
        }
        match kind {
            Some(PaneKind::Remote) => self.files_list_remote(host_id, side, path),
            _ => self.files_list_local(host_id, path),
        }
    }

    fn files_parent(&self, host_id: Uuid, side: PaneSide) -> Option<String> {
        let files = self.files.get(&host_id)?;
        let path = &files.pane(side).path;
        match files.pane_kind(side) {
            PaneKind::Remote => {
                let parent = parent_remote(path);
                (parent != *path).then_some(parent)
            }
            PaneKind::LocalFs => std::path::Path::new(path)
                .parent()
                .map(|p| p.display().to_string()),
        }
    }

    pub(crate) fn files_go_up(&mut self, host_id: Uuid, side: PaneSide) {
        if let Some(parent) = self.files_parent(host_id, side) {
            self.files_navigate(host_id, side, parent);
        }
    }

    pub(crate) fn files_go_home(&mut self, host_id: Uuid, side: PaneSide) {
        let home = self.files.get(&host_id).and_then(|f| f.home_for(side));
        if let Some(home) = home {
            self.files_navigate(host_id, side, home);
        }
    }

    /// Open the cursor/selected entry: directory navigates, remote
    /// file opens the remote-edit flow, local file is named
    /// honestly (no fake preview).
    pub(crate) fn files_open_entry(&mut self, host_id: Uuid, side: PaneSide, entry: &FileEntry) {
        if entry.is_dir() {
            self.files_navigate(host_id, side, entry.path.clone());
            return;
        }
        let kind = self.files.get(&host_id).map(|f| f.pane_kind(side));
        match kind {
            Some(PaneKind::Remote) => self.files_edit_remote(host_id, side, entry),
            _ => {
                self.status_message = Some(format!(
                    "Local file {} — use Upload to send it, or open it from your file manager",
                    entry.name
                ));
            }
        }
    }

    pub(crate) fn files_edit_remote(&mut self, host_id: Uuid, side: PaneSide, entry: &FileEntry) {
        let Some(session_id) = self.files.get(&host_id).and_then(|f| f.session_for(side)) else {
            self.status_message = Some("Not connected — connect to edit remote files".into());
            return;
        };
        if entry.is_dir() {
            return;
        }
        if self.files.get(&host_id).is_some_and(|f| {
            f.edits
                .iter()
                .any(|(_, p, s)| p == &entry.path && *s == side)
        }) {
            self.status_message = Some(format!("{} is already being edited", entry.name));
            return;
        }
        let edit = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.edits.push((edit, entry.path.clone(), side));
            files.editor.last_system_path = Some(entry.path.clone());
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            session.edit_start(edit, entry.path.clone());
        }
        self.status_message = Some(format!("Downloading {} for editing…", entry.name));
    }

    pub(crate) fn files_stop_edit(&mut self, host_id: Uuid, edit: u64) {
        let owner = self.files.get(&host_id).and_then(|f| {
            f.edits
                .iter()
                .find(|(id, _, _)| *id == edit)
                .and_then(|(_, _, side)| f.session_for(*side))
        });
        if let Some(files) = self.files.get_mut(&host_id) {
            files.edits.retain(|(id, _, _)| *id != edit);
        }
        if let Some(session_id) = owner
            && let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id)
        {
            session.edit_stop(edit);
        }
        self.status_message =
            Some("Stopped watching the edit copy; the temp file stays on disk".into());
    }

    /// Start a transfer of the given source paths from one pane
    /// into the other pane's current directory. Local peer =
    /// upload/download on the owner's session (Stage D); server
    /// peer = streamed server->server transfer between the two
    /// sessions' SFTP clients (issue #124).
    pub(crate) fn files_transfer(&mut self, host_id: Uuid, from: PaneSide, sources: Vec<String>) {
        if sources.is_empty() {
            self.status_message = Some("Select at least one file or folder first".into());
            return;
        }
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let dest_side = from.other();
        let peer = files.peer;
        let direction = match (files.pane_kind(from), files.pane_kind(dest_side)) {
            (PaneKind::LocalFs, PaneKind::Remote) => Direction::Upload,
            (PaneKind::Remote, PaneKind::LocalFs) => Direction::Download,
            (PaneKind::Remote, PaneKind::Remote) => Direction::RemoteToRemote,
            (PaneKind::LocalFs, PaneKind::LocalFs) => {
                self.status_message = Some("Both panes are local — nothing to transfer".into());
                return;
            }
        };
        let dest_dir = files.pane(dest_side).path.clone();
        if dest_dir.is_empty() {
            self.status_message = Some("Destination folder is not loaded yet".into());
            return;
        }
        // Sessions each side needs; honest refusal naming the
        // disconnected end instead of a job that instantly fails.
        let owner_session = files.owner_session;
        let peer_session = files.peer_owner_session;
        match direction {
            Direction::Upload | Direction::Download if owner_session.is_none() => {
                self.status_message =
                    Some("Not connected — connect before transferring files".into());
                return;
            }
            Direction::RemoteToRemote if owner_session.is_none() => {
                self.status_message =
                    Some("This host is not connected — connect it before transferring".into());
                return;
            }
            Direction::RemoteToRemote if peer_session.is_none() => {
                self.status_message =
                    Some("Peer server is not connected — connect it before transferring".into());
                return;
            }
            _ => {}
        }
        let hosts = self.hosts();
        let host_name = hosts
            .iter()
            .find(|h| h.id == Some(host_id))
            .map(|h| h.name.clone())
            .unwrap_or_else(|| "host".into());
        let peer_name = peer.host_id().and_then(|peer_id| {
            hosts
                .iter()
                .find(|h| h.id == Some(peer_id))
                .map(|h| h.name.clone())
        });
        let queue_name = match (&peer_name, direction) {
            (Some(peer), Direction::RemoteToRemote) => match from {
                PaneSide::Local => format!("{peer} → {host_name}"),
                PaneSide::Remote => format!("{host_name} → {peer}"),
            },
            _ => host_name,
        };
        let from_kind = files.pane_kind(from);
        let label = if sources.len() == 1 {
            let name = match from_kind {
                PaneKind::LocalFs => std::path::Path::new(&sources[0])
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| sources[0].clone()),
                PaneKind::Remote => veyhost_sftp::base_name_remote(&sources[0]),
            };
            format!("{name} → {dest_dir}")
        } else {
            format!("{} items → {dest_dir}", sources.len())
        };
        let job_id = self.next_files_op();
        let control = Arc::new(TransferControl::new());
        self.transfer_jobs.push(TransferJob {
            id: job_id,
            host_id,
            host_name: queue_name,
            direction,
            dest_side,
            label: label.clone(),
            control: control.clone(),
            state: JobState::Running,
            progress: None,
            speed_bps: 0.0,
            last_bytes: 0,
            last_at: Instant::now(),
            summary: None,
            errors: Vec::new(),
        });
        // Keep the queue bounded; finished jobs beyond the last
        // eight are history the status center no longer needs.
        while self.transfer_jobs.len() > 12 {
            if let Some(pos) = self.transfer_jobs.iter().position(|j| !j.is_active()) {
                self.transfer_jobs.remove(pos);
            } else {
                break;
            }
        }
        let spec = TransferSpec {
            direction,
            sources,
            dest_dir,
        };
        match direction {
            Direction::Upload | Direction::Download => {
                if let Some(session) =
                    owner_session.and_then(|id| self.term_sessions.iter().find(|s| s.id == id))
                {
                    session.transfer_start(job_id, spec, control);
                }
            }
            Direction::RemoteToRemote => {
                let (source_session, dest_session) = match from {
                    PaneSide::Local => (peer_session, owner_session),
                    PaneSide::Remote => (owner_session, peer_session),
                };
                let source_rx = source_session.and_then(|id| {
                    self.term_sessions
                        .iter()
                        .find(|s| s.id == id)
                        .map(|s| s.request_sftp_client())
                });
                let dest_rx = dest_session.and_then(|id| {
                    self.term_sessions
                        .iter()
                        .find(|s| s.id == id)
                        .map(|s| s.request_sftp_client())
                });
                if let (Some(source_rx), Some(dest_rx)) = (source_rx, dest_rx) {
                    crate::session::spawn_peer_transfer(
                        host_id,
                        job_id,
                        source_rx,
                        dest_rx,
                        spec,
                        control,
                        self.session_event_tx.clone(),
                    );
                }
            }
        }
        self.status_message = Some(format!(
            "{} started: {label}",
            match direction {
                Direction::Upload => "Upload",
                Direction::Download => "Download",
                Direction::RemoteToRemote => "Server-to-server transfer",
            }
        ));
    }

    pub(crate) fn files_transfer_selected(&mut self, host_id: Uuid, from: PaneSide) {
        let sources: Vec<String> = self
            .files
            .get(&host_id)
            .map(|f| {
                f.pane(from)
                    .targets(f.show_hidden)
                    .iter()
                    .map(|e| e.path.clone())
                    .collect()
            })
            .unwrap_or_default();
        self.files_transfer(host_id, from, sources);
    }

    // ---------- session event application ----------

    pub(crate) fn on_files_list(
        &mut self,
        host_id: Uuid,
        op: u64,
        path: String,
        result: Result<Vec<FileEntry>, String>,
        side: PaneSide,
    ) {
        let Some(files) = self.files.get_mut(&host_id) else {
            return;
        };
        let show_hidden = files.show_hidden;
        let pane = files.pane_mut(side);
        if pane.list_op != op {
            return; // superseded listing
        }
        pane.loading = false;
        match result {
            Ok(entries) => {
                if !path.is_empty() {
                    pane.path = path.clone();
                }
                pane.entries = entries;
                pane.error = None;
                pane.loaded = true;
                pane.selected
                    .retain(|p| pane.entries.iter().any(|e| &e.path == p));
                let visible_len = pane.visible(show_hidden).len();
                if pane.cursor >= visible_len {
                    pane.cursor = visible_len.saturating_sub(1);
                }
                if !path.is_empty() {
                    match side {
                        PaneSide::Remote if files.remote_home.is_none() => {
                            files.remote_home = Some(path);
                        }
                        PaneSide::Local
                            if files.peer.host_id().is_some() && files.peer_home.is_none() =>
                        {
                            files.peer_home = Some(path);
                        }
                        _ => {}
                    }
                }
            }
            Err(message) => {
                pane.error = Some(message.clone());
                pane.loaded = true;
                if self.files_host_id() == Some(host_id) && self.tab == Tab::Files {
                    self.status_message = Some(message);
                }
            }
        }
    }

    pub(crate) fn on_files_op_done(
        &mut self,
        host_id: Uuid,
        message: Result<String, String>,
        side: PaneSide,
    ) {
        match message {
            Ok(summary) => self.status_message = Some(summary),
            Err(message) => self.status_message = Some(message),
        }
        // Refresh either way: partial effects must be visible.
        self.files_refresh(host_id, side);
    }

    pub(crate) fn on_transfer_progress(&mut self, job: u64, progress: TransferProgress) {
        if let Some(job) = self.transfer_jobs.iter_mut().find(|j| j.id == job) {
            let now = Instant::now();
            let elapsed = now.duration_since(job.last_at).as_secs_f64();
            if elapsed >= 0.2 && progress.bytes_done >= job.last_bytes {
                let instant = (progress.bytes_done - job.last_bytes) as f64 / elapsed;
                job.speed_bps = if job.speed_bps == 0.0 {
                    instant
                } else {
                    job.speed_bps * 0.6 + instant * 0.4
                };
                job.last_bytes = progress.bytes_done;
                job.last_at = now;
            }
            job.state = if progress.paused || job.control.is_paused() {
                JobState::Paused
            } else {
                JobState::Running
            };
            job.progress = Some(progress);
        }
    }

    pub(crate) fn on_transfer_done(&mut self, host_id: Uuid, job: u64, outcome: TransferOutcome) {
        let dest_side = self
            .transfer_jobs
            .iter()
            .find(|j| j.id == job)
            .map(|j| j.dest_side);
        if let Some(job) = self.transfer_jobs.iter_mut().find(|j| j.id == job) {
            job.state = if outcome.cancelled {
                JobState::Cancelled
            } else if outcome.errors.is_empty() {
                JobState::Done
            } else {
                JobState::Failed
            };
            job.summary = Some(outcome.summary(job.direction));
            job.errors = outcome
                .errors
                .iter()
                .map(|e| format!("{} — {}", e.path, e.message))
                .collect();
            job.speed_bps = 0.0;
            self.status_message = job.summary.clone();
        }
        if self.pending_conflict.as_ref().is_some_and(|c| c.job == job) {
            self.pending_conflict = None;
        }
        // The destination pane shows the result.
        if let Some(dest_side) = dest_side {
            self.files_refresh(host_id, dest_side);
        }
    }

    pub(crate) fn decide_conflict(&mut self, decision: ConflictDecision) {
        if let Some(pending) = self.pending_conflict.take() {
            let _ = pending.reply.send((decision, pending.apply_all));
        }
    }

    // ---------- dialog submission ----------

    pub(crate) fn submit_files_dialog(&mut self) {
        let Some(dialog) = self.files_dialog.take() else {
            return;
        };
        match dialog {
            FilesDialog::NewFolder {
                host_id,
                side,
                input,
                cursor,
                ..
            } => {
                let name = match veyhost_sftp::validate_entry_name(&input) {
                    Ok(name) => name,
                    Err(error) => {
                        self.files_dialog = Some(FilesDialog::NewFolder {
                            host_id,
                            side,
                            input,
                            cursor,
                            error: Some(error),
                        });
                        return;
                    }
                };
                let Some(dir) = self.files.get(&host_id).map(|f| f.pane(side).path.clone()) else {
                    return;
                };
                match self.files.get(&host_id).map(|f| f.pane_kind(side)) {
                    Some(PaneKind::Remote) => {
                        let path = join_remote(&dir, &name);
                        self.send_remote_op(host_id, side, FilesOpKind::Mkdir { path });
                    }
                    _ => {
                        let path = std::path::Path::new(&dir).join(&name).display().to_string();
                        self.send_local_op(host_id, LocalFilesOp::Mkdir { path });
                    }
                }
            }
            FilesDialog::Rename {
                host_id,
                side,
                path,
                input,
                cursor,
                ..
            } => {
                let name = match veyhost_sftp::validate_entry_name(&input) {
                    Ok(name) => name,
                    Err(error) => {
                        self.files_dialog = Some(FilesDialog::Rename {
                            host_id,
                            side,
                            path,
                            input,
                            cursor,
                            error: Some(error),
                        });
                        return;
                    }
                };
                match self.files.get(&host_id).map(|f| f.pane_kind(side)) {
                    Some(PaneKind::Remote) => {
                        let new = join_remote(&parent_remote(&path), &name);
                        self.send_remote_op(host_id, side, FilesOpKind::Rename { old: path, new });
                    }
                    _ => {
                        let parent = std::path::Path::new(&path)
                            .parent()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default();
                        let new = std::path::Path::new(&parent)
                            .join(&name)
                            .display()
                            .to_string();
                        self.send_local_op(host_id, LocalFilesOp::Rename { old: path, new });
                    }
                }
            }
            FilesDialog::Chmod {
                host_id,
                side,
                path,
                name,
                input,
                cursor,
                ..
            } => {
                let mode = match veyhost_sftp::parse_octal_mode(&input) {
                    Ok(mode) => mode,
                    Err(error) => {
                        self.files_dialog = Some(FilesDialog::Chmod {
                            host_id,
                            side,
                            path,
                            name,
                            input,
                            cursor,
                            error: Some(error),
                        });
                        return;
                    }
                };
                match self.files.get(&host_id).map(|f| f.pane_kind(side)) {
                    Some(PaneKind::Remote) => {
                        self.send_remote_op(host_id, side, FilesOpKind::Chmod { path, mode })
                    }
                    _ => self.send_local_op(host_id, LocalFilesOp::Chmod { path, mode }),
                }
            }
            FilesDialog::Delete {
                host_id,
                side,
                targets,
            } => {
                let paths: Vec<String> = targets.into_iter().map(|(p, _, _)| p).collect();
                match self.files.get(&host_id).map(|f| f.pane_kind(side)) {
                    Some(PaneKind::Remote) => {
                        self.send_remote_op(host_id, side, FilesOpKind::Delete { paths })
                    }
                    _ => self.send_local_op(host_id, LocalFilesOp::Delete { paths }),
                }
            }
            FilesDialog::ContextMenu { .. } => {}
        }
    }

    fn send_remote_op(&mut self, host_id: Uuid, side: PaneSide, kind: FilesOpKind) {
        let Some(session_id) = self.files.get(&host_id).and_then(|f| f.session_for(side)) else {
            self.status_message = Some("Not connected".into());
            return;
        };
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            session.files_op(kind);
        }
    }

    fn send_local_op(&mut self, host_id: Uuid, kind: LocalFilesOp) {
        let op = self.next_files_op();
        run_local_files_op(self.session_event_tx.clone(), host_id, op, kind);
    }

    /// Open the delete confirmation for the pane's targets, naming
    /// exactly what will be removed and where.
    pub(crate) fn files_ask_delete(&mut self, host_id: Uuid, side: PaneSide) {
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let targets: Vec<(String, String, bool)> = files
            .pane(side)
            .targets(files.show_hidden)
            .iter()
            .map(|e| (e.path.clone(), e.name.clone(), e.is_dir()))
            .collect();
        if targets.is_empty() {
            return;
        }
        self.files_dialog = Some(FilesDialog::Delete {
            host_id,
            side,
            targets,
        });
    }

    pub(crate) fn files_ask_rename(&mut self, host_id: Uuid, side: PaneSide) {
        self.files_ask_rename_path(host_id, side, None);
    }

    pub(crate) fn files_ask_rename_path(
        &mut self,
        host_id: Uuid,
        side: PaneSide,
        path: Option<&str>,
    ) {
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let entry = match path {
            Some(path) => files
                .pane(side)
                .entries
                .iter()
                .find(|e| e.path == path)
                .cloned(),
            None => files.pane(side).cursor_entry(files.show_hidden),
        };
        if let Some(entry) = entry {
            self.files_dialog = Some(FilesDialog::Rename {
                host_id,
                side,
                path: entry.path,
                cursor: entry.name.len(),
                input: entry.name,
                error: None,
            });
        }
    }

    pub(crate) fn files_ask_chmod_path(
        &mut self,
        host_id: Uuid,
        side: PaneSide,
        path: Option<&str>,
    ) {
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let entry = match path {
            Some(path) => files
                .pane(side)
                .entries
                .iter()
                .find(|e| e.path == path)
                .cloned(),
            None => files.pane(side).cursor_entry(files.show_hidden),
        };
        if let Some(entry) = entry {
            let input = entry
                .mode
                .map(|m| format!("{:03o}", m & 0o7777))
                .unwrap_or_else(|| "644".into());
            self.files_dialog = Some(FilesDialog::Chmod {
                host_id,
                side,
                path: entry.path,
                name: entry.name,
                cursor: input.len(),
                input,
                error: None,
            });
        }
    }

    /// Keyboard handling for the Files tab. Returns true when the
    /// key was consumed. Called from `on_key` after dialogs and
    /// text inputs have had their chance.
    pub(crate) fn files_on_key(
        &mut self,
        key: &str,
        control: bool,
        shift: bool,
        insert: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.tab != Tab::Files {
            return false;
        }
        let Some(host_id) = self.files_host_id() else {
            return false;
        };
        // Pane keyboard belongs to the SFTP sub-tab (issue
        // #124); the Editor sub-tab claims typing for its
        // buffer (issue #123); Git claims nothing yet.
        let sub_tab = self.files.get(&host_id).map(|f| f.sub_tab);
        if sub_tab == Some(FilesSubTab::Editor) {
            return self.editor_on_key(host_id, key, control, shift, insert, window, cx);
        }
        if sub_tab != Some(FilesSubTab::Sftp) {
            return false;
        }
        // Path entry editing claims typing first.
        if self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editing_path.is_some())
        {
            match key {
                "escape" => {
                    if let Some(files) = self.files.get_mut(&host_id) {
                        files.editing_path = None;
                    }
                }
                "enter" => {
                    let editing = self
                        .files
                        .get_mut(&host_id)
                        .and_then(|f| f.editing_path.take());
                    if let Some((side, text)) = editing {
                        let kind = self.files.get(&host_id).map(|f| f.pane_kind(side));
                        let path = match kind {
                            Some(PaneKind::Remote) => {
                                let home = self
                                    .files
                                    .get(&host_id)
                                    .and_then(|f| f.home_for(side))
                                    .unwrap_or_else(|| "/".into());
                                let expanded = if text == "~" {
                                    home.clone()
                                } else if let Some(rest) = text.strip_prefix("~/") {
                                    join_remote(&home, rest)
                                } else if text.starts_with('/') {
                                    text.clone()
                                } else {
                                    let current = self
                                        .files
                                        .get(&host_id)
                                        .map(|f| f.pane(side).path.clone())
                                        .unwrap_or_default();
                                    join_remote(&current, &text)
                                };
                                normalize_remote(&expanded)
                            }
                            _ => {
                                if text == "~" {
                                    local_home()
                                } else if let Some(rest) = text.strip_prefix("~/") {
                                    std::path::Path::new(&local_home())
                                        .join(rest)
                                        .display()
                                        .to_string()
                                } else {
                                    text.clone()
                                }
                            }
                        };
                        self.files_navigate(host_id, side, path);
                    }
                }
                _ => {
                    let insert = if !control && key.chars().count() == 1 {
                        Some(key)
                    } else {
                        None
                    };
                    let handled = if let Some(files) = self.files.get_mut(&host_id)
                        && let Some((_, text)) = &mut files.editing_path
                    {
                        let mut cursor = files.editing_path_cursor;
                        let handled = text_edit(text, &mut cursor, key, insert).is_some();
                        files.editing_path_cursor = cursor;
                        handled
                    } else {
                        false
                    };
                    if !handled {
                        return false;
                    }
                }
            }
            cx.notify();
            return true;
        }

        let active = self
            .files
            .get(&host_id)
            .map(|f| f.active)
            .unwrap_or(PaneSide::Remote);
        match key {
            "f6" | "tab" => {
                let next = active.other();
                if let Some(files) = self.files.get_mut(&host_id) {
                    files.active = next;
                }
                let handle = match next {
                    PaneSide::Local => self.files_focus_local.clone(),
                    PaneSide::Remote => self.files_focus_remote.clone(),
                };
                window.focus(&handle, cx);
            }
            "l" if control => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    let path = files.pane(active).path.clone();
                    files.editing_path_cursor = path.len();
                    files.editing_path = Some((active, path));
                }
            }
            "a" if control => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    let show_hidden = files.show_hidden;
                    let pane = files.pane_mut(active);
                    pane.selected = pane
                        .visible(show_hidden)
                        .iter()
                        .map(|e| e.path.clone())
                        .collect();
                }
            }
            "r" if control => self.files_refresh(host_id, active),
            "down" | "up" | "pagedown" | "pageup" | "home" | "end" => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    let show_hidden = files.show_hidden;
                    let pane = files.pane_mut(active);
                    let len = pane.visible(show_hidden).len();
                    if len == 0 {
                        return true;
                    }
                    let next = match key {
                        "down" => (pane.cursor + 1).min(len - 1),
                        "up" => pane.cursor.saturating_sub(1),
                        "pagedown" => (pane.cursor + 10).min(len - 1),
                        "pageup" => pane.cursor.saturating_sub(10),
                        "home" => 0,
                        _ => len - 1,
                    };
                    pane.cursor = next;
                    let visible = pane.visible(show_hidden);
                    if shift {
                        let anchor = *pane.anchor.get_or_insert(next);
                        let (lo, hi) = if anchor <= next {
                            (anchor, next)
                        } else {
                            (next, anchor)
                        };
                        pane.selected = visible[lo..=hi].iter().map(|e| e.path.clone()).collect();
                    } else {
                        pane.anchor = Some(next);
                        pane.selected.clear();
                        if let Some(entry) = visible.get(next) {
                            pane.selected.insert(entry.path.clone());
                        }
                    }
                }
            }
            "enter" => {
                let entry = self
                    .files
                    .get(&host_id)
                    .and_then(|f| f.pane(active).cursor_entry(f.show_hidden));
                if let Some(entry) = entry {
                    self.files_open_entry(host_id, active, &entry);
                }
            }
            "backspace" => self.files_go_up(host_id, active),
            "delete" => self.files_ask_delete(host_id, active),
            "f2" => self.files_ask_rename(host_id, active),
            "f5" => self.files_transfer_selected(host_id, active),
            "f7" => {
                self.files_dialog = Some(FilesDialog::NewFolder {
                    host_id,
                    side: active,
                    input: String::new(),
                    cursor: 0,
                    error: None,
                });
            }
            "h" if control => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    files.show_hidden = !files.show_hidden;
                }
            }
            "escape" => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    if files.peer_picker_open {
                        files.peer_picker_open = false;
                    } else {
                        files.pane_mut(active).selected.clear();
                    }
                }
            }
            _ => return false,
        }
        cx.notify();
        true
    }

    /// Dialog/conflict typing. Returns true when consumed.
    pub(crate) fn files_dialog_on_key(&mut self, key: &str, control: bool) -> bool {
        if let Some(pending) = &mut self.pending_conflict {
            if let Some(input) = &mut pending.rename_input {
                match key {
                    "escape" => pending.rename_input = None,
                    "enter" => {
                        let name = input.clone();
                        match veyhost_sftp::validate_entry_name(&name) {
                            Ok(name) => self.decide_conflict(ConflictDecision::Rename(name)),
                            Err(error) => {
                                self.status_message = Some(error);
                            }
                        }
                    }
                    _ => {
                        let insert = if !control && key.chars().count() == 1 {
                            Some(key)
                        } else {
                            None
                        };
                        let mut cursor = pending.rename_cursor;
                        text_edit(input, &mut cursor, key, insert);
                        pending.rename_cursor = cursor;
                    }
                }
                return true;
            }
            match key {
                // Safe defaults: Enter/Escape skip, never overwrite.
                "enter" | "escape" => self.decide_conflict(ConflictDecision::Skip),
                "o" => self.decide_conflict(ConflictDecision::Overwrite),
                "r" => self.decide_conflict(ConflictDecision::Resume),
                "s" => self.decide_conflict(ConflictDecision::Skip),
                _ => {}
            }
            return true;
        }
        let Some(dialog) = &mut self.files_dialog else {
            return false;
        };
        let input = match dialog {
            FilesDialog::NewFolder { input, cursor, .. }
            | FilesDialog::Rename { input, cursor, .. }
            | FilesDialog::Chmod { input, cursor, .. } => Some((input, cursor)),
            FilesDialog::Delete { .. } | FilesDialog::ContextMenu { .. } => None,
        };
        match key {
            "escape" => self.files_dialog = None,
            "enter" => self.submit_files_dialog(),
            _ => {
                if let Some((input, cursor)) = input {
                    let insert = if !control && key.chars().count() == 1 {
                        Some(key)
                    } else {
                        None
                    };
                    text_edit(input, cursor, key, insert);
                }
            }
        }
        true
    }
}

// ---------- view ----------

struct DragGhost {
    label: String,
}

impl gpui::Render for DragGhost {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(tint(accent(), 0.5))
            .text_size(px(12.5))
            .text_color(rgb(text()))
            .child(icon(IconName::FileUp, 14., accent()))
            .child(self.label.clone())
    }
}

fn entry_icon(entry: &FileEntry) -> (IconName, u32) {
    match entry.kind {
        EntryKind::Dir => (IconName::Folder, accent()),
        EntryKind::Symlink => {
            if entry.link_to_dir {
                (IconName::FolderSymlink, info())
            } else {
                (IconName::FileSymlink, info())
            }
        }
        EntryKind::Other => (IconName::FileCog, text_faint()),
        EntryKind::File => {
            let ext = entry
                .name
                .rsplit('.')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            match ext.as_str() {
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" => {
                    (IconName::FileImage, memory())
                }
                "zip" | "tar" | "gz" | "xz" | "bz2" | "7z" | "rar" | "zst" => {
                    (IconName::FileArchive, warning())
                }
                "rs" | "py" | "go" | "js" | "ts" | "tsx" | "c" | "h" | "cpp" | "java" | "rb"
                | "php" | "swift" | "kt" => (IconName::FileCode, cpu()),
                "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" => {
                    (IconName::FileTerminal, success())
                }
                "csv" | "xls" | "xlsx" | "ods" => (IconName::FileSpreadsheet, success()),
                "mp3" | "wav" | "flac" | "ogg" | "m4a" => (IconName::FileMusic, memory()),
                "md" | "txt" | "log" | "json" | "toml" | "yaml" | "yml" | "xml" | "ini"
                | "conf" | "cfg" | "env" => (IconName::FileText, text_secondary()),
                "pdf" | "doc" | "docx" | "odt" => (IconName::FileText, danger()),
                "key" | "pem" | "crt" | "pub" => (IconName::KeyRound, warning()),
                _ => (IconName::File, text_muted()),
            }
        }
    }
}

fn fmt_modified(unix: Option<i64>) -> String {
    match unix.and_then(|t| chrono::DateTime::from_timestamp(t, 0)) {
        Some(time) => time
            .with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M")
            .to_string(),
        None => "—".into(),
    }
}

/// Breadcrumb segments: (label, full path) from root to current.
fn breadcrumbs(kind: PaneKind, path: &str) -> Vec<(String, String)> {
    match kind {
        PaneKind::Remote => {
            let mut crumbs = vec![("/".to_string(), "/".to_string())];
            let mut current = String::new();
            for part in path.split('/').filter(|p| !p.is_empty()) {
                current.push('/');
                current.push_str(part);
                crumbs.push((part.to_string(), current.clone()));
            }
            crumbs
        }
        PaneKind::LocalFs => {
            let mut crumbs = Vec::new();
            let mut current = std::path::PathBuf::new();
            for component in std::path::Path::new(path).components() {
                current.push(component.as_os_str());
                let label = match component {
                    std::path::Component::RootDir => "/".to_string(),
                    std::path::Component::Prefix(prefix) => {
                        prefix.as_os_str().to_string_lossy().into_owned()
                    }
                    other => other.as_os_str().to_string_lossy().into_owned(),
                };
                crumbs.push((label, current.display().to_string()));
            }
            if crumbs.is_empty() {
                crumbs.push((path.to_string(), path.to_string()));
            }
            crumbs
        }
    }
}

impl Shell {
    /// Human name of a pane's endpoint for dialogs/menus:
    /// "this computer", the host name, or the peer server name.
    pub(crate) fn files_pane_where(&self, host_id: Uuid, side: PaneSide) -> String {
        let Some(files) = self.files.get(&host_id) else {
            return "the server".into();
        };
        if files.pane_kind(side) == PaneKind::LocalFs {
            return "this computer".into();
        }
        let endpoint = match side {
            PaneSide::Remote => Some(host_id),
            PaneSide::Local => files.peer.host_id(),
        };
        endpoint
            .and_then(|id| {
                self.hosts()
                    .into_iter()
                    .find(|h| h.id == Some(id))
                    .map(|h| h.name)
            })
            .unwrap_or_else(|| "the server".into())
    }

    /// The real Files tab (issue #124): SFTP / Git / Editor
    /// sub-tabs over this host. Rendered inside the real host
    /// workspace (and focus mode).
    pub(crate) fn real_files_view(
        &self,
        cx: &mut Context<Self>,
        host: &crate::shell::HostInfo,
    ) -> Div {
        let Some(host_id) = host.id else {
            return div();
        };
        let sub_tab = self
            .files
            .get(&host_id)
            .map(|f| f.sub_tab)
            .unwrap_or_default();
        let page = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .px_5()
            .pb_4()
            .gap_3()
            .child(self.files_subtab_bar(cx, host_id, sub_tab));
        match sub_tab {
            FilesSubTab::Sftp => page.child(self.files_sftp_view(cx, host_id, host)),
            FilesSubTab::Git => page.child(self.files_git_view(cx, host_id, host)),
            FilesSubTab::Editor => page.child(self.files_editor_view(cx, host_id, host)),
        }
    }

    /// Segmented SFTP/Git/Editor switcher, same language as the
    /// Docker sub-view pills.
    fn files_subtab_bar(&self, cx: &mut Context<Self>, host_id: Uuid, sub_tab: FilesSubTab) -> Div {
        let mut bar = div().flex().items_center().gap_1();
        for (index, tab) in FilesSubTab::ALL.into_iter().enumerate() {
            let selected = tab == sub_tab;
            bar = bar.child(
                div()
                    .id(("files-subtab", index))
                    .role(Role::Tab)
                    .aria_selected(selected)
                    .aria_label(SharedString::from(format!("Files {} tab", tab.label())))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(9.))
                    .py(px(4.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.))
                    .font_weight(if selected {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .when(selected, |el| {
                        el.bg(tint(accent(), 0.14)).text_color(rgb(text()))
                    })
                    .when(!selected, |el| el.text_color(rgb(text_secondary())))
                    .hover(|el| el.bg(hover()))
                    .child(icon(
                        tab.icon(),
                        14.,
                        if selected { accent() } else { text_muted() },
                    ))
                    .child(tab.label())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.files_set_sub_tab(host_id, tab);
                        cx.notify();
                    })),
            );
        }
        bar
    }

    /// SFTP sub-tab: toolbar (connection, peer picker, hidden
    /// toggle, edits), dual panes, transfer queue.
    fn files_sftp_view(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        host: &crate::shell::HostInfo,
    ) -> Div {
        let files = self.files.get(&host_id);
        let connected = files.is_some_and(|f| f.owner_session.is_some());
        let peer = files.map(|f| f.peer).unwrap_or_default();
        let peer_connected = files.is_some_and(|f| f.peer_owner_session.is_some());
        let peer_name = peer.host_id().and_then(|peer_id| {
            self.hosts()
                .into_iter()
                .find(|h| h.id == Some(peer_id))
                .map(|h| h.name)
        });
        let mut page = div().flex().flex_col().flex_1().min_h(px(0.)).gap_3();

        let show_hidden = files.is_some_and(|f| f.show_hidden);
        let edits: Vec<(u64, String, PaneSide)> =
            files.map(|f| f.edits.clone()).unwrap_or_default();
        let peer_label = match (&peer_name, peer.host_id()) {
            (Some(name), _) => format!("Peer: {name}"),
            (None, Some(_)) => "Peer: saved server".to_string(),
            _ => "Peer: This computer".to_string(),
        };
        let mut toolbar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(if connected {
                chip("● SFTP connected", success())
            } else if peer.host_id().is_some() {
                chip("○ This host not connected", warning())
            } else {
                chip("○ Not connected — local pane only", warning())
            })
            .when(peer.host_id().is_some(), |el| {
                el.child(if peer_connected {
                    chip("● Peer connected", success())
                } else {
                    chip("○ Peer not connected", warning())
                })
            })
            .child(
                tool_button("files-peer-picker-toggle", IconName::Server, &peer_label).on_click(
                    cx.listener(move |this, _, _, cx| {
                        if let Some(files) = this.files.get_mut(&host_id) {
                            files.peer_picker_open = !files.peer_picker_open;
                        }
                        cx.notify();
                    }),
                ),
            )
            .child(
                tool_button(
                    "files-hidden-toggle",
                    if show_hidden {
                        IconName::Eye
                    } else {
                        IconName::EyeOff
                    },
                    if show_hidden {
                        "Hidden shown"
                    } else {
                        "Hidden hidden"
                    },
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(files) = this.files.get_mut(&host_id) {
                        files.show_hidden = !files.show_hidden;
                    }
                    cx.notify();
                })),
            );
        for (edit, path, _side) in &edits {
            let edit = *edit;
            let name = veyhost_sftp::base_name_remote(path);
            toolbar = toolbar.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(radius::CONTROL))
                    .bg(tint(info(), 0.14))
                    .border_1()
                    .border_color(tint(info(), 0.4))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text()))
                    .child(icon(IconName::PencilLine, 13., info()))
                    .child(format!("Editing {name} — saves upload"))
                    .child(
                        row_action(
                            ("files-edit-stop", edit as usize),
                            IconName::X,
                            "Stop editing",
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.files_stop_edit(host_id, edit);
                            cx.notify();
                        })),
                    ),
            );
        }
        toolbar = toolbar.child(div().flex_1()).child(
            div()
                .text_size(px(11.5))
                .text_color(rgb(text_faint()))
                .child(
                    "F6 switch pane · Enter open/edit · F5 transfer · F7 new folder · Del delete",
                ),
        );
        page = page.child(toolbar);
        if files.is_some_and(|f| f.peer_picker_open) {
            page = page.child(self.files_peer_picker(cx, host_id));
        }

        // Dual panes with the transfer bridge between them.
        let panes = div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h(px(0.))
            .gap_3()
            .child(self.files_pane(cx, host_id, PaneSide::Local, host))
            .child(self.files_bridge(cx, host_id))
            .child(self.files_pane(cx, host_id, PaneSide::Remote, host));
        page = page.child(panes);

        // Transfer queue / status center.
        page.child(self.transfer_queue(cx, host_id))
    }

    /// Peer picker (issue #124): this computer, or any other
    /// saved server. Picking a disconnected server is allowed —
    /// its pane then offers Connect, nothing auto-connects.
    fn files_peer_picker(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let peer = self.files.get(&host_id).map(|f| f.peer).unwrap_or_default();
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(radius::PANEL))
            .bg(rgb(surface()))
            .border_1()
            .border_color(stroke())
            .child(
                div()
                    .px_2()
                    .py_1()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(text_muted()))
                    .child("Left pane (peer) — transfers stream through this computer"),
            );
        let mut row_index = 0usize;
        let mut add_row = |panel: Div,
                           label: String,
                           detail: String,
                           ic: IconName,
                           selected: bool,
                           pick: PeerRef,
                           cx: &mut Context<Self>| {
            let index = row_index;
            row_index += 1;
            panel.child(
                div()
                    .id(("files-peer-option", index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!("Use {label} as peer pane")))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py(px(6.))
                    .rounded(px(7.))
                    .cursor_pointer()
                    .when(selected, |el| el.bg(tint(accent(), 0.14)))
                    .hover(|el| el.bg(rgb(raised())))
                    .child(icon(
                        ic,
                        15.,
                        if selected { accent() } else { text_muted() },
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w(px(0.))
                            .child(div().text_size(px(12.5)).truncate().child(label))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(detail),
                            ),
                    )
                    .when(selected, |el| {
                        el.child(icon(IconName::Check, 14., accent()))
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.files_set_peer(host_id, pick);
                        cx.notify();
                    })),
            )
        };
        panel = add_row(
            panel,
            "This computer".into(),
            "Local filesystem (upload / download)".into(),
            IconName::Laptop,
            peer == PeerRef::Local,
            PeerRef::Local,
            cx,
        );
        for other in self.hosts().into_iter().filter(|h| h.id != Some(host_id)) {
            let Some(other_id) = other.id else { continue };
            let live = self.live_shell_session(other_id).is_some();
            panel = add_row(
                panel,
                other.name.clone(),
                format!(
                    "{}@{}:{} · {}",
                    other.username,
                    other.address,
                    other.port,
                    if live { "connected" } else { "not connected" }
                ),
                IconName::Server,
                peer == PeerRef::Host(other_id),
                PeerRef::Host(other_id),
                cx,
            );
        }
        // Cap the picker so a long host list scrolls instead of
        // crushing the panes below it.
        scroll_area(
            &self.scroll_state("files-peer-picker"),
            div().max_h(px(320.)).flex().flex_col(),
            panel,
        )
    }

    fn files_bridge(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let files = self.files.get(&host_id);
        let peer_is_host = files.is_some_and(|f| f.peer.host_id().is_some());
        let enabled = files.is_some_and(|f| {
            f.owner_session.is_some() && (!peer_is_host || f.peer_owner_session.is_some())
        });
        let (right_label, left_label, right_tip, left_tip) = if peer_is_host {
            (
                "send",
                "send",
                "Send selected from peer server to this host (F5 in peer pane)",
                "Send selected from this host to peer server (F5 in host pane)",
            )
        } else {
            (
                "upload",
                "download",
                "Upload selected to remote folder (F5 in local pane)",
                "Download selected to local folder (F5 in remote pane)",
            )
        };
        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_2()
            .w(px(56.))
            .flex_shrink_0()
            .child(
                icon_button(
                    "files-upload-selected",
                    IconName::ArrowRight,
                    right_tip,
                    36.,
                )
                .when(enabled, |el| {
                    el.on_click(cx.listener(move |this, _, _, cx| {
                        this.files_transfer_selected(host_id, PaneSide::Local);
                        cx.notify();
                    }))
                })
                .when(!enabled, |el| el.opacity(0.4)),
            )
            .child(
                div()
                    .text_size(px(10.5))
                    .text_color(rgb(text_faint()))
                    .child(right_label),
            )
            .child(
                icon_button(
                    "files-download-selected",
                    IconName::ArrowLeft,
                    left_tip,
                    36.,
                )
                .when(enabled, |el| {
                    el.on_click(cx.listener(move |this, _, _, cx| {
                        this.files_transfer_selected(host_id, PaneSide::Remote);
                        cx.notify();
                    }))
                })
                .when(!enabled, |el| el.opacity(0.4)),
            )
            .child(
                div()
                    .text_size(px(10.5))
                    .text_color(rgb(text_faint()))
                    .child(left_label),
            )
    }

    fn files_pane(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        side: PaneSide,
        host: &crate::shell::HostInfo,
    ) -> gpui::Stateful<Div> {
        let files = self.files.get(&host_id);
        let pane = files.map(|f| f.pane(side));
        let active = files.is_some_and(|f| f.active == side);
        let show_hidden = files.is_some_and(|f| f.show_hidden);
        let kind = files.map(|f| f.pane_kind(side)).unwrap_or(PaneKind::Remote);
        let connected = match kind {
            PaneKind::LocalFs => true,
            PaneKind::Remote => files.is_some_and(|f| f.session_for(side).is_some()),
        };
        let transfer_enabled = files.is_some_and(|f| {
            f.owner_session.is_some()
                && (f.peer.host_id().is_none() || f.peer_owner_session.is_some())
        });
        let peer_host = files
            .and_then(|f| f.peer.host_id())
            .and_then(|peer_id| self.hosts().into_iter().find(|h| h.id == Some(peer_id)));
        let (title, subtitle, title_icon) = match (side, kind) {
            (_, PaneKind::LocalFs) => (
                "This computer".to_string(),
                "Local filesystem · peer".to_string(),
                IconName::Laptop,
            ),
            (PaneSide::Local, PaneKind::Remote) => {
                let (name, addr) = peer_host
                    .as_ref()
                    .map(|h| {
                        (
                            h.name.clone(),
                            format!("{}@{}:{}", h.username, h.address, h.port),
                        )
                    })
                    .unwrap_or_else(|| ("Peer server".into(), String::new()));
                (
                    name,
                    if connected {
                        format!("SFTP peer · {addr}")
                    } else {
                        "SFTP peer · not connected".to_string()
                    },
                    IconName::Server,
                )
            }
            (PaneSide::Remote, PaneKind::Remote) => (
                host.name.clone(),
                if connected {
                    format!("SFTP · {}@{}:{}", host.username, host.address, host.port)
                } else {
                    "SFTP · not connected".to_string()
                },
                IconName::Server,
            ),
        };
        let focus_handle = match side {
            PaneSide::Local => self.files_focus_local.clone(),
            PaneSide::Remote => self.files_focus_remote.clone(),
        };

        let mut pane_el = div()
            .id(SharedString::from(format!("files-pane-{}", side.key())))
            .track_focus(&focus_handle)
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .rounded(px(radius::PANEL))
            .bg(rgb(surface()))
            .border_1()
            .border_color(if active {
                tint(accent(), 0.55)
            } else {
                stroke()
            })
            .overflow_hidden()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    if let Some(files) = this.files.get_mut(&host_id) {
                        files.active = side;
                    }
                    let handle = match side {
                        PaneSide::Local => this.files_focus_local.clone(),
                        PaneSide::Remote => this.files_focus_remote.clone(),
                    };
                    window.focus(&handle, cx);
                    cx.notify();
                }),
            )
            .can_drop(move |dragged, _, _| {
                dragged
                    .downcast_ref::<DraggedFiles>()
                    .is_some_and(|d| d.host_id == host_id && d.side != side)
            })
            .on_drop(cx.listener(move |this, dragged: &DraggedFiles, _, cx| {
                let dragged = dragged.clone();
                this.files_transfer(host_id, dragged.side, dragged.paths);
                cx.notify();
            }));

        // Pane header: identity + actions.
        let mut header = div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .border_b_1()
            .border_color(stroke())
            .child(icon(
                title_icon,
                16.,
                if active { accent() } else { text_muted() },
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w(px(0.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .truncate()
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(subtitle),
                    ),
            )
            .child(div().flex_1());
        let side_key = side.key();
        header = header
            .child(
                icon_button(
                    SharedString::from(format!("files-{side_key}-up")),
                    IconName::CornerUpLeft,
                    "Up one folder (Backspace)",
                    30.,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.files_go_up(host_id, side);
                    cx.notify();
                })),
            )
            .child(
                icon_button(
                    SharedString::from(format!("files-{side_key}-home")),
                    IconName::House,
                    "Home folder",
                    30.,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.files_go_home(host_id, side);
                    cx.notify();
                })),
            )
            .child(
                icon_button(
                    SharedString::from(format!("files-{side_key}-refresh")),
                    IconName::RefreshCw,
                    "Refresh (Ctrl+R)",
                    30.,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.files_refresh(host_id, side);
                    cx.notify();
                })),
            )
            .child(
                icon_button(
                    SharedString::from(format!("files-{side_key}-new-folder")),
                    IconName::FolderPlus,
                    "New folder (F7)",
                    30.,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.files_dialog = Some(FilesDialog::NewFolder {
                        host_id,
                        side,
                        input: String::new(),
                        cursor: 0,
                        error: None,
                    });
                    cx.notify();
                })),
            );
        pane_el = pane_el.child(header);

        // Breadcrumb / path entry.
        let editing = files.and_then(|f| match &f.editing_path {
            Some((editing_side, text)) if *editing_side == side => {
                Some((text.clone(), f.editing_path_cursor))
            }
            _ => None,
        });
        let path = pane.map(|p| p.path.clone()).unwrap_or_default();
        let path_bar = if let Some((text, cursor)) = editing {
            div()
                .id(SharedString::from(format!("files-{side_key}-path-entry")))
                .role(Role::TextInput)
                .aria_label(SharedString::from(format!("{side_key} path")))
                .flex()
                .items_center()
                .gap_2()
                .mx_3()
                .my_2()
                .px_3()
                .py(px(6.))
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .border_1()
                .border_color(tint(accent(), 0.6))
                .text_size(px(12.5))
                .font_family(MONO_FONT)
                .cursor_text()
                .child(icon(IconName::PencilLine, 13., accent()))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .child(caret_text(&text, Some(clamp_cursor(&text, cursor)))),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(text_faint()))
                        .child("Enter go · Esc cancel"),
                )
                .into_any_element()
        } else {
            let mut crumbs = div()
                .flex()
                .items_center()
                .gap(px(2.))
                .mx_3()
                .my_2()
                .px_2()
                .py(px(4.))
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .border_1()
                .border_color(stroke())
                .overflow_hidden();
            if path.is_empty() {
                crumbs = crumbs.child(
                    div()
                        .px_2()
                        .text_size(px(12.5))
                        .text_color(rgb(text_faint()))
                        .child(if connected {
                            "Loading…"
                        } else {
                            "Connect to browse"
                        }),
                );
            } else {
                for (index, (label, full)) in breadcrumbs(kind, &path).into_iter().enumerate() {
                    if index > 0 {
                        crumbs = crumbs.child(icon(IconName::ChevronRight, 12., text_faint()));
                    }
                    crumbs = crumbs.child(
                        div()
                            .id(SharedString::from(format!(
                                "files-crumb-{side_key}-{index}"
                            )))
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!("Go to {full}")))
                            .px(px(6.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .text_size(px(12.5))
                            .text_color(rgb(text_secondary()))
                            .hover(|el| el.bg(rgb(raised())).text_color(rgb(text())))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.files_navigate(host_id, side, full.clone());
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
            }
            crumbs = crumbs.child(div().flex_1()).child(
                icon_button(
                    SharedString::from(format!("files-{side_key}-edit-path")),
                    IconName::PencilLine,
                    "Type a path (Ctrl+L)",
                    24.,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(files) = this.files.get_mut(&host_id) {
                        files.active = side;
                        let path = files.pane(side).path.clone();
                        files.editing_path_cursor = path.len();
                        files.editing_path = Some((side, path));
                    }
                    cx.notify();
                })),
            );
            crumbs.into_any_element()
        };
        pane_el = pane_el.child(path_bar);

        // Column headers (click to sort). Modified/Permissions
        // columns yield to the name column on narrower windows —
        // a truncated-to-nothing name is worse than a hidden date.
        let show_modified = self.viewport_w >= breakpoints::MEDIUM;
        let show_permissions = self.viewport_w >= breakpoints::XL;
        let (sort, sort_desc) = pane
            .map(|p| (p.sort, p.sort_desc))
            .unwrap_or((SortKey::Name, false));
        let header_cell =
            |label: &'static str, key: SortKey, width: Option<f32>, cx: &mut Context<Self>| {
                let is_sorted = sort == key;
                div()
                    .id(SharedString::from(format!(
                        "files-sort-{side_key}-{}",
                        label.to_ascii_lowercase()
                    )))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!("Sort by {label}")))
                    .flex()
                    .items_center()
                    .gap(px(3.))
                    .when_some(width, |el, w| el.w(px(w)).flex_shrink_0())
                    .when(width.is_none(), |el| el.flex_1().min_w(px(0.)))
                    .cursor_pointer()
                    .text_size(px(11.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(if is_sorted { accent() } else { text_muted() }))
                    .hover(|el| el.text_color(rgb(text())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(files) = this.files.get_mut(&host_id) {
                            let pane = files.pane_mut(side);
                            if pane.sort == key {
                                pane.sort_desc = !pane.sort_desc;
                            } else {
                                pane.sort = key;
                                pane.sort_desc = false;
                            }
                        }
                        cx.notify();
                    }))
                    .child(label)
                    .when(is_sorted, |el| {
                        el.child(icon(
                            if sort_desc {
                                IconName::ArrowDown
                            } else {
                                IconName::ArrowUp
                            },
                            11.,
                            accent(),
                        ))
                    })
            };
        pane_el = pane_el.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py(px(5.))
                .bg(rgb(inset()))
                .border_y_1()
                .border_color(stroke())
                .child(div().w(px(18.)).flex_shrink_0())
                .child(header_cell("Name", SortKey::Name, None, cx))
                .child(header_cell("Size", SortKey::Size, Some(76.), cx))
                .when(show_modified, |el| {
                    el.child(header_cell("Modified", SortKey::Modified, Some(112.), cx))
                })
                .when(show_permissions, |el| {
                    el.child(
                        div()
                            .w(px(92.))
                            .flex_shrink_0()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(text_muted()))
                            .child("Permissions"),
                    )
                }),
        );

        // Rows / states.
        let body = self.files_pane_body(
            cx,
            host_id,
            side,
            connected,
            show_hidden,
            show_modified,
            show_permissions,
        );
        pane_el = pane_el.child(body);

        // Footer: selection summary + transfer action.
        let (total, selected_count, selected_bytes) = pane
            .map(|p| {
                let visible = p.visible(show_hidden);
                let selected: Vec<&FileEntry> = visible
                    .iter()
                    .filter(|e| p.selected.contains(&e.path))
                    .collect();
                (
                    visible.len(),
                    selected.len(),
                    selected.iter().map(|e| e.size).sum::<u64>(),
                )
            })
            .unwrap_or((0, 0, 0));
        let footer = div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .border_t_1()
            .border_color(stroke())
            .text_size(px(11.5))
            .text_color(rgb(text_muted()))
            .child(format!(
                "{total} items{}{}",
                if selected_count > 0 {
                    format!(
                        " · {selected_count} selected ({})",
                        format_size(selected_bytes)
                    )
                } else {
                    String::new()
                },
                pane.and_then(|p| p.cursor_entry(show_hidden))
                    .map(|e| format!(" · {}", e.permissions_string()))
                    .unwrap_or_default()
            ))
            .child(div().flex_1())
            .child(
                action_button(
                    SharedString::from(format!("files-{side_key}-transfer")),
                    match (side, kind) {
                        (PaneSide::Local, PaneKind::LocalFs) => IconName::HardDriveUpload,
                        (PaneSide::Remote, PaneKind::Remote) if peer_host.is_none() => {
                            IconName::HardDriveDownload
                        }
                        _ => IconName::ArrowRight,
                    },
                    match (side, kind, peer_host.is_some(), self.viewport_w < breakpoints::NARROW) {
                        (PaneSide::Local, PaneKind::LocalFs, _, false) => "Upload selected",
                        (PaneSide::Local, PaneKind::LocalFs, _, true) => "Upload",
                        (PaneSide::Remote, _, false, false) => "Download selected",
                        (PaneSide::Remote, _, false, true) => "Download",
                        (_, _, _, false) => "Send selected",
                        (_, _, _, true) => "Send",
                    },
                    ButtonVariant::Secondary,
                )
                .when(transfer_enabled, |el| {
                    el.on_click(cx.listener(move |this, _, _, cx| {
                        this.files_transfer_selected(host_id, side);
                        cx.notify();
                    }))
                })
                .when(!transfer_enabled, |el| el.opacity(0.45)),
            );
        pane_el.child(footer)
    }

    #[allow(clippy::too_many_arguments)]
    fn files_pane_body(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        side: PaneSide,
        connected: bool,
        show_hidden: bool,
        show_modified: bool,
        show_permissions: bool,
    ) -> gpui::Stateful<Div> {
        let files = self.files.get(&host_id);
        let pane = files.map(|f| f.pane(side));
        let active = files.is_some_and(|f| f.active == side);
        let side_key = side.key();

        let kind = files.map(|f| f.pane_kind(side)).unwrap_or(PaneKind::Remote);
        let connect_target = match side {
            PaneSide::Remote => host_id,
            PaneSide::Local => files.and_then(|f| f.peer.host_id()).unwrap_or(host_id),
        };
        // Disconnected remote pane: honest state, Connect action.
        if kind == PaneKind::Remote && !connected {
            let has_listing = pane.is_some_and(|p| p.loaded && !p.entries.is_empty());
            if !has_listing {
                return div()
                    .id(SharedString::from(format!(
                        "files-{side_key}-disconnected"
                    )))
                    .flex()
                    .flex_col()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .px_5()
                    .child(icon(IconName::Server, 34., text_faint()))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Not connected"),
                    )
                    .child(
                        div()
                            .max_w(px(340.))
                            .text_center()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .child(match side {
                                PaneSide::Remote => {
                                    "Connect to this host to browse its files over SFTP. The peer pane keeps working meanwhile."
                                }
                                PaneSide::Local => {
                                    "Connect to the peer server to browse its files over SFTP. Nothing connects automatically."
                                }
                            }),
                    )
                    .child(
                        action_button(
                            SharedString::from(format!("files-{side_key}-connect")),
                            IconName::SquareTerminal,
                            "Connect",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.connect_host(connect_target, window, cx);
                            cx.notify();
                        })),
                    );
            }
        }

        if let Some(error) = pane.and_then(|p| p.error.clone()) {
            return div()
                .id(SharedString::from(format!("files-{side_key}-error")))
                .flex()
                .flex_col()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_3()
                .px_5()
                .child(icon(IconName::TriangleAlert, 30., danger()))
                .child(
                    div()
                        .max_w(px(380.))
                        .text_center()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_secondary()))
                        .child(error),
                )
                .child(
                    action_button(
                        SharedString::from(format!("files-{side_key}-retry")),
                        IconName::RefreshCw,
                        "Retry",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.files_refresh(host_id, side);
                        cx.notify();
                    })),
                );
        }

        let visible = pane.map(|p| p.visible(show_hidden)).unwrap_or_default();
        if visible.is_empty() {
            let loading = pane.is_some_and(|p| p.loading);
            return div()
                .id(SharedString::from(format!("files-{side_key}-empty")))
                .flex()
                .flex_col()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_2()
                .px_5()
                .child(icon(
                    if loading {
                        IconName::RefreshCw
                    } else {
                        IconName::FolderOpen
                    },
                    30.,
                    text_faint(),
                ))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .child(if loading {
                            "Loading…"
                        } else if show_hidden {
                            "This folder is empty"
                        } else {
                            "This folder is empty (hidden files are not shown)"
                        }),
                );
        }

        let cursor = pane.map(|p| p.cursor).unwrap_or(0);
        let selected: HashSet<String> = pane.map(|p| p.selected.clone()).unwrap_or_default();
        let mut list = div().flex().flex_col().py(px(4.));
        if kind == PaneKind::Remote && !connected {
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .mx_3()
                    .mb_2()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(warning(), 0.12))
                    .border_1()
                    .border_color(tint(warning(), 0.4))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text()))
                    .child(icon(IconName::TriangleAlert, 14., warning()))
                    .child(
                        "Disconnected — showing the last listing. Reconnect to browse or transfer.",
                    ),
            );
        }
        // Render window (audit section 2.4): at most 300 rows around
        // the cursor, however large the directory. Keyboard/mouse
        // selection still operate on the full visible list.
        const MAX_FILE_ROWS: usize = 300;
        let window_start = cursor
            .saturating_sub(MAX_FILE_ROWS / 2)
            .min(visible.len().saturating_sub(MAX_FILE_ROWS));
        let window_end = (window_start + MAX_FILE_ROWS).min(visible.len());
        if window_start > 0 {
            list = list.child(
                div()
                    .px_3()
                    .py_1()
                    .text_size(px(11.))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "… {window_start} entries above (arrow keys move the window)"
                    )),
            );
        }
        // Selected paths in visible order, computed once (was
        // O(rows x selected) recomputed per row).
        let selected_paths: Vec<String> = if selected.len() > 1 {
            visible
                .iter()
                .filter(|e| selected.contains(&e.path))
                .map(|e| e.path.clone())
                .collect()
        } else {
            Vec::new()
        };
        for (index, entry) in visible
            .iter()
            .enumerate()
            .take(window_end)
            .skip(window_start)
        {
            let is_cursor = index == cursor;
            let is_selected = selected.contains(&entry.path);
            let (entry_ic, entry_color) = entry_icon(entry);
            let entry_clone = entry.clone();
            let entry_menu = entry.clone();
            let drag_paths: Vec<String> = if is_selected && selected.len() > 1 {
                selected_paths.clone()
            } else {
                vec![entry.path.clone()]
            };
            let drag_label = if drag_paths.len() == 1 {
                entry.name.clone()
            } else {
                format!("{} items", drag_paths.len())
            };
            let row = div()
                .id(SharedString::from(format!("files-row-{side_key}-{index}")))
                .role(Role::ListItem)
                .aria_label(SharedString::from(format!(
                    "{}{}",
                    entry.name,
                    if entry.is_dir() { ", folder" } else { "" }
                )))
                .flex()
                .items_center()
                .gap_3()
                .mx(px(6.))
                .px_2()
                .py(px(5.))
                .rounded(px(7.))
                .cursor_pointer()
                .text_size(px(12.5))
                .when(is_selected, |el| el.bg(selection()))
                .when(is_cursor && active, |el| {
                    el.border_1().border_color(tint(accent(), 0.65))
                })
                .when(is_cursor && !active, |el| {
                    el.border_1().border_color(stroke())
                })
                .when(!is_cursor, |el| el.border_1().border_color(rgb(surface())))
                .hover(|el| el.bg(hover()))
                .on_click(cx.listener(move |this, event: &gpui::ClickEvent, _, cx| {
                    let entry = entry_clone.clone();
                    if let Some(files) = this.files.get_mut(&host_id) {
                        files.active = side;
                        let show_hidden = files.show_hidden;
                        let pane = files.pane_mut(side);
                        let visible = pane.visible(show_hidden);
                        let Some(index) = visible.iter().position(|e| e.path == entry.path) else {
                            return;
                        };
                        pane.cursor = index;
                        let mods = event.modifiers();
                        if mods.control || mods.platform {
                            if !pane.selected.remove(&entry.path) {
                                pane.selected.insert(entry.path.clone());
                            }
                            pane.anchor = Some(index);
                        } else if mods.shift {
                            let anchor = *pane.anchor.get_or_insert(index);
                            let (lo, hi) = if anchor <= index {
                                (anchor, index)
                            } else {
                                (index, anchor)
                            };
                            pane.selected =
                                visible[lo..=hi].iter().map(|e| e.path.clone()).collect();
                        } else {
                            pane.anchor = Some(index);
                            pane.selected.clear();
                            pane.selected.insert(entry.path.clone());
                        }
                    }
                    if event.click_count() >= 2 {
                        this.files_open_entry(host_id, side, &entry);
                    }
                    cx.notify();
                }))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                        let (path, name, is_dir) = (
                            entry_menu.path.clone(),
                            entry_menu.name.clone(),
                            entry_menu.is_dir(),
                        );
                        if let Some(files) = this.files.get_mut(&host_id) {
                            files.active = side;
                            let pane = files.pane_mut(side);
                            if !pane.selected.contains(&path) {
                                pane.selected.clear();
                                pane.selected.insert(path.clone());
                            }
                        }
                        this.files_dialog = Some(FilesDialog::ContextMenu {
                            host_id,
                            side,
                            path,
                            name,
                            is_dir,
                            x: event.position.x.as_f32(),
                            y: event.position.y.as_f32(),
                        });
                        cx.notify();
                    }),
                )
                .on_drag(
                    DraggedFiles {
                        host_id,
                        side,
                        paths: drag_paths,
                        label: drag_label,
                    },
                    |dragged, _, _, cx| {
                        cx.new(|_| DragGhost {
                            label: dragged.label.clone(),
                        })
                    },
                )
                .child(icon(entry_ic, 16., entry_color))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.))
                        .child(
                            div()
                                .truncate()
                                .text_color(rgb(if entry.is_hidden() {
                                    text_muted()
                                } else {
                                    text()
                                }))
                                .child(entry.name.clone()),
                        )
                        .when_some(entry.link_target.clone(), |el, target| {
                            el.child(
                                div()
                                    .truncate()
                                    .text_size(px(11.))
                                    .text_color(rgb(text_faint()))
                                    .child(format!("→ {target}")),
                            )
                        }),
                )
                .child(
                    div()
                        .w(px(76.))
                        .flex_shrink_0()
                        .text_right()
                        .font_family(MONO_FONT)
                        .text_size(px(11.5))
                        .text_color(rgb(text_muted()))
                        .child(if entry.is_dir() {
                            "—".to_string()
                        } else {
                            format_size(entry.size)
                        }),
                )
                .when(show_modified, |el| {
                    el.child(
                        div()
                            .w(px(112.))
                            .flex_shrink_0()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .child(fmt_modified(entry.modified_unix)),
                    )
                })
                .when(show_permissions, |el| {
                    el.child(
                        div()
                            .w(px(92.))
                            .flex_shrink_0()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .child(entry.permissions_string()),
                    )
                });
            list = list.child(row);
        }
        if window_end < visible.len() {
            list = list.child(
                div()
                    .px_3()
                    .py_1()
                    .text_size(px(11.))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "… {} entries below (arrow keys move the window)",
                        visible.len() - window_end
                    )),
            );
        }
        div()
            .id(SharedString::from(format!("files-{side_key}-body")))
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .child(scroll_area(
                &self.scroll_state(&format!("files-list-{side_key}")),
                div().flex_1().min_h(px(0.)),
                list,
            ))
    }

    fn transfer_queue(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let jobs: Vec<&TransferJob> = self
            .transfer_jobs
            .iter()
            .filter(|j| j.host_id == host_id)
            .collect();
        if jobs.is_empty() {
            return div()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(radius::PANEL))
                .bg(rgb(surface()))
                .border_1()
                .border_color(stroke())
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_faint()))
                .child(icon(IconName::ListChecks, 14., text_faint()))
                .child(
                    "Transfer queue is empty — select files and press F5, use the upload/download buttons, or drag between panes.",
                );
        }
        let mut queue = div()
            .flex()
            .flex_col()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::PANEL))
            .bg(rgb(surface()))
            .border_1()
            .border_color(stroke());
        queue = queue.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(icon(IconName::ListChecks, 14., accent()))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Transfers"),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(rgb(text_faint()))
                        .child(format!(
                            "{} active",
                            jobs.iter().filter(|j| j.is_active()).count()
                        )),
                ),
        );
        for job in jobs.iter().rev().take(4) {
            queue = queue.child(self.transfer_job_row(cx, job));
        }
        queue
    }

    fn transfer_job_row(&self, cx: &mut Context<Self>, job: &TransferJob) -> Div {
        let job_id = job.id;
        let (state_label, state_color) = match job.state {
            JobState::Running => ("Transferring", accent()),
            JobState::Paused => ("Paused", warning()),
            JobState::Done => ("Done", success()),
            JobState::Cancelled => ("Cancelled", warning()),
            JobState::Failed => ("Failed", danger()),
        };
        let fraction = job
            .progress
            .as_ref()
            .map(|p| {
                if p.bytes_total == 0 {
                    1.0
                } else {
                    (p.bytes_done as f32 / p.bytes_total as f32).clamp(0.0, 1.0)
                }
            })
            .unwrap_or(0.0);
        let detail = match (&job.progress, &job.summary) {
            (_, Some(summary)) if !job.is_active() => summary.clone(),
            (Some(p), _) => {
                let eta = if job.speed_bps > 1.0 && p.bytes_total > p.bytes_done {
                    let secs = ((p.bytes_total - p.bytes_done) as f64 / job.speed_bps) as u64;
                    format!(" · {} left", fmt_duration(secs))
                } else {
                    String::new()
                };
                format!(
                    "{} · file {}/{} · {} of {} · {}{}",
                    p.current_file,
                    (p.files_done + 1).min(p.files_total.max(1)),
                    p.files_total,
                    format_size(p.bytes_done),
                    format_size(p.bytes_total),
                    format_rate(job.speed_bps),
                    eta
                )
            }
            (None, _) => "Planning…".to_string(),
        };
        let mut row = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .px_2()
            .py(px(6.))
            .rounded(px(8.))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(
                        match job.direction {
                            Direction::Upload => IconName::HardDriveUpload,
                            Direction::Download => IconName::HardDriveDownload,
                            Direction::RemoteToRemote => IconName::Waypoints,
                        },
                        15.,
                        state_color,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .child(format!("{} · {}", job.host_name, job.label)),
                    )
                    .child(chip(state_label, state_color)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(meter(fraction, state_color, px(220.)))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .child(detail),
                    ),
            );
        if job.is_active() {
            let paused = job.state == JobState::Paused;
            row = row.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        tool_button(
                            ("transfer-pause", job_id as usize),
                            if paused {
                                IconName::Play
                            } else {
                                IconName::Pause
                            },
                            if paused { "Resume" } else { "Pause" },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(job) =
                                this.transfer_jobs.iter_mut().find(|j| j.id == job_id)
                            {
                                if job.control.is_paused() {
                                    job.control.resume();
                                    job.state = JobState::Running;
                                } else {
                                    job.control.pause();
                                    job.state = JobState::Paused;
                                }
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            ("transfer-cancel", job_id as usize),
                            IconName::X,
                            "Cancel (partial files kept for resume)",
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(job) =
                                this.transfer_jobs.iter_mut().find(|j| j.id == job_id)
                            {
                                job.control.cancel();
                            }
                            cx.notify();
                        })),
                    ),
            );
        }
        if !job.errors.is_empty() {
            for error in job.errors.iter().take(3) {
                row = row.child(
                    div()
                        .flex()
                        .items_start()
                        .gap_2()
                        .text_size(px(11.5))
                        .text_color(rgb(danger()))
                        .child(icon(IconName::TriangleAlert, 13., danger()))
                        .child(div().flex_1().min_w(px(0.)).child(error.clone())),
                );
            }
        }
        row
    }

    // ---------- dialogs ----------

    fn files_dialog_shell(&self, title: &str, body: Div, actions: Div) -> Div {
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(scrim())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .w(px(460.))
                    .p_5()
                    .rounded(px(radius::PANEL))
                    .bg(rgb(popover()))
                    .border_1()
                    .border_color(stroke_strong())
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title.to_string()),
                    )
                    .child(body)
                    .child(actions),
            )
    }

    fn files_text_input(
        &self,
        id: &'static str,
        label: &'static str,
        value: &str,
        placeholder_text: &str,
        cursor: usize,
    ) -> gpui::Stateful<Div> {
        div()
            .id(id)
            .role(Role::TextInput)
            .aria_label(label)
            .flex()
            .items_center()
            .px_3()
            .py(px(8.))
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(tint(accent(), 0.55))
            .text_size(px(13.))
            .font_family(MONO_FONT)
            .cursor_text()
            .child(div().flex_1().min_w(px(0.)).child(input_text(
                value,
                placeholder_text,
                Some(cursor),
            )))
    }

    pub(crate) fn files_dialog_view(&self, cx: &mut Context<Self>) -> Option<Div> {
        // Conflict prompt first: a transfer is waiting on it.
        if let Some(pending) = &self.pending_conflict {
            return Some(self.conflict_dialog(cx, pending));
        }
        let dialog = self.files_dialog.as_ref()?;
        match dialog {
            FilesDialog::NewFolder {
                side,
                input,
                cursor,
                error,
                ..
            } => {
                let body = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_secondary()))
                            .child(match side {
                                PaneSide::Local => {
                                    "Create a folder in the current local directory."
                                }
                                PaneSide::Remote => {
                                    "Create a folder in the current remote directory."
                                }
                            }),
                    )
                    .child(self.files_text_input(
                        "files-new-folder-input",
                        "Folder name",
                        input,
                        "Folder name",
                        *cursor,
                    ))
                    .when_some(error.clone(), |el, error| {
                        el.child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(danger()))
                                .child(error),
                        )
                    });
                let actions = div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        action_button(
                            "files-dialog-cancel",
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.files_dialog = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "files-dialog-create",
                            IconName::FolderPlus,
                            "Create folder",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.submit_files_dialog();
                            cx.notify();
                        })),
                    );
                Some(self.files_dialog_shell("New folder", body, actions))
            }
            FilesDialog::Rename {
                input,
                cursor,
                error,
                ..
            } => {
                let body = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(self.files_text_input(
                        "files-rename-input",
                        "New name",
                        input,
                        "New name",
                        *cursor,
                    ))
                    .when_some(error.clone(), |el, error| {
                        el.child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(danger()))
                                .child(error),
                        )
                    });
                let actions = div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        action_button(
                            "files-dialog-cancel",
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.files_dialog = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "files-dialog-rename",
                            IconName::Pencil,
                            "Rename",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.submit_files_dialog();
                            cx.notify();
                        })),
                    );
                Some(self.files_dialog_shell("Rename", body, actions))
            }
            FilesDialog::Chmod {
                host_id,
                name,
                input,
                cursor,
                error,
                side,
                ..
            } => {
                let mode = veyhost_sftp::parse_octal_mode(input).ok();
                let preview = mode
                    .map(|m| {
                        format!(
                            "{}  ({:03o})",
                            veyhost_sftp::format_permissions(Some(m), EntryKind::File),
                            m & 0o7777
                        )
                    })
                    .unwrap_or_else(|| "Enter 3–4 octal digits".into());
                let body = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_secondary()))
                            .child(format!(
                                "Permissions for {name} ({}). Octal, e.g. 755 for a folder, 644 for a file.",
                                self.files_pane_where(*host_id, *side)
                            )),
                    )
                    .child(self.files_text_input(
                        "files-chmod-input",
                        "Octal permissions",
                        input,
                        "755",
                        *cursor,
                    ))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .font_family(MONO_FONT)
                            .text_color(rgb(text_muted()))
                            .child(preview),
                    )
                    .when_some(error.clone(), |el, error| {
                        el.child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(danger()))
                                .child(error),
                        )
                    });
                let actions = div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        action_button(
                            "files-dialog-cancel",
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.files_dialog = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "files-dialog-chmod",
                            IconName::ShieldCheck,
                            "Apply permissions",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.submit_files_dialog();
                            cx.notify();
                        })),
                    );
                Some(self.files_dialog_shell("Permissions", body, actions))
            }
            FilesDialog::Delete {
                host_id,
                side,
                targets,
            } => {
                let where_text = self.files_pane_where(*host_id, *side);
                let mut list = div().flex().flex_col().gap(px(2.));
                for (_, name, is_dir) in targets.iter().take(8) {
                    list = list.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .text_size(px(12.5))
                            .font_family(MONO_FONT)
                            .child(icon(
                                if *is_dir {
                                    IconName::Folder
                                } else {
                                    IconName::File
                                },
                                14.,
                                danger(),
                            ))
                            .child(name.clone()),
                    );
                }
                if targets.len() > 8 {
                    list = list.child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .child(format!("…and {} more", targets.len() - 8)),
                    );
                }
                let body = div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_secondary()))
                            .child(format!(
                                "Permanently delete {} item{} from {where_text}? Folders are deleted with everything inside them. This cannot be undone.",
                                targets.len(),
                                if targets.len() == 1 { "" } else { "s" }
                            )),
                    )
                    .child(list);
                let actions = div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        action_button(
                            "files-dialog-cancel",
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.files_dialog = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "files-dialog-delete",
                            IconName::Trash,
                            "Delete permanently",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.submit_files_dialog();
                            cx.notify();
                        })),
                    );
                Some(self.files_dialog_shell("Delete", body, actions))
            }
            FilesDialog::ContextMenu {
                host_id,
                side,
                path,
                name,
                is_dir,
                x,
                y,
            } => Some(self.files_context_menu(
                cx,
                *host_id,
                *side,
                path.clone(),
                name.clone(),
                *is_dir,
                *x,
                *y,
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn files_context_menu(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        side: PaneSide,
        path: String,
        name: String,
        is_dir: bool,
        x: f32,
        y: f32,
    ) -> Div {
        let kind = self
            .files
            .get(&host_id)
            .map(|f| f.pane_kind(side))
            .unwrap_or(PaneKind::Remote);
        let peer_is_host = self
            .files
            .get(&host_id)
            .is_some_and(|f| f.peer.host_id().is_some());
        let item =
            |id: &'static str,
             ic: IconName,
             label: String,
             destructive: bool,
             cx: &mut Context<Self>,
             action: fn(&mut Shell, &mut Context<Shell>, Uuid, PaneSide, &str, bool)| {
                let path = path.clone();
                div()
                    .id(id)
                    .role(Role::Button)
                    .aria_label(SharedString::from(label.clone()))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py(px(7.))
                    .rounded(px(7.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .text_color(rgb(if destructive { danger() } else { text() }))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.files_dialog = None;
                        action(this, cx, host_id, side, &path, is_dir);
                        cx.notify();
                    }))
                    .child(icon(
                        ic,
                        14.,
                        if destructive {
                            danger()
                        } else {
                            text_secondary()
                        },
                    ))
                    .child(label)
            };
        div()
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.files_dialog = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .absolute()
                    .left(px(x.min(self.viewport_w - 250.)))
                    .top(px(y))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .w(px(240.))
                    .p(px(6.))
                    .rounded(px(radius::PANEL))
                    .bg(rgb(popover()))
                    .border_1()
                    .border_color(stroke_strong())
                    .child(
                        div()
                            .px_3()
                            .py(px(5.))
                            .text_size(px(11.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(name),
                    )
                    .child(item(
                        "files-menu-open",
                        if is_dir {
                            IconName::FolderOpen
                        } else {
                            IconName::PencilLine
                        },
                        if is_dir {
                            "Open folder".into()
                        } else if kind == PaneKind::Remote {
                            "Edit in system editor".into()
                        } else {
                            "Open".into()
                        },
                        false,
                        cx,
                        |this, _, host_id, side, path, is_dir| {
                            if is_dir {
                                this.files_navigate(host_id, side, path.to_string());
                            } else if let Some(entry) = this.files.get(&host_id).and_then(|f| {
                                f.pane(side)
                                    .entries
                                    .iter()
                                    .find(|e| e.path == path)
                                    .cloned()
                            }) {
                                this.files_open_entry(host_id, side, &entry);
                            }
                        },
                    ))
                    .when(kind == PaneKind::Remote && !is_dir, |el| {
                        el.child(item(
                            "files-menu-edit-in-app",
                            IconName::FileCode,
                            "Edit in app".into(),
                            false,
                            cx,
                            |this, _, host_id, side, path, _| {
                                if let Some(entry) = this.files.get(&host_id).and_then(|f| {
                                    f.pane(side)
                                        .entries
                                        .iter()
                                        .find(|e| e.path == path)
                                        .cloned()
                                }) {
                                    this.editor_open(host_id, side, &entry);
                                }
                            },
                        ))
                    })
                    .child(item(
                        "files-menu-transfer",
                        match (side, peer_is_host) {
                            (_, true) => IconName::Waypoints,
                            (PaneSide::Local, false) => IconName::HardDriveUpload,
                            (PaneSide::Remote, false) => IconName::HardDriveDownload,
                        },
                        match (side, peer_is_host) {
                            (_, true) => "Send selected to other server".into(),
                            (PaneSide::Local, false) => "Upload selected".into(),
                            (PaneSide::Remote, false) => "Download selected".into(),
                        },
                        false,
                        cx,
                        |this, _, host_id, side, _, _| this.files_transfer_selected(host_id, side),
                    ))
                    .child(item(
                        "files-menu-rename",
                        IconName::Pencil,
                        "Rename…".into(),
                        false,
                        cx,
                        |this, _, host_id, side, path, _| {
                            this.files_ask_rename_path(host_id, side, Some(path))
                        },
                    ))
                    .child(item(
                        "files-menu-chmod",
                        IconName::ShieldCheck,
                        "Permissions…".into(),
                        false,
                        cx,
                        |this, _, host_id, side, path, _| {
                            this.files_ask_chmod_path(host_id, side, Some(path))
                        },
                    ))
                    .when(kind == PaneKind::Remote, |el| {
                        el.child(item(
                            "files-menu-preview",
                            IconName::Eye,
                            if is_dir {
                                "Disk usage".into()
                            } else {
                                "Preview (first 64 KiB)".into()
                            },
                            false,
                            cx,
                            |this, _, host_id, _, path, is_dir| {
                                this.files_tool(host_id, path, is_dir, "preview")
                            },
                        ))
                        .child(item(
                            "files-menu-archive",
                            IconName::FileArchive,
                            "Archive (.tar.gz)".into(),
                            false,
                            cx,
                            |this, _, host_id, _, path, is_dir| {
                                this.files_tool(host_id, path, is_dir, "archive")
                            },
                        ))
                        .when(
                            !is_dir
                                && (path.ends_with(".tar.gz")
                                    || path.ends_with(".tgz")
                                    || path.ends_with(".zip")),
                            |el| {
                                el.child(item(
                                    "files-menu-extract",
                                    IconName::FolderOpen,
                                    "Extract here".into(),
                                    false,
                                    cx,
                                    |this, _, host_id, _, path, is_dir| {
                                        this.files_tool(host_id, path, is_dir, "extract")
                                    },
                                ))
                            },
                        )
                        .child(item(
                            "files-menu-search-name",
                            IconName::Search,
                            "Search this name under parent".into(),
                            false,
                            cx,
                            |this, _, host_id, _, path, is_dir| {
                                this.files_tool(host_id, path, is_dir, "search")
                            },
                        ))
                    })
                    .child(item(
                        "files-menu-copy-path",
                        IconName::Copy,
                        "Copy path".into(),
                        false,
                        cx,
                        |this, cx, _, _, path, _| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                path.to_string(),
                            ));
                            this.status_message = Some(format!("Copied path {path}"));
                        },
                    ))
                    .child(item(
                        "files-menu-delete",
                        IconName::Trash,
                        "Delete…".into(),
                        true,
                        cx,
                        |this, _, host_id, side, _, _| this.files_ask_delete(host_id, side),
                    )),
            )
    }

    fn conflict_dialog(&self, cx: &mut Context<Self>, pending: &PendingConflict) -> Div {
        let info = &pending.info;
        let can_resume = info.dest_size > 0 && info.dest_size < info.source_size;
        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_secondary()))
                    .child(format!(
                        "{} already exists at the destination ({} there, {} to transfer). What should happen?",
                        info.file_name,
                        format_size(info.dest_size),
                        format_size(info.source_size)
                    )),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .font_family(MONO_FONT)
                    .text_color(rgb(text_muted()))
                    .child(info.dest_path.clone()),
            );
        if let Some(input) = &pending.rename_input {
            body = body
                .child(self.files_text_input(
                    "files-conflict-rename-input",
                    "New name",
                    input,
                    "New name",
                    pending.rename_cursor,
                ))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child("Enter to transfer under this name · Esc back"),
                );
        } else {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("conflict-apply-all")
                            .role(Role::CheckBox)
                            .aria_toggled(if pending.apply_all {
                                gpui::Toggled::True
                            } else {
                                gpui::Toggled::False
                            })
                            .aria_label("Apply to all remaining conflicts in this transfer")
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(18.))
                            .rounded(px(5.))
                            .border_1()
                            .border_color(stroke_strong())
                            .cursor_pointer()
                            .when(pending.apply_all, |el| {
                                el.bg(rgb(accent_deep())).child(icon(
                                    IconName::Check,
                                    12.,
                                    on_accent(),
                                ))
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(pending) = &mut this.pending_conflict {
                                    pending.apply_all = !pending.apply_all;
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_secondary()))
                            .child("Apply to all remaining conflicts in this transfer"),
                    ),
            );
        }
        let mut actions = div().flex().flex_wrap().justify_end().gap_2();
        if pending.rename_input.is_none() {
            actions = actions
                .child(
                    action_button(
                        "conflict-skip",
                        IconName::X,
                        "Skip (Enter)",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.decide_conflict(ConflictDecision::Skip);
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "conflict-rename",
                        IconName::Pencil,
                        "Rename…",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(pending) = &mut this.pending_conflict {
                            let name = pending.info.file_name.clone();
                            pending.rename_cursor = name.len();
                            pending.rename_input = Some(name);
                        }
                        cx.notify();
                    })),
                );
            if can_resume {
                actions = actions.child(
                    action_button(
                        "conflict-resume",
                        IconName::Play,
                        "Resume from partial",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.decide_conflict(ConflictDecision::Resume);
                        cx.notify();
                    })),
                );
            }
            actions = actions.child(
                action_button(
                    "conflict-overwrite",
                    IconName::RefreshCw,
                    "Overwrite",
                    ButtonVariant::Danger,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.decide_conflict(ConflictDecision::Overwrite);
                    cx.notify();
                })),
            );
        } else {
            actions = actions.child(
                action_button(
                    "conflict-rename-apply",
                    IconName::Check,
                    "Transfer with this name",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.files_dialog_on_key("enter", false);
                    cx.notify();
                })),
            );
        }
        self.files_dialog_shell("File already exists", body, actions)
    }
}

fn fmt_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_tabs_are_stable_and_round_trip_keys() {
        let labels: Vec<&str> = FilesSubTab::ALL.iter().map(|t| t.label()).collect();
        assert_eq!(labels, ["SFTP", "Git", "Editor"]);
        for tab in FilesSubTab::ALL {
            assert_eq!(FilesSubTab::from_key(tab.key()), Some(tab));
        }
        assert_eq!(FilesSubTab::from_key("nope"), None);
        assert_eq!(FilesSubTab::default(), FilesSubTab::Sftp);
    }

    #[test]
    fn peer_cannot_be_the_host_itself() {
        let host = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert!(PeerRef::Local.is_valid_for(host));
        assert!(PeerRef::Host(other).is_valid_for(host));
        assert!(!PeerRef::Host(host).is_valid_for(host));
    }

    #[test]
    fn pane_kind_and_state_follow_peer_pick() {
        let mut files = HostFiles::new();
        files.local.path = "/home/me".into();
        assert_eq!(files.pane_kind(PaneSide::Local), PaneKind::LocalFs);
        assert_eq!(files.pane(PaneSide::Local).path, "/home/me");

        files.peer = PeerRef::Host(Uuid::new_v4());
        files.peer_pane.path = "/srv".into();
        assert_eq!(files.pane_kind(PaneSide::Local), PaneKind::Remote);
        assert_eq!(files.pane(PaneSide::Local).path, "/srv");
        // Local state survives the round-trip to a peer.
        files.peer = PeerRef::Local;
        assert_eq!(files.pane(PaneSide::Local).path, "/home/me");
        assert_eq!(files.pane_kind(PaneSide::Remote), PaneKind::Remote);
    }
}
