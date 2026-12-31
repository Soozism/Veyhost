//! Files / Editor sub-tab (issue #123): a lightweight in-app
//! code editor for remote files, opened over SFTP, with the
//! VS Code basics: multiple tabs, selection, undo/redo,
//! find/replace, go-to-line, line operations, comment toggle,
//! explorer new/rename/delete with a context menu, breadcrumbs,
//! dirty indicators, save-all, optional word wrap and minimap.
//!
//! Everything heavy is deliberately absent: the buffer,
//! highlighting and size guard live in `veyhost_sftp::editor`
//! (a `String`, a saved snapshot, diff-based undo, a per-line
//! tokenizer — no new dependencies), loading/saving ride the
//! session worker like every other SFTP operation, and
//! rendering is windowed (only the lines near the scroll
//! offset become elements, so a 20 000-line file costs the
//! same frame as a 20-line one). Keyboard lives in
//! `editor_keys.rs`, tabs/find/minimap chrome in
//! `editor_chrome.rs`.
//!
//! Honest limits, also stated in the UI: files up to 1 MiB /
//! 20 000 lines, UTF-8 text only, basic per-line highlighting
//! (block comments spanning lines are not tracked). The
//! system-editor flow stays available next to it for
//! anything bigger.

use gpui::{
    Context, Div, FontWeight, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Rgba,
    Role, SharedString, Window, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_sftp::editor::{EditorBuffer, Language, TokenKind, check_editor_size, highlight_line};
use veyhost_sftp::{FileEntry, format_size};

use crate::components::*;
use crate::files::{FilesSubTab, HostFiles, PaneKind, PaneSide};
use crate::shell::Shell;
use crate::theme::*;
use crate::workspace_ui::*;

/// Editor line height / font size. Fixed metrics are what make
/// windowed rendering and click-to-cursor arithmetic possible
/// without measuring text.
pub(crate) const LINE_H: f32 = 18.0;
const FONT_PX: f32 = 12.5;
/// Lines rendered around the scroll offset. The viewport shows
/// ~40; 160 covers fast scrolling without rebuilding per pixel.
const RENDER_LINES: usize = 160;
/// Gutter (line numbers) width; click math depends on it.
const GUTTER_W: f32 = 52.0;

/// Advance width of the mono font at [`FONT_PX`], per platform
/// font (Cascadia Code ≈ 0.55 em, DejaVu Sans Mono ≈ 0.602 em).
/// Only used to map clicks to columns — an approximation that
/// lands within a character, never for layout.
#[cfg(target_os = "windows")]
const CHAR_W: f32 = FONT_PX * 0.55;
#[cfg(not(target_os = "windows"))]
const CHAR_W: f32 = FONT_PX * 0.602;

/// What the user asked to do while a document is dirty; the
/// discard banner confirms before any of these run.
#[derive(Clone, Copy)]
pub(crate) enum EditorPending {
    Reload,
    CloseTab(usize),
}

/// Sidebar section inside Editor (VS Code-like): file explorer
/// or source control (Git).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum EditorPanel {
    #[default]
    Explorer,
    Git,
}

/// One open document (one editor tab). The document belongs
/// to a pane side: the workspace host's own remote pane, or
/// the peer server's pane (issue #124) — saves ride that
/// side's session.
pub(crate) struct EditorDocument {
    pub open_path: String,
    pub side: PaneSide,
    pub buffer: Option<EditorBuffer>,
    pub language: Language,
    pub loading: bool,
    pub saving: bool,
    /// Exact text sent by the in-flight save, so completion
    /// marks the snapshot as what landed on disk even if the
    /// user kept typing.
    pub saving_text: Option<String>,
    pub load_op: u64,
    pub save_op: u64,
    pub error: Option<String>,
    pub notice: Option<String>,
}

impl EditorDocument {
    fn new(open_path: String, side: PaneSide) -> Self {
        Self {
            language: Language::detect(&open_path),
            open_path,
            side,
            buffer: None,
            loading: false,
            saving: false,
            saving_text: None,
            load_op: 0,
            save_op: 0,
            error: None,
            notice: None,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.buffer.as_ref().is_some_and(|b| b.is_dirty())
    }

    pub fn name(&self) -> String {
        veyhost_sftp::base_name_remote(&self.open_path)
    }
}

/// Inline explorer prompt (VS Code style): new file/folder,
/// rename, or delete confirmation, typed in the sidebar.
#[derive(Clone)]
pub(crate) enum EditorPromptKind {
    NewFile {
        dir: String,
    },
    NewFolder {
        dir: String,
    },
    Rename {
        path: String,
        is_dir: bool,
    },
    Delete {
        path: String,
        name: String,
        is_dir: bool,
    },
}

#[derive(Clone)]
pub(crate) struct EditorPrompt {
    pub kind: EditorPromptKind,
    pub input: String,
    pub cursor: usize,
    pub error: Option<String>,
}

/// Explorer right-click menu (position in window coords).
#[derive(Clone)]
pub(crate) struct EditorContextMenu {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub x: f32,
    pub y: f32,
}

/// A filesystem mutation the editor started; its completion
/// (routed through `on_files_op_done`) opens/renames/closes
/// the matching tab.
#[derive(Clone)]
pub(crate) enum EditorFsPending {
    CreateOpen { path: String },
    Rename { old: String, new: String },
    Delete { path: String },
}

/// Editor sub-tab state, per host workspace.
#[derive(Default)]
pub(crate) struct EditorTabState {
    pub panel: EditorPanel,
    /// Opened workspace directory on the server (explorer root).
    pub workspace_dir: Option<String>,
    /// Path typed to open a single file or a directory.
    pub path_input: String,
    pub path_cursor: usize,
    pub path_focused: bool,
    /// Open-button stat in flight (typed path kind unknown).
    pub open_op: u64,
    pub resolving: bool,
    /// Open documents (tabs) and the active one.
    pub docs: Vec<EditorDocument>,
    pub active: usize,
    /// Workspace-level error (open/resolve failures with no
    /// document to attach to).
    pub error: Option<String>,
    pub pending: Option<EditorPending>,
    /// Last file opened in the *system* editor from here
    /// (the pre-#123 shell state, kept for the empty state).
    pub last_system_path: Option<String>,
    // Find / replace bar.
    pub find_open: bool,
    pub find_query: String,
    pub find_cursor: usize,
    pub find_focused: bool,
    pub replace_query: String,
    pub replace_cursor: usize,
    pub replace_focused: bool,
    pub find_case: bool,
    /// `(current, total)` of the last find, for "3 of 12".
    pub find_status: Option<(usize, usize)>,
    // Go-to-line bar (Ctrl+G).
    pub goto_open: bool,
    pub goto_input: String,
    pub goto_cursor: usize,
    // View options (Alt+Z wrap, minimap toggle).
    pub word_wrap: bool,
    pub minimap: bool,
    // Explorer prompt / context menu / pending mutation.
    pub prompt: Option<EditorPrompt>,
    pub context_menu: Option<EditorContextMenu>,
    pub pending_fs: Option<EditorFsPending>,
    /// Mouse selection drag in flight on the code surface.
    pub drag_selecting: bool,
}

impl EditorTabState {
    pub fn active_doc(&self) -> Option<&EditorDocument> {
        self.docs.get(self.active)
    }

    pub fn active_doc_mut(&mut self) -> Option<&mut EditorDocument> {
        self.docs.get_mut(self.active)
    }

    /// Active document dirty (header/save state).
    pub fn is_dirty(&self) -> bool {
        self.active_doc().is_some_and(|d| d.is_dirty())
    }

    pub fn any_dirty(&self) -> bool {
        self.docs.iter().any(|d| d.is_dirty())
    }

    pub fn doc_index(&self, path: &str, side: PaneSide) -> Option<usize> {
        self.docs
            .iter()
            .position(|d| d.open_path == path && d.side == side)
    }
}

fn token_color(kind: TokenKind) -> u32 {
    match kind {
        TokenKind::Plain => text(),
        TokenKind::Keyword => accent(),
        TokenKind::Str => success(),
        TokenKind::Number => warning(),
        TokenKind::Comment => text_faint(),
        TokenKind::Type => info(),
        TokenKind::Property => cpu(),
        TokenKind::Variable => memory(),
        TokenKind::Heading => accent(),
    }
}

/// Display form of a line: tabs expand to the next multiple
/// of four columns so GPUI text layout stays predictable.
/// Returns the display text plus, for each display char, the
/// byte offset it came from in the original line (the caret
/// split and click mapping both need the way back).
fn expand_tabs(line: &str) -> String {
    if !line.contains('\t') {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut col = 0usize;
    for c in line.chars() {
        if c == '\t' {
            let spaces = 4 - (col % 4);
            out.push_str(&" ".repeat(spaces));
            col += spaces;
        } else {
            out.push(c);
            col += 1;
        }
    }
    out
}

/// Char column in the original line for a display column
/// (tabs count as their expansion).
fn display_col_to_char_col(line: &str, display_col: usize) -> usize {
    let mut col = 0usize;
    for (index, c) in line.chars().enumerate() {
        if col >= display_col {
            return index;
        }
        col += if c == '\t' { 4 - (col % 4) } else { 1 };
    }
    line.chars().count()
}

/// A session carrying the editor document went away: clear
/// in-flight load/save so the editor never spins forever, and
/// say plainly that unsaved changes survive in the buffer.
pub(crate) fn release_editor_side(files: &mut HostFiles, side: PaneSide) {
    for doc in files.editor.docs.iter_mut().filter(|d| d.side == side) {
        if doc.loading {
            doc.loading = false;
            doc.load_op = 0;
            doc.error = Some("Connection closed while loading — reconnect and retry".into());
        }
        if doc.saving {
            doc.saving = false;
            doc.save_op = 0;
            doc.saving_text = None;
            doc.error = Some(
                "Connection closed while saving — the remote file may be partially written; your changes are still in the editor"
                    .into(),
            );
        }
    }
}

impl Shell {
    /// Open a remote file in the in-app editor (issue #123).
    /// Already-open files just activate their tab (VS Code);
    /// a dirty tab is never discarded by opening another file.
    pub(crate) fn editor_open(&mut self, host_id: Uuid, side: PaneSide, entry: &FileEntry) {
        if entry.is_dir() {
            return;
        }
        if let Some(files) = self.files.get_mut(&host_id) {
            files.sub_tab = FilesSubTab::Editor;
            files.editor.panel = EditorPanel::Explorer;
            if let Some(index) = files.editor.doc_index(&entry.path, side) {
                files.editor.active = index;
                return;
            }
        }
        self.editor_load(host_id, side, entry.path.clone(), Some(entry.size), None);
    }

    /// Load `path` into a new tab, or reload tab `existing`.
    fn editor_load(
        &mut self,
        host_id: Uuid,
        side: PaneSide,
        path: String,
        known_size: Option<u64>,
        existing: Option<usize>,
    ) {
        let session_id = self.files.get(&host_id).and_then(|f| f.session_for(side));
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.sub_tab = FilesSubTab::Editor;
            let editor = &mut files.editor;
            editor.error = None;
            editor.pending = None;
            let index = match existing {
                Some(index) if index < editor.docs.len() => index,
                _ => {
                    editor.docs.push(EditorDocument::new(path.clone(), side));
                    editor.docs.len() - 1
                }
            };
            editor.active = index;
            let doc = &mut editor.docs[index];
            doc.open_path = path.clone();
            doc.side = side;
            doc.language = Language::detect(&path);
            doc.buffer = None;
            doc.notice = None;
            doc.saving = false;
            doc.saving_text = None;
            doc.load_op = op;
            // Pre-download guard: the listing already knows the
            // size, so a huge file never crosses the wire. The
            // worker re-checks (stat + capped read) regardless.
            doc.error = known_size.and_then(|size| check_editor_size(size, &path).err());
            doc.loading = doc.error.is_none() && session_id.is_some();
            if session_id.is_none() && doc.error.is_none() {
                doc.error =
                    Some("Not connected — connect to open remote files in the editor".into());
            }
        }
        let Some(session_id) = session_id else {
            return;
        };
        if known_size.is_some_and(|size| check_editor_size(size, &path).is_err()) {
            return;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            session.editor_load(op, path);
        }
    }

    /// Save the active document (Ctrl+S / Save button).
    pub(crate) fn editor_save(&mut self, host_id: Uuid) {
        let active = self.files.get(&host_id).map(|f| f.editor.active);
        if let Some(index) = active {
            self.editor_save_doc(host_id, index);
        }
    }

    /// Save every dirty document (Ctrl+K S / Save All).
    pub(crate) fn editor_save_all(&mut self, host_id: Uuid) {
        let dirty: Vec<usize> = self
            .files
            .get(&host_id)
            .map(|f| {
                f.editor
                    .docs
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| d.is_dirty())
                    .map(|(i, _)| i)
                    .collect()
            })
            .unwrap_or_default();
        if dirty.is_empty() {
            self.status_message = Some("No unsaved changes in the editor".into());
            return;
        }
        for index in dirty {
            self.editor_save_doc(host_id, index);
        }
    }

    /// Save one document back over SFTP. Refuses past the size
    /// cap with the changes kept; a disconnected session keeps
    /// the buffer dirty, never pretends the save landed.
    fn editor_save_doc(&mut self, host_id: Uuid, index: usize) {
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let Some(doc) = files.editor.docs.get(index) else {
            return;
        };
        let (path, side) = (doc.open_path.clone(), doc.side);
        let Some(buffer) = &doc.buffer else {
            return;
        };
        if doc.saving || doc.loading {
            return;
        }
        if !buffer.is_dirty() {
            self.status_message = Some(format!("{path} has no unsaved changes"));
            return;
        }
        let contents = buffer.to_save_text();
        if let Err(error) = check_editor_size(contents.len() as u64, &path) {
            if let Some(doc) = self
                .files
                .get_mut(&host_id)
                .and_then(|f| f.editor.docs.get_mut(index))
            {
                doc.error = Some(format!(
                    "Not saved: {error} Your changes are still in the editor."
                ));
            }
            return;
        }
        let session_id = files.session_for(side);
        let op = self.next_files_op();
        if let Some(doc) = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.docs.get_mut(index))
        {
            doc.error = None;
            doc.notice = None;
            if session_id.is_none() {
                doc.error = Some(
                    "Not connected — your changes are kept in the editor; reconnect and save again"
                        .into(),
                );
                return;
            }
            doc.saving = true;
            doc.save_op = op;
            doc.saving_text = Some(contents.clone());
        }
        if let Some(session_id) = session_id
            && let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id)
        {
            session.editor_save(op, path, contents);
        }
    }

    pub(crate) fn editor_reload(&mut self, host_id: Uuid) {
        let dirty = self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editor.is_dirty());
        if dirty {
            if let Some(files) = self.files.get_mut(&host_id) {
                files.editor.pending = Some(EditorPending::Reload);
            }
            return;
        }
        self.editor_reload_now(host_id);
    }

    fn editor_reload_now(&mut self, host_id: Uuid) {
        let target = self.files.get(&host_id).and_then(|f| {
            let doc = f.editor.active_doc()?;
            Some((f.editor.active, doc.side, doc.open_path.clone()))
        });
        if let Some((index, side, path)) = target {
            self.editor_load(host_id, side, path, None, Some(index));
        }
    }

    /// Close the active tab (Ctrl+W / header Close).
    pub(crate) fn editor_close(&mut self, host_id: Uuid) {
        let active = self.files.get(&host_id).map(|f| f.editor.active);
        if let Some(index) = active {
            self.editor_close_tab(host_id, index);
        }
    }

    /// Close one tab; a dirty document asks first (discard
    /// banner), exactly like VS Code's close confirmation.
    pub(crate) fn editor_close_tab(&mut self, host_id: Uuid, index: usize) {
        let dirty = self
            .files
            .get(&host_id)
            .and_then(|f| f.editor.docs.get(index))
            .is_some_and(|d| d.is_dirty());
        if dirty {
            if let Some(files) = self.files.get_mut(&host_id) {
                files.editor.active = index;
                files.editor.pending = Some(EditorPending::CloseTab(index));
            }
            return;
        }
        self.editor_close_tab_now(host_id, index);
    }

    fn editor_close_tab_now(&mut self, host_id: Uuid, index: usize) {
        if let Some(files) = self.files.get_mut(&host_id) {
            let editor = &mut files.editor;
            if index >= editor.docs.len() {
                return;
            }
            editor.docs.remove(index);
            editor.pending = None;
            if editor.active >= editor.docs.len() {
                editor.active = editor.docs.len().saturating_sub(1);
            } else if index < editor.active {
                editor.active -= 1;
            }
        }
    }

    /// Activate a tab by index (tab click / Ctrl+PageUp/Down
    /// handled by the caller computing the index).
    pub(crate) fn editor_activate_tab(&mut self, host_id: Uuid, index: usize) {
        if let Some(files) = self.files.get_mut(&host_id)
            && index < files.editor.docs.len()
        {
            files.editor.active = index;
            files.editor.pending = None;
        }
    }

    /// The discard banner's confirm: run the pending action.
    fn editor_confirm_pending(&mut self, host_id: Uuid) {
        let pending = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.pending.take());
        match pending {
            Some(EditorPending::Reload) => self.editor_reload_now(host_id),
            Some(EditorPending::CloseTab(index)) => self.editor_close_tab_now(host_id, index),
            None => {}
        }
    }

    /// Session event: a load finished. Routed by op, because
    /// the session's host may be this workspace's SFTP peer.
    pub(crate) fn on_editor_loaded(
        &mut self,
        op: u64,
        path: String,
        result: Result<String, String>,
    ) {
        let target = self.files.iter().find_map(|(host_id, f)| {
            f.editor
                .docs
                .iter()
                .position(|d| d.load_op == op && d.loading)
                .map(|index| (*host_id, index))
        });
        let Some((host_id, index)) = target else {
            return;
        };
        if let Some(doc) = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.docs.get_mut(index))
        {
            doc.loading = false;
            match result {
                Ok(text) => {
                    doc.buffer = Some(EditorBuffer::new(&text));
                    doc.error = None;
                    doc.notice = None;
                }
                Err(message) => {
                    doc.buffer = None;
                    doc.error = Some(message);
                }
            }
        }
        let _ = path;
    }

    /// Session event: a save finished. The snapshot becomes
    /// what was sent, so typing during the save stays dirty.
    pub(crate) fn on_editor_saved(&mut self, op: u64, path: String, result: Result<(), String>) {
        let target = self.files.iter().find_map(|(host_id, f)| {
            f.editor
                .docs
                .iter()
                .position(|d| d.save_op == op && d.saving)
                .map(|index| (*host_id, index))
        });
        let Some((host_id, index)) = target else {
            return;
        };
        let mut saved = false;
        let mut side = PaneSide::Remote;
        if let Some(doc) = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.docs.get_mut(index))
        {
            side = doc.side;
            doc.saving = false;
            let sent = doc.saving_text.take();
            match result {
                Ok(()) => {
                    if let (Some(buffer), Some(sent)) = (&mut doc.buffer, sent) {
                        buffer.mark_saved_text(&sent);
                    }
                    doc.error = None;
                    doc.notice = Some(format!("Saved {path}"));
                    saved = true;
                }
                Err(message) => {
                    doc.error = Some(format!("{message} Your changes are still in the editor."));
                }
            }
        }
        self.status_message = Some(if saved {
            format!("Saved {path} back to the server")
        } else {
            format!("Could not save {path} — changes kept in the editor")
        });
        if saved {
            // The pane listing (size/mtime) is stale now.
            self.files_refresh(host_id, side);
        }
    }

    /// Explorer mutation finished (routed from
    /// `on_files_op_done`): open a created file, retitle a
    /// renamed tab, close a deleted file's tab.
    pub(crate) fn editor_on_fs_done(&mut self, host_id: Uuid, side: PaneSide, ok: bool) {
        if side != PaneSide::Remote {
            return;
        }
        let pending = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.pending_fs.take());
        let Some(pending) = pending else {
            return;
        };
        if !ok {
            return;
        }
        match pending {
            EditorFsPending::CreateOpen { path } => {
                let entry = FileEntry {
                    name: veyhost_sftp::base_name_remote(&path),
                    path,
                    kind: veyhost_sftp::EntryKind::File,
                    link_to_dir: false,
                    link_target: None,
                    size: 0,
                    modified_unix: None,
                    mode: None,
                    uid: None,
                    gid: None,
                };
                self.editor_open(host_id, PaneSide::Remote, &entry);
            }
            EditorFsPending::Rename { old, new } => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    for doc in &mut files.editor.docs {
                        if doc.open_path == old {
                            doc.open_path = new.clone();
                            doc.language = Language::detect(&new);
                        } else if let Some(rest) = doc
                            .open_path
                            .strip_prefix(&format!("{old}/"))
                            .map(str::to_string)
                        {
                            doc.open_path = format!("{new}/{rest}");
                        }
                    }
                    if files.editor.workspace_dir.as_deref() == Some(old.as_str()) {
                        files.editor.workspace_dir = Some(new);
                    }
                }
            }
            EditorFsPending::Delete { path } => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    let editor = &mut files.editor;
                    editor.docs.retain(|d| {
                        d.open_path != path && !d.open_path.starts_with(&format!("{path}/"))
                    });
                    if editor.active >= editor.docs.len() {
                        editor.active = editor.docs.len().saturating_sub(1);
                    }
                }
            }
        }
    }

    /// Edit the active document's buffer.
    pub(crate) fn editor_edit(&mut self, host_id: Uuid, edit: impl FnOnce(&mut EditorBuffer)) {
        if let Some(doc) = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.active_doc_mut())
            && !doc.loading
            && let Some(buffer) = &mut doc.buffer
        {
            edit(buffer);
            doc.notice = None;
        }
    }

    /// Keep the cursor line inside the scroll viewport after
    /// keyboard movement (the windowed renderer follows the
    /// scroll offset, so this is the only sync needed).
    pub(crate) fn editor_scroll_to_cursor(&self, host_id: Uuid) {
        let Some((line, _)) = self
            .files
            .get(&host_id)
            .and_then(|f| f.editor.active_doc())
            .and_then(|d| d.buffer.as_ref())
            .map(|b| b.line_col())
        else {
            return;
        };
        let state = self.scroll_state(&format!("files-editor-{host_id}"));
        let viewport = state.viewport_height();
        if viewport <= 0.0 {
            return;
        }
        let top = -state.offset_y();
        let cursor_top = (line - 1) as f32 * LINE_H;
        if cursor_top < top {
            state.set_offset_y(-cursor_top);
        } else if cursor_top + LINE_H > top + viewport {
            state.set_offset_y(-(cursor_top + LINE_H - viewport));
        }
    }

    pub(crate) fn editor_focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        let handle = self.files_focus_editor.clone();
        window.focus(&handle, cx);
    }

    /// Editor sub-tab (VS Code-like): explorer/Git sidebar on
    /// the left, code surface (or Git panel) on the right.
    pub(crate) fn files_editor_view(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        host: &crate::shell::HostInfo,
    ) -> Div {
        let panel = self
            .files
            .get(&host_id)
            .map(|f| f.editor.panel)
            .unwrap_or_default();
        let main = if panel == EditorPanel::Git {
            self.files_git_view(cx, host_id, host)
        } else {
            self.editor_main_view(cx, host_id, host)
        };
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h(px(0.))
            .gap_3()
            .child(self.editor_sidebar(cx, host_id))
            .child(div().flex().flex_col().flex_1().min_w(px(0.)).child(main))
    }

    fn editor_main_view(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        host: &crate::shell::HostInfo,
    ) -> Div {
        let files = self.files.get(&host_id);
        let editor = files.map(|f| &f.editor);
        let doc = editor.and_then(|e| e.active_doc());
        let open_path = doc.map(|d| d.open_path.clone());
        let dirty = doc.is_some_and(|d| d.is_dirty());
        let loading = doc.is_some_and(|d| d.loading);
        let saving = doc.is_some_and(|d| d.saving);
        let has_buffer = doc.is_some_and(|d| d.buffer.is_some());
        let any_dirty = files.is_some_and(|f| f.editor.any_dirty());
        // Cursor file of the active remote pane: the "open
        // selected" candidate, in the empty state and as a
        // switcher while a document is open.
        let candidate: Option<(PaneSide, FileEntry)> = files.and_then(|f| {
            let side = f.active;
            if f.pane_kind(side) != PaneKind::Remote {
                return None;
            }
            f.pane(side)
                .cursor_entry(f.show_hidden)
                .filter(|e| !e.is_dir())
                .map(|e| (side, e))
        });

        let mut page = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .gap_3()
            .rounded(px(radius::PANEL))
            .bg(rgb(surface()))
            .border_1()
            .border_color(stroke())
            .overflow_hidden();

        // Header.
        let title = match &open_path {
            Some(path) => veyhost_sftp::base_name_remote(path),
            None => format!("Editor — {}", host.name),
        };
        let mut header = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .px_4()
            .pt_3()
            .child(icon(IconName::FileCode, icon_size::LARGE, accent()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w(px(0.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::HEADING)))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            )
                            .when(dirty, |el| el.child(chip("● Unsaved changes", warning())))
                            .when(has_buffer && !dirty && !saving, |el| {
                                el.child(chip("Saved", success()))
                            })
                            .when(saving, |el| el.child(chip("Saving…", info())))
                            .when(loading, |el| el.child(chip("Loading…", info()))),
                    )
                    .when_some(open_path.clone(), |el, path| {
                        el.child(
                            div()
                                .font_family(MONO_FONT)
                                .text_size(px(scaled(type_scale::CAPTION)))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(path),
                        )
                    }),
            )
            .child(div().flex_1());
        if has_buffer || open_path.is_some() {
            header = header
                .child(
                    action_button(
                        "files-editor-save",
                        IconName::Save,
                        "Save (Ctrl+S)",
                        if dirty {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        },
                    )
                    .when(!dirty || saving, |el| el.opacity(0.55))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.editor_save(host_id);
                        this.editor_focus(window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    tool_button("files-editor-reload", IconName::RefreshCw, "Reload").on_click(
                        cx.listener(move |this, _, window, cx| {
                            this.editor_reload(host_id);
                            this.editor_focus(window, cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button(
                        "files-editor-save-all",
                        IconName::Save,
                        if any_dirty {
                            "Save all ●"
                        } else {
                            "Save all"
                        },
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.editor_save_all(host_id);
                        this.editor_focus(window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    tool_button("files-editor-find", IconName::Search, "Find (Ctrl+F)").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.editor_open_find(host_id, false);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button(
                        "files-editor-wrap",
                        IconName::List,
                        if editor.is_some_and(|e| e.word_wrap) {
                            "Wrap: on"
                        } else {
                            "Wrap: off"
                        },
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.word_wrap = !f.editor.word_wrap;
                        }
                        this.editor_focus(window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    tool_button(
                        "files-editor-minimap",
                        IconName::PanelRight,
                        if editor.is_some_and(|e| e.minimap) {
                            "Minimap: on"
                        } else {
                            "Minimap: off"
                        },
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.minimap = !f.editor.minimap;
                        }
                        this.editor_focus(window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    tool_button("files-editor-close", IconName::X, "Close").on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.editor_close(host_id);
                            cx.notify();
                        },
                    )),
                );
        }
        if let Some((side, entry)) = candidate.clone()
            && open_path.as_deref() != Some(entry.path.as_str())
        {
            let label = format!("Open selected: {}", entry.name);
            header = header.child(
                tool_button("files-editor-open-selected", IconName::FileCode, &label).on_click(
                    cx.listener(move |this, _, window, cx| {
                        this.editor_open(host_id, side, &entry);
                        this.editor_focus(window, cx);
                        cx.notify();
                    }),
                ),
            );
        }
        page = page.child(header);
        // Tabs + breadcrumbs + find/goto bars (editor_chrome).
        if editor.is_some_and(|e| !e.docs.is_empty()) {
            page = page.child(self.editor_tabs_view(cx, host_id));
            page = page.child(self.editor_breadcrumbs_view(cx, host_id));
        }
        if editor.is_some_and(|e| e.find_open) {
            page = page.child(self.editor_find_bar(cx, host_id));
        }
        if editor.is_some_and(|e| e.goto_open) {
            page = page.child(self.editor_goto_bar(cx, host_id));
        }

        // Discard-confirm banner.
        if let Some(pending) = editor.and_then(|e| e.pending) {
            let what = match &pending {
                EditorPending::Reload => "reload the file from the server".into(),
                EditorPending::CloseTab(index) => {
                    let name = editor
                        .and_then(|e| e.docs.get(*index))
                        .map(|d| d.name())
                        .unwrap_or_else(|| "this file".into());
                    format!("close {name}")
                }
            };
            page = page.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .mx_4()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(warning(), 0.12))
                    .border_1()
                    .border_color(tint(warning(), 0.45))
                    .child(icon(IconName::TriangleAlert, icon_size::SMALL, warning()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(px(scaled(type_scale::BODY)))
                            .child(format!("Unsaved changes will be lost if you {what}.")),
                    )
                    .child(
                        action_button(
                            "files-editor-discard",
                            IconName::Trash,
                            "Discard changes",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.editor_confirm_pending(host_id);
                                this.editor_focus(window, cx);
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        action_button(
                            "files-editor-keep",
                            IconName::PencilLine,
                            "Keep editing",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                if let Some(files) = this.files.get_mut(&host_id) {
                                    files.editor.pending = None;
                                }
                                this.editor_focus(window, cx);
                                cx.notify();
                            },
                        )),
                    ),
            );
        }

        // Error banner (refused load, failed save, …).
        if let Some(error) = doc
            .and_then(|d| d.error.clone())
            .or_else(|| editor.and_then(|e| e.error.clone()))
        {
            page = page.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .mx_4()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(danger(), 0.10))
                    .border_1()
                    .border_color(tint(danger(), 0.4))
                    .child(icon(IconName::CircleAlert, icon_size::SMALL, danger()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(px(scaled(type_scale::BODY)))
                            .child(error),
                    )
                    .when(open_path.is_some() && !has_buffer, |el| {
                        el.child(
                            tool_button("files-editor-retry", IconName::RefreshCw, "Retry")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.editor_reload_now(host_id);
                                    this.editor_focus(window, cx);
                                    cx.notify();
                                })),
                        )
                    }),
            );
        }

        // Body: code surface, loading, or empty state.
        if has_buffer {
            page = page.child(self.editor_surface(cx, host_id));
        } else if loading {
            page = page.child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child("Downloading over SFTP…"),
            );
        } else {
            page = page.child(self.editor_empty_state(cx, host_id, candidate));
        }

        // Status strip.
        let status = match doc.and_then(|d| d.buffer.as_ref()) {
            Some(buffer) => {
                let (line, col) = buffer.line_col();
                let selection = buffer
                    .selected_text()
                    .map(|t| format!(" · {} selected", t.chars().count()))
                    .unwrap_or_default();
                format!(
                    "Ln {line}, Col {col}{selection} · {} · {} · UTF-8 · {} · {} lines · Ctrl+S save · Ctrl+F find",
                    doc.map(|d| d.language.label()).unwrap_or("Text"),
                    format_size(buffer.save_len() as u64),
                    buffer.line_ending_label(),
                    buffer.line_count(),
                )
            }
            None => "In-app editor: UTF-8 text up to 1 MiB / 20 000 lines, basic highlighting. \
                     Bigger files: system editor or download."
                .to_string(),
        };
        let notice = doc.and_then(|d| d.notice.clone());
        page.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .pb_3()
                .text_size(px(scaled(type_scale::CAPTION)))
                .text_color(rgb(text_faint()))
                .child(div().truncate().child(status))
                .when_some(notice, |el, notice| {
                    el.child(div().text_color(rgb(success())).child(notice))
                }),
        )
    }

    /// Empty state: how to open a file, the selected-file
    /// actions, and the live system-editor edits (shared with
    /// the SFTP tab, as in the #124 shell).
    fn editor_empty_state(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        candidate: Option<(PaneSide, FileEntry)>,
    ) -> Div {
        let files = self.files.get(&host_id);
        let edits: Vec<(u64, String, PaneSide)> =
            files.map(|f| f.edits.clone()).unwrap_or_default();
        let last_system = files.and_then(|f| f.editor.last_system_path.clone());
        let mut body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .gap_3()
            .px_4()
            .pb_4()
            .child(ws_state(
                IconName::FileCode,
                accent(),
                "No file open",
                "Open a remote file here to edit it in the app and save it back over SFTP, or keep using your system editor (saves re-upload automatically). Select a file in the SFTP tab first — or right-click it there and choose \u{201c}Edit in app\u{201d}.",
            ));
        if let Some(path) = &last_system {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_secondary()))
                    .child("Last opened in system editor:")
                    .child(
                        div()
                            .font_family(MONO_FONT)
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text()))
                            .child(path.clone()),
                    ),
            );
        }
        for (edit, path, _side) in &edits {
            let edit = *edit;
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(info(), 0.12))
                    .border_1()
                    .border_color(tint(info(), 0.4))
                    .child(icon(IconName::PencilLine, icon_size::SMALL, info()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(scaled(type_scale::BODY)))
                            .child(path.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::CAPTION)))
                            .text_color(rgb(text_muted()))
                            .child("system editor · saves upload"),
                    )
                    .child(
                        action_button(
                            ("files-editor-stop", edit as usize),
                            IconName::X,
                            "Stop",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.files_stop_edit(host_id, edit);
                            cx.notify();
                        })),
                    ),
            );
        }
        let mut actions = div().flex().flex_wrap().justify_center().gap_2();
        if let Some((side, entry)) = candidate {
            let in_app = entry.clone();
            actions = actions
                .child(
                    action_button(
                        "files-editor-open-in-app",
                        IconName::FileCode,
                        &format!("Open {} in editor", entry.name),
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.editor_open(host_id, side, &in_app);
                        this.editor_focus(window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "files-editor-open-system",
                        IconName::PencilLine,
                        "Open in system editor",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.files_edit_remote(host_id, side, &entry);
                        cx.notify();
                    })),
                );
        }
        actions = actions.child(
            action_button(
                "files-editor-open-sftp",
                IconName::HardDriveUpload,
                "Open SFTP",
                ButtonVariant::Secondary,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.files_set_sub_tab(host_id, FilesSubTab::Sftp);
                cx.notify();
            })),
        );
        body.child(actions)
    }

    /// The code surface: windowed lines (gutter + highlighted
    /// tokens + caret on the cursor line) inside the shared
    /// scroll area. A spacer of the full document height keeps
    /// the scrollbar honest while only ~[`RENDER_LINES`] rows
    /// exist as elements.
    /// Visual rows per logical line under word wrap.
    fn wrap_chars(&self, host_id: Uuid) -> usize {
        let wrap = self.files.get(&host_id).is_some_and(|f| f.editor.word_wrap);
        if !wrap {
            return usize::MAX;
        }
        let state = self.scroll_state(&format!("files-editor-{host_id}"));
        let width = state.viewport_width();
        if width <= 0.0 {
            return 100;
        }
        (((width - GUTTER_W - 24.0) / CHAR_W).floor() as usize).max(20)
    }

    /// The code surface: windowed visual rows (gutter +
    /// highlighted tokens + selection/find highlights + caret)
    /// inside the shared scroll area, with an optional
    /// minimap. A spacer of the full visual height keeps the
    /// scrollbar honest while only ~[`RENDER_LINES`] rows
    /// exist as elements. Word wrap splits long lines into
    /// visual segments of `wrap_chars` display columns.
    fn editor_surface(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let editor = &files.editor;
        let Some(doc) = editor.active_doc() else {
            return div();
        };
        let Some(buffer) = &doc.buffer else {
            return div();
        };
        let language = doc.language;
        let text = buffer.text();
        let (cursor_line, _) = buffer.line_col();
        let cursor = buffer.cursor();
        let selection = buffer.selection_range();
        let find_matches: Vec<(usize, usize)> = if editor.find_open && !editor.find_query.is_empty()
        {
            buffer.find_all(&editor.find_query, editor.find_case, 500)
        } else {
            Vec::new()
        };
        let wrap_chars = self.wrap_chars(host_id);
        let minimap = editor.minimap;

        let state = self.scroll_state(&format!("files-editor-{host_id}"));
        let first_visual = ((-state.offset_y()) / LINE_H).floor().max(0.0) as usize;

        // Walk logical lines once, collecting the visual rows
        // in the render window and the total visual height.
        // (Wrap off: one visual row per line, the walk stops
        // mattering beyond byte offsets.)
        let mut rows = div()
            .id("files-editor-rows")
            .relative()
            .w_full()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    this.editor_click(host_id, event);
                    this.editor_focus(window, cx);
                    cx.notify();
                }),
            )
            .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                if event.pressed_button == Some(MouseButton::Left)
                    && this
                        .files
                        .get(&host_id)
                        .is_some_and(|f| f.editor.drag_selecting)
                {
                    this.editor_drag(host_id, event);
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    if let Some(f) = this.files.get_mut(&host_id) {
                        f.editor.drag_selecting = false;
                    }
                    cx.notify();
                }),
            );
        let mut visual = 0usize;
        let mut line_byte = 0usize;
        let mut rendered = 0usize;
        for (line_index, line) in text.split('\n').enumerate() {
            let display_len = expand_tabs(line).chars().count();
            let segments = if wrap_chars == usize::MAX {
                1
            } else {
                display_len.div_ceil(wrap_chars).max(1)
            };
            if visual + segments > first_visual && rendered < RENDER_LINES {
                for segment in 0..segments {
                    if visual + segment < first_visual || rendered >= RENDER_LINES {
                        continue;
                    }
                    rows = rows.child(self.editor_line_row(
                        line_index,
                        visual + segment,
                        line,
                        line_byte,
                        language,
                        RowMarks {
                            caret: (line_index + 1 == cursor_line).then_some(cursor - line_byte),
                            selection,
                            find_matches: &find_matches,
                            segment,
                            wrap_chars,
                        },
                    ));
                    rendered += 1;
                }
            }
            visual += segments;
            line_byte += line.len() + 1;
        }
        let rows = rows.h(px(visual.max(1) as f32 * LINE_H));

        let focused = self.files_focus_editor.clone();
        let mut body = div().flex().flex_row().flex_1().min_h(px(0.)).child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w(px(0.))
                .min_h(px(0.))
                .child(scroll_area(
                    &state,
                    div().flex_1().min_h(px(0.)),
                    div().child(rows),
                )),
        );
        if minimap {
            body = body.child(self.editor_minimap_view(cx, host_id));
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx_4()
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .overflow_hidden()
            .child(focus_ring(
                div()
                    .id("files-editor-surface")
                    .role(Role::TextInput)
                    .aria_label(SharedString::from(format!(
                        "Editor for {}",
                        doc.open_path.clone()
                    )))
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.))
                    .cursor_text()
                    .child(body),
                &focused,
            ))
    }

    /// One visual row: number gutter (first segment only),
    /// highlighted tokens clipped to the segment, selection
    /// and find-match backgrounds, caret split in.
    fn editor_line_row(
        &self,
        line_index: usize,
        visual_index: usize,
        line: &str,
        line_byte: usize,
        language: Language,
        marks: RowMarks<'_>,
    ) -> Div {
        let display = expand_tabs(line);
        // Segment slice in display-char coordinates.
        let seg_start_char = if marks.wrap_chars == usize::MAX {
            0
        } else {
            marks.segment * marks.wrap_chars
        };
        let seg_end_char = if marks.wrap_chars == usize::MAX {
            usize::MAX
        } else {
            seg_start_char + marks.wrap_chars
        };
        let char_to_byte = |chars: usize| -> usize {
            display
                .char_indices()
                .nth(chars)
                .map(|(i, _)| i)
                .unwrap_or(display.len())
        };
        let seg_start = char_to_byte(seg_start_char);
        let seg_end = char_to_byte(seg_end_char.min(display.chars().count()));
        // Original byte-in-line -> display byte.
        let to_display = |byte: usize| expand_tabs(&line[..byte.min(line.len())]).len();
        let caret_display = marks.caret.map(to_display).filter(|c| {
            *c >= seg_start && (*c < seg_end || (marks.segment == 0 && seg_end == seg_start))
                || *c == seg_end && seg_end == display.len()
        });
        // Highlight ranges in display coordinates for this line.
        let mut highlights: Vec<(usize, usize, Rgba)> = Vec::new();
        if let Some((sel_start, sel_end)) = marks.selection {
            let line_end_byte = line_byte + line.len();
            let lo = sel_start.max(line_byte);
            let hi = sel_end.min(line_end_byte);
            if lo < hi {
                highlights.push((
                    to_display(lo - line_byte),
                    to_display(hi - line_byte),
                    tint(accent(), 0.38),
                ));
            } else if sel_start < line_byte && sel_end > line_end_byte {
                // Whole line inside a multi-line selection.
                highlights.push((0, display.len().max(1), tint(accent(), 0.38)));
            }
        }
        for (m_start, m_end) in marks.find_matches {
            let line_end_byte = line_byte + line.len();
            let lo = (*m_start).max(line_byte);
            let hi = (*m_end).min(line_end_byte);
            if lo < hi {
                highlights.push((
                    to_display(lo - line_byte),
                    to_display(hi - line_byte),
                    tint(warning(), 0.45),
                ));
            }
        }
        let bg_at = |start: usize, end: usize| -> Option<Rgba> {
            highlights
                .iter()
                .find(|(hs, he, _)| start < *he && end > *hs)
                .map(|(_, _, color)| *color)
        };

        let mut content = div()
            .flex()
            .items_center()
            .flex_1()
            .min_w(px(0.))
            .overflow_hidden()
            .font_family(MONO_FONT)
            .text_size(px(FONT_PX))
            .whitespace_nowrap();
        if seg_start >= seg_end {
            if caret_display.is_some() {
                content = content.child(caret_bar());
            }
        } else {
            // Split tokens at caret and highlight boundaries.
            let mut cuts: Vec<usize> = vec![seg_start, seg_end];
            if let Some(caret) = caret_display {
                cuts.push(caret);
            }
            for (hs, he, _) in &highlights {
                cuts.push((*hs).clamp(seg_start, seg_end));
                cuts.push((*he).clamp(seg_start, seg_end));
            }
            for token in highlight_line(language, &display) {
                cuts.push(token.start.clamp(seg_start, seg_end));
                cuts.push(token.end.clamp(seg_start, seg_end));
            }
            cuts.sort_unstable();
            cuts.dedup();
            let tokens = highlight_line(language, &display);
            for pair in cuts.windows(2) {
                let (start, end) = (pair[0], pair[1]);
                if start >= end {
                    continue;
                }
                if caret_display == Some(start) {
                    content = content.child(caret_bar());
                }
                let kind = tokens
                    .iter()
                    .find(|t| start >= t.start && start < t.end)
                    .map(|t| t.kind)
                    .unwrap_or(TokenKind::Plain);
                content =
                    content.child(token_span_bg(&display[start..end], kind, bg_at(start, end)));
            }
            if caret_display == Some(seg_end) {
                content = content.child(caret_bar());
            }
        }
        let is_cursor_line = marks.caret.is_some();
        div()
            .absolute()
            .top(px(visual_index as f32 * LINE_H))
            .left(px(0.))
            .right(px(0.))
            .h(px(LINE_H))
            .flex()
            .items_center()
            .when(is_cursor_line, |el| el.bg(tint(accent(), 0.08)))
            .child(
                div()
                    .w(px(GUTTER_W))
                    .flex_shrink_0()
                    .pr_3()
                    .text_right()
                    .font_family(MONO_FONT)
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(if is_cursor_line {
                        accent()
                    } else {
                        text_faint()
                    }))
                    .child(if marks.segment == 0 {
                        format!("{}", line_index + 1)
                    } else {
                        String::new()
                    }),
            )
            .child(content)
    }

    /// Mouse position -> (line, char column), honouring wrap
    /// segments. Line from the scroll offset + click y;
    /// column from click x past the gutter at the mono
    /// advance width. Approximate by a character at worst —
    /// keyboard movement is exact.
    fn editor_pos_at(&self, host_id: Uuid, x_px: f32, y_px: f32) -> Option<(usize, usize)> {
        let state = self.scroll_state(&format!("files-editor-{host_id}"));
        let origin = state.viewport_origin();
        let y = y_px - origin.1 - state.offset_y();
        let x = x_px - origin.0 - GUTTER_W;
        let visual = (y / LINE_H).floor().max(0.0) as usize;
        let display_col = (x / CHAR_W).round().max(0.0) as usize;
        let wrap_chars = self.wrap_chars(host_id);
        let files = self.files.get(&host_id)?;
        let buffer = files.editor.active_doc()?.buffer.as_ref()?;
        if wrap_chars == usize::MAX {
            let line_text = buffer
                .text()
                .lines()
                .nth(visual)
                .unwrap_or_default()
                .to_string();
            let col = display_col_to_char_col(&line_text, display_col);
            return Some((visual, col));
        }
        // Walk visual rows to the clicked one.
        let mut at = 0usize;
        for (line_index, line) in buffer.text().split('\n').enumerate() {
            let display_len = expand_tabs(line).chars().count();
            let segments = display_len.div_ceil(wrap_chars).max(1);
            if visual < at + segments {
                let segment = visual - at;
                let col_display = segment * wrap_chars + display_col;
                let col = display_col_to_char_col(line, col_display);
                return Some((line_index, col));
            }
            at += segments;
        }
        let last = buffer.line_count().saturating_sub(1);
        Some((last, usize::MAX))
    }

    /// Click → cursor. Double-click selects the word,
    /// triple-click the line, Shift+click extends the
    /// selection; a plain click starts a drag selection.
    fn editor_click(&mut self, host_id: Uuid, event: &MouseDownEvent) {
        let Some((line, col)) = self.editor_pos_at(
            host_id,
            event.position.x.as_f32(),
            event.position.y.as_f32(),
        ) else {
            return;
        };
        let shift = event.modifiers.shift;
        if let Some(files) = self.files.get_mut(&host_id) {
            files.editor.find_focused = false;
            files.editor.replace_focused = false;
            files.editor.path_focused = false;
            files.editor.drag_selecting = event.click_count == 1;
            if let Some(buffer) = files
                .editor
                .active_doc_mut()
                .and_then(|d| d.buffer.as_mut())
            {
                buffer.set_cursor_line_col_ext(line, col, shift);
                match event.click_count {
                    2 => buffer.select_word_at_cursor(),
                    n if n >= 3 => buffer.select_line(),
                    _ => {}
                }
            }
        }
    }

    /// Drag with the button held: extend the selection.
    fn editor_drag(&mut self, host_id: Uuid, event: &MouseMoveEvent) {
        let Some((line, col)) = self.editor_pos_at(
            host_id,
            event.position.x.as_f32(),
            event.position.y.as_f32(),
        ) else {
            return;
        };
        if let Some(buffer) = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.active_doc_mut())
            .and_then(|d| d.buffer.as_mut())
        {
            buffer.set_cursor_line_col_ext(line, col, true);
        }
        self.editor_scroll_to_cursor(host_id);
    }
}

/// Per-row marks for [`Shell::editor_line_row`].
struct RowMarks<'a> {
    caret: Option<usize>,
    selection: Option<(usize, usize)>,
    find_matches: &'a [(usize, usize)],
    segment: usize,
    wrap_chars: usize,
}

fn caret_bar() -> Div {
    div()
        .w(px(2.))
        .h(px(15.))
        .flex_shrink_0()
        .rounded_full()
        .bg(rgb(accent()))
}

fn token_span_bg(text: &str, kind: TokenKind, bg: Option<Rgba>) -> Div {
    div()
        .flex_shrink_0()
        .whitespace_nowrap()
        .text_color(rgb(token_color(kind)))
        .when(kind == TokenKind::Keyword, |el| {
            el.font_weight(FontWeight::SEMIBOLD)
        })
        .when_some(bg, |el, color| el.bg(color))
        .child(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::{display_col_to_char_col, expand_tabs};

    #[test]
    fn tabs_expand_to_four_column_stops() {
        assert_eq!(expand_tabs("a\tb"), "a   b");
        assert_eq!(expand_tabs("\tx"), "    x");
        assert_eq!(expand_tabs("no tabs"), "no tabs");
        assert_eq!(display_col_to_char_col("a\tb", 4), 2);
        assert_eq!(display_col_to_char_col("abc", 9), 3);
    }
}
