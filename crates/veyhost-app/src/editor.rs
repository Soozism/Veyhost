//! Files / Editor sub-tab (issue #123): a lightweight in-app
//! code editor for remote files, opened over SFTP.
//!
//! Everything heavy is deliberately absent: the buffer,
//! highlighting and size guard live in `veyhost_sftp::editor`
//! (a `String`, a saved snapshot, a per-line tokenizer — no
//! new dependencies), loading/saving ride the session worker
//! like every other SFTP operation, and rendering is windowed
//! (only the lines near the scroll offset become elements, so
//! a 20 000-line file costs the same frame as a 20-line one).
//!
//! Honest limits, also stated in the UI: files up to 1 MiB /
//! 20 000 lines, UTF-8 text only, basic per-line highlighting
//! (block comments spanning lines are not tracked), no
//! selection, long lines clip instead of scrolling sideways.
//! The system-editor flow stays available next to it for
//! anything bigger.

use gpui::{
    Context, Div, FontWeight, MouseButton, MouseDownEvent, Role, SharedString, Window, div,
    prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_sftp::editor::{EditorBuffer, Language, TokenKind, check_editor_size, highlight_line};
use veyhost_sftp::{FileEntry, format_size};

use crate::components::*;
use crate::files::{FilesSubTab, PaneKind, PaneSide};
use crate::forms::{choice_chip, form_field};
use crate::shell::Shell;
use crate::theme::*;

/// Editor line height / font size. Fixed metrics are what make
/// windowed rendering and click-to-cursor arithmetic possible
/// without measuring text.
const LINE_H: f32 = 18.0;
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

/// What the user asked to do while the buffer is dirty; the
/// discard banner confirms before any of these run.
#[derive(Clone)]
pub(crate) enum EditorPending {
    Open(PaneSide, FileEntry),
    Reload,
    Close,
}

/// Editor sub-tab state, per host workspace. The document
/// belongs to a pane side: the workspace host's own remote
/// pane, or the peer server's pane (issue #124) — saves ride
/// that side's session.
/// Sidebar section inside Editor (VS Code-like): file explorer
/// or source control (Git).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum EditorPanel {
    #[default]
    Explorer,
    Git,
}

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
    /// Remote path of the in-app document (also while loading
    /// or after a refused load, so Retry names the file).
    pub open_path: Option<String>,
    pub side: Option<PaneSide>,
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
    pub pending: Option<EditorPending>,
    /// Last file opened in the *system* editor from here
    /// (the pre-#123 shell state, kept for the empty state).
    pub last_system_path: Option<String>,
}

impl EditorTabState {
    pub fn is_dirty(&self) -> bool {
        self.buffer.as_ref().is_some_and(|b| b.is_dirty())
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

impl Shell {
    /// Open a remote file in the in-app editor (issue #123).
    /// Switches to the Editor sub-tab; a dirty buffer asks
    /// before being discarded; an oversized file is refused
    /// before any download, with the reason in the editor.
    pub(crate) fn editor_open(&mut self, host_id: Uuid, side: PaneSide, entry: &FileEntry) {
        if entry.is_dir() {
            return;
        }
        let dirty_elsewhere = self.files.get(&host_id).is_some_and(|f| {
            f.editor.is_dirty()
                && (f.editor.open_path.as_deref() != Some(entry.path.as_str())
                    || f.editor.side != Some(side))
        });
        if dirty_elsewhere {
            if let Some(files) = self.files.get_mut(&host_id) {
                files.sub_tab = FilesSubTab::Editor;
                files.editor.pending = Some(EditorPending::Open(side, entry.clone()));
            }
            return;
        }
        self.editor_load(host_id, side, entry.path.clone(), Some(entry.size));
    }

    fn editor_load(
        &mut self,
        host_id: Uuid,
        side: PaneSide,
        path: String,
        known_size: Option<u64>,
    ) {
        let session_id = self.files.get(&host_id).and_then(|f| f.session_for(side));
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.sub_tab = FilesSubTab::Editor;
            let editor = &mut files.editor;
            editor.open_path = Some(path.clone());
            editor.side = Some(side);
            editor.language = Language::detect(&path);
            editor.buffer = None;
            editor.pending = None;
            editor.notice = None;
            editor.saving = false;
            editor.saving_text = None;
            editor.load_op = op;
            // Pre-download guard: the listing already knows the
            // size, so a huge file never crosses the wire. The
            // worker re-checks (stat + capped read) regardless.
            editor.error = known_size.and_then(|size| check_editor_size(size, &path).err());
            editor.loading = editor.error.is_none() && session_id.is_some();
            if session_id.is_none() && editor.error.is_none() {
                editor.error =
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

    /// Save the buffer back over SFTP (Ctrl+S / Save button).
    /// Refuses past the size cap with the changes kept; a
    /// disconnected session keeps the buffer dirty, never
    /// pretends the save landed.
    pub(crate) fn editor_save(&mut self, host_id: Uuid) {
        let Some(files) = self.files.get(&host_id) else {
            return;
        };
        let editor = &files.editor;
        let (Some(path), Some(side), Some(buffer)) =
            (&editor.open_path, editor.side, &editor.buffer)
        else {
            return;
        };
        if editor.saving || editor.loading {
            return;
        }
        if !buffer.is_dirty() {
            self.status_message = Some(format!("{path} has no unsaved changes"));
            return;
        }
        let contents = buffer.to_save_text();
        if let Err(error) = check_editor_size(contents.len() as u64, path) {
            if let Some(files) = self.files.get_mut(&host_id) {
                files.editor.error = Some(format!(
                    "Not saved: {error} Your changes are still in the editor."
                ));
            }
            return;
        }
        let session_id = files.session_for(side);
        let path = path.clone();
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            let editor = &mut files.editor;
            editor.error = None;
            editor.notice = None;
            if session_id.is_none() {
                editor.error = Some(
                    "Not connected — your changes are kept in the editor; reconnect and save again"
                        .into(),
                );
                return;
            }
            editor.saving = true;
            editor.save_op = op;
            editor.saving_text = Some(contents.clone());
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
        let target = self
            .files
            .get(&host_id)
            .and_then(|f| Some((f.editor.side?, f.editor.open_path.clone()?)));
        if let Some((side, path)) = target {
            self.editor_load(host_id, side, path, None);
        }
    }

    pub(crate) fn editor_close(&mut self, host_id: Uuid) {
        let dirty = self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editor.is_dirty());
        if dirty {
            if let Some(files) = self.files.get_mut(&host_id) {
                files.editor.pending = Some(EditorPending::Close);
            }
            return;
        }
        self.editor_close_now(host_id);
    }

    fn editor_close_now(&mut self, host_id: Uuid) {
        if let Some(files) = self.files.get_mut(&host_id) {
            let last_system_path = files.editor.last_system_path.take();
            files.editor = EditorTabState {
                last_system_path,
                ..EditorTabState::default()
            };
        }
    }

    /// The discard banner's confirm: run the pending action.
    fn editor_confirm_pending(&mut self, host_id: Uuid) {
        let pending = self
            .files
            .get_mut(&host_id)
            .and_then(|f| f.editor.pending.take());
        match pending {
            Some(EditorPending::Open(side, entry)) => {
                self.editor_load(host_id, side, entry.path.clone(), Some(entry.size));
            }
            Some(EditorPending::Reload) => self.editor_reload_now(host_id),
            Some(EditorPending::Close) => self.editor_close_now(host_id),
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
        let Some(host_id) = self
            .files
            .iter()
            .find(|(_, f)| f.editor.load_op == op && f.editor.loading)
            .map(|(id, _)| *id)
        else {
            return;
        };
        if let Some(files) = self.files.get_mut(&host_id) {
            let editor = &mut files.editor;
            editor.loading = false;
            match result {
                Ok(text) => {
                    editor.buffer = Some(EditorBuffer::new(&text));
                    editor.error = None;
                    editor.notice = None;
                }
                Err(message) => {
                    editor.buffer = None;
                    editor.error = Some(message);
                }
            }
        }
        let _ = path;
    }

    /// Session event: a save finished. The snapshot becomes
    /// what was sent, so typing during the save stays dirty.
    pub(crate) fn on_editor_saved(&mut self, op: u64, path: String, result: Result<(), String>) {
        let Some(host_id) = self
            .files
            .iter()
            .find(|(_, f)| f.editor.save_op == op && f.editor.saving)
            .map(|(id, _)| *id)
        else {
            return;
        };
        let mut saved = false;
        if let Some(files) = self.files.get_mut(&host_id) {
            let editor = &mut files.editor;
            editor.saving = false;
            let sent = editor.saving_text.take();
            match result {
                Ok(()) => {
                    if let (Some(buffer), Some(sent)) = (&mut editor.buffer, sent) {
                        buffer.mark_saved_text(&sent);
                    }
                    editor.error = None;
                    editor.notice = Some(format!("Saved {path}"));
                    saved = true;
                }
                Err(message) => {
                    editor.error = Some(format!("{message} Your changes are still in the editor."));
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
            let side = self
                .files
                .get(&host_id)
                .and_then(|f| f.editor.side)
                .unwrap_or(PaneSide::Remote);
            self.files_refresh(host_id, side);
        }
    }

    /// Keyboard for the Editor sub-tab. `insert` is the typed
    /// text (key_char) or the raw paste for Ctrl+V, routed by
    /// the shell. Returns true when consumed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn editor_on_key(
        &mut self,
        host_id: Uuid,
        key: &str,
        control: bool,
        shift: bool,
        insert: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        // Claim keys while the editor surface holds focus, or
        // while focus is on inert chrome (root / a file pane
        // that is not rendered on this sub-tab — e.g. right
        // after opening from the SFTP context menu). A real
        // text field elsewhere keeps its keys: those handlers
        // run before this one in the shell anyway.
        if self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editor.path_focused)
        {
            match key {
                "escape" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.path_focused = false;
                    }
                }
                "enter" => {
                    self.editor_open_path(host_id);
                }
                _ => {
                    set_current_input_key(Some("editor-path-0".into()));
                    if let Some(f) = self.files.get_mut(&host_id) {
                        let mut cursor = f.editor.path_cursor.min(f.editor.path_input.len());
                        text_edit(&mut f.editor.path_input, &mut cursor, key, insert);
                        f.editor.path_cursor = cursor;
                    }
                }
            }
            cx.notify();
            return true;
        }
        let claimed = self.files_focus_editor.is_focused(window)
            || self.root_focus.is_focused(window)
            || self.files_focus_local.is_focused(window)
            || self.files_focus_remote.is_focused(window);
        if !claimed {
            return false;
        }
        if control {
            match key {
                "s" => self.editor_save(host_id),
                "v" => {
                    if let Some(text) = insert {
                        self.editor_edit(host_id, |b| b.insert(text));
                    }
                }
                "home" => self.editor_edit(host_id, |b| b.move_doc_start()),
                "end" => self.editor_edit(host_id, |b| b.move_doc_end()),
                "left" => self.editor_edit(host_id, |b| b.move_line_start()),
                "right" => self.editor_edit(host_id, |b| b.move_line_end()),
                _ => return false,
            }
            self.editor_scroll_to_cursor(host_id);
            cx.notify();
            return true;
        }
        match key {
            "enter" => self.editor_edit(host_id, |b| b.insert_newline()),
            "tab" if shift => self.editor_edit(host_id, |b| b.dedent()),
            "tab" => self.editor_edit(host_id, |b| b.insert_tab()),
            "backspace" => self.editor_edit(host_id, |b| b.backspace()),
            "delete" => self.editor_edit(host_id, |b| b.delete()),
            "left" => self.editor_edit(host_id, |b| b.move_left()),
            "right" => self.editor_edit(host_id, |b| b.move_right()),
            "up" => self.editor_edit(host_id, |b| b.move_vertical(-1)),
            "down" => self.editor_edit(host_id, |b| b.move_vertical(1)),
            "pageup" => self.editor_edit(host_id, |b| b.move_vertical(-30)),
            "pagedown" => self.editor_edit(host_id, |b| b.move_vertical(30)),
            "home" => self.editor_edit(host_id, |b| b.move_line_start()),
            "end" => self.editor_edit(host_id, |b| b.move_line_end()),
            "escape" => {
                window.focus(&self.root_focus, cx);
            }
            _ => {
                let Some(text) = insert.filter(|t| !t.is_empty()) else {
                    return false;
                };
                // Function keys etc. arrive with no key_char;
                // anything printable lands in the buffer.
                if text.chars().any(|c| c.is_control() && c != '\t') {
                    return false;
                }
                self.editor_edit(host_id, |b| b.insert(text));
            }
        }
        self.editor_scroll_to_cursor(host_id);
        cx.notify();
        true
    }

    fn editor_edit(&mut self, host_id: Uuid, edit: impl FnOnce(&mut EditorBuffer)) {
        if let Some(files) = self.files.get_mut(&host_id)
            && !files.editor.loading
            && let Some(buffer) = &mut files.editor.buffer
        {
            edit(buffer);
            files.editor.notice = None;
        }
    }

    /// Keep the cursor line inside the scroll viewport after
    /// keyboard movement (the windowed renderer follows the
    /// scroll offset, so this is the only sync needed).
    fn editor_scroll_to_cursor(&self, host_id: Uuid) {
        let Some((line, _)) = self
            .files
            .get(&host_id)
            .and_then(|f| f.editor.buffer.as_ref())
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

    fn editor_focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        let handle = self.files_focus_editor.clone();
        window.focus(&handle, cx);
    }

    /// The Editor sub-tab: header (path, dirty state, actions),
    /// banners (error / discard confirm), the windowed code
    /// surface or the empty state, and a status strip.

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

    fn editor_sidebar(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let files = self.files.get(&host_id);
        let panel = files.map(|f| f.editor.panel).unwrap_or_default();
        let workspace = files.and_then(|f| f.editor.workspace_dir.clone());
        let remote_path = files.map(|f| f.remote.path.clone()).unwrap_or_default();
        let entries: Vec<FileEntry> = files
            .map(|f| {
                f.remote
                    .visible(f.show_hidden)
                    .iter()
                    .take(300)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let open_path = files.and_then(|f| f.editor.open_path.clone());
        let path_input = files
            .map(|f| f.editor.path_input.clone())
            .unwrap_or_default();
        let path_cursor = files.map(|f| f.editor.path_cursor).unwrap_or(0);
        let path_focused = files.is_some_and(|f| f.editor.path_focused);
        let resolving = files.is_some_and(|f| f.editor.resolving);

        let mut bar = div()
            .flex()
            .flex_col()
            .w(px(264.))
            .flex_shrink_0()
            .min_h(px(0.))
            .gap_2()
            .p_3()
            .rounded(px(radius::PANEL))
            .bg(rgb(surface()))
            .border_1()
            .border_color(stroke())
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .gap_1()
                    .child(
                        choice_chip(
                            ("editor-panel", 0usize),
                            "Explorer".into(),
                            panel == EditorPanel::Explorer,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(f) = this.files.get_mut(&host_id) {
                                f.editor.panel = EditorPanel::Explorer;
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        choice_chip(
                            ("editor-panel", 1usize),
                            "Git".into(),
                            panel == EditorPanel::Git,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(f) = this.files.get_mut(&host_id) {
                                f.editor.panel = EditorPanel::Git;
                            }
                            this.ensure_git(host_id);
                            cx.notify();
                        })),
                    ),
            );
        if panel == EditorPanel::Git {
            return bar.child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(text_muted()))
                    .child("Source control for the opened directory / repository."),
            );
        }
        bar = bar
            .child(caption("Open from server"))
            .child(
                form_field(
                    ("editor-path", 0),
                    "File or directory path",
                    &path_input,
                    "/srv/app or /srv/app/main.rs",
                    path_focused,
                    false,
                    path_focused.then_some(path_cursor),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(f) = this.files.get_mut(&host_id) {
                        f.editor.path_focused = true;
                    }
                    cx.notify();
                })),
            )
            .child(
                action_button(
                    "editor-open",
                    IconName::FolderOpen,
                    if resolving { "Opening…" } else { "Open" },
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.editor_open_path(host_id);
                    cx.notify();
                })),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(rgb(text_faint()))
                    .child(
                        "Click an item to put its address above, then Open — or double-click it.",
                    ),
            )
            .child(caption("Workspace"))
            .child(
                div()
                    .font_family(MONO_FONT)
                    .text_size(px(11.5))
                    .text_color(rgb(text_muted()))
                    .truncate()
                    .child(workspace.clone().unwrap_or_else(|| remote_path.clone())),
            );
        // Explorer tree: current remote directory listing.
        let mut tree = div().flex().flex_col().gap(px(1.));
        if remote_path != "/" && !remote_path.is_empty() {
            tree = tree.child(
                div()
                    .id("editor-tree-up")
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py(px(3.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .hover(|el| el.bg(hover()))
                    .child(icon(IconName::FolderUp, 14., text_muted()))
                    .child("..")
                    .on_click(cx.listener(move |this, event: &gpui::ClickEvent, _, cx| {
                        if event.click_count() >= 2 {
                            this.files_go_up(host_id, PaneSide::Remote);
                            if let Some(f) = this.files.get_mut(&host_id) {
                                f.editor.workspace_dir = Some(f.remote.path.clone());
                                f.editor.path_input = f.remote.path.clone();
                                f.editor.path_cursor = f.editor.path_input.len();
                            }
                        } else if let Some(f) = this.files.get_mut(&host_id) {
                            let parent = f
                                .remote
                                .path
                                .rsplit_once('/')
                                .map(|(p, _)| {
                                    if p.is_empty() {
                                        "/".into()
                                    } else {
                                        p.to_string()
                                    }
                                })
                                .unwrap_or_else(|| "/".into());
                            f.editor.path_input = parent;
                            f.editor.path_cursor = f.editor.path_input.len();
                            f.editor.error = None;
                        }
                        cx.notify();
                    })),
            );
        }
        for (index, entry) in entries.into_iter().enumerate() {
            let is_open =
                open_path.as_deref() == Some(entry.path.as_str()) || path_input == entry.path;
            let entry_click = entry.clone();
            tree = tree.child(
                div()
                    .id(("editor-tree", index))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py(px(3.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .when(is_open, |el| el.bg(tint(accent(), 0.14)))
                    .hover(|el| el.bg(hover()))
                    .child(icon(
                        if entry.is_dir() {
                            IconName::Folder
                        } else {
                            IconName::File
                        },
                        14.,
                        if entry.is_dir() {
                            accent()
                        } else {
                            text_muted()
                        },
                    ))
                    .child(div().truncate().child(entry.name.clone()))
                    .on_click(
                        cx.listener(move |this, event: &gpui::ClickEvent, window, cx| {
                            if event.click_count() >= 2 {
                                this.editor_open_entry(host_id, &entry_click);
                                if !entry_click.is_dir() {
                                    this.editor_focus(window, cx);
                                }
                            } else if let Some(f) = this.files.get_mut(&host_id) {
                                f.editor.path_input = entry_click.path.clone();
                                f.editor.path_cursor = f.editor.path_input.len();
                                f.editor.path_focused = false;
                                f.editor.error = None;
                            }
                            cx.notify();
                        }),
                    ),
            );
        }
        bar.child(scroll_area(
            &self.scroll_state(&format!("editor-explorer-{host_id}")),
            div().flex_1().min_h(px(0.)),
            tree,
        ))
    }

    /// Open a known entry (double-click / resolved stat):
    /// directory becomes the workspace, file opens for editing.
    pub(crate) fn editor_open_entry(&mut self, host_id: Uuid, entry: &FileEntry) {
        if let Some(f) = self.files.get_mut(&host_id) {
            f.editor.path_input = entry.path.clone();
            f.editor.path_cursor = f.editor.path_input.len();
            f.editor.path_focused = false;
            f.editor.error = None;
            f.editor.resolving = false;
        }
        if entry.is_dir() {
            if let Some(f) = self.files.get_mut(&host_id) {
                f.editor.workspace_dir = Some(entry.path.clone());
            }
            self.files_navigate(host_id, PaneSide::Remote, entry.path.clone());
        } else {
            if let Some(parent) = entry.path.rsplit_once('/').map(|(p, _)| {
                if p.is_empty() {
                    "/".to_string()
                } else {
                    p.to_string()
                }
            }) {
                if let Some(f) = self.files.get_mut(&host_id) {
                    f.editor.workspace_dir = Some(parent.clone());
                }
                self.files_navigate(host_id, PaneSide::Remote, parent);
            }
            self.editor_open(host_id, PaneSide::Remote, entry);
        }
    }

    /// Open button / Enter: resolve the address above (typed or
    /// filled by clicking the tree). Known tree entries open
    /// immediately; anything else is statted on the server so
    /// file vs directory is never guessed.
    pub(crate) fn editor_open_path(&mut self, host_id: Uuid) {
        let Some(files) = self.files.get_mut(&host_id) else {
            return;
        };
        let raw = files.editor.path_input.trim().to_string();
        if raw.is_empty() {
            // Nothing typed: put the current directory address
            // up and focus it, so Open never dead-ends.
            files.editor.path_input = files.remote.path.clone();
            files.editor.path_cursor = files.editor.path_input.len();
            files.editor.path_focused = true;
            files.editor.error = None;
            return;
        }
        let home = files.remote_home.clone().unwrap_or_else(|| "/".into());
        let path = if raw == "~" {
            home.clone()
        } else if let Some(rest) = raw.strip_prefix("~/") {
            format!("{}/{rest}", home.trim_end_matches('/'))
        } else if raw.starts_with('/') {
            raw.clone()
        } else {
            format!("{}/{raw}", files.remote.path.trim_end_matches('/'))
        };
        let path = path.trim_end_matches('/').to_string();
        let path = if path.is_empty() { "/".into() } else { path };
        files.editor.path_input = path.clone();
        files.editor.path_cursor = path.len();
        files.editor.path_focused = false;
        files.editor.error = None;
        // Already in the current listing: kind is known.
        if let Some(entry) = files
            .remote
            .entries
            .iter()
            .find(|e| e.path == path)
            .cloned()
        {
            self.editor_open_entry(host_id, &entry);
            return;
        }
        if path == files.remote.path {
            let entry = FileEntry {
                name: veyhost_sftp::base_name_remote(&path),
                path,
                kind: veyhost_sftp::EntryKind::Dir,
                link_to_dir: false,
                link_target: None,
                size: 0,
                modified_unix: None,
                mode: None,
                uid: None,
                gid: None,
            };
            self.editor_open_entry(host_id, &entry);
            return;
        }
        let session_id = files.session_for(PaneSide::Remote);
        let op = self.next_files_op();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.editor.open_op = op;
            files.editor.resolving = session_id.is_some();
            if session_id.is_none() {
                files.editor.error =
                    Some("Not connected — connect to open files from the server".into());
            }
        }
        if let Some(session_id) = session_id
            && let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id)
        {
            session.editor_stat(op, path);
        }
    }

    /// Stat result for the Open button.
    pub(crate) fn on_editor_stat(
        &mut self,
        op: u64,
        path: String,
        result: Result<FileEntry, String>,
    ) {
        let Some(host_id) = self
            .files
            .iter()
            .find(|(_, f)| f.editor.open_op == op && f.editor.resolving)
            .map(|(id, _)| *id)
        else {
            return;
        };
        match result {
            Ok(mut entry) => {
                entry.path = path;
                self.editor_open_entry(host_id, &entry);
            }
            Err(message) => {
                if let Some(files) = self.files.get_mut(&host_id) {
                    files.editor.resolving = false;
                    files.editor.error = Some(message);
                }
            }
        }
    }

    fn editor_main_view(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        host: &crate::shell::HostInfo,
    ) -> Div {
        let files = self.files.get(&host_id);
        let editor = files.map(|f| &f.editor);
        let open_path = editor.and_then(|e| e.open_path.clone());
        let dirty = editor.is_some_and(|e| e.is_dirty());
        let loading = editor.is_some_and(|e| e.loading);
        let saving = editor.is_some_and(|e| e.saving);
        let has_buffer = editor.is_some_and(|e| e.buffer.is_some());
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
            .child(icon(IconName::FileCode, 18., accent()))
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
                                    .text_size(px(15.))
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
                                .text_size(px(11.5))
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

        // Discard-confirm banner.
        if let Some(pending) = editor.and_then(|e| e.pending.clone()) {
            let what = match &pending {
                EditorPending::Open(_, entry) => {
                    format!("open {} instead", entry.name)
                }
                EditorPending::Reload => "reload the file from the server".into(),
                EditorPending::Close => "close the editor".into(),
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
                    .child(icon(IconName::TriangleAlert, 14., warning()))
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
        if let Some(error) = editor.and_then(|e| e.error.clone()) {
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
                    .child(icon(IconName::CircleAlert, 14., danger()))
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
        let status = match editor.and_then(|e| e.buffer.as_ref()) {
            Some(buffer) => {
                let (line, col) = buffer.line_col();
                format!(
                    "Ln {line}, Col {col} · {} · {} · UTF-8 · {} · {} lines · Ctrl+S save",
                    editor.map(|e| e.language.label()).unwrap_or("Text"),
                    format_size(buffer.save_len() as u64),
                    buffer.line_ending_label(),
                    buffer.line_count(),
                )
            }
            None => "In-app editor: UTF-8 text up to 1 MiB / 20 000 lines, basic highlighting. \
                     Bigger files: system editor or download."
                .to_string(),
        };
        let notice = editor.and_then(|e| e.notice.clone());
        page.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .pb_3()
                .text_size(px(11.5))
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
            .child(
                div()
                    .max_w(px(560.))
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "Open a remote file here to edit it in the app and save it back over SFTP, \
                         or keep using your system editor (saves re-upload automatically). \
                         Select a file in the SFTP tab first — or right-click it there and choose \
                         “Edit in app”.",
                    ),
            );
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
                            .text_size(px(12.5))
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
                    .child(icon(IconName::PencilLine, 14., info()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(12.5))
                            .child(path.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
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
        let mut actions = div().flex().flex_wrap().gap_2();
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
        body.child(actions).child(div().flex_1())
    }

    /// The code surface: windowed lines (gutter + highlighted
    /// tokens + caret on the cursor line) inside the shared
    /// scroll area. A spacer of the full document height keeps
    /// the scrollbar honest while only ~[`RENDER_LINES`] rows
    /// exist as elements.
    fn editor_surface(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let editor = &files.editor;
        let Some(buffer) = &editor.buffer else {
            return div();
        };
        let language = editor.language;
        let text = buffer.text();
        let line_count = buffer.line_count();
        let (cursor_line, _) = buffer.line_col();
        let cursor = buffer.cursor();

        let state = self.scroll_state(&format!("files-editor-{host_id}"));
        let first = ((-state.offset_y()) / LINE_H).floor().max(0.0) as usize;
        let first = first.min(line_count.saturating_sub(1));
        let last = (first + RENDER_LINES).min(line_count);

        // Byte offset of the first rendered line.
        let mut byte = 0usize;
        for _ in 0..first {
            match text[byte..].find('\n') {
                Some(j) => byte += j + 1,
                None => {
                    byte = text.len();
                    break;
                }
            }
        }

        let mut rows = div()
            .id("files-editor-rows")
            .relative()
            .w_full()
            .h(px(line_count as f32 * LINE_H))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    this.editor_click(host_id, event);
                    this.editor_focus(window, cx);
                    cx.notify();
                }),
            );
        let mut line_byte = byte;
        for line_index in first..last {
            let line_end = text[line_byte..]
                .find('\n')
                .map(|j| line_byte + j)
                .unwrap_or(text.len());
            let line = &text[line_byte..line_end];
            let is_cursor_line = line_index + 1 == cursor_line;
            rows = rows.child(self.editor_line_row(
                cx,
                host_id,
                line_index,
                line,
                language,
                is_cursor_line.then_some(cursor - line_byte),
            ));
            line_byte = (line_end + 1).min(text.len());
        }

        let focused = self.files_focus_editor.clone();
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
                        editor.open_path.clone().unwrap_or_default()
                    )))
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.))
                    .cursor_text()
                    .child(scroll_area(
                        &state,
                        div().flex_1().min_h(px(0.)),
                        div().child(rows),
                    )),
                &focused,
            ))
    }

    /// One rendered line: number gutter, highlighted tokens,
    /// caret split into the cursor line. Long lines clip
    /// (no sideways scroll — stated in the status strip).
    #[allow(clippy::too_many_arguments)]
    fn editor_line_row(
        &self,
        _cx: &mut Context<Self>,
        _host_id: Uuid,
        line_index: usize,
        line: &str,
        language: Language,
        caret_in_line: Option<usize>,
    ) -> Div {
        let display = expand_tabs(line);
        // Tokenize the display text so spans line up with what
        // is painted; the caret byte maps through tab expansion
        // by counting display chars before it.
        let caret_display = caret_in_line.map(|byte| {
            let before = &line[..byte.min(line.len())];
            expand_tabs(before).len()
        });
        let mut content = div()
            .flex()
            .items_center()
            .flex_1()
            .min_w(px(0.))
            .overflow_hidden()
            .font_family(MONO_FONT)
            .text_size(px(FONT_PX))
            .whitespace_nowrap();
        if display.is_empty() {
            if caret_display.is_some() {
                content = content.child(caret_bar());
            }
        } else {
            for token in highlight_line(language, &display) {
                let span = &display[token.start..token.end];
                match caret_display {
                    Some(caret) if caret > token.start && caret < token.end => {
                        let (before, after) = span.split_at(caret - token.start);
                        content = content
                            .child(token_span(before, token.kind))
                            .child(caret_bar())
                            .child(token_span(after, token.kind));
                    }
                    Some(caret) if caret == token.start => {
                        content = content
                            .child(caret_bar())
                            .child(token_span(span, token.kind));
                    }
                    _ => {
                        content = content.child(token_span(span, token.kind));
                    }
                }
            }
            if caret_display == Some(display.len()) {
                content = content.child(caret_bar());
            }
        }
        div()
            .absolute()
            .top(px(line_index as f32 * LINE_H))
            .left(px(0.))
            .right(px(0.))
            .h(px(LINE_H))
            .flex()
            .items_center()
            .when(caret_in_line.is_some(), |el| el.bg(tint(accent(), 0.08)))
            .child(
                div()
                    .w(px(GUTTER_W))
                    .flex_shrink_0()
                    .pr_3()
                    .text_right()
                    .font_family(MONO_FONT)
                    .text_size(px(11.))
                    .text_color(rgb(if caret_in_line.is_some() {
                        accent()
                    } else {
                        text_faint()
                    }))
                    .child(format!("{}", line_index + 1)),
            )
            .child(content)
    }

    /// Click → cursor. Line from the scroll offset + click y
    /// relative to the viewport; column from click x past the
    /// gutter at the mono advance width. Approximate by a
    /// character at worst — keyboard movement is exact.
    fn editor_click(&mut self, host_id: Uuid, event: &MouseDownEvent) {
        let state = self.scroll_state(&format!("files-editor-{host_id}"));
        let origin = state.viewport_origin();
        let y = event.position.y.as_f32() - origin.1 - state.offset_y();
        let x = event.position.x.as_f32() - origin.0 - GUTTER_W;
        let line = (y / LINE_H).floor().max(0.0) as usize;
        let display_col = (x / CHAR_W).round().max(0.0) as usize;
        if let Some(files) = self.files.get_mut(&host_id)
            && let Some(buffer) = &mut files.editor.buffer
        {
            let line_text = buffer
                .text()
                .lines()
                .nth(line)
                .unwrap_or_default()
                .to_string();
            let col = display_col_to_char_col(&line_text, display_col);
            buffer.set_cursor_line_col(line, col);
        }
    }
}

fn caret_bar() -> Div {
    div()
        .w(px(2.))
        .h(px(15.))
        .flex_shrink_0()
        .rounded_full()
        .bg(rgb(accent()))
}

fn token_span(text: &str, kind: TokenKind) -> Div {
    div()
        .flex_shrink_0()
        .whitespace_nowrap()
        .text_color(rgb(token_color(kind)))
        .when(kind == TokenKind::Keyword, |el| {
            el.font_weight(FontWeight::SEMIBOLD)
        })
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
