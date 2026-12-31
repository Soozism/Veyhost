//! Editor keyboard (VS Code basics): selection movement,
//! undo/redo, clipboard, find/replace, go-to-line, line
//! operations, comment toggle, tab switching — plus typing
//! for the find/goto/path/prompt fields. Split out of
//! `editor.rs` (file-size guard); state stays on `Shell`.

use gpui::{Context, Window};
use uuid::Uuid;

use crate::components::*;
use crate::editor::{EditorPanel, EditorPromptKind};
use crate::shell::Shell;

impl Shell {
    /// Open the find bar (Ctrl+F) or find+replace (Ctrl+H),
    /// seeding the query from a single-line selection.
    pub(crate) fn editor_open_find(&mut self, host_id: Uuid, replace: bool) {
        if let Some(files) = self.files.get_mut(&host_id) {
            let editor = &mut files.editor;
            editor.find_open = true;
            editor.goto_open = false;
            editor.path_focused = false;
            if let Some(selected) = editor
                .active_doc()
                .and_then(|d| d.buffer.as_ref())
                .and_then(|b| b.selected_text())
                .filter(|t| !t.contains('\n'))
                .map(str::to_string)
            {
                editor.find_cursor = selected.len();
                editor.find_query = selected;
            }
            editor.find_focused = !replace;
            editor.replace_focused = replace;
        }
        self.editor_find_incremental(host_id);
    }

    /// Incremental find while typing: select the first match
    /// at/after the current selection start (wrapping) and
    /// refresh the "n of m" status without advancing on
    /// every keystroke.
    pub(crate) fn editor_find_incremental(&mut self, host_id: Uuid) {
        let Some(files) = self.files.get_mut(&host_id) else {
            return;
        };
        let editor = &mut files.editor;
        if editor.find_query.is_empty() {
            editor.find_status = None;
            return;
        }
        let query = editor.find_query.clone();
        let case = editor.find_case;
        let Some(buffer) = editor.active_doc_mut().and_then(|d| d.buffer.as_mut()) else {
            editor.find_status = None;
            return;
        };
        let matches = buffer.find_all(&query, case, usize::MAX);
        if matches.is_empty() {
            editor.find_status = Some((0, 0));
            return;
        }
        let from = buffer
            .selection_range()
            .map(|(start, _)| start)
            .unwrap_or_else(|| buffer.cursor());
        let index = matches
            .iter()
            .position(|(start, _)| *start >= from)
            .unwrap_or(0);
        let (start, end) = matches[index];
        buffer.set_cursor(start);
        buffer.set_cursor_ext(end, true);
        editor.find_status = Some((index + 1, matches.len()));
    }

    pub(crate) fn editor_find_step(&mut self, host_id: Uuid, prev: bool) {
        let mut status = None;
        if let Some(files) = self.files.get_mut(&host_id) {
            let query = files.editor.find_query.clone();
            let case = files.editor.find_case;
            if let Some(buffer) = files
                .editor
                .active_doc_mut()
                .and_then(|d| d.buffer.as_mut())
            {
                status = if prev {
                    buffer.find_prev(&query, case)
                } else {
                    buffer.find_next(&query, case)
                };
            }
            files.editor.find_status = Some(status.unwrap_or((0, 0)));
        }
        self.editor_scroll_to_cursor(host_id);
    }

    pub(crate) fn editor_replace_one(&mut self, host_id: Uuid) {
        let mut status = None;
        if let Some(files) = self.files.get_mut(&host_id) {
            let query = files.editor.find_query.clone();
            let replacement = files.editor.replace_query.clone();
            let case = files.editor.find_case;
            if let Some(buffer) = files
                .editor
                .active_doc_mut()
                .and_then(|d| d.buffer.as_mut())
            {
                status = buffer.replace_current(&query, &replacement, case);
            }
            files.editor.find_status = Some(status.unwrap_or((0, 0)));
        }
        self.editor_scroll_to_cursor(host_id);
    }

    pub(crate) fn editor_replace_all(&mut self, host_id: Uuid) {
        let mut count = 0;
        if let Some(files) = self.files.get_mut(&host_id) {
            let query = files.editor.find_query.clone();
            let replacement = files.editor.replace_query.clone();
            let case = files.editor.find_case;
            if let Some(buffer) = files
                .editor
                .active_doc_mut()
                .and_then(|d| d.buffer.as_mut())
            {
                count = buffer.replace_all(&query, &replacement, case);
            }
            files.editor.find_status = Some((0, 0));
        }
        self.status_message = Some(format!(
            "Replaced {count} occurrence{}",
            if count == 1 { "" } else { "s" }
        ));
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
        alt: bool,
        insert: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        // Explorer prompt (new/rename/delete) claims typing.
        if self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editor.prompt.is_some())
        {
            let is_delete = self.files.get(&host_id).is_some_and(|f| {
                matches!(
                    f.editor.prompt.as_ref().map(|p| &p.kind),
                    Some(EditorPromptKind::Delete { .. })
                )
            });
            match key {
                "escape" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.prompt = None;
                    }
                }
                "enter" => self.editor_prompt_submit(host_id),
                _ if is_delete => {}
                _ => {
                    set_current_input_key(Some("editor-prompt-0".into()));
                    if let Some(prompt) = self
                        .files
                        .get_mut(&host_id)
                        .and_then(|f| f.editor.prompt.as_mut())
                    {
                        let mut cursor = prompt.cursor.min(prompt.input.len());
                        text_edit(&mut prompt.input, &mut cursor, key, insert);
                        prompt.cursor = cursor;
                        prompt.error = None;
                    }
                }
            }
            cx.notify();
            return true;
        }
        // Context menu: Escape closes it.
        if key == "escape"
            && self
                .files
                .get(&host_id)
                .is_some_and(|f| f.editor.context_menu.is_some())
        {
            if let Some(f) = self.files.get_mut(&host_id) {
                f.editor.context_menu = None;
            }
            cx.notify();
            return true;
        }
        // Go-to-line bar.
        if self.files.get(&host_id).is_some_and(|f| f.editor.goto_open) {
            match key {
                "escape" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.goto_open = false;
                    }
                    self.editor_focus(window, cx);
                }
                "enter" => {
                    let line = self
                        .files
                        .get(&host_id)
                        .and_then(|f| f.editor.goto_input.trim().parse::<usize>().ok());
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.goto_open = false;
                    }
                    if let Some(line) = line {
                        self.editor_edit(host_id, |b| b.goto_line(line));
                        self.editor_scroll_to_cursor(host_id);
                    }
                    self.editor_focus(window, cx);
                }
                _ => {
                    set_current_input_key(Some("editor-goto-0".into()));
                    if let Some(f) = self.files.get_mut(&host_id) {
                        let mut cursor = f.editor.goto_cursor.min(f.editor.goto_input.len());
                        text_edit(&mut f.editor.goto_input, &mut cursor, key, insert);
                        f.editor.goto_cursor = cursor;
                    }
                }
            }
            cx.notify();
            return true;
        }
        // Find / replace fields. Ctrl+A/C/X/V edit the field;
        // other Ctrl shortcuts fall through to the editor.
        let find_field = self.files.get(&host_id).and_then(|f| {
            if f.editor.find_focused {
                Some(true)
            } else if f.editor.replace_focused {
                Some(false)
            } else {
                None
            }
        });
        if let Some(is_find) = find_field
            && !(control && !matches!(key, "a" | "c" | "x" | "v"))
        {
            match key {
                "escape" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.find_open = false;
                        f.editor.find_focused = false;
                        f.editor.replace_focused = false;
                    }
                    self.editor_focus(window, cx);
                }
                "enter" if is_find => self.editor_find_step(host_id, shift),
                "enter" => self.editor_replace_one(host_id),
                "tab" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.find_focused = !is_find;
                        f.editor.replace_focused = is_find;
                    }
                }
                _ => {
                    set_current_input_key(Some(
                        if is_find {
                            "editor-find-0"
                        } else {
                            "editor-replace-0"
                        }
                        .into(),
                    ));
                    if let Some(f) = self.files.get_mut(&host_id) {
                        if is_find {
                            let mut cursor = f.editor.find_cursor.min(f.editor.find_query.len());
                            text_edit(&mut f.editor.find_query, &mut cursor, key, insert);
                            f.editor.find_cursor = cursor;
                        } else {
                            let mut cursor =
                                f.editor.replace_cursor.min(f.editor.replace_query.len());
                            text_edit(&mut f.editor.replace_query, &mut cursor, key, insert);
                            f.editor.replace_cursor = cursor;
                        }
                    }
                    if is_find {
                        self.editor_find_incremental(host_id);
                        self.editor_scroll_to_cursor(host_id);
                    }
                }
            }
            cx.notify();
            return true;
        }
        // Path field (Open from server).
        if self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editor.path_focused)
            && !(control && !matches!(key, "a" | "c" | "x" | "v"))
        {
            match key {
                "escape" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.path_focused = false;
                    }
                }
                "enter" => self.editor_open_path(host_id),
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
        // Claim keys while the editor surface holds focus, or
        // while focus is on inert chrome (root / a file pane
        // that is not rendered on this sub-tab — e.g. right
        // after opening from the SFTP context menu). A real
        // text field elsewhere keeps its keys: those handlers
        // run before this one in the shell anyway.
        let claimed = self.files_focus_editor.is_focused(window)
            || self.root_focus.is_focused(window)
            || self.files_focus_local.is_focused(window)
            || self.files_focus_remote.is_focused(window);
        if !claimed {
            return false;
        }
        if self
            .files
            .get(&host_id)
            .is_some_and(|f| f.editor.panel == EditorPanel::Git)
        {
            return false;
        }
        if alt {
            match key {
                "up" if shift => self.editor_edit(host_id, |b| b.duplicate_line()),
                "down" if shift => self.editor_edit(host_id, |b| b.duplicate_line()),
                "up" => self.editor_edit(host_id, |b| b.move_line(-1)),
                "down" => self.editor_edit(host_id, |b| b.move_line(1)),
                "z" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.word_wrap = !f.editor.word_wrap;
                    }
                }
                _ => return false,
            }
            self.editor_scroll_to_cursor(host_id);
            cx.notify();
            return true;
        }
        if control {
            match key {
                "s" if shift => self.editor_save_all(host_id),
                "s" => self.editor_save(host_id),
                "w" => self.editor_close(host_id),
                "f" => self.editor_open_find(host_id, false),
                "h" => self.editor_open_find(host_id, true),
                "g" => {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.goto_open = true;
                        f.editor.goto_input.clear();
                        f.editor.goto_cursor = 0;
                        f.editor.find_focused = false;
                        f.editor.replace_focused = false;
                    }
                }
                "n" if shift => self.editor_prompt_new(host_id, true),
                "n" => self.editor_prompt_new(host_id, false),
                "z" if shift => self.editor_edit(host_id, |b| {
                    b.redo();
                }),
                "z" => self.editor_edit(host_id, |b| {
                    b.undo();
                }),
                "y" => self.editor_edit(host_id, |b| {
                    b.redo();
                }),
                "a" => self.editor_edit(host_id, |b| b.select_all()),
                "c" => {
                    let text = self
                        .files
                        .get(&host_id)
                        .and_then(|f| f.editor.active_doc())
                        .and_then(|d| d.buffer.as_ref())
                        .and_then(|b| b.copy_text());
                    if let Some(text) = text {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                    }
                }
                "x" => {
                    let mut cut = None;
                    self.editor_edit(host_id, |b| cut = b.cut());
                    if let Some(text) = cut {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                    }
                }
                "v" => {
                    if let Some(text) = insert {
                        let text = text.to_string();
                        self.editor_edit(host_id, |b| b.insert(&text));
                    }
                }
                "d" => {
                    // Select word; pressed again, select the
                    // next occurrence (light Ctrl+D — no
                    // multi-cursor, stated in the status bar).
                    let mut next = false;
                    self.editor_edit(host_id, |b| {
                        if b.has_selection() {
                            next = true;
                        } else {
                            b.select_word_at_cursor();
                        }
                    });
                    if next {
                        let query = self
                            .files
                            .get(&host_id)
                            .and_then(|f| f.editor.active_doc())
                            .and_then(|d| d.buffer.as_ref())
                            .and_then(|b| b.selected_text())
                            .map(str::to_string);
                        if let Some(query) = query {
                            self.editor_edit(host_id, |b| {
                                b.find_next(&query, true);
                            });
                        }
                    }
                }
                "l" => self.editor_edit(host_id, |b| b.select_line()),
                "/" => {
                    let markers = self
                        .files
                        .get(&host_id)
                        .and_then(|f| f.editor.active_doc())
                        .and_then(|d| d.language.comment_markers());
                    match markers {
                        Some((prefix, suffix)) => {
                            self.editor_edit(host_id, |b| b.toggle_comment(prefix, suffix));
                        }
                        None => {
                            self.status_message =
                                Some("This language has no line comment syntax".into());
                        }
                    }
                }
                "]" => self.editor_edit(host_id, |b| b.indent_lines()),
                "[" => self.editor_edit(host_id, |b| b.dedent()),
                "k" if shift => self.editor_edit(host_id, |b| b.delete_line()),
                "enter" if shift => self.editor_edit(host_id, |b| {
                    b.move_line_start();
                    b.insert_newline();
                    b.move_vertical(-1);
                }),
                "enter" => self.editor_edit(host_id, |b| {
                    b.move_line_end();
                    b.insert_newline();
                }),
                "home" => self.editor_edit(host_id, |b| b.move_doc_start_ext(shift)),
                "end" => self.editor_edit(host_id, |b| b.move_doc_end_ext(shift)),
                "left" => self.editor_edit(host_id, |b| b.move_word_left_ext(shift)),
                "right" => self.editor_edit(host_id, |b| b.move_word_right_ext(shift)),
                "backspace" => self.editor_edit(host_id, |b| b.delete_word_left()),
                "delete" => self.editor_edit(host_id, |b| b.delete_word_right()),
                "pageup" | "pagedown" => {
                    if let Some(f) = self.files.get_mut(&host_id)
                        && !f.editor.docs.is_empty()
                    {
                        let len = f.editor.docs.len();
                        f.editor.active = if key == "pagedown" {
                            (f.editor.active + 1) % len
                        } else {
                            (f.editor.active + len - 1) % len
                        };
                        f.editor.pending = None;
                    }
                }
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
            "left" => self.editor_edit(host_id, |b| b.move_left_ext(shift)),
            "right" => self.editor_edit(host_id, |b| b.move_right_ext(shift)),
            "up" => self.editor_edit(host_id, |b| b.move_vertical_ext(-1, shift)),
            "down" => self.editor_edit(host_id, |b| b.move_vertical_ext(1, shift)),
            "pageup" => self.editor_edit(host_id, |b| b.move_vertical_ext(-30, shift)),
            "pagedown" => self.editor_edit(host_id, |b| b.move_vertical_ext(30, shift)),
            "home" => self.editor_edit(host_id, |b| b.move_line_start_ext(shift)),
            "end" => self.editor_edit(host_id, |b| b.move_line_end_ext(shift)),
            "f2" => {
                // Rename the active file (explorer prompt).
                let target = self.files.get(&host_id).and_then(|f| {
                    f.editor
                        .active_doc()
                        .map(|d| (d.open_path.clone(), d.name()))
                });
                if let Some((path, name)) = target {
                    self.editor_prompt_rename(host_id, path, name, false);
                }
            }
            "escape" => {
                let mut handled = false;
                if let Some(f) = self.files.get_mut(&host_id) {
                    if f.editor.find_open {
                        f.editor.find_open = false;
                        handled = true;
                    } else if f.editor.goto_open {
                        f.editor.goto_open = false;
                        handled = true;
                    }
                }
                if !handled {
                    let had_selection = self
                        .files
                        .get(&host_id)
                        .and_then(|f| f.editor.active_doc())
                        .and_then(|d| d.buffer.as_ref())
                        .is_some_and(|b| b.has_selection());
                    if had_selection {
                        self.editor_edit(host_id, |b| b.clear_selection());
                    } else {
                        window.focus(&self.root_focus, cx);
                    }
                }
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
                let text = text.to_string();
                self.editor_edit(host_id, |b| b.insert(&text));
            }
        }
        self.editor_scroll_to_cursor(host_id);
        cx.notify();
        true
    }
}
