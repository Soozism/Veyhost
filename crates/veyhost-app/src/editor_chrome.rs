//! Editor chrome (VS Code basics): document tabs with dirty
//! dots, breadcrumbs, find/replace and go-to-line bars, the
//! minimap, the explorer inline prompt (new/rename/delete)
//! and its right-click context menu. Split out of
//! `editor.rs` (file-size guard); state stays on `Shell`.

use gpui::{
    Context, Div, FontWeight, MouseButton, MouseDownEvent, Role, SharedString, div, prelude::*, px,
    rgb,
};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_sftp::{FileEntry, join_remote, parent_remote};

use crate::components::*;
use crate::editor::{
    EditorContextMenu, EditorFsPending, EditorPanel, EditorPrompt, EditorPromptKind, LINE_H,
};
use crate::files::PaneSide;
use crate::forms::{choice_chip, form_field};
use crate::session::FilesOpKind;
use crate::shell::Shell;
use crate::theme::*;

impl Shell {
    // ---------- tabs ----------

    /// Document tabs: name, dirty dot (● replaces × on dirty
    /// tabs, VS Code style — clicking the dot still closes
    /// and asks), close button, click to activate.
    pub(crate) fn editor_tabs_view(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let editor = &files.editor;
        let mut bar = div().flex().flex_wrap().items_center().gap_1().px_4();
        for (index, doc) in editor.docs.iter().enumerate() {
            let active = index == editor.active;
            let dirty = doc.is_dirty();
            bar = bar.child(
                div()
                    .id(("editor-tab", index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!(
                        "{}{}",
                        doc.name(),
                        if dirty { ", unsaved changes" } else { "" }
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .h(px(density::ROW_COMPACT))
                    .px_3()
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .border_1()
                    .when(active, |el| {
                        el.bg(tint(accent(), 0.16))
                            .border_color(tint(accent(), 0.55))
                            .text_color(rgb(text()))
                    })
                    .when(!active, |el| {
                        el.bg(rgb(surface()))
                            .border_color(stroke())
                            .text_color(rgb(text_secondary()))
                    })
                    .hover(|el| el.bg(hover()))
                    .child(icon(IconName::FileCode, icon_size::INLINE, accent()))
                    .child(div().truncate().max_w(px(180.)).child(doc.name()))
                    .child(
                        div()
                            .id(("editor-tab-close", index))
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!("Close {}", doc.name())))
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(density::ROW_ACTION - space::SM))
                            .rounded(px(radius::SMALL))
                            .cursor_pointer()
                            .hover(|el| el.bg(pressed()))
                            .child(if dirty {
                                div()
                                    .text_size(px(scaled(type_scale::MICRO)))
                                    .text_color(rgb(warning()))
                                    .child("●")
                                    .into_any_element()
                            } else {
                                icon(IconName::X, icon_size::INLINE, text_muted())
                                    .into_any_element()
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.editor_close_tab(host_id, index);
                                cx.notify();
                            })),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.editor_activate_tab(host_id, index);
                        this.editor_focus(window, cx);
                        cx.notify();
                    })),
            );
        }
        bar
    }

    /// Breadcrumbs: workspace-relative path segments of the
    /// active document; clicking a folder segment opens it
    /// in the explorer.
    pub(crate) fn editor_breadcrumbs_view(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let Some(doc) = files.editor.active_doc() else {
            return div();
        };
        let path = doc.open_path.clone();
        let mut crumbs: Vec<(String, String, bool)> = Vec::new();
        let mut current = String::new();
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for (i, part) in parts.iter().enumerate() {
            current.push('/');
            current.push_str(part);
            crumbs.push((part.to_string(), current.clone(), i + 1 == parts.len()));
        }
        let mut bar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_1()
            .px_4()
            .text_size(px(scaled(type_scale::META)))
            .text_color(rgb(text_muted()))
            .child(icon(IconName::Folder, icon_size::INLINE, text_faint()));
        for (index, (label, full, is_file)) in crumbs.into_iter().enumerate() {
            if index > 0 {
                bar = bar.child(icon(
                    IconName::ChevronRight,
                    icon_size::INLINE,
                    text_faint(),
                ));
            }
            bar = bar.child(
                div()
                    .id(("editor-crumb", index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(label.clone()))
                    .px_1()
                    .py(px(space::TIGHT))
                    .rounded(px(radius::SMALL))
                    .when(!is_file, |el| {
                        el.cursor_pointer().hover(|el| el.bg(hover()))
                    })
                    .when(is_file, |el| {
                        el.text_color(rgb(text())).font_weight(FontWeight::SEMIBOLD)
                    })
                    .child(label)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !is_file {
                            if let Some(f) = this.files.get_mut(&host_id) {
                                f.editor.workspace_dir = Some(full.clone());
                                f.editor.panel = EditorPanel::Explorer;
                            }
                            this.files_navigate(host_id, PaneSide::Remote, full.clone());
                        }
                        cx.notify();
                    })),
            );
        }
        if doc.is_dirty() {
            bar = bar.child(
                div()
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(warning()))
                    .child("● unsaved"),
            );
        }
        bar
    }

    // ---------- find / goto bars ----------

    pub(crate) fn editor_find_bar(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let editor = &files.editor;
        let status = match editor.find_status {
            Some((0, 0)) if !editor.find_query.is_empty() => "No results".to_string(),
            Some((current, total)) => format!("{current} of {total}"),
            None => String::new(),
        };
        div()
            .flex()
            .flex_wrap()
            .items_end()
            .gap_2()
            .mx_4()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .child(
                div().w(px(220.)).child(
                    form_field(
                        ("editor-find", 0),
                        "Find",
                        &editor.find_query,
                        "Find in file",
                        editor.find_focused,
                        false,
                        editor.find_focused.then_some(editor.find_cursor),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.find_focused = true;
                            f.editor.replace_focused = false;
                        }
                        cx.notify();
                    })),
                ),
            )
            .child(
                div().w(px(220.)).child(
                    form_field(
                        ("editor-replace", 0),
                        "Replace",
                        &editor.replace_query,
                        "Replace with",
                        editor.replace_focused,
                        false,
                        editor.replace_focused.then_some(editor.replace_cursor),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.replace_focused = true;
                            f.editor.find_focused = false;
                        }
                        cx.notify();
                    })),
                ),
            )
            .child(
                div()
                    .pb(px(space::SM))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(status),
            )
            .child(
                tool_button(
                    "editor-find-case",
                    IconName::CaseSensitive,
                    if editor.find_case {
                        "Case: on"
                    } else {
                        "Case: off"
                    },
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(f) = this.files.get_mut(&host_id) {
                        f.editor.find_case = !f.editor.find_case;
                    }
                    this.editor_find_incremental(host_id);
                    cx.notify();
                })),
            )
            .child(
                tool_button("editor-find-prev", IconName::ArrowUp, "Previous").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.editor_find_step(host_id, true);
                        cx.notify();
                    }),
                ),
            )
            .child(
                tool_button("editor-find-next", IconName::ArrowDown, "Next").on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.editor_find_step(host_id, false);
                        cx.notify();
                    },
                )),
            )
            .child(
                tool_button("editor-replace-one", IconName::Check, "Replace").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.editor_replace_one(host_id);
                        cx.notify();
                    }),
                ),
            )
            .child(
                tool_button("editor-replace-all", IconName::CheckCheck, "Replace all").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.editor_replace_all(host_id);
                        cx.notify();
                    }),
                ),
            )
            .child(
                tool_button("editor-find-close", IconName::X, "Close").on_click(cx.listener(
                    move |this, _, window, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.find_open = false;
                            f.editor.find_focused = false;
                            f.editor.replace_focused = false;
                        }
                        this.editor_focus(window, cx);
                        cx.notify();
                    },
                )),
            )
    }

    pub(crate) fn editor_goto_bar(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let editor = &files.editor;
        let total = editor
            .active_doc()
            .and_then(|d| d.buffer.as_ref())
            .map(|b| b.line_count())
            .unwrap_or(0);
        div()
            .flex()
            .items_end()
            .gap_2()
            .mx_4()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .child(div().w(px(200.)).child(form_field(
                ("editor-goto", 0),
                "Go to line",
                &editor.goto_input,
                &format!("Line number (1–{total})"),
                true,
                false,
                Some(editor.goto_cursor),
            )))
            .child(
                div()
                    .pb(px(space::SM))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(format!("of {total} lines · Enter to go · Esc to cancel")),
            )
            .child(
                tool_button("editor-goto-close", IconName::X, "Close").on_click(cx.listener(
                    move |this, _, window, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.goto_open = false;
                        }
                        this.editor_focus(window, cx);
                        cx.notify();
                    },
                )),
            )
    }

    // ---------- minimap ----------

    /// Light minimap: one thin bar per sampled line (width ∝
    /// line length), cursor line highlighted, click jumps.
    /// Sampling caps it at ~140 elements for any file size.
    pub(crate) fn editor_minimap_view(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(files) = self.files.get(&host_id) else {
            return div();
        };
        let Some(buffer) = files.editor.active_doc().and_then(|d| d.buffer.as_ref()) else {
            return div();
        };
        let line_count = buffer.line_count();
        let (cursor_line, _) = buffer.line_col();
        let step = line_count.div_ceil(140).max(1);
        let mut map = div()
            .id("editor-minimap")
            .flex()
            .flex_col()
            .w(px(72.))
            .flex_shrink_0()
            .py_2()
            .px_1()
            .gap(px(space::HAIR))
            .border_l_1()
            .border_color(stroke())
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    // Fraction of the minimap height ≈ fraction
                    // of the document (bars are uniform).
                    let state = this.scroll_state(&format!("files-editor-{host_id}"));
                    let origin = state.viewport_origin();
                    let height = state.viewport_height().max(1.0);
                    let fraction =
                        ((event.position.y.as_f32() - origin.1) / height).clamp(0.0, 1.0);
                    let total = this
                        .files
                        .get(&host_id)
                        .and_then(|f| f.editor.active_doc())
                        .and_then(|d| d.buffer.as_ref())
                        .map(|b| b.line_count())
                        .unwrap_or(1);
                    let line = ((fraction * total as f32) as usize).min(total - 1);
                    this.editor_edit(host_id, |b| b.goto_line(line + 1));
                    let offset = -(line as f32 * LINE_H - height / 2.0).max(0.0);
                    state.set_offset_y(offset);
                    this.editor_focus(window, cx);
                    cx.notify();
                }),
            );
        for (index, line) in buffer.text().split('\n').enumerate() {
            if index % step != 0 {
                continue;
            }
            let width = (line.chars().count() as f32).min(64.0);
            let is_cursor = (index + 1).abs_diff(cursor_line) < step;
            map = map.child(
                div()
                    .h(px(3.))
                    .w(px((width / 64.0 * 62.0).max(2.0)))
                    .rounded_full()
                    .bg(if is_cursor {
                        rgb(accent())
                    } else if line.trim().is_empty() {
                        tint(text_faint(), 0.25)
                    } else {
                        tint(text_muted(), 0.55)
                    }),
            );
        }
        div().child(map)
    }

    // ---------- explorer prompt ----------

    /// Start a new-file / new-folder prompt in the current
    /// explorer directory.
    pub(crate) fn editor_prompt_new(&mut self, host_id: Uuid, folder: bool) {
        self.editor_prompt_new_in(host_id, folder, None);
    }

    pub(crate) fn editor_prompt_new_in(
        &mut self,
        host_id: Uuid,
        folder: bool,
        dir: Option<String>,
    ) {
        if let Some(files) = self.files.get_mut(&host_id) {
            let dir = dir.unwrap_or_else(|| {
                files
                    .editor
                    .workspace_dir
                    .clone()
                    .unwrap_or_else(|| files.remote.path.clone())
            });
            files.editor.panel = EditorPanel::Explorer;
            files.editor.context_menu = None;
            files.editor.prompt = Some(EditorPrompt {
                kind: if folder {
                    EditorPromptKind::NewFolder { dir }
                } else {
                    EditorPromptKind::NewFile { dir }
                },
                input: String::new(),
                cursor: 0,
                error: None,
            });
        }
    }

    pub(crate) fn editor_prompt_rename(
        &mut self,
        host_id: Uuid,
        path: String,
        name: String,
        is_dir: bool,
    ) {
        if let Some(files) = self.files.get_mut(&host_id) {
            files.editor.panel = EditorPanel::Explorer;
            files.editor.context_menu = None;
            files.editor.prompt = Some(EditorPrompt {
                kind: EditorPromptKind::Rename { path, is_dir },
                cursor: name.len(),
                input: name,
                error: None,
            });
        }
    }

    pub(crate) fn editor_prompt_delete(
        &mut self,
        host_id: Uuid,
        path: String,
        name: String,
        is_dir: bool,
    ) {
        if let Some(files) = self.files.get_mut(&host_id) {
            files.editor.panel = EditorPanel::Explorer;
            files.editor.context_menu = None;
            files.editor.prompt = Some(EditorPrompt {
                kind: EditorPromptKind::Delete { path, name, is_dir },
                input: String::new(),
                cursor: 0,
                error: None,
            });
        }
    }

    /// Enter in the prompt: validate, then ride the existing
    /// SFTP mutation ops. Completion opens/retitles/closes
    /// tabs via `editor_on_fs_done`.
    pub(crate) fn editor_prompt_submit(&mut self, host_id: Uuid) {
        let Some(prompt) = self
            .files
            .get(&host_id)
            .and_then(|f| f.editor.prompt.clone())
        else {
            return;
        };
        let fail = |this: &mut Self, message: String| {
            if let Some(prompt) = this
                .files
                .get_mut(&host_id)
                .and_then(|f| f.editor.prompt.as_mut())
            {
                prompt.error = Some(message);
            }
        };
        match prompt.kind {
            EditorPromptKind::Delete { path, .. } => {
                if let Some(f) = self.files.get_mut(&host_id) {
                    f.editor.prompt = None;
                    f.editor.pending_fs = Some(EditorFsPending::Delete { path: path.clone() });
                }
                self.send_remote_op(
                    host_id,
                    PaneSide::Remote,
                    FilesOpKind::Delete { paths: vec![path] },
                );
            }
            EditorPromptKind::NewFile { dir } | EditorPromptKind::NewFolder { dir } => {
                let folder = matches!(
                    self.files.get(&host_id).and_then(|f| f
                        .editor
                        .prompt
                        .as_ref()
                        .map(|p| &p.kind)),
                    Some(EditorPromptKind::NewFolder { .. })
                );
                let name = match veyhost_sftp::validate_entry_name(&prompt.input) {
                    Ok(name) => name,
                    Err(error) => return fail(self, error),
                };
                let path = join_remote(&dir, &name);
                let exists = self.files.get(&host_id).is_some_and(|f| {
                    f.remote.path == dir && f.remote.entries.iter().any(|e| e.path == path)
                });
                if exists {
                    return fail(
                        self,
                        "A file or folder with that name already exists".into(),
                    );
                }
                if let Some(f) = self.files.get_mut(&host_id) {
                    f.editor.prompt = None;
                    f.editor.workspace_dir = Some(dir.clone());
                    if !folder {
                        f.editor.pending_fs =
                            Some(EditorFsPending::CreateOpen { path: path.clone() });
                    }
                }
                if self
                    .files
                    .get(&host_id)
                    .is_some_and(|f| f.remote.path != dir)
                {
                    self.files_navigate(host_id, PaneSide::Remote, dir);
                }
                self.send_remote_op(
                    host_id,
                    PaneSide::Remote,
                    if folder {
                        FilesOpKind::Mkdir { path }
                    } else {
                        FilesOpKind::CreateFile { path }
                    },
                );
            }
            EditorPromptKind::Rename { path, .. } => {
                let name = match veyhost_sftp::validate_entry_name(&prompt.input) {
                    Ok(name) => name,
                    Err(error) => return fail(self, error),
                };
                let new = join_remote(&parent_remote(&path), &name);
                if new == path {
                    if let Some(f) = self.files.get_mut(&host_id) {
                        f.editor.prompt = None;
                    }
                    return;
                }
                let exists = self
                    .files
                    .get(&host_id)
                    .is_some_and(|f| f.remote.entries.iter().any(|e| e.path == new));
                if exists {
                    return fail(
                        self,
                        "A file or folder with that name already exists".into(),
                    );
                }
                if let Some(f) = self.files.get_mut(&host_id) {
                    f.editor.prompt = None;
                    f.editor.pending_fs = Some(EditorFsPending::Rename {
                        old: path.clone(),
                        new: new.clone(),
                    });
                }
                self.send_remote_op(
                    host_id,
                    PaneSide::Remote,
                    FilesOpKind::Rename { old: path, new },
                );
            }
        }
    }

    pub(crate) fn editor_prompt_view(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(prompt) = self
            .files
            .get(&host_id)
            .and_then(|f| f.editor.prompt.clone())
        else {
            return div();
        };
        let (title, label, placeholder, confirm) = match &prompt.kind {
            EditorPromptKind::NewFile { .. } => ("New file", "File name", "name.rs", "Create file"),
            EditorPromptKind::NewFolder { .. } => {
                ("New folder", "Folder name", "folder", "Create folder")
            }
            EditorPromptKind::Rename { is_dir, .. } => (
                if *is_dir {
                    "Rename folder"
                } else {
                    "Rename file"
                },
                "New name",
                "name",
                "Rename",
            ),
            EditorPromptKind::Delete { is_dir, .. } => (
                if *is_dir {
                    "Delete folder"
                } else {
                    "Delete file"
                },
                "",
                "",
                "Delete permanently",
            ),
        };
        let mut body = div()
            .flex()
            .flex_col()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(tint(accent(), 0.5))
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title.to_string()),
            );
        if let EditorPromptKind::Delete { name, is_dir, .. } = &prompt.kind {
            body = body.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_secondary()))
                    .child(format!(
                        "Permanently delete {name}{}? This cannot be undone.",
                        if *is_dir {
                            " and everything inside it"
                        } else {
                            ""
                        }
                    )),
            );
        } else {
            body = body.child(form_field(
                ("editor-prompt", 0),
                label,
                &prompt.input,
                placeholder,
                true,
                false,
                Some(prompt.cursor),
            ));
        }
        if let Some(error) = &prompt.error {
            body = body.child(
                div()
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(danger()))
                    .child(error.clone()),
            );
        }
        let destructive = matches!(prompt.kind, EditorPromptKind::Delete { .. });
        body.child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .child(
                    action_button(
                        "editor-prompt-cancel",
                        IconName::X,
                        "Cancel",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.prompt = None;
                        }
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "editor-prompt-confirm",
                        if destructive {
                            IconName::Trash
                        } else {
                            IconName::Check
                        },
                        confirm,
                        if destructive {
                            ButtonVariant::Danger
                        } else {
                            ButtonVariant::Primary
                        },
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.editor_prompt_submit(host_id);
                        cx.notify();
                    })),
                ),
        )
    }

    // ---------- explorer context menu ----------

    /// Right-click menu for an explorer entry. Rendered at
    /// the shell root (via `files_dialog_view`) so window
    /// coordinates line up; click-away / Escape closes it.
    pub(crate) fn editor_context_menu_view(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let Some(menu) = self
            .files
            .get(&host_id)
            .and_then(|f| f.editor.context_menu.clone())
        else {
            return div();
        };
        let item =
            |id: &'static str,
             ic: IconName,
             label: String,
             destructive: bool,
             cx: &mut Context<Self>,
             action: fn(&mut Shell, &mut Context<Shell>, Uuid, &EditorContextMenu)| {
                let menu = menu.clone();
                div()
                    .id(id)
                    .role(Role::Button)
                    .aria_label(SharedString::from(label.clone()))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py(px(space::TIGHT))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(if destructive { danger() } else { text() }))
                    .hover(|el| el.bg(hover()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(f) = this.files.get_mut(&host_id) {
                            f.editor.context_menu = None;
                        }
                        action(this, cx, host_id, &menu);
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
                cx.listener(move |this, _, _, cx| {
                    if let Some(f) = this.files.get_mut(&host_id) {
                        f.editor.context_menu = None;
                    }
                    cx.notify();
                }),
            )
            .child(
                div()
                    .absolute()
                    .left(px(menu.x.min(self.viewport_w - 250.)))
                    .top(px(menu.y))
                    .flex()
                    .flex_col()
                    .gap(px(space::HAIR))
                    .w(px(240.))
                    .p(px(6.))
                    .rounded(px(radius::PANEL))
                    .bg(rgb(popover()))
                    .border_1()
                    .border_color(stroke_strong())
                    .child(
                        div()
                            .px_3()
                            .py(px(space::TIGHT))
                            .text_size(px(scaled(type_scale::CAPTION)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(menu.name.clone()),
                    )
                    .child(item(
                        "editor-menu-open",
                        if menu.is_dir {
                            IconName::FolderOpen
                        } else {
                            IconName::FileCode
                        },
                        if menu.is_dir {
                            "Open folder".into()
                        } else {
                            "Open in editor".into()
                        },
                        false,
                        cx,
                        |this, _, host_id, menu| {
                            let entry = FileEntry {
                                name: menu.name.clone(),
                                path: menu.path.clone(),
                                kind: if menu.is_dir {
                                    veyhost_sftp::EntryKind::Dir
                                } else {
                                    veyhost_sftp::EntryKind::File
                                },
                                link_to_dir: false,
                                link_target: None,
                                size: 0,
                                modified_unix: None,
                                mode: None,
                                uid: None,
                                gid: None,
                            };
                            this.editor_open_entry(host_id, &entry);
                        },
                    ))
                    .child(item(
                        "editor-menu-new-file",
                        IconName::FileCode,
                        "New file…".into(),
                        false,
                        cx,
                        |this, _, host_id, menu| {
                            let dir = if menu.is_dir {
                                menu.path.clone()
                            } else {
                                parent_remote(&menu.path)
                            };
                            this.editor_prompt_new_in(host_id, false, Some(dir));
                        },
                    ))
                    .child(item(
                        "editor-menu-new-folder",
                        IconName::FolderPlus,
                        "New folder…".into(),
                        false,
                        cx,
                        |this, _, host_id, menu| {
                            let dir = if menu.is_dir {
                                menu.path.clone()
                            } else {
                                parent_remote(&menu.path)
                            };
                            this.editor_prompt_new_in(host_id, true, Some(dir));
                        },
                    ))
                    .child(item(
                        "editor-menu-rename",
                        IconName::Pencil,
                        "Rename…".into(),
                        false,
                        cx,
                        |this, _, host_id, menu| {
                            this.editor_prompt_rename(
                                host_id,
                                menu.path.clone(),
                                menu.name.clone(),
                                menu.is_dir,
                            );
                        },
                    ))
                    .child(item(
                        "editor-menu-copy-path",
                        IconName::Copy,
                        "Copy path".into(),
                        false,
                        cx,
                        |this, cx, _, menu| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                menu.path.clone(),
                            ));
                            this.status_message = Some(format!("Copied path {}", menu.path));
                        },
                    ))
                    .child(item(
                        "editor-menu-delete",
                        IconName::Trash,
                        "Delete…".into(),
                        true,
                        cx,
                        |this, _, host_id, menu| {
                            this.editor_prompt_delete(
                                host_id,
                                menu.path.clone(),
                                menu.name.clone(),
                                menu.is_dir,
                            );
                        },
                    )),
            )
    }

    pub(crate) fn editor_sidebar(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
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
        let open_path = files.and_then(|f| f.editor.active_doc().map(|d| d.open_path.clone()));
        let path_input = files
            .map(|f| f.editor.path_input.clone())
            .unwrap_or_default();
        let path_cursor = files.map(|f| f.editor.path_cursor).unwrap_or(0);
        let path_focused = files.is_some_and(|f| f.editor.path_focused);
        let resolving = files.is_some_and(|f| f.editor.resolving);
        let dirty_paths: Vec<String> = files
            .map(|f| {
                f.editor
                    .docs
                    .iter()
                    .filter(|d| d.is_dirty())
                    .map(|d| d.open_path.clone())
                    .collect()
            })
            .unwrap_or_default();
        let has_prompt = files.is_some_and(|f| f.editor.prompt.is_some());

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
                    .text_size(px(scaled(type_scale::META)))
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
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(text_faint()))
                    .child(
                        "Click an item to put its address above, then Open — or double-click it.",
                    ),
            )
            .child(caption("Workspace"))
            .child(
                div()
                    .font_family(MONO_FONT)
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(text_muted()))
                    .truncate()
                    .child(workspace.clone().unwrap_or_else(|| remote_path.clone())),
            );
        // Explorer toolbar: new file/folder in the current
        // directory + refresh (VS Code explorer actions).
        bar = bar.child(
            div()
                .flex()
                .gap_1()
                .child(
                    tool_button("editor-new-file", IconName::FileCode, "New file").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.editor_prompt_new(host_id, false);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("editor-new-folder", IconName::FolderPlus, "New folder").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.editor_prompt_new(host_id, true);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("editor-explorer-refresh", IconName::RefreshCw, "Refresh")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.files_refresh(host_id, PaneSide::Remote);
                            cx.notify();
                        })),
                ),
        );
        if has_prompt {
            bar = bar.child(self.editor_prompt_view(cx, host_id));
        }
        // Explorer tree: current remote directory listing.
        let mut tree = div().flex().flex_col().gap(px(space::HAIR));
        if remote_path != "/" && !remote_path.is_empty() {
            tree = tree.child(
                div()
                    .id("editor-tree-up")
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py(px(space::TIGHT))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .hover(|el| el.bg(hover()))
                    .child(icon(IconName::FolderUp, icon_size::SMALL, text_muted()))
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
                    .py(px(space::TIGHT))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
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
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .child(entry.name.clone()),
                    )
                    .when(dirty_paths.contains(&entry.path), |el| {
                        el.child(
                            div()
                                .text_size(px(scaled(type_scale::MICRO)))
                                .text_color(rgb(warning()))
                                .child("●"),
                        )
                    })
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener({
                            let entry_menu = entry.clone();
                            move |this, event: &MouseDownEvent, _, cx| {
                                if let Some(f) = this.files.get_mut(&host_id) {
                                    f.editor.context_menu = Some(EditorContextMenu {
                                        path: entry_menu.path.clone(),
                                        name: entry_menu.name.clone(),
                                        is_dir: entry_menu.is_dir(),
                                        x: event.position.x.as_f32(),
                                        y: event.position.y.as_f32(),
                                    });
                                    f.editor.path_input = entry_menu.path.clone();
                                    f.editor.path_cursor = f.editor.path_input.len();
                                }
                                cx.notify();
                            }
                        }),
                    )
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
}
