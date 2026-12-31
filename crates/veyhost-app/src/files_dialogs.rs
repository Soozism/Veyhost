//! Files dialogs and context menu, split out of the `files.rs`
//! god object (issue #79). Rendering only; all state stays on
//! `Shell` / `HostFiles`.

use gpui::{Context, Div, FontWeight, MouseButton, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_sftp::{ConflictDecision, EntryKind, format_size};

use crate::components::*;
use crate::files::{FilesDialog, PaneKind, PaneSide, PendingConflict};
use crate::shell::Shell;
use crate::theme::*;

impl Shell {
    // ---------- dialogs ----------

    pub(crate) fn files_dialog_shell(&self, title: &str, body: Div, actions: Div) -> Div {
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
                    .p(px(space::PAGE))
                    .rounded(px(radius::PANEL))
                    .bg(rgb(popover()))
                    .border_1()
                    .border_color(stroke_strong())
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::HEADING)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title.to_string()),
                    )
                    .child(body)
                    .child(actions),
            )
    }

    pub(crate) fn files_text_input(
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
            .py(px(space::TIGHT))
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(tint(accent(), 0.55))
            .text_size(px(scaled(type_scale::BODY)))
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
        if self.files_dialog.is_none()
            && let Some(host_id) = self.files_host_id()
            && self
                .files
                .get(&host_id)
                .is_some_and(|f| f.editor.context_menu.is_some())
        {
            return Some(self.editor_context_menu_view(cx, host_id));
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
                let mut list = div().flex().flex_col().gap(px(space::HAIR));
                for (_, name, is_dir) in targets.iter().take(8) {
                    list = list.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .text_size(px(scaled(type_scale::BODY)))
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
    pub(crate) fn files_context_menu(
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
                    .py(px(space::TIGHT))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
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

    pub(crate) fn conflict_dialog(&self, cx: &mut Context<Self>, pending: &PendingConflict) -> Div {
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
                            .rounded(px(radius::SMALL))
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
