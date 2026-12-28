//! Vault gate (create / unlock / recovery key), host form, identity form
//! and the Keys page — the Stage A real-data surfaces.
//!
//! Design rules applied here (see `docs/ui-review.md`): one primary action
//! per surface, sentence-case labels, visible field labels (placeholders
//! are hints only), inline errors beside the form, destructive actions
//! confirmed with the consequence named, secrets masked, and every control
//! wired to the encrypted store or labelled with its issue number. Dialogs
//! grow from the center over a scrim; keyboard actions never animate.

use gpui::{Context, Div, ElementId, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_store::{auth_label, identity_public_key};

use crate::components::*;
use crate::shell::{Confirm, Shell};
use crate::theme::*;

/// Host add/edit form state. Fields are exactly as typed; validation lives
/// in `veyhost-store` so it is tested without a GUI.
pub(crate) struct HostForm {
    pub editing: Option<Uuid>,
    /// name, address, port, user, group, tags
    pub fields: [String; 6],
    pub active: usize,
    pub identity_id: Option<Uuid>,
    pub error: Option<String>,
}

impl HostForm {
    pub fn new() -> Self {
        Self {
            editing: None,
            fields: [
                String::new(),
                String::new(),
                "22".into(),
                String::new(),
                String::new(),
                String::new(),
            ],
            active: 0,
            identity_id: None,
            error: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityKind {
    Password,
    KeyFile,
    Generate,
}

/// Identity add/edit form state.
/// Fields: name, username, secret (password or passphrase), key file path,
/// key comment (generation only).
pub(crate) struct IdentityForm {
    pub editing: Option<Uuid>,
    pub kind: IdentityKind,
    pub fields: [String; 5],
    pub active: usize,
    pub error: Option<String>,
    /// Public key of a just-generated identity, shown with a Copy action.
    pub generated_public: Option<String>,
}

impl IdentityForm {
    pub fn new() -> Self {
        Self {
            editing: None,
            kind: IdentityKind::Password,
            fields: Default::default(),
            active: 0,
            error: None,
            generated_public: None,
        }
    }

    /// Field indices visible for the current kind, in tab order.
    pub fn visible_fields(&self) -> &'static [usize] {
        match self.kind {
            IdentityKind::Password => &[0, 1, 2],
            IdentityKind::KeyFile => &[0, 1, 3, 2],
            IdentityKind::Generate => &[0, 1, 4, 2],
        }
    }
}

fn dialog_shell(width: f32, body: Div) -> Div {
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(scrim())
        .child(
            body.w(px(width))
                .p_5()
                .rounded(px(radius::PANEL))
                .bg(rgb(popover()))
                .border_1()
                .border_color(stroke_strong()),
        )
}

/// One labelled text field. The label is always visible; the placeholder is
/// only a hint. Masked fields show bullets, never the secret.
#[allow(clippy::too_many_arguments)]
pub(crate) fn form_field(
    id: (&'static str, usize),
    label: &'static str,
    value: &str,
    placeholder_text: &'static str,
    active: bool,
    masked: bool,
) -> gpui::Stateful<Div> {
    let display = if value.is_empty() {
        div().text_color(rgb(placeholder())).child(placeholder_text)
    } else if masked {
        div().child("•".repeat(value.chars().count().min(40)))
    } else {
        div().truncate().child(value.to_string())
    };
    div()
        .id(id)
        .role(Role::TextInput)
        .aria_label(label)
        .flex()
        .flex_col()
        .gap_1()
        .child(caption(label))
        .child(
            div()
                .flex()
                .items_center()
                .px_3()
                .py(px(8.))
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .border_1()
                .border_color(if active {
                    rgb(focus_ring_color())
                } else {
                    stroke()
                })
                .text_size(px(type_scale::BODY))
                .cursor_pointer()
                .child(div().flex_1().min_w(px(0.)).child(display))
                .when(active, |el| {
                    el.child(div().w(px(2.)).h(px(16.)).ml_1().bg(rgb(accent())))
                }),
        )
}

fn error_line(error: &Option<String>) -> Option<Div> {
    error.as_ref().map(|message| {
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(tint(danger(), 0.14))
            .text_size(px(type_scale::META))
            .text_color(rgb(danger()))
            .child(icon(IconName::CircleAlert, 14., danger()))
            .child(message.clone())
    })
}

/// A selectable chip (identity choice, group suggestion, kind selector).
/// `id` must be unique per rendered instance (see `components::action_button`):
/// two identities can share a display label, so the label is never the id.
fn choice_chip(id: impl Into<ElementId>, label: String, active: bool) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(SharedString::from(label.clone()))
        .px(px(10.))
        .py(px(5.))
        .rounded_full()
        .cursor_pointer()
        .border_1()
        .text_size(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .when(active, |el| {
            el.bg(rgb(accent_deep()))
                .border_color(rgb(accent_deep()))
                .text_color(rgb(on_accent()))
        })
        .when(!active, |el| {
            el.bg(rgb(surface()))
                .border_color(stroke())
                .text_color(rgb(text_secondary()))
        })
        .hover(|el| el.bg(rgb(raised())))
        .child(label)
}

impl Shell {
    // ---------- vault gate ----------

    /// Full-window gate shown whenever the vault is locked and demo data is
    /// off. The shell behind it is not rendered, so no host name or metric
    /// can leak onto a locked screen.
    pub(crate) fn vault_gate(&self, cx: &mut Context<Self>) -> Div {
        let creating = !self.vault_exists;
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(440.))
            .p_6()
            .rounded(px(radius::PANEL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(stroke_strong())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(44.))
                            .flex_shrink_0()
                            .rounded(px(12.))
                            .bg(tint(accent(), 0.16))
                            .border_1()
                            .border_color(tint(accent(), 0.35))
                            .child(icon(
                                if creating {
                                    IconName::ShieldCheck
                                } else {
                                    IconName::Lock
                                },
                                22.,
                                accent(),
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_size(px(17.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(if creating {
                                        "Create your vault"
                                    } else if self.gate_mode_recovery {
                                        "Unlock with recovery key"
                                    } else {
                                        "Unlock your vault"
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(type_scale::META))
                                    .text_color(rgb(text_muted()))
                                    .child(
                                        "Hosts and keys are encrypted on this device. The master password never leaves it.",
                                    ),
                            ),
                    ),
            );

        if let Some(recovery) = &self.recovery_to_show {
            // Shown exactly once, right after creation.
            card = card
                .child(
                    div()
                        .text_size(px(type_scale::BODY))
                        .text_color(rgb(text_secondary()))
                        .child(
                            "Save this recovery key somewhere safe. It is the only way back in if you forget the master password, and it will not be shown again.",
                        ),
                )
                .child(
                    div()
                        .px_4()
                        .py_3()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .border_1()
                        .border_color(stroke())
                        .font_family(MONO_FONT)
                        .text_size(px(13.))
                        .child(recovery.clone()),
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            action_button("gate-copy-recovery", 
                                IconName::Copy,
                                "Copy recovery key",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(key) = this.recovery_to_show.clone() {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(key));
                                    this.status_message = Some("Recovery key copied".into());
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button("gate-recovery-saved", IconName::Check, "I saved it", ButtonVariant::Primary)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.recovery_to_show = None;
                                    cx.notify();
                                })),
                        ),
                );
        } else if creating {
            card = card
                .child(
                    form_field(
                        ("gate-field", 0),
                        "Master password",
                        &self.gate_password,
                        "At least 8 characters; longer is stronger",
                        self.gate_field == 0,
                        true,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 0;
                        cx.notify();
                    })),
                )
                .child(
                    form_field(
                        ("gate-field", 1),
                        "Repeat master password",
                        &self.gate_confirm,
                        "Type it again",
                        self.gate_field == 1,
                        true,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 1;
                        cx.notify();
                    })),
                )
                .children(error_line(&self.gate_error))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .pt_1()
                        .child(self.demo_preview_link(cx))
                        .child(
                            action_button(
                                "gate-create-vault",
                                IconName::ShieldCheck,
                                if self.gate_busy {
                                    "Creating vault…"
                                } else {
                                    "Create vault"
                                },
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.submit_gate(window, cx);
                                },
                            )),
                        ),
                );
        } else if self.gate_mode_recovery {
            card = card
                .child(
                    form_field(
                        ("gate-field", 0),
                        "Recovery key",
                        &self.gate_recovery_input,
                        "XXXX-XXXX-XXXX-…",
                        true,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 0;
                        cx.notify();
                    })),
                )
                .children(error_line(&self.gate_error))
                .child(
                    div()
                        .text_size(px(type_scale::META))
                        .text_color(rgb(text_muted()))
                        .child(
                            "After unlocking with the recovery key, your master password stays the same. Keep the recovery key safe.",
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .pt_1()
                        .child(
                            action_button("gate-use-password", 
                                IconName::Lock,
                                "Use master password",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.gate_mode_recovery = false;
                                this.gate_error = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button("gate-unlock-recovery", 
                                IconName::LockOpen,
                                if self.gate_busy {
                                    "Unlocking…"
                                } else {
                                    "Unlock"
                                },
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.submit_gate(window, cx);
                                },
                            )),
                        ),
                );
        } else {
            card = card
                .child(
                    form_field(
                        ("gate-field", 0),
                        "Master password",
                        &self.gate_password,
                        "Your vault password",
                        true,
                        true,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 0;
                        cx.notify();
                    })),
                )
                .children(error_line(&self.gate_error))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .pt_1()
                        .child(
                            action_button(
                                "gate-use-recovery",
                                IconName::KeyRound,
                                "Use recovery key",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.gate_mode_recovery = true;
                                this.gate_error = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "gate-unlock",
                                IconName::LockOpen,
                                if self.gate_busy {
                                    "Unlocking…"
                                } else {
                                    "Unlock"
                                },
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.submit_gate(window, cx);
                                },
                            )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .justify_center()
                        .child(self.demo_preview_link(cx)),
                );
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .items_center()
            .justify_center()
            .gap_4()
            .bg(rgb(canvas()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(30.))
                            .rounded(px(radius::CONTROL))
                            .bg(gpui::linear_gradient(
                                135.0,
                                gpui::linear_color_stop(rgb(accent_deep()), 0.0),
                                gpui::linear_color_stop(rgb(cpu()), 1.0),
                            ))
                            .child(icon(IconName::Server, 17., on_accent())),
                    )
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Veyhost"),
                    ),
            )
            .child(card)
            .child(
                div()
                    .text_size(px(type_scale::CAPTION))
                    .text_color(rgb(text_faint()))
                    .child(format!("Vault file: {}", self.vault_path.display())),
            )
    }

    fn demo_preview_link(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        div()
            .id("gate-demo")
            .role(Role::Button)
            .aria_label("Preview with demo data")
            .flex()
            .items_center()
            .gap_1()
            .px(px(8.))
            .py(px(5.))
            .rounded(px(7.))
            .cursor_pointer()
            .text_size(px(12.))
            .text_color(rgb(text_muted()))
            .hover(|el| el.bg(hover()))
            .on_click(cx.listener(|this, _, _, cx| {
                this.set_demo(true);
                cx.notify();
            }))
            .child(icon(IconName::Gauge, 13., text_muted()))
            .child("Preview with demo data")
    }

    // ---------- host form ----------

    pub(crate) fn host_form_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let form = self.host_form.as_ref()?;
        let editing = form.editing.is_some();
        let labels: [(&str, &str); 6] = [
            ("Name", "api-prod-01"),
            ("Address", "203.0.113.10 or host.example.com"),
            ("Port", "22"),
            ("User", "deploy"),
            ("Group", "Production (new name creates a group)"),
            ("Tags", "web, eu-central"),
        ];
        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(if editing { "Edit host" } else { "Add host" }),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(div().flex_1().child(self.host_field(cx, 0, labels[0])))
                    .child(div().w(px(110.)).child(self.host_field(cx, 2, labels[2]))),
            )
            .child(self.host_field(cx, 1, labels[1]))
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(div().flex_1().child(self.host_field(cx, 3, labels[3])))
                    .child(div().flex_1().child(self.host_field(cx, 4, labels[4]))),
            )
            .child(self.host_field(cx, 5, labels[5]));

        // Existing groups as one-click suggestions.
        if let Some(vault) = &self.vault
            && !vault.data.groups.is_empty()
        {
            let mut chips = div().flex().flex_wrap().gap_1();
            for group in &vault.data.groups {
                let name = group.name.clone();
                let active = form.fields[4].eq_ignore_ascii_case(&name);
                chips = chips.child(
                    choice_chip(
                        SharedString::from(format!("host-form-group-{}", group.id)),
                        name.clone(),
                        active,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(form) = &mut this.host_form {
                            form.fields[4] = name.clone();
                        }
                        cx.notify();
                    })),
                );
            }
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(caption("Existing groups"))
                    .child(chips),
            );
        }

        // Identity choice: none, or one of the keychain identities.
        let mut identity_chips = div().flex().flex_wrap().gap_1().child(
            choice_chip(
                "host-form-identity-none",
                "No identity".into(),
                form.identity_id.is_none(),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(form) = &mut this.host_form {
                    form.identity_id = None;
                }
                cx.notify();
            })),
        );
        if let Some(vault) = &self.vault {
            for identity in &vault.data.identities {
                let id = identity.id;
                let label = format!("{} ({})", identity.name, identity.username);
                identity_chips = identity_chips.child(
                    choice_chip(
                        SharedString::from(format!("host-form-identity-{id}")),
                        label,
                        form.identity_id == Some(id),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(form) = &mut this.host_form {
                            form.identity_id = Some(id);
                        }
                        cx.notify();
                    })),
                );
            }
        }
        body = body
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(caption("Identity"))
                    .child(identity_chips)
                    .when(
                        self.vault
                            .as_ref()
                            .map(|v| v.data.identities.is_empty())
                            .unwrap_or(true),
                        |el| {
                            el.child(
                                div()
                                    .text_size(px(type_scale::META))
                                    .text_color(rgb(text_muted()))
                                    .child("No identities yet — add one under Keys."),
                            )
                        },
                    ),
            )
            .children(error_line(&form.error))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pt_1()
                    .child(
                        div()
                            .text_size(px(type_scale::CAPTION))
                            .text_color(rgb(text_faint()))
                            .child(
                                "Enter moves to the next field. Stored encrypted in your vault.",
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                action_button(
                                    "host-form-cancel",
                                    IconName::X,
                                    "Cancel",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.host_form = None;
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                action_button(
                                    "host-form-submit",
                                    if editing {
                                        IconName::Check
                                    } else {
                                        IconName::Plus
                                    },
                                    if editing { "Save host" } else { "Add host" },
                                    ButtonVariant::Primary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.submit_host_form();
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        Some(dialog_shell(520., body))
    }

    fn host_field(
        &self,
        cx: &mut Context<Self>,
        index: usize,
        label_placeholder: (&'static str, &'static str),
    ) -> gpui::Stateful<Div> {
        let form = self.host_form.as_ref().expect("host form open");
        form_field(
            ("host-field", index),
            label_placeholder.0,
            &form.fields[index],
            label_placeholder.1,
            form.active == index,
            false,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            if let Some(form) = &mut this.host_form {
                form.active = index;
            }
            cx.notify();
        }))
    }

    // ---------- identity form ----------

    pub(crate) fn identity_form_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let form = self.identity_form.as_ref()?;
        let editing = form.editing.is_some();
        let kinds = [
            (IdentityKind::Password, "Password"),
            (IdentityKind::KeyFile, "Private key file"),
            (IdentityKind::Generate, "Generate Ed25519"),
        ];
        let mut kind_chips = div().flex().gap_1();
        for (index, (kind, label)) in kinds.into_iter().enumerate() {
            kind_chips = kind_chips.child(
                choice_chip(("identity-kind", index), label.into(), form.kind == kind).on_click(
                    cx.listener(move |this, _, _, cx| {
                        if let Some(form) = &mut this.identity_form {
                            form.kind = kind;
                            form.error = None;
                            if !form.visible_fields().contains(&form.active) {
                                form.active = 0;
                            }
                        }
                        cx.notify();
                    }),
                ),
            );
        }

        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(if editing {
                        "Edit identity"
                    } else {
                        "Add identity"
                    }),
            )
            .child(kind_chips)
            .child(self.identity_field(cx, 0, "Name", "deploy key"))
            .child(self.identity_field(cx, 1, "Username", "deploy"));

        body = match form.kind {
            IdentityKind::Password => body.child(self.identity_field(
                cx,
                2,
                "Password",
                if editing {
                    "Leave empty to keep the stored password"
                } else {
                    "SSH password"
                },
            )),
            IdentityKind::KeyFile => body
                .child(self.identity_field(cx, 3, "Private key file path", "~/.ssh/id_ed25519"))
                .child(self.identity_field(
                    cx,
                    2,
                    "Key passphrase (if the key has one)",
                    "Passphrase",
                ))
                .child(
                    div()
                        .text_size(px(type_scale::META))
                        .text_color(rgb(text_muted()))
                        .child(
                            "The key is imported into the encrypted vault; the file on disk is not referenced afterwards.",
                        ),
                ),
            IdentityKind::Generate => body
                .child(self.identity_field(cx, 4, "Key comment", "deploy@veyhost"))
                .child(self.identity_field(
                    cx,
                    2,
                    "Key passphrase (optional)",
                    "Leave empty for no passphrase",
                ))
                .child(
                    div()
                        .text_size(px(type_scale::META))
                        .text_color(rgb(text_muted()))
                        .child(
                            "A new Ed25519 keypair is generated here. The private key goes into the vault; you copy the public key to the server.",
                        ),
                ),
        };

        if let Some(public) = &form.generated_public {
            body = body
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(caption(
                            "Public key — add it to the server's authorized_keys",
                        ))
                        .child(
                            div()
                                .px_3()
                                .py_2()
                                .rounded(px(radius::CONTROL))
                                .bg(rgb(inset()))
                                .border_1()
                                .border_color(stroke())
                                .font_family(MONO_FONT)
                                .text_size(px(11.5))
                                .child(public.clone()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            action_button(
                                "identity-form-copy-public",
                                IconName::Copy,
                                "Copy public key",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(public) = this
                                    .identity_form
                                    .as_ref()
                                    .and_then(|f| f.generated_public.clone())
                                {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(public));
                                    this.status_message = Some("Public key copied".into());
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "identity-form-done",
                                IconName::Check,
                                "Done",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.identity_form = None;
                                cx.notify();
                            })),
                        ),
                );
            return Some(dialog_shell(560., body));
        }

        body = body.children(error_line(&form.error)).child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .pt_1()
                .child(
                    action_button(
                        "identity-form-cancel",
                        IconName::X,
                        "Cancel",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.identity_form = None;
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "identity-form-submit",
                        if editing {
                            IconName::Check
                        } else {
                            IconName::Plus
                        },
                        if editing {
                            "Save identity"
                        } else {
                            "Add identity"
                        },
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.submit_identity_form();
                        cx.notify();
                    })),
                ),
        );
        Some(dialog_shell(520., body))
    }

    fn identity_field(
        &self,
        cx: &mut Context<Self>,
        index: usize,
        label: &'static str,
        placeholder_text: &'static str,
    ) -> gpui::Stateful<Div> {
        let form = self.identity_form.as_ref().expect("identity form open");
        form_field(
            ("identity-field", index),
            label,
            &form.fields[index],
            placeholder_text,
            form.active == index,
            index == 2,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            if let Some(form) = &mut this.identity_form {
                form.active = index;
            }
            cx.notify();
        }))
    }

    // ---------- Keys page ----------

    pub(crate) fn keys_page(&self, cx: &mut Context<Self>) -> Div {
        let page = div()
            .flex_1()
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .bg(rgb(canvas()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(type_scale::TITLE))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Keys"),
                            )
                            .child(
                                div()
                                    .text_size(px(type_scale::META))
                                    .text_color(rgb(text_muted()))
                                    .child(
                                        "Reusable SSH identities, stored only inside your encrypted vault.",
                                    ),
                            ),
                    )
                    .child(
                        action_button("keys-add-identity", IconName::Plus, "Add identity", ButtonVariant::Primary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_add_identity();
                                cx.notify();
                            })),
                    ),
            );

        let Some(vault) = &self.vault else {
            return page.child(
                div()
                    .text_size(px(type_scale::BODY))
                    .text_color(rgb(text_muted()))
                    .child("Unlock your vault to see identities."),
            );
        };
        if vault.data.identities.is_empty() {
            return page.child(
                card()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .p_6()
                    .child(icon(IconName::KeyRound, 32., text_faint()))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("No identities yet"),
                    )
                    .child(
                        div()
                            .text_size(px(type_scale::BODY))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Add a password, import a private key file, or generate an Ed25519 keypair.",
                            ),
                    ),
            );
        }

        let mut list = div()
            .id("identity-list")
            .flex()
            .flex_col()
            .gap_2()
            .overflow_y_scroll();
        for identity in &vault.data.identities {
            let id = identity.id;
            let public = identity_public_key(identity);
            let used_by = vault.data.hosts_using_identity(id);
            let mut row = card()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(38.))
                        .rounded(px(radius::CARD))
                        .bg(tint(accent(), 0.14))
                        .child(icon(IconName::KeyRound, 18., accent())),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.))
                        .gap(px(1.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(type_scale::BODY_STRONG))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(identity.name.clone()),
                                )
                                .child(chip(auth_label(identity), info())),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(match &public {
                                    Some(public) => format!("{} · {public}", identity.username),
                                    None => format!(
                                        "{} · used by {used_by} host{}",
                                        identity.username,
                                        if used_by == 1 { "" } else { "s" }
                                    ),
                                }),
                        ),
                );
            if let Some(public) = public {
                row = row.child(
                    action_button(
                        SharedString::from(format!("identity-copy-public-{id}")),
                        IconName::Copy,
                        "Copy public key",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(public.clone()));
                        this.status_message = Some("Public key copied".into());
                        cx.notify();
                    })),
                );
            }
            row = row
                .child(
                    row_action(
                        SharedString::from(format!("identity-edit-{id}")),
                        IconName::Pencil,
                        "Edit identity",
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_edit_identity(id);
                        cx.notify();
                    })),
                )
                .child(
                    row_action(
                        SharedString::from(format!("identity-delete-{id}")),
                        IconName::Trash,
                        "Delete identity",
                        true,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(vault) = &this.vault
                            && let Some(identity) = vault.data.identity(Some(id))
                        {
                            this.confirm = Some(Confirm::DeleteIdentity(id, identity.name.clone()));
                        }
                        cx.notify();
                    })),
                );
            list = list.child(row);
        }
        page.child(list)
    }
}
