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
use veyhost_store::{
    auth_label, identity_certificate_info, identity_public_key, identity_security_key_info,
};
use zeroize::Zeroize;

use crate::components::*;
use crate::shell::{Confirm, Shell};
use crate::theme::*;

/// How the host authenticates, chosen in the form's Authentication
/// section (Termius-style: the credential is typed inline in Host
/// Details, never "go add an identity under Keys first"). Saving
/// with an inline password/key creates or updates the vault
/// identity behind the scenes and attaches it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostAuthMode {
    Password,
    PrivateKey,
    /// An existing identity from Keys.
    Identity,
    /// No stored credential; ask for a password at connect time.
    None,
}

/// Where an inline private key comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostKeySource {
    ImportFile,
    Paste,
    Generate,
}

/// Host add/edit form state. Fields are exactly as typed; validation lives
/// in `veyhost-store` so it is tested without a GUI.
/// Field indices: 0 name, 1 address, 2 port, 3 user, 4 group,
/// 5 tags, 6 password, 7 key file path, 8 pasted key text,
/// 9 key passphrase.
pub(crate) struct HostForm {
    pub editing: Option<Uuid>,
    pub fields: [String; 6],
    pub active: usize,
    /// Text cursor (byte index) + owning field index
    /// (`usize::MAX` before first edit: caret at end).
    pub cursor: usize,
    pub cursor_field: usize,
    pub auth_mode: HostAuthMode,
    pub key_source: HostKeySource,
    /// Selected existing identity (Identity mode).
    pub identity_id: Option<Uuid>,
    /// Identity attached when the form opened (edit): the
    /// keep/fork/detach baseline for inline credentials.
    pub original_identity_id: Option<Uuid>,
    pub password: String,
    pub show_password: bool,
    pub key_path: String,
    pub key_text: String,
    pub key_passphrase: String,
    pub show_passphrase: bool,
    /// Read-only host mode (issues #25/#103): destructive
    /// operations, terminal input and snippet runs are refused
    /// before any server call.
    pub read_only: bool,
    /// Public key of a just-generated inline key, shown after save.
    pub generated_public: Option<String>,
    /// Jump host (issue #97): first hop; None = direct.
    pub jump_host_id: Option<Uuid>,
    /// Proxy URL field (index 10): socks5:// or http://, may
    /// carry credentials, so it is masked and zeroized on drop.
    pub proxy_url: String,
    /// Explicit agent forwarding, default off (issue #97).
    pub agent_forwarding: bool,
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
            cursor: 0,
            cursor_field: usize::MAX,
            auth_mode: HostAuthMode::Password,
            key_source: HostKeySource::ImportFile,
            identity_id: None,
            original_identity_id: None,
            password: String::new(),
            show_password: false,
            key_path: String::new(),
            key_text: String::new(),
            key_passphrase: String::new(),
            show_passphrase: false,
            read_only: false,
            generated_public: None,
            jump_host_id: None,
            proxy_url: String::new(),
            agent_forwarding: false,
            error: None,
        }
    }

    /// Field indices visible for the current auth mode, in tab order.
    pub fn visible_fields(&self) -> Vec<usize> {
        let mut fields = vec![0, 1, 2, 3, 4, 5];
        match self.auth_mode {
            HostAuthMode::Password => fields.push(6),
            HostAuthMode::PrivateKey => match self.key_source {
                HostKeySource::ImportFile => fields.extend([7, 9]),
                HostKeySource::Paste => fields.extend([8, 9]),
                HostKeySource::Generate => fields.push(9),
            },
            HostAuthMode::Identity | HostAuthMode::None => {}
        }
        fields.push(10); // proxy URL, always visible
        fields
    }

    pub fn field_mut(&mut self, index: usize) -> Option<&mut String> {
        match index {
            0..=5 => Some(&mut self.fields[index]),
            6 => Some(&mut self.password),
            7 => Some(&mut self.key_path),
            8 => Some(&mut self.key_text),
            9 => Some(&mut self.key_passphrase),
            10 => Some(&mut self.proxy_url),
            _ => None,
        }
    }
}

// Issue #58: typed secrets in form buffers are zeroized when the
// form is dropped (closed, replaced, or the app locks/exits),
// not merely when a submit path remembers to clear them.
impl Drop for HostForm {
    fn drop(&mut self) {
        self.password.zeroize();
        self.key_text.zeroize();
        self.key_passphrase.zeroize();
        self.proxy_url.zeroize();
    }
}

/// Connect-time password prompt for a host with no stored
/// credential (or an "ask at connect" identity): type the login
/// here instead of hitting a dead end, optionally saving it to
/// the vault as the host's identity.
pub(crate) struct ConnectPrompt {
    /// Host being connected to (the prompt may be for a jump hop).
    pub target_host_id: Uuid,
    /// Host whose credential is being asked for.
    pub credential_host_id: Uuid,
    pub host_name: String,
    pub username: String,
    pub password: String,
    pub show_password: bool,
    pub save_to_vault: bool,
    /// 0 username, 1 password, 2 save checkbox.
    pub active: usize,
    pub cursor: usize,
    pub cursor_field: usize,
    pub error: Option<String>,
}

impl Drop for ConnectPrompt {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityKind {
    Password,
    KeyFile,
    /// Private key + OpenSSH user certificate (issue #3).
    Certificate,
    /// FIDO2 security-key handle file, optional certificate (#3).
    SecurityKey,
    Generate,
    /// Generate an RSA-3072 keypair (issue #3).
    GenerateRsa,
}

/// Identity add/edit form state.
/// Fields: name, username, secret (password or passphrase), key file path,
/// key comment (generation only), certificate file path (issue #3).
pub(crate) struct IdentityForm {
    pub editing: Option<Uuid>,
    pub kind: IdentityKind,
    pub fields: [String; 6],
    pub active: usize,
    pub cursor: usize,
    pub cursor_field: usize,
    /// Secret-field visibility (issue #34); resets on kind switch.
    pub show_secret: bool,
    pub error: Option<String>,
    /// Public key of a just-generated identity, shown with a Copy action.
    pub generated_public: Option<String>,
}

impl Drop for IdentityForm {
    fn drop(&mut self) {
        // fields[2] is the password/passphrase (#58).
        self.fields[2].zeroize();
    }
}

impl IdentityForm {
    pub fn new() -> Self {
        Self {
            editing: None,
            kind: IdentityKind::Password,
            fields: Default::default(),
            active: 0,
            cursor: 0,
            cursor_field: usize::MAX,
            show_secret: false,
            error: None,
            generated_public: None,
        }
    }

    /// Field indices visible for the current kind, in tab order.
    pub fn visible_fields(&self) -> &'static [usize] {
        match self.kind {
            IdentityKind::Password => &[0, 1, 2],
            IdentityKind::KeyFile => &[0, 1, 3, 2],
            IdentityKind::Certificate => &[0, 1, 3, 5, 2],
            IdentityKind::SecurityKey => &[0, 1, 3, 5, 2],
            IdentityKind::Generate | IdentityKind::GenerateRsa => &[0, 1, 4, 2],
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
/// `caret` is the cursor byte index into `value`, `Some` only
/// while this is the form's active field; masked fields map it
/// to the bullet after the same number of characters.
#[allow(clippy::too_many_arguments)]
pub(crate) fn form_field(
    id: (&'static str, usize),
    label: &str,
    value: &str,
    placeholder_text: &str,
    active: bool,
    masked: bool,
    caret: Option<usize>,
) -> gpui::Stateful<Div> {
    let display = if masked && !value.is_empty() {
        let bullets = "•".repeat(value.chars().count());
        let bullet_caret =
            caret.map(|pos| value[..clamp_cursor(value, pos)].chars().count() * "•".len());
        caret_text(&bullets, bullet_caret)
    } else {
        input_text(value, placeholder_text, caret)
    };
    div()
        .id(id)
        .role(Role::TextInput)
        .aria_label(SharedString::from(label.to_string()))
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
                .text_size(px(scaled(type_scale::BODY)))
                .cursor_text()
                .child(div().flex_1().min_w(px(0.)).child(display)),
        )
}

/// Show/hide eye toggle for a secret field (issue #34): one
/// pattern everywhere — host form, connect prompt, vault gate,
/// identity form. `id` is unique per rendered instance; the
/// accessible name names the secret ("Show password" /
/// "Hide passphrase" / "Show recovery key"). Callers attach the
/// click that flips their visibility flag; every flag starts
/// masked and resets on lock/close/submit/form switch.
pub(crate) fn visibility_toggle(
    id: &'static str,
    shown: bool,
    noun: &'static str,
) -> gpui::Stateful<Div> {
    icon_button(
        id,
        if shown {
            IconName::EyeOff
        } else {
            IconName::Eye
        },
        &format!("{} {noun}", if shown { "Hide" } else { "Show" }),
        34.,
    )
}

/// Lay a secret field and its eye toggle out as one row, the
/// toggle bottom-aligned with the input box.
pub(crate) fn secret_field_row(field: gpui::Stateful<Div>, toggle: gpui::Stateful<Div>) -> Div {
    div()
        .flex()
        .items_end()
        .gap_2()
        .child(div().flex_1().child(field))
        .child(toggle)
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
            .text_size(px(scaled(type_scale::META)))
            .text_color(rgb(danger()))
            .child(icon(IconName::CircleAlert, 14., danger()))
            .child(message.clone())
    })
}

/// A selectable chip (identity choice, group suggestion, kind selector).
/// `id` must be unique per rendered instance (see `components::action_button`):
/// two identities can share a display label, so the label is never the id.
pub(crate) fn choice_chip(id: impl Into<ElementId>, label: String, active: bool) -> gpui::Stateful<Div> {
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

    /// Full-window gate shown whenever the vault is locked. The
    /// shell behind it is not rendered, so no host name or metric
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
                                    .text_size(px(scaled(type_scale::META)))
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
                        .text_size(px(scaled(type_scale::BODY)))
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
                .child(secret_field_row(
                    form_field(
                        ("gate-field", 0),
                        "Master password",
                        &self.gate_password,
                        "At least 12 characters; longer is stronger",
                        self.gate_field == 0,
                        !self.gate_show_password,
                        (self.gate_field == 0).then(|| {
                            field_caret(
                                self.gate_cursor,
                                self.gate_cursor_field,
                                0,
                                &self.gate_password,
                            )
                        }),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 0;
                        cx.notify();
                    })),
                    visibility_toggle(
                        "gate-create-toggle-password",
                        self.gate_show_password,
                        "password",
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_show_password = !this.gate_show_password;
                        cx.notify();
                    })),
                ))
                .child(secret_field_row(
                    form_field(
                        ("gate-field", 1),
                        "Repeat master password",
                        &self.gate_confirm,
                        "Type it again",
                        self.gate_field == 1,
                        !self.gate_show_confirm,
                        (self.gate_field == 1).then(|| {
                            field_caret(
                                self.gate_cursor,
                                self.gate_cursor_field,
                                1,
                                &self.gate_confirm,
                            )
                        }),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 1;
                        cx.notify();
                    })),
                    visibility_toggle(
                        "gate-create-toggle-confirm",
                        self.gate_show_confirm,
                        "password",
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_show_confirm = !this.gate_show_confirm;
                        cx.notify();
                    })),
                ))
                .children(error_line(&self.gate_error))
                .child(
                    div().flex().items_center().justify_end().pt_1().child(
                        action_button_busy(
                            "gate-create-vault",
                            IconName::ShieldCheck,
                            if self.gate_busy {
                                "Creating vault…"
                            } else {
                                "Create vault"
                            },
                            ButtonVariant::Primary,
                            self.gate_busy,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.submit_gate(window, cx);
                        })),
                    ),
                );
        } else if self.gate_mode_recovery {
            card = card.child(secret_field_row(
                form_field(
                    ("gate-field", 0),
                    "Recovery key",
                    &self.gate_recovery_input,
                    "XXXX-XXXX-XXXX-…",
                    true,
                    !self.gate_show_recovery,
                    Some(field_caret(
                        self.gate_cursor,
                        self.gate_cursor_field,
                        2,
                        &self.gate_recovery_input,
                    )),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.gate_field = 0;
                    cx.notify();
                })),
                visibility_toggle(
                    "gate-toggle-recovery",
                    self.gate_show_recovery,
                    "recovery key",
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.gate_show_recovery = !this.gate_show_recovery;
                    cx.notify();
                })),
            ))
                .children(error_line(&self.gate_error))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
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
                                this.reset_gate_visibility();
                                this.gate_error = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button_busy("gate-unlock-recovery", 
                                IconName::LockOpen,
                                if self.gate_busy {
                                    "Unlocking…"
                                } else {
                                    "Unlock"
                                },
                                ButtonVariant::Primary,
                                self.gate_busy,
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
                .child(secret_field_row(
                    form_field(
                        ("gate-field", 0),
                        "Master password",
                        &self.gate_password,
                        "Your vault password",
                        true,
                        !self.gate_show_password,
                        Some(field_caret(
                            self.gate_cursor,
                            self.gate_cursor_field,
                            0,
                            &self.gate_password,
                        )),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_field = 0;
                        cx.notify();
                    })),
                    visibility_toggle(
                        "gate-unlock-toggle-password",
                        self.gate_show_password,
                        "password",
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.gate_show_password = !this.gate_show_password;
                        cx.notify();
                    })),
                ))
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
                                this.reset_gate_visibility();
                                this.gate_error = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button_busy(
                                "gate-unlock",
                                IconName::LockOpen,
                                if self.gate_busy {
                                    "Unlocking…"
                                } else {
                                    "Unlock"
                                },
                                ButtonVariant::Primary,
                                self.gate_busy,
                            )
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.submit_gate(window, cx);
                                },
                            )),
                        ),
                );
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .items_center()
            .justify_center()
            .gap_4()
            .bg(canvas_bg())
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
                    .text_size(px(scaled(type_scale::CAPTION)))
                    .text_color(rgb(text_faint()))
                    .child(format!("Vault file: {}", self.vault_path.display())),
            )
    }

    // ---------- host form ----------

    pub(crate) fn host_form_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let form = self.host_form.as_ref()?;
        let editing = form.editing.is_some();
        // After saving with a generated inline key, keep the dialog
        // open to show/copy the public key (the host is saved).
        if let Some(public) = &form.generated_public {
            let body = div()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Host saved — add this public key to the server"),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "The private key is stored in your encrypted vault. The server will accept it once this public key is in the login user's authorized_keys.",
                        ),
                )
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
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            action_button(
                                "host-form-copy-public",
                                IconName::Copy,
                                "Copy public key",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(public) = this
                                    .host_form
                                    .as_ref()
                                    .and_then(|f| f.generated_public.clone())
                                {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        public,
                                    ));
                                    this.status_message = Some("Public key copied".into());
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "host-form-generated-done",
                                IconName::Check,
                                "Done",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.host_form = None;
                                cx.notify();
                            })),
                        ),
                );
            return Some(dialog_shell(560., body));
        }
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

        body = body.child(self.host_auth_section(cx));
        body = body.child(self.host_connection_section(cx));
        // Read-only toggle (issue #25), same checkbox pattern as
        // the connect prompt's save-to-vault row.
        body = body.child(
            div()
                .id("host-form-read-only")
                .role(Role::Button)
                .aria_label("Read-only host")
                .flex()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .text_size(px(scaled(type_scale::BODY)))
                .rounded(px(radius::CONTROL))
                .px_2()
                .py_1()
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(form) = &mut this.host_form {
                        form.read_only = !form.read_only;
                    }
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(18.))
                        .rounded(px(5.))
                        .border_1()
                        .border_color(stroke_strong())
                        .when(form.read_only, |el| {
                            el.bg(rgb(accent_deep()))
                                .child(icon(IconName::Check, 13., on_accent()))
                        }),
                )
                .child("Read-only host (refuse container/service/Git changes)"),
        );
        body = body.children(error_line(&form.error)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .pt_1()
                .child(
                    div()
                        .text_size(px(scaled(type_scale::CAPTION)))
                        .text_color(rgb(text_faint()))
                        .child("Enter moves to the next field. Stored encrypted in your vault."),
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
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.host_form = None;
                                cx.notify();
                            })),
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
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_host_form();
                                cx.notify();
                            })),
                        ),
                ),
        );
        Some(dialog_shell(560., body))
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
            (form.active == index)
                .then(|| field_caret(form.cursor, form.cursor_field, index, &form.fields[index])),
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            if let Some(form) = &mut this.host_form {
                form.active = index;
            }
            cx.notify();
        }))
    }

    /// One auth field (indices 6..=9) with the same click-to-focus
    /// behaviour as the host fields. Secret fields get a show/hide
    /// eye toggle with its own unique id.
    pub(crate) fn host_auth_field(
        &self,
        cx: &mut Context<Self>,
        index: usize,
        label: &'static str,
        placeholder_text: &'static str,
    ) -> Div {
        let form = self.host_form.as_ref().expect("host form open");
        let (value, masked, toggle): (String, bool, Option<(&'static str, bool, &'static str)>) =
            match index {
                6 => (
                    form.password.clone(),
                    !form.show_password,
                    Some(("host-form-toggle-password", form.show_password, "password")),
                ),
                7 => (form.key_path.clone(), false, None),
                // Proxy URL may embed credentials: masked.
                10 => (form.proxy_url.clone(), true, None),
                8 => {
                    // Never render pasted key material back; show only
                    // that something is there and how big it is.
                    let display = if form.key_text.trim().is_empty() {
                        String::new()
                    } else {
                        format!(
                            "Private key pasted · {} lines",
                            form.key_text.lines().count()
                        )
                    };
                    (display, false, None)
                }
                _ => (
                    form.key_passphrase.clone(),
                    !form.show_passphrase,
                    Some((
                        "host-form-toggle-passphrase",
                        form.show_passphrase,
                        "passphrase",
                    )),
                ),
            };
        let field = form_field(
            ("host-field", index),
            label,
            &value,
            placeholder_text,
            form.active == index,
            masked,
            // The pasted-key field renders only a summary, so
            // there is no honest caret position to draw in it.
            (form.active == index && index != 8)
                .then(|| field_caret(form.cursor, form.cursor_field, index, &value)),
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            if let Some(form) = &mut this.host_form {
                form.active = index;
            }
            cx.notify();
        }));
        let mut row = div()
            .flex()
            .items_end()
            .gap_2()
            .child(div().flex_1().child(field));
        if let Some((toggle_id, shown, noun)) = toggle {
            row = row.child(
                visibility_toggle(toggle_id, shown, noun).on_click(cx.listener(
                    move |this, _, _, cx| {
                        if let Some(form) = &mut this.host_form {
                            if index == 6 {
                                form.show_password = !form.show_password;
                            } else {
                                form.show_passphrase = !form.show_passphrase;
                            }
                        }
                        cx.notify();
                    },
                )),
            );
        }
        row
    }

    /// The Authentication section: inline password, inline private
    /// key (import file / paste / generate), an existing identity,
    /// or none (ask at connect). Certificate and FIDO2 security-key
    /// logins are saved identities from Keys (issue #3), picked here
    /// as existing identities; passkey sync sign-in is in Settings.
    fn host_auth_section(&self, cx: &mut Context<Self>) -> Div {
        let form = self.host_form.as_ref().expect("host form open");
        let vault = self.vault.as_ref();
        // Identities are scoped to the host's vault (#24): a team
        // host only offers team identities, a personal host only
        // personal ones.
        let form_vault_id = vault.map(|v| {
            form.editing
                .and_then(|id| v.data.host(id))
                .map(|host| host.vault_id)
                .unwrap_or(v.data.vault.id)
        });
        let current = vault.and_then(|v| v.data.identity(form.original_identity_id));
        let shared_others = match (vault, form.original_identity_id) {
            (Some(v), Some(id)) => v.data.identity_used_by_others(id, form.editing),
            _ => 0,
        };

        let modes = [
            (HostAuthMode::Password, "Password"),
            (HostAuthMode::PrivateKey, "Private key"),
            (HostAuthMode::Identity, "Saved identity"),
            (HostAuthMode::None, "None"),
        ];
        let mut mode_chips = div().flex().flex_wrap().gap_1();
        for (index, (mode, label)) in modes.into_iter().enumerate() {
            mode_chips = mode_chips.child(
                choice_chip(
                    ("host-auth-mode", index),
                    label.into(),
                    form.auth_mode == mode,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(form) = &mut this.host_form {
                        form.auth_mode = mode;
                        form.show_password = false;
                        form.show_passphrase = false;
                        form.error = None;
                        if !form.visible_fields().contains(&form.active) {
                            form.active = 3;
                        }
                    }
                    cx.notify();
                })),
            );
        }

        let mut section = div()
            .flex()
            .flex_col()
            .gap_2()
            .pt_1()
            .child(caption("Authentication"))
            .child(mode_chips);
        // Current method, named honestly on edit.
        if let Some(identity) = current {
            section = section.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "Current: {} · identity “{}” ({}){}",
                        auth_label(identity),
                        identity.name,
                        identity.username,
                        if shared_others > 0 {
                            format!(
                                " · shared with {shared_others} other host{} — changing the credential here forks it for this host only",
                                if shared_others == 1 { "" } else { "s" }
                            )
                        } else {
                            String::new()
                        }
                    )),
            );
        }

        section = section.child(match form.auth_mode {
            HostAuthMode::Password => {
                let has_stored_password = matches!(
                    current.map(|i| &i.auth),
                    Some(veyhost_core::AuthMethod::Password { .. })
                );
                let mut body = div().flex().flex_col().gap_2().child(self.host_auth_field(
                    cx,
                    6,
                    "Password",
                    if has_stored_password {
                        "Leave empty to keep the stored password"
                    } else {
                        "SSH password for the user above"
                    },
                ));
                // Credential reuse hint: same username+password as
                // an existing identity → offer to share it instead
                // of storing the secret twice.
                if let Some(vault) = vault
                    && let Some(reuse_id) = vault.data.find_reusable_password_identity(
                        form_vault_id.unwrap_or(vault.data.vault.id),
                        &form.fields[3],
                        &form.password,
                        form.original_identity_id,
                    )
                    && let Some(reuse) = vault.data.identity(Some(reuse_id))
                {
                    let used_by = vault.data.hosts_using_identity(reuse_id);
                    body = body.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .rounded(px(radius::CONTROL))
                            .bg(tint(info(), 0.12))
                            .border_1()
                            .border_color(tint(info(), 0.4))
                            .text_size(px(scaled(type_scale::META)))
                            .child(div().child(format!(
                                "Same login as identity \u{201c}{}\u{201d} (used by {used_by} host{}). Reuse it instead of storing it twice?",
                                reuse.name,
                                if used_by == 1 { "" } else { "s" }
                            )))
                            .child(
                                div().flex().justify_end().child(action_button(
                                    "host-form-reuse-identity",
                                    IconName::Check,
                                    "Reuse identity",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(form) = &mut this.host_form {
                                        form.auth_mode = HostAuthMode::Identity;
                                        form.identity_id = Some(reuse_id);
                                        form.password.clear();
                                    }
                                    cx.notify();
                                }))),
                            ),
                    );
                }
                body.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "Stored encrypted in your vault and attached to this host — no need to create an identity under Keys first.",
                        ),
                )
            }
            HostAuthMode::PrivateKey => {
                let sources = [
                    (HostKeySource::ImportFile, "Import key file"),
                    (HostKeySource::Paste, "Paste key"),
                    (HostKeySource::Generate, "Generate Ed25519"),
                ];
                let mut source_chips = div().flex().flex_wrap().gap_1();
                for (index, (source, label)) in sources.into_iter().enumerate() {
                    source_chips = source_chips.child(
                        choice_chip(
                            ("host-key-source", index),
                            label.into(),
                            form.key_source == source,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(form) = &mut this.host_form {
                                form.key_source = source;
                                form.show_passphrase = false;
                                form.error = None;
                                if !form.visible_fields().contains(&form.active) {
                                    form.active = 3;
                                }
                            }
                            cx.notify();
                        })),
                    );
                }
                let has_stored_key = matches!(
                    current.map(|i| &i.auth),
                    Some(veyhost_core::AuthMethod::PrivateKey { .. })
                );
                let mut body = div().flex().flex_col().gap_2().child(source_chips);
                // Existing key identities, one click away.
                if let Some(vault) = vault {
                    let key_identities: Vec<_> = vault
                        .data
                        .identities
                        .iter()
                        .filter(|i| {
                            Some(i.vault_id) == form_vault_id
                                && matches!(i.auth, veyhost_core::AuthMethod::PrivateKey { .. })
                        })
                        .collect();
                    if !key_identities.is_empty() {
                        let mut chips = div().flex().flex_wrap().gap_1();
                        for identity in key_identities {
                            let id = identity.id;
                            chips = chips.child(
                                choice_chip(
                                    SharedString::from(format!("host-form-saved-key-{id}")),
                                    format!("Use saved key: {} ({})", identity.name, identity.username),
                                    form.identity_id == Some(id),
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(form) = &mut this.host_form {
                                        form.auth_mode = HostAuthMode::Identity;
                                        form.identity_id = Some(id);
                                    }
                                    cx.notify();
                                })),
                            );
                        }
                        body = body.child(chips);
                    }
                }
                body = match form.key_source {
                    HostKeySource::ImportFile => body
                        .child(self.host_auth_field(
                            cx,
                            7,
                            "Private key file path",
                            if has_stored_key {
                                "Leave empty to keep the stored key"
                            } else {
                                "~/.ssh/id_ed25519"
                            },
                        ))
                        .child(self.host_auth_field(
                            cx,
                            9,
                            "Key passphrase (if the key has one)",
                            "Passphrase",
                        ))
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_muted()))
                                .child(
                                    "The key is imported into the encrypted vault; the file on disk is not referenced afterwards.",
                                ),
                        ),
                    HostKeySource::Paste => body
                        .child(self.host_auth_field(
                            cx,
                            8,
                            "Private key (paste the whole PEM)",
                            if has_stored_key {
                                "Leave empty to keep the stored key"
                            } else {
                                "-----BEGIN OPENSSH PRIVATE KEY-----"
                            },
                        ))
                        .child(self.host_auth_field(
                            cx,
                            9,
                            "Key passphrase (if the key has one)",
                            "Passphrase",
                        ))
                        .when(!form.key_text.trim().is_empty(), |el| {
                            el.child(
                                action_button(
                                    "host-form-clear-pasted-key",
                                    IconName::X,
                                    "Clear pasted key",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(form) = &mut this.host_form {
                                        form.key_text.clear();
                                    }
                                    cx.notify();
                                })),
                            )
                        }),
                    HostKeySource::Generate => body
                        .child(self.host_auth_field(
                            cx,
                            9,
                            "Key passphrase (optional)",
                            "Leave empty for no passphrase",
                        ))
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_muted()))
                                .child(
                                    "A new Ed25519 keypair is generated on save. The private key goes into the vault; you copy the public key to the server.",
                                ),
                        ),
                };
                body
            }
            HostAuthMode::Identity => {
                let mut chips = div().flex().flex_wrap().gap_1();
                let mut any = false;
                if let Some(vault) = vault {
                    for identity in vault
                        .data
                        .identities
                        .iter()
                        .filter(|i| Some(i.vault_id) == form_vault_id)
                    {
                        any = true;
                        let id = identity.id;
                        chips = chips.child(
                            choice_chip(
                                SharedString::from(format!("host-form-identity-{id}")),
                                format!(
                                    "{} · {} ({})",
                                    identity.name,
                                    identity.username,
                                    auth_label(identity)
                                ),
                                form.identity_id == Some(id),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(form) = &mut this.host_form {
                                    form.identity_id = Some(id);
                                    // The identity's username is the
                                    // login; mirror it into the form.
                                    if let Some(identity) = this
                                        .vault
                                        .as_ref()
                                        .and_then(|v| v.data.identity(Some(id)))
                                    {
                                        form.fields[3] = identity.username.clone();
                                    }
                                }
                                cx.notify();
                            })),
                        );
                    }
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(chips)
                    .child(div().text_size(px(scaled(type_scale::META))).text_color(rgb(text_muted())).child(
                        if any {
                            "The login user comes from the chosen identity."
                        } else {
                            "No saved identities yet — use Password or Private key above; saving creates one for you."
                        },
                    ))
            }
            HostAuthMode::None => div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child(if current.is_some() {
                    "Saving detaches the current credential from this host (the identity stays under Keys). You will be asked for a password when connecting."
                } else {
                    "No credential is stored. You will be asked for a password when connecting, with the option to save it then."
                }),
        });
        section.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(scaled(type_scale::CAPTION)))
                .text_color(rgb(text_faint()))
                .child(icon(IconName::Info, 12., text_faint()))
                .child("Certificate and FIDO2 security-key logins: add them under Keys, then pick the saved identity here. Passkey sign-in for sync lives in Settings."),
        )
    }

    // ---------- connect-time password prompt ----------

    pub(crate) fn connect_prompt_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let prompt = self.connect_prompt.as_ref()?;
        let body = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("Password for {}", prompt.host_name)),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "This host has no stored credential. Enter the SSH login to connect now.",
                    ),
            )
            .child(
                form_field(
                    ("connect-prompt-field", 0),
                    "User",
                    &prompt.username,
                    "deploy",
                    prompt.active == 0,
                    false,
                    (prompt.active == 0).then(|| {
                        field_caret(prompt.cursor, prompt.cursor_field, 0, &prompt.username)
                    }),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(prompt) = &mut this.connect_prompt {
                        prompt.active = 0;
                    }
                    cx.notify();
                })),
            )
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            form_field(
                                ("connect-prompt-field", 1),
                                "Password",
                                &prompt.password,
                                "SSH password",
                                prompt.active == 1,
                                !prompt.show_password,
                                (prompt.active == 1).then(|| {
                                    field_caret(
                                        prompt.cursor,
                                        prompt.cursor_field,
                                        1,
                                        &prompt.password,
                                    )
                                }),
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(prompt) = &mut this.connect_prompt {
                                    prompt.active = 1;
                                }
                                cx.notify();
                            })),
                        ),
                    )
                    .child(
                        visibility_toggle(
                            "connect-prompt-toggle-password",
                            prompt.show_password,
                            "password",
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(prompt) = &mut this.connect_prompt {
                                prompt.show_password = !prompt.show_password;
                            }
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .id("connect-prompt-save")
                    .role(Role::Button)
                    .aria_label("Save to vault")
                    .flex()
                    .items_center()
                    .gap_2()
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .when(prompt.active == 2, |el| {
                        el.border_1().border_color(rgb(focus_ring_color()))
                    })
                    .rounded(px(radius::CONTROL))
                    .px_2()
                    .py_1()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(prompt) = &mut this.connect_prompt {
                            prompt.save_to_vault = !prompt.save_to_vault;
                            prompt.active = 2;
                        }
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(18.))
                            .rounded(px(5.))
                            .border_1()
                            .border_color(stroke_strong())
                            .when(prompt.save_to_vault, |el| {
                                el.bg(rgb(accent_deep())).child(icon(
                                    IconName::Check,
                                    13.,
                                    on_accent(),
                                ))
                            }),
                    )
                    .child("Save to vault (encrypted, attached to this host)"),
            )
            .children(error_line(&prompt.error))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .pt_1()
                    .child(
                        action_button(
                            "connect-prompt-cancel",
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.connect_prompt = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "connect-prompt-submit",
                            IconName::SquareTerminal,
                            "Connect",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.submit_connect_prompt(window, cx);
                            cx.notify();
                        })),
                    ),
            );
        Some(dialog_shell(460., body))
    }

    // ---------- identity form ----------

    pub(crate) fn identity_form_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let form = self.identity_form.as_ref()?;
        let editing = form.editing.is_some();
        let kinds = [
            (IdentityKind::Password, "Password"),
            (IdentityKind::KeyFile, "Private key file"),
            (IdentityKind::Certificate, "Certificate"),
            (IdentityKind::SecurityKey, "Security key"),
            (IdentityKind::Generate, "Generate Ed25519"),
            (IdentityKind::GenerateRsa, "Generate RSA-3072"),
        ];
        let mut kind_chips = div().flex().flex_wrap().gap_1();
        for (index, (kind, label)) in kinds.into_iter().enumerate() {
            kind_chips = kind_chips.child(
                choice_chip(("identity-kind", index), label.into(), form.kind == kind).on_click(
                    cx.listener(move |this, _, _, cx| {
                        if let Some(form) = &mut this.identity_form {
                            form.kind = kind;
                            form.show_secret = false;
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
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "The key is imported into the encrypted vault; the file on disk is not referenced afterwards.",
                        ),
                ),
            IdentityKind::Certificate => body
                .child(self.identity_field(cx, 3, "Private key file path", "~/.ssh/id_ed25519"))
                .child(self.identity_field(
                    cx,
                    5,
                    "Certificate file path",
                    "~/.ssh/id_ed25519-cert.pub",
                ))
                .child(self.identity_field(
                    cx,
                    2,
                    "Key passphrase (if the key has one)",
                    "Passphrase",
                ))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "OpenSSH user certificate: key, certificate and passphrase are                              imported into the encrypted vault. The certificate must belong                              to the key and be inside its validity window; its key ID,                              principals and validity are shown under Keys.",
                        ),
                ),
            IdentityKind::SecurityKey => body
                .child(self.identity_field(
                    cx,
                    3,
                    "Security-key file path",
                    "~/.ssh/id_ed25519_sk",
                ))
                .child(self.identity_field(
                    cx,
                    5,
                    "Certificate file path (optional)",
                    "~/.ssh/id_ed25519_sk-cert.pub",
                ))
                .child(self.identity_field(
                    cx,
                    2,
                    "Key passphrase (if the file has one)",
                    "Passphrase",
                ))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(warning()))
                        .child(
                            "FIDO2 (sk-ssh-ed25519 / sk-ecdsa): the private key stays on the                              authenticator. Signing goes through your local ssh-agent — load                              the key with ssh-add and touch the device when it blinks.                              Hardware sign-in is pending verification on a real authenticator.",
                        ),
                ),
            IdentityKind::Generate | IdentityKind::GenerateRsa => body
                .child(self.identity_field(cx, 4, "Key comment", "deploy@veyhost"))
                .child(self.identity_field(
                    cx,
                    2,
                    "Key passphrase (optional)",
                    "Leave empty for no passphrase",
                ))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "A new keypair is generated here. The private key goes into the vault; you copy the public key to the server.",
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
    ) -> Div {
        let form = self.identity_form.as_ref().expect("identity form open");
        let secret = index == 2;
        let field = form_field(
            ("identity-field", index),
            label,
            &form.fields[index],
            placeholder_text,
            form.active == index,
            secret && !form.show_secret,
            (form.active == index)
                .then(|| field_caret(form.cursor, form.cursor_field, index, &form.fields[index])),
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            if let Some(form) = &mut this.identity_form {
                form.active = index;
            }
            cx.notify();
        }));
        if secret {
            // Password identity vs key passphrase: name it honestly.
            let noun = if form.kind == IdentityKind::Password {
                "password"
            } else {
                "passphrase"
            };
            secret_field_row(
                field,
                visibility_toggle("identity-toggle-secret", form.show_secret, noun).on_click(
                    cx.listener(|this, _, _, cx| {
                        if let Some(form) = &mut this.identity_form {
                            form.show_secret = !form.show_secret;
                        }
                        cx.notify();
                    }),
                ),
            )
        } else {
            div().child(field)
        }
    }

    // ---------- Keys page ----------

    pub(crate) fn keys_page(&self, cx: &mut Context<Self>) -> Div {
        // min_w(0): long unbreakable public-key lines must truncate
        // inside the pane, never push the page past the window edge.
        let page = div()
            .flex_1()
            .min_w(px(0.))
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .bg(canvas_bg())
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
                                    .text_size(px(scaled(type_scale::TITLE)))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Keys"),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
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
                    .text_size(px(scaled(type_scale::BODY)))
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
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Add a password, import a private key or certificate, use a FIDO2 security key, or generate an Ed25519 keypair.",
                            ),
                    ),
            );
        }

        let mut list = div().flex().flex_col().min_w(px(0.)).gap_2();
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
                                        .text_size(px(scaled(type_scale::BODY_STRONG)))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(identity.name.clone()),
                                )
                                .child(chip(auth_label(identity), info()))
                                .children(
                                    vault
                                        .data
                                        .team_badge(identity.vault_id)
                                        .map(|badge| chip(badge, warning())),
                                ),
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
                                })
                                .children(identity_certificate_info(identity).map(|info| {
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(text_muted()))
                                        .truncate()
                                        .child(format!(
                                            "{} · CA {}",
                                            info.summary(),
                                            info.ca_fingerprint
                                        ))
                                }))
                                .children(identity_security_key_info(identity).map(|info| {
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(warning()))
                                        .truncate()
                                        .child(format!(
                                            "{} · signs via ssh-agent + touch (hardware pending)",
                                            info.summary()
                                        ))
                                })),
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
            if vault.data.can_edit_vault(identity.vault_id) {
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
                                this.confirm =
                                    Some(Confirm::DeleteIdentity(id, identity.name.clone()));
                            }
                            cx.notify();
                        })),
                    );
            }
            list = list.child(row);
        }
        page.child(scroll_area(
            &self.scroll_state("identity-list"),
            div().flex_1().min_h(px(0.)).min_w(px(0.)),
            list,
        ))
    }
}
