//! Settings → AI card (issue #101): command generation with the
//! user's own API key (BYOK) against an OpenAI-compatible endpoint.
//!
//! The key lives only in the encrypted vault payload on this
//! device (`VaultData::ai`, never a sync record) and is sent only
//! to the endpoint the user configured, as a bearer token. The
//! request/response shaping is `veyhost_ops::ai`; this module owns
//! the HTTP call and the confirmation gate: a generated command is
//! previewed and nothing reaches a terminal until the user clicks
//! Insert or Run. The prompt and the command are never logged;
//! the audit entry names the model only.

use std::sync::mpsc;
use std::time::Duration;

use gpui::{Context, Div, FontWeight, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use veyhost_ops::ai::{AiEndpoint, PendingAiCommand, build_chat_request, parse_chat_response};
use veyhost_store::AiSettings;
use zeroize::Zeroize;

use crate::components::*;
use crate::forms::form_field;
use crate::session::{SessionState, runtime};
use crate::shell::{MainView, Shell, Tab};
use crate::theme::*;

pub(crate) const AI_FIELD_ENDPOINT: usize = 0;
pub(crate) const AI_FIELD_MODEL: usize = 1;
pub(crate) const AI_FIELD_KEY: usize = 2;
pub(crate) const AI_FIELD_PROMPT: usize = 3;
pub(crate) const AI_FIELDS: usize = 4;

const AI_FIELD_KEYS: [&str; AI_FIELDS] = ["ai-endpoint", "ai-model", "ai-key", "ai-prompt"];

pub(crate) struct AiUi {
    pub fields: [String; AI_FIELDS],
    pub cursors: [usize; AI_FIELDS],
    /// Fields populated from the vault after unlock (once).
    pub loaded: bool,
    pub busy: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    /// Generated command awaiting explicit confirmation.
    pub pending: Option<PendingAiCommand>,
    pub tx: mpsc::Sender<Result<PendingAiCommand, String>>,
    pub rx: mpsc::Receiver<Result<PendingAiCommand, String>>,
}

impl Default for AiUi {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            fields: Default::default(),
            cursors: [0; AI_FIELDS],
            loaded: false,
            busy: false,
            error: None,
            notice: None,
            pending: None,
            tx,
            rx,
        }
    }
}

impl AiUi {
    pub fn field_mut(&mut self, index: usize) -> (&mut String, &mut usize) {
        (&mut self.fields[index], &mut self.cursors[index])
    }

    /// Lock: scrub the key/prompt buffers and drop any pending
    /// command so nothing AI-related survives behind the gate.
    pub fn reset_on_lock(&mut self) {
        self.fields[AI_FIELD_KEY].zeroize();
        self.fields[AI_FIELD_PROMPT].zeroize();
        self.fields = Default::default();
        self.cursors = [0; AI_FIELDS];
        self.loaded = false;
        self.busy = false;
        self.error = None;
        self.notice = None;
        self.pending = None;
    }

    fn settings_from_fields(&self) -> AiSettings {
        AiSettings {
            base_url: self.fields[AI_FIELD_ENDPOINT].trim().to_string(),
            model: self.fields[AI_FIELD_MODEL].trim().to_string(),
            api_key: self.fields[AI_FIELD_KEY].trim().to_string(),
        }
    }
}

impl Shell {
    /// Populate the form from the vault once after unlock. Called
    /// from the ticker (render only holds `&self`).
    pub(crate) fn ai_ensure_loaded(&mut self) -> bool {
        if self.ai_ui.loaded {
            return false;
        }
        let Some(vault) = &self.vault else {
            return false;
        };
        self.ai_ui.loaded = true;
        if let Some(ai) = &vault.data.ai {
            self.ai_ui.fields[AI_FIELD_ENDPOINT] = ai.base_url.clone();
            self.ai_ui.fields[AI_FIELD_MODEL] = ai.model.clone();
            self.ai_ui.fields[AI_FIELD_KEY] = ai.api_key.clone();
            for index in 0..AI_FIELDS {
                self.ai_ui.cursors[index] = self.ai_ui.fields[index].len();
            }
        }
        true
    }

    pub(crate) fn ai_save(&mut self) {
        let settings = self.ai_ui.settings_from_fields();
        if let Err(e) = settings.validate() {
            self.ai_ui.error = Some(e);
            self.ai_ui.notice = None;
            return;
        }
        let Some(vault) = &mut self.vault else {
            self.ai_ui.error = Some("Unlock your vault first".into());
            return;
        };
        vault.data.ai = Some(settings);
        self.save_vault();
        self.ai_ui.error = None;
        self.ai_ui.notice =
            Some("AI settings saved in your vault on this device (never synced).".into());
    }

    fn ai_clear(&mut self) {
        if let Some(vault) = &mut self.vault {
            vault.data.ai = None;
        }
        self.save_vault();
        self.ai_ui.fields[AI_FIELD_KEY].zeroize();
        self.ai_ui.fields = Default::default();
        self.ai_ui.cursors = [0; AI_FIELDS];
        self.ai_ui.pending = None;
        self.ai_ui.error = None;
        self.ai_ui.notice = Some("AI settings and API key removed from this device.".into());
    }

    /// Generate one command from the prompt field. Uses the form
    /// values (validated), so Save is not a prerequisite; the key
    /// goes only to the configured endpoint.
    pub(crate) fn ai_generate(&mut self) {
        if self.ai_ui.busy {
            return;
        }
        let settings = self.ai_ui.settings_from_fields();
        if let Err(e) = settings.validate() {
            self.ai_ui.error = Some(e);
            return;
        }
        let prompt = self.ai_ui.fields[AI_FIELD_PROMPT].trim().to_string();
        if prompt.is_empty() {
            self.ai_ui.error = Some("Describe the command you want first.".into());
            return;
        }
        let endpoint = AiEndpoint {
            base_url: settings.base_url.clone(),
            model: settings.model.clone(),
        };
        if let Err(e) = endpoint.validate() {
            self.ai_ui.error = Some(e);
            return;
        }
        self.ai_ui.busy = true;
        self.ai_ui.error = None;
        self.ai_ui.notice = None;
        self.ai_ui.pending = None;
        let tx = self.ai_ui.tx.clone();
        let api_key = settings.api_key.clone();
        runtime().spawn(async move {
            let result = ai_request(&endpoint, &api_key, &prompt).await;
            let _ = tx.send(result);
        });
    }

    /// Drain a finished generation (ticker). Returns true when
    /// the UI changed.
    pub(crate) fn ai_drain(&mut self) -> bool {
        let mut changed = self.ai_ensure_loaded();
        while let Ok(result) = self.ai_ui.rx.try_recv() {
            self.ai_ui.busy = false;
            changed = true;
            match result {
                Ok(pending) => {
                    let model = self.ai_ui.fields[AI_FIELD_MODEL].trim().to_string();
                    self.ai_ui.pending = Some(pending);
                    self.ai_ui.notice = Some(
                        "Review the generated command — nothing runs until you confirm.".into(),
                    );
                    // Audit names the model only, never the
                    // prompt or the command.
                    self.audit(
                        veyhost_core::resilience::AuditAction::AiCommand,
                        None,
                        &format!("generated with {model}"),
                    );
                }
                Err(e) => self.ai_ui.error = Some(e),
            }
        }
        changed
    }

    /// Confirm the pending command into the active terminal:
    /// Insert types it without Enter, Run sends Enter too. The
    /// read-only gate applies exactly like snippet runs.
    fn ai_confirm(&mut self, run: bool) {
        let Some(session) = self
            .active_session()
            .filter(|s| s.is_terminal_transport() && s.state == SessionState::Connected)
        else {
            self.ai_ui.error = Some("No connected terminal — connect to a host first.".into());
            return;
        };
        let session_id = session.id;
        let host_id = session.host_id;
        if self.host_read_only(host_id) {
            self.refuse_read_only(host_id, "AI command run");
            return;
        }
        let Some(pending) = self.ai_ui.pending.take() else {
            return;
        };
        let command = pending.confirm();
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            session.send_input(if run {
                format!("{command}\n").into_bytes()
            } else {
                command.into_bytes()
            });
        }
        self.ai_ui.error = None;
        self.nav = 0;
        self.main_view = MainView::Workspace;
        self.tab = Tab::Terminal;
        self.show_session(session_id);
        self.status_message = Some(if run {
            "AI command sent to the terminal".into()
        } else {
            "AI command inserted — press Enter to run".into()
        });
    }

    fn ai_text_field(
        &self,
        index: usize,
        label: &'static str,
        placeholder: &'static str,
        masked: bool,
    ) -> Div {
        let value = &self.ai_ui.fields[index];
        let caret = self.input_caret(AI_FIELD_KEYS[index], value, self.ai_ui.cursors[index]);
        let field = focus_ring(
            form_field(
                ("ai-field", index),
                label,
                value,
                placeholder,
                caret.is_some(),
                masked,
                caret,
            ),
            &self.ai_focus[index],
        );
        div().flex_1().min_w(px(0.)).child(field)
    }

    pub(crate) fn ai_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_3()
            .p_5()
            .max_w(px(820.))
            .child(caption("AI command generation (your own key)"))
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "OpenAI-compatible endpoint (OpenAI, OpenRouter, Ollama, LM Studio…). \
                         The key is stored only in this device's encrypted vault, never synced, \
                         and sent only to the endpoint below. Generated commands are previewed \
                         and never run without your confirmation.",
                    ),
            );
        if self.vault.is_none() {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Vault is locked."),
            );
        }
        card = card
            .child(self.ai_text_field(
                AI_FIELD_ENDPOINT,
                "Endpoint base URL",
                "https://api.openai.com/v1",
                false,
            ))
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(self.ai_text_field(AI_FIELD_MODEL, "Model", "gpt-4o-mini", false))
                    .child(self.ai_text_field(
                        AI_FIELD_KEY,
                        "API key (empty for local models)",
                        "sk-…",
                        true,
                    )),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        action_button(
                            "ai-save",
                            IconName::Check,
                            "Save AI settings",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ai_save();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "ai-clear",
                            IconName::Trash,
                            "Remove key",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ai_clear();
                            cx.notify();
                        })),
                    ),
            )
            .child(self.ai_text_field(
                AI_FIELD_PROMPT,
                "Describe the command",
                "show the 10 largest files under /var/log",
                false,
            ))
            .child(
                div().flex().child(
                    action_button_busy(
                        "ai-generate",
                        IconName::Zap,
                        if self.ai_ui.busy {
                            "Generating…"
                        } else {
                            "Generate command"
                        },
                        ButtonVariant::Primary,
                        self.ai_ui.busy,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ai_generate();
                        cx.notify();
                    })),
                ),
            );
        if let Some(pending) = &self.ai_ui.pending {
            card = card
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .p_3()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .border_1()
                        .border_color(stroke())
                        .child(caption("Generated command — confirm before it runs"))
                        .child(
                            div()
                                .font_family(MONO_FONT)
                                .text_size(px(scaled(type_scale::BODY)))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(SharedString::from(pending.preview().to_string())),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            action_button(
                                "ai-insert",
                                IconName::SquareTerminal,
                                "Insert in terminal",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ai_confirm(false);
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "ai-run",
                                IconName::Play,
                                "Run in terminal",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ai_confirm(true);
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "ai-discard",
                                IconName::X,
                                "Discard",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ai_ui.pending = None;
                                cx.notify();
                            })),
                        ),
                );
        }
        if let Some(error) = &self.ai_ui.error {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(danger()))
                    .child(error.clone()),
            );
        }
        if let Some(notice) = &self.ai_ui.notice {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(notice.clone()),
            );
        }
        card
    }
}

/// One chat-completions round trip. Errors are shaped for the UI
/// and never include the key or the prompt.
async fn ai_request(
    endpoint: &AiEndpoint,
    api_key: &str,
    prompt: &str,
) -> Result<PendingAiCommand, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("AI client error: {e}"))?;
    let mut request = client
        .post(endpoint.chat_completions_url())
        .json(&build_chat_request(endpoint, prompt, None));
    if !api_key.trim().is_empty() {
        request = request.bearer_auth(api_key.trim());
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("AI request failed: {}", e.without_url()))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|_| format!("AI endpoint returned a non-JSON response (HTTP {status})"))?;
    if !status.is_success() {
        let message = body
            .pointer("/error/message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("request refused");
        return Err(format!("AI endpoint error (HTTP {status}): {message}"));
    }
    let command = parse_chat_response(&body)?;
    Ok(PendingAiCommand::new(command, prompt.to_string()))
}
