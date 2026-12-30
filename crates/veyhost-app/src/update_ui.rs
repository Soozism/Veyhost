//! Settings → Updates card (Stage 5): signed-manifest auto-update.
//!
//! Check/download run on the Tokio runtime; results drain in the
//! shell ticker, so the UI thread never blocks. Nothing installs
//! silently: check (optionally automatic on launch) → the user
//! clicks Download → SHA-256-verified staging → the user clicks
//! Restart/Run installer → staged apply with rollback (see
//! `veyhost-update`). The verification key is compile-time pinned
//! only (audit #46 item 4): there is no Settings field, settings
//! file entry or env var for it. A build with no pinned release
//! key refuses to check and says so — there is no fake/default
//! update server.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui::{Context, Div, FontWeight, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use veyhost_update::{
    Applied, AvailableUpdate, CheckOutcome, UpdateSettings, apply, check, current_platform,
    download, pinned_public_key, preferred_kind, restart, settings_path, update_target_exe,
};

use crate::components::*;
use crate::forms::form_field;
use crate::session::runtime;
use crate::shell::Shell;
use crate::theme::*;

pub(crate) const UPDATE_FIELD_URL: usize = 0;
pub(crate) const UPDATE_FIELDS: usize = 1;

pub(crate) enum UpdateTaskResult {
    Checked(Result<CheckOutcome, String>),
    Downloaded(Result<PathBuf, String>),
}

#[derive(Clone, PartialEq)]
pub(crate) enum UpdateState {
    Idle,
    Checking,
    UpToDate {
        latest: String,
    },
    Available(Box<AvailableUpdate>),
    Downloading {
        version: String,
    },
    /// Verified artifact staged; waiting for the explicit apply click.
    Ready {
        update: Box<AvailableUpdate>,
        staged: PathBuf,
    },
    Error(String),
}

pub(crate) struct UpdateUi {
    pub settings: UpdateSettings,
    pub settings_file: PathBuf,
    pub url_input: String,
    pub cursors: [usize; UPDATE_FIELDS],
    pub state: UpdateState,
    /// Download progress `(done, total)` while downloading.
    pub progress: Option<(u64, u64)>,
    pub notice: Option<String>,
    /// Update being downloaded, carried until staging verifies.
    pub pending_update: Option<AvailableUpdate>,
    /// Launch auto-check fires once, a few seconds in.
    pub started: Instant,
    pub auto_checked: bool,
    pub tx: mpsc::Sender<UpdateTaskResult>,
    pub rx: mpsc::Receiver<UpdateTaskResult>,
    pub progress_tx: mpsc::Sender<(u64, u64)>,
    pub progress_rx: mpsc::Receiver<(u64, u64)>,
}

impl UpdateUi {
    pub fn new(data_dir: PathBuf) -> Self {
        let settings_file = settings_path(&data_dir);
        let settings = UpdateSettings::load(&settings_file);
        let (tx, rx) = mpsc::channel();
        let (progress_tx, progress_rx) = mpsc::channel();
        Self {
            url_input: settings.manifest_url.clone(),
            cursors: [settings.manifest_url.len()],
            settings,
            settings_file,
            state: UpdateState::Idle,
            progress: None,
            notice: None,
            pending_update: None,
            started: Instant::now(),
            auto_checked: false,
            tx,
            rx,
            progress_tx,
            progress_rx,
        }
    }

    pub fn field_mut(&mut self, index: usize) -> (&mut String, &mut usize) {
        (&mut self.url_input, &mut self.cursors[index])
    }

    pub(crate) fn busy(&self) -> bool {
        matches!(
            self.state,
            UpdateState::Checking | UpdateState::Downloading { .. }
        )
    }
}

impl Shell {
    fn update_save_settings(&mut self) {
        self.update_ui.settings.manifest_url = self.update_ui.url_input.trim().to_string();
        if let Err(e) = self.update_ui.settings.save(&self.update_ui.settings_file) {
            self.update_ui.state = UpdateState::Error(format!("Could not save settings: {e}"));
        }
    }

    /// Start a manifest check. `automatic` checks stay quiet when
    /// nothing is configured (no URL / no key) instead of erroring
    /// on every launch of a dev build.
    pub fn update_check(&mut self, automatic: bool) {
        if self.update_ui.busy() {
            return;
        }
        self.update_save_settings();
        let settings = self.update_ui.settings.clone();
        let Some(url) = settings.effective_manifest_url() else {
            if !automatic {
                self.update_ui.state = UpdateState::Error(
                    "No update manifest URL configured. Point this at a signed manifest \
                     you control (self-hosted or your release host) — see docs/packaging.md."
                        .into(),
                );
            }
            return;
        };
        let public_key = match pinned_public_key() {
            Ok(Some(key)) => key,
            Ok(None) => {
                if !automatic {
                    self.update_ui.state = UpdateState::Error(
                        "This build has no pinned release key, so it cannot verify an \
                         update manifest. The key is pinned at build time and cannot \
                         be supplied at runtime; use a release build (a self-hosted \
                         channel builds with its own key pinned)."
                            .into(),
                    );
                }
                return;
            }
            Err(e) => {
                self.update_ui.state = UpdateState::Error(e.to_string());
                return;
            }
        };
        self.update_ui.state = UpdateState::Checking;
        self.update_ui.notice = None;
        let tx = self.update_ui.tx.clone();
        let channel = settings.channel.clone();
        let seen = settings.high_water();
        runtime().spawn(async move {
            let outcome = check(
                &url,
                &channel,
                env!("CARGO_PKG_VERSION"),
                &current_platform(),
                preferred_kind(),
                &public_key,
                seen.as_ref(),
            )
            .await
            .map_err(|e| e.to_string());
            let _ = tx.send(UpdateTaskResult::Checked(outcome));
        });
    }

    fn update_download(&mut self) {
        let UpdateState::Available(update) = &self.update_ui.state else {
            return;
        };
        let update = (**update).clone();
        let staging = self
            .vault_path
            .parent()
            .map(|dir| dir.join("updates"))
            .unwrap_or_else(|| PathBuf::from("updates"));
        self.update_ui.state = UpdateState::Downloading {
            version: update.version.clone(),
        };
        self.update_ui.pending_update = Some(update.clone());
        self.update_ui.progress = Some((0, update.artifact.size));
        let tx = self.update_ui.tx.clone();
        let progress_tx = self.update_ui.progress_tx.clone();
        runtime().spawn(async move {
            let outcome = download(&update.artifact, &staging, |done, total| {
                let _ = progress_tx.send((done, total));
            })
            .await
            .map_err(|e| e.to_string());
            let _ = tx.send(UpdateTaskResult::Downloaded(outcome));
        });
    }

    /// Explicit apply click: replace the exe (portable/AppImage)
    /// and restart into it, or launch the verified OS installer
    /// and quit so it can replace the installation.
    fn update_apply(&mut self, cx: &mut Context<Self>) {
        let UpdateState::Ready { update, staged } = &self.update_ui.state else {
            return;
        };
        let (artifact, staged) = (update.artifact.clone(), staged.clone());
        let exe = match update_target_exe() {
            Ok(exe) => exe,
            Err(e) => {
                self.update_ui.state = UpdateState::Error(e.to_string());
                return;
            }
        };
        match apply(&staged, &artifact, &exe) {
            Ok(Applied::ReplacedExe { exe, .. }) => match restart(&exe) {
                Ok(()) => cx.quit(),
                Err(e) => {
                    self.update_ui.state = UpdateState::Error(format!(
                        "Update installed but restart failed: {e}. Restart Veyhost manually."
                    ));
                }
            },
            Ok(Applied::InstallerLaunched { .. }) => cx.quit(),
            Err(e) => {
                self.update_ui.state = UpdateState::Error(e.to_string());
            }
        }
    }

    /// Drain background results; called from the ticker. Returns
    /// true when the UI should repaint.
    pub fn update_drain(&mut self) -> bool {
        let mut changed = false;
        while let Ok(progress) = self.update_ui.progress_rx.try_recv() {
            self.update_ui.progress = Some(progress);
            changed = true;
        }
        while let Ok(result) = self.update_ui.rx.try_recv() {
            changed = true;
            match result {
                UpdateTaskResult::Checked(Ok(CheckOutcome::UpToDate {
                    latest,
                    latest_released_at_unix,
                    ..
                })) => {
                    // Freeze/rollback high-water mark (#62).
                    let channel = self.update_ui.settings.channel.clone();
                    self.update_ui
                        .settings
                        .record_seen(&channel, &latest, latest_released_at_unix);
                    let _ = self.update_ui.settings.save(&self.update_ui.settings_file);
                    self.update_ui.state = UpdateState::UpToDate { latest };
                }
                UpdateTaskResult::Checked(Ok(CheckOutcome::Available(update))) => {
                    let channel = self.update_ui.settings.channel.clone();
                    self.update_ui.settings.record_seen(
                        &channel,
                        &update.version,
                        update.released_at_unix,
                    );
                    let _ = self.update_ui.settings.save(&self.update_ui.settings_file);
                    self.status_message = Some(format!(
                        "Veyhost {} is available (Settings → Updates)",
                        update.version
                    ));
                    self.update_ui.state = UpdateState::Available(update);
                }
                UpdateTaskResult::Checked(Err(message)) => {
                    self.update_ui.state = UpdateState::Error(message);
                }
                UpdateTaskResult::Downloaded(Ok(staged)) => {
                    if let UpdateState::Downloading { .. } = self.update_ui.state {
                        // The Available update was consumed into
                        // Downloading; rebuild the ready state from
                        // the staged file name is not enough, so the
                        // update is carried in `pending_update`.
                        if let Some(update) = self.update_ui.pending_update.take() {
                            self.update_ui.state = UpdateState::Ready {
                                update: Box::new(update),
                                staged,
                            };
                        }
                    }
                    self.update_ui.progress = None;
                }
                UpdateTaskResult::Downloaded(Err(message)) => {
                    self.update_ui.progress = None;
                    self.update_ui.state = UpdateState::Error(message);
                }
            }
        }
        // Launch auto-check: once, shortly after start, only when
        // enabled and configured (quiet otherwise).
        if !self.update_ui.auto_checked
            && self.update_ui.settings.auto_check
            && self.update_ui.started.elapsed() >= Duration::from_secs(3)
        {
            self.update_ui.auto_checked = true;
            self.update_check(true);
            changed = true;
        }
        changed
    }

    fn update_text_field(
        &self,
        index: usize,
        label: &'static str,
        placeholder: &'static str,
    ) -> Div {
        let value = &self.update_ui.url_input;
        let key = ["update-url"][index];
        let caret = self.input_caret(key, value, self.update_ui.cursors[index]);
        let field = focus_ring(
            form_field(
                ("update-field", index),
                label,
                value,
                placeholder,
                caret.is_some(),
                false,
                caret,
            ),
            &self.update_focus[index],
        );
        div().flex_1().min_w(px(0.)).child(field)
    }

    pub(crate) fn update_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let version = env!("CARGO_PKG_VERSION");
        let platform = current_platform();
        let portable = veyhost_update::portable::is_portable();
        let mut card = card()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .max_w(px(820.))
            .child(caption("Updates"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!("Veyhost {version}")),
                    )
                    .child(chip(platform, info()))
                    .when(portable, |el| el.child(chip("Portable", success()))),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "Updates come from a signed manifest: the signature is verified \
                         against the pinned release key and the download against its \
                         SHA-256 before anything is applied. Checking can be automatic; \
                         downloading and installing always take your click.",
                    ),
            );

        // Status line per state.
        card = match &self.update_ui.state {
            UpdateState::Idle => card.child(status_line(
                text_faint(),
                "Not checked yet this session.".into(),
            )),
            UpdateState::Checking => {
                card.child(status_line(info(), "Checking for updates…".into()))
            }
            UpdateState::UpToDate { latest } => card.child(status_line(
                success(),
                format!(
                    "Up to date — latest {latest} on the {} channel.",
                    self.update_ui.settings.channel
                ),
            )),
            UpdateState::Available(update) => card.child(status_line(
                accent(),
                format!(
                    "Veyhost {} is available ({} · {:.1} MB · {:?}).",
                    update.version,
                    update.artifact.file_name,
                    update.artifact.size as f64 / 1_000_000.0,
                    update.artifact.kind,
                ),
            )),
            UpdateState::Downloading { version } => {
                let (done, total) = self.update_ui.progress.unwrap_or((0, 0));
                let pct = if total > 0 {
                    done as f64 / total as f64 * 100.0
                } else {
                    0.0
                };
                card.child(status_line(
                    info(),
                    format!(
                        "Downloading {version}… {pct:.0}% ({:.1} / {:.1} MB), verifying SHA-256.",
                        done as f64 / 1_000_000.0,
                        total as f64 / 1_000_000.0,
                    ),
                ))
            }
            UpdateState::Ready { update, .. } => card.child(status_line(
                success(),
                format!(
                    "Veyhost {} downloaded and verified. {}",
                    update.version,
                    if update.artifact.kind.replaces_exe() {
                        "Restart to finish — the previous binary is kept as a rollback copy."
                    } else {
                        "Run the installer to finish; Veyhost will close."
                    }
                ),
            )),
            UpdateState::Error(message) => card.child(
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
                    .child(message.clone()),
            ),
        };

        // Actions.
        let busy = self.update_ui.busy();
        let mut actions = div().flex().items_center().gap_2().child(
            action_button(
                "update-check",
                IconName::RefreshCw,
                if busy {
                    "Working…"
                } else {
                    "Check for updates"
                },
                ButtonVariant::Secondary,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.update_check(false);
                cx.notify();
            })),
        );
        if matches!(self.update_ui.state, UpdateState::Available(_)) {
            actions = actions.child(
                action_button(
                    "update-download",
                    IconName::Download,
                    "Download update",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.update_download();
                    cx.notify();
                })),
            );
        }
        if let UpdateState::Ready { update, .. } = &self.update_ui.state {
            let label = if update.artifact.kind.replaces_exe() {
                "Restart to update"
            } else {
                "Run installer"
            };
            actions = actions.child(
                action_button(
                    "update-apply",
                    IconName::Check,
                    label,
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.update_apply(cx);
                    cx.notify();
                })),
            );
        }
        card = card.child(actions);

        // Channel + auto-check.
        let channel_btn =
            |label: &'static str, channel: &'static str, index: usize, cx: &mut Context<Self>| {
                let active = self.update_ui.settings.channel == channel;
                div()
                    .id(("update-channel", index))
                    .role(gpui::Role::Button)
                    .aria_selected(active)
                    .aria_label(SharedString::from(format!("Update channel {label}")))
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(active, |el| {
                        el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                    })
                    .when(!active, |el| {
                        el.bg(rgb(surface()))
                            .border_1()
                            .border_color(stroke())
                            .text_color(rgb(text_secondary()))
                    })
                    .hover(|el| el.bg(rgb(raised())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.update_ui.settings.channel = channel.to_string();
                        this.update_save_settings();
                        cx.notify();
                    }))
                    .child(label)
            };
        card = card
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .child("Channel"),
                    )
                    .child(channel_btn("Stable", "stable", 0, cx))
                    .child(channel_btn("Beta", "beta", 1, cx)),
            )
            .child(
                div().flex().items_center().gap_3().child(
                    div()
                        .id("update-auto-check")
                        .role(gpui::Role::Switch)
                        .aria_toggled(if self.update_ui.settings.auto_check {
                            gpui::Toggled::True
                        } else {
                            gpui::Toggled::False
                        })
                        .aria_label("Check for updates on launch")
                        .flex()
                        .items_center()
                        .gap_3()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.update_ui.settings.auto_check =
                                !this.update_ui.settings.auto_check;
                            this.update_save_settings();
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .w(px(40.))
                                .h(px(22.))
                                .rounded_full()
                                .px(px(3.))
                                .when(self.update_ui.settings.auto_check, |el| {
                                    el.bg(rgb(accent_deep())).justify_end()
                                })
                                .when(!self.update_ui.settings.auto_check, |el| {
                                    el.bg(rgb(inset())).border_1().border_color(stroke())
                                })
                                .child(div().size(px(16.)).rounded_full().bg(rgb(on_accent()))),
                        )
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::BODY)))
                                .child("Check on launch (never installs by itself)"),
                        ),
                ),
            )
            .child(self.update_text_field(
                UPDATE_FIELD_URL,
                "Update manifest URL (self-hosted; empty = build default)",
                "https://example.com/veyhost/manifest.json",
            ))
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "Settings file: {}. Data directory: {}{}",
                        self.update_ui.settings_file.display(),
                        self.vault_path
                            .parent()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                        if portable {
                            " (portable: beside the executable)"
                        } else {
                            ""
                        },
                    )),
            );
        card
    }
}

fn status_line(color: u32, text: String) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(dot(color, 8.))
        .child(div().text_size(px(scaled(type_scale::BODY))).child(text))
}
