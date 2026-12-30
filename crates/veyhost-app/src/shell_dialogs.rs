//! Shell overlays (host-key TOFU prompt, confirm dialog, crash
//! banner), split out of the `shell.rs` god object (issue #79).
//! Rendering only; all state stays on `Shell`.

use gpui::{Context, Div, FontWeight, Role, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::shell::{Confirm, Shell};
use crate::theme::*;

impl Shell {
    // ---------- overlays: confirm ----------

    /// TOFU prompt / changed-key hard warning. A changed key blocks the
    /// connection: disconnect is the safe default, replacing the pin is
    /// an explicit danger action naming the consequence.
    pub(crate) fn host_key_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let pending = self.pending_host_keys.front()?;
        let prompt = &pending.prompt;
        let changed = prompt.is_changed();
        let fingerprint_row = |label: &'static str, value: String, color: u32| {
            div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(caption(label))
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .border_1()
                        .border_color(stroke())
                        .font_family(MONO_FONT)
                        .text_size(px(12.))
                        .text_color(rgb(color))
                        .child(value),
                )
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(480.))
            .p_5()
            .rounded(px(radius::PANEL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(if changed {
                tint(danger(), 0.55)
            } else {
                stroke_strong()
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(
                        if changed {
                            IconName::TriangleAlert
                        } else {
                            IconName::ShieldCheck
                        },
                        20.,
                        if changed { danger() } else { accent() },
                    ))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if changed {
                                "Host key changed — connection blocked"
                            } else {
                                "Trust this host key?"
                            }),
                    ),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_secondary()))
                    .child(if changed {
                        format!(
                            "The key presented by {}:{} does not match the key pinned in your vault. This can mean the server was rebuilt — or that someone is intercepting the connection. The connection is blocked until you decide.",
                            prompt.hostname, prompt.port
                        )
                    } else {
                        format!(
                            "First connection to {}:{}. Verify the fingerprint through a trusted channel (server console, provider panel), then trust it. It will be pinned in your encrypted vault.",
                            prompt.hostname, prompt.port
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(chip(
                        format!("{}:{}", prompt.hostname, prompt.port),
                        info(),
                    ))
                    .child(chip(prompt.key_type.clone(), text_muted()))
                    .when(self.pending_host_keys.waiting_sessions() > 1, |row| {
                        row.child(chip(
                            format!(
                                "{} sessions waiting",
                                self.pending_host_keys.waiting_sessions()
                            ),
                            text_muted(),
                        ))
                    }),
            );
        if changed {
            card = card.child(fingerprint_row(
                "Pinned in your vault",
                prompt.previously_trusted.clone().unwrap_or_default(),
                text_secondary(),
            ));
        }
        card = card
            .child(fingerprint_row(
                if changed {
                    "Presented now"
                } else {
                    "Fingerprint (SHA-256)"
                },
                prompt.fingerprint_sha256.clone(),
                if changed { danger() } else { text() },
            ))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .pt_2()
                    .children(if changed {
                        vec![
                            action_button(
                                "hostkey-disconnect",
                                IconName::X,
                                "Disconnect",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(false);
                                cx.notify();
                            }))
                            .into_any_element(),
                            action_button(
                                "hostkey-replace",
                                IconName::TriangleAlert,
                                "Replace pinned key",
                                ButtonVariant::Danger,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(true);
                                cx.notify();
                            }))
                            .into_any_element(),
                        ]
                    } else {
                        vec![
                            action_button(
                                "hostkey-cancel",
                                IconName::X,
                                "Cancel",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(false);
                                cx.notify();
                            }))
                            .into_any_element(),
                            action_button(
                                "hostkey-trust",
                                IconName::ShieldCheck,
                                "Trust and connect",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.decide_host_key(true);
                                cx.notify();
                            }))
                            .into_any_element(),
                        ]
                    }),
            );
        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(scrim())
                .child(card),
        )
    }

    pub(crate) fn confirm_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let (title, body, action_label) = match &self.confirm {
            Some(Confirm::QuitWithSessions(count)) => (
                "Quit Veyhost".to_string(),
                format!(
                    "{count} session(s) are still connected. Quitting disconnects them; anything running in those shells keeps running on the server, but unsaved terminal state is lost."
                ),
                "Quit anyway",
            ),
            Some(Confirm::ForgetHostKey(hostname, port)) => (
                "Forget host key".to_string(),
                format!(
                    "Forget the pinned host key for {hostname}:{port}? The next connection will ask you to trust the presented key again."
                ),
                "Forget host key",
            ),
            Some(Confirm::DeleteHost(_, name)) => (
                "Delete host".to_string(),
                format!(
                    "Delete host {name} from your vault? This cannot be undone. The server itself is not touched."
                ),
                "Delete host",
            ),
            Some(Confirm::DeleteIdentity(_, name)) => (
                "Delete identity".to_string(),
                format!(
                    "Delete identity {name}? Hosts using it will be detached and will need another identity before they can connect."
                ),
                "Delete identity",
            ),
            Some(Confirm::DeleteGroup(_, name)) => (
                "Delete group".to_string(),
                format!("Delete group {name}? Its hosts are kept and become ungrouped."),
                "Delete group",
            ),
            Some(Confirm::DockerAction {
                container_name,
                action,
                ..
            }) => {
                use veyhost_docker::ContainerAction as Action;
                let (title, body, label) = match action {
                    Action::Stop => (
                        "Stop container",
                        format!(
                            "Stop {container_name}? It gets SIGTERM and 10 seconds to shut down, then SIGKILL. It will stop serving until started again."
                        ),
                        "Stop container",
                    ),
                    Action::Restart => (
                        "Restart container",
                        format!(
                            "Restart {container_name}? Connections to it will drop while it stops (SIGTERM, 10s grace) and starts again."
                        ),
                        "Restart container",
                    ),
                    Action::Pause => (
                        "Pause container",
                        format!(
                            "Pause {container_name}? Its processes are frozen (SIGSTOP) until unpaused; connections will hang."
                        ),
                        "Pause container",
                    ),
                    Action::Kill => (
                        "Kill container",
                        format!(
                            "Kill {container_name} with SIGKILL? It stops immediately with no cleanup; in-flight work and unflushed data are lost."
                        ),
                        "Kill container",
                    ),
                    Action::Remove { force } => (
                        "Remove container",
                        if *force {
                            format!(
                                "Force-remove {container_name} while it is running? It is killed first, then the container and its writable layer are permanently deleted. Named volumes are kept."
                            )
                        } else {
                            format!(
                                "Remove {container_name} permanently? Its writable layer is deleted. Named volumes are kept."
                            )
                        },
                        "Remove container",
                    ),
                    Action::Start | Action::Unpause => (
                        "Container action",
                        format!("{} {container_name}?", action.label()),
                        "Continue",
                    ),
                };
                (title.to_string(), body, label)
            }
            Some(Confirm::ProcessAction {
                pid,
                command,
                kill,
                tree_pids,
                ..
            }) => (
                match (kill, tree_pids.is_empty()) {
                    (true, true) => "Kill process".to_string(),
                    (false, true) => "Terminate process".to_string(),
                    (true, false) => "Kill process tree".to_string(),
                    (false, false) => "Terminate process tree".to_string(),
                },
                if tree_pids.is_empty() {
                    if *kill {
                        format!(
                            "Kill process {pid} ({command}) with SIGKILL? It stops immediately with no cleanup; in-flight work and unflushed data are lost."
                        )
                    } else {
                        format!(
                            "Terminate process {pid} ({command}) with SIGTERM? It gets a chance to shut down cleanly, but anything it is serving stops."
                        )
                    }
                } else {
                    format!(
                        "{} process {pid} ({command}) and its {} descendant process(es) with {}? Everything they serve stops{}.",
                        if *kill { "Kill" } else { "Terminate" },
                        tree_pids.len(),
                        if *kill { "SIGKILL" } else { "SIGTERM" },
                        if *kill {
                            " immediately with no cleanup; in-flight work is lost"
                        } else {
                            " after a chance to shut down cleanly"
                        },
                    )
                },
                if *kill { "Kill" } else { "Terminate" },
            ),
            Some(Confirm::DockerRemoveImage {
                label,
                in_use_by,
                other_tags,
                ..
            }) => {
                if !in_use_by.is_empty() {
                    (
                        "Image in use".to_string(),
                        format!(
                            "{label} is used by container(s): {}. Veyhost does not force-remove images in use — remove those containers first, then remove the image.",
                            in_use_by.join(", ")
                        ),
                        "Close",
                    )
                } else if !other_tags.is_empty() {
                    (
                        "Remove image tag".to_string(),
                        format!(
                            "Remove tag {label}? The image data stays because these tags still reference it: {}. Nothing is deleted from disk yet.",
                            other_tags.join(", ")
                        ),
                        "Remove tag",
                    )
                } else {
                    (
                        "Remove image".to_string(),
                        format!(
                            "Remove {label} permanently? Its layers are deleted from the daemon (shared layers used by other images are kept). Containers using it would block this — none do."
                        ),
                        "Remove image",
                    )
                }
            }
            Some(Confirm::DockerRemoveVolume {
                name,
                mountpoint,
                in_use_by,
                ..
            }) => {
                if !in_use_by.is_empty() {
                    (
                        "Volume in use".to_string(),
                        format!(
                            "Volume {name} is mounted by container(s): {}. Remove those containers first — Veyhost does not force-remove volumes in use.",
                            in_use_by.join(", ")
                        ),
                        "Close",
                    )
                } else {
                    (
                        "Remove volume".to_string(),
                        format!(
                            "Remove volume {name} and all data in {mountpoint} permanently? This cannot be undone."
                        ),
                        "Remove volume",
                    )
                }
            }
            Some(Confirm::DockerRemoveNetwork {
                name, in_use_by, ..
            }) => {
                if !in_use_by.is_empty() {
                    (
                        "Network in use".to_string(),
                        format!(
                            "Network {name} has container(s) attached: {}. Disconnect or remove them first.",
                            in_use_by.join(", ")
                        ),
                        "Close",
                    )
                } else {
                    (
                        "Remove network".to_string(),
                        format!(
                            "Remove network {name}? Containers can no longer join it; nothing else is deleted."
                        ),
                        "Remove network",
                    )
                }
            }
            Some(Confirm::DockerCompose {
                label,
                containers,
                action,
                project_networks,
                ..
            }) => {
                use veyhost_docker::ComposeAction;
                let names = containers
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                match action {
                    ComposeAction::Down => (
                        "Compose down".to_string(),
                        format!(
                            "Down {label}? Containers {names} are stopped and removed{}. Volumes are kept. Veyhost discovers projects from container labels and cannot recreate containers from the compose file via the Engine API — bringing the project back after down needs docker compose up on the server (or Up here before down removes them).",
                            if project_networks.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    ", and project network(s) {} are removed",
                                    project_networks
                                        .iter()
                                        .map(|(_, name)| name.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            }
                        ),
                        "Down",
                    ),
                    ComposeAction::Restart => (
                        "Compose restart".to_string(),
                        format!(
                            "Restart {label}? Containers {names} restart (stopped ones are started); connections drop briefly."
                        ),
                        "Restart",
                    ),
                    _ => (
                        "Compose action".to_string(),
                        format!("{} {label} ({names})?", action.label()),
                        "Continue",
                    ),
                }
            }
            Some(Confirm::ServiceAction { unit, action, .. }) => {
                use veyhost_ops::services::ServiceAction as Action;
                let (title, body, label) = match action {
                    Action::Start => (
                        "Start service",
                        format!("Start {unit}? The service will start now on this host."),
                        "Start service",
                    ),
                    Action::Stop => (
                        "Stop service",
                        format!(
                            "Stop {unit}? The service will stop immediately and stop serving until it is started again. Anything depending on it may fail."
                        ),
                        "Stop service",
                    ),
                    Action::Restart => (
                        "Restart service",
                        format!(
                            "Restart {unit}? The service stops and starts again; connections to it will drop briefly."
                        ),
                        "Restart service",
                    ),
                    Action::Enable => (
                        "Enable service at boot",
                        format!(
                            "Enable {unit} at boot? It will start automatically when the host boots. Its current running state does not change."
                        ),
                        "Enable at boot",
                    ),
                    Action::Disable => (
                        "Disable service at boot",
                        format!(
                            "Disable {unit} at boot? It will no longer start automatically when the host boots. If it is running now, it keeps running."
                        ),
                        "Disable at boot",
                    ),
                };
                (title.to_string(), body, label)
            }
            Some(Confirm::GitAction { action, .. }) => {
                use veyhost_ops::git::GitAction as Action;
                let (title, body, label) = match action {
                    Action::Pull { repo } => (
                        "Pull (fast-forward only)",
                        format!(
                            "Pull in {repo}? This fetches from the upstream and fast-forwards the current branch and working tree. It never creates a merge commit: if history diverged or uncommitted changes would be overwritten, git refuses and nothing changes."
                        ),
                        "Pull",
                    ),
                    Action::Push { repo } => (
                        "Push",
                        format!(
                            "Push the current branch of {repo} to its upstream? Commits become visible to everyone with access to that remote. A non-fast-forward push is rejected by git, never forced."
                        ),
                        "Push",
                    ),
                    Action::Checkout { repo, branch } => (
                        "Check out branch",
                        format!(
                            "Switch {repo} to branch {branch}? Working-tree files change to that branch. Uncommitted changes are carried over where possible; git refuses where they would be overwritten."
                        ),
                        "Check out",
                    ),
                    Action::Discard { repo, path } => (
                        "Discard changes",
                        format!(
                            "Discard unstaged changes to {path} in {repo}? The file returns to its staged/committed state. This cannot be undone."
                        ),
                        "Discard changes",
                    ),
                    _ => ("Git action", format!("{}?", action.label()), "Continue"),
                };
                (title.to_string(), body, label)
            }
            Some(Confirm::DeleteSnippet(_, name)) => (
                "Delete snippet".to_string(),
                format!(
                    "Delete snippet \u{201c}{name}\u{201d} from your vault? This cannot be undone."
                ),
                "Delete snippet",
            ),
            Some(Confirm::OpsRun { label, body, .. }) => (label.clone(), body.clone(), "Run"),
            Some(Confirm::RemoteAction { label, detail, .. }) => {
                (label.clone(), detail.clone(), "Continue")
            }
            None => return None,
        };
        // Safe-ops preflight (#110) on destructive confirmations.
        let body = match &self.confirm {
            Some(Confirm::DockerAction {
                host_id,
                container_name,
                ..
            }) => format!(
                "{body}{}",
                self.preflight_text(*host_id, "container action", &[container_name.clone()])
            ),
            Some(Confirm::DockerCompose {
                host_id,
                containers,
                ..
            }) => format!(
                "{body}{}",
                self.preflight_text(
                    *host_id,
                    "compose action",
                    &containers
                        .iter()
                        .map(|c| c.name.clone())
                        .collect::<Vec<_>>(),
                )
            ),
            Some(Confirm::ServiceAction { host_id, unit, .. }) => format!(
                "{body}{}",
                self.preflight_text(*host_id, "service action", &[unit.clone()])
            ),
            Some(Confirm::GitAction { host_id, .. }) => {
                format!("{body}{}", self.preflight_text(*host_id, "git action", &[]))
            }
            Some(Confirm::DockerRemoveImage { host_id, .. })
            | Some(Confirm::DockerRemoveVolume { host_id, .. })
            | Some(Confirm::DockerRemoveNetwork { host_id, .. }) => {
                format!("{body}{}", self.preflight_text(*host_id, "removal", &[]))
            }
            _ => body,
        };
        Some(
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
                        .w(px(420.))
                        .p_5()
                        .rounded(px(radius::PANEL))
                        .bg(rgb(popover()))
                        .border_1()
                        .border_color(stroke_strong())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(icon(IconName::TriangleAlert, 18., danger()))
                                .child(
                                    div()
                                        .text_size(px(15.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(title),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::BODY)))
                                .text_color(rgb(text_secondary()))
                                .child(body),
                        )
                        .child(
                            div()
                                .flex()
                                .justify_end()
                                .gap_2()
                                .pt_2()
                                .child(
                                    action_button(
                                        "confirm-cancel",
                                        IconName::X,
                                        "Cancel",
                                        ButtonVariant::Secondary,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.confirm = None;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    action_button(
                                        "confirm-apply",
                                        IconName::TriangleAlert,
                                        action_label,
                                        ButtonVariant::Danger,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.apply_confirm(cx);
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                ),
        )
    }

    /// Next-launch crash notice: names the log file so a crash on a
    /// machine without a terminal (double-clicked Windows build)
    /// still leaves evidence the user can send. Dismissing renames
    /// the log aside; it is never deleted silently.
    pub(crate) fn crash_banner(&self, cx: &mut Context<Self>) -> Option<gpui::Stateful<Div>> {
        let path = self.crash_notice.as_ref()?;
        Some(
            div()
                // Assertive live region (#72): a crash notice must
                // reach screen-reader users, not only sighted ones.
                .id("crash-banner")
                .role(Role::Alert)
                .aria_label("Veyhost crashed last time")
                .absolute()
                .top(px(54.))
                .left(px(12.))
                .flex()
                .flex_col()
                .gap_2()
                .w(px(420.))
                .p_4()
                .rounded(px(radius::PANEL))
                .bg(rgb(popover()))
                .border_1()
                .border_color(tint(danger(), 0.55))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon(IconName::TriangleAlert, 16., danger()))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Veyhost crashed last time"),
                        ),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_secondary()))
                        .child(format!(
                            "Details were written to {}. Please send that file with your report; it contains no vault secrets.",
                            path.display()
                        )),
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            action_button(
                                "crash-copy-path",
                                IconName::Copy,
                                "Copy path",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(path) = &this.crash_notice {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        path.display().to_string(),
                                    ));
                                    this.status_message = Some("Crash log path copied".into());
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "crash-dismiss",
                                IconName::Check,
                                "Dismiss",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(dir) = this.vault_path.parent() {
                                    match crate::crash::dismiss_crash_log(dir) {
                                        Ok(_) => this.crash_notice = None,
                                        Err(e) => {
                                            this.status_message =
                                                Some(format!("Could not dismiss crash log: {e}"))
                                        }
                                    }
                                }
                                cx.notify();
                            })),
                        ),
                ),
        )
    }
}
