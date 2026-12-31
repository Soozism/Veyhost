//! Ops-center sections for issues #21 (users/authorized_keys/
//! fail2ban), #22 (package updates), #23 (TLS certificates and
//! key rotation), #26 (automation), #27 (health/inventory/
//! backup), #28 (AI commands), #29 (MCP/CLI), #30 (Kubernetes/
//! web) and #31 (protocols). Split from `ops_center.rs` for the
//! file-size guard; same rules: parsed snapshots, capped lists,
//! confirm-gated mutations, read-only refusal before any call.

use gpui::{Context, Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;

use crate::components::*;
use crate::forms::choice_chip;
use crate::ops_center::{OpsDialogAction, OpsField};
use crate::shell::{HostInfo, Shell};
use crate::theme::*;
use crate::workspace_ui::*;

fn section_header(
    cx: &mut Context<Shell>,
    title: &str,
    refresh_id: &'static str,
    host_id: Uuid,
) -> Div {
    let ic = match title {
        t if t.starts_with("Users") => IconName::KeyRound,
        t if t.starts_with("Packages") => IconName::Archive,
        t if t.starts_with("Certificates") || t.contains("TLS") => IconName::ShieldCheck,
        _ => IconName::Layers,
    };
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(ws_section_header(ic, title, None))
        .child(div().flex_1())
        .child(
            tool_button(refresh_id, IconName::RefreshCw, "Refresh").on_click(cx.listener(
                move |this, _, _, cx| {
                    this.ops_center_fetch(host_id);
                    cx.notify();
                },
            )),
        )
}

fn note(text: &str) -> Div {
    div()
        .text_size(px(scaled(type_scale::META)))
        .text_color(rgb(text_muted()))
        .child(text.to_string())
}

fn row_line(main: String, detail: String) -> Div {
    ws_row()
        .rounded(px(radius::CONTROL))
        .bg(rgb(surface()))
        .border_1()
        .border_color(stroke())
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .truncate()
                .text_size(px(scaled(type_scale::BODY)))
                .child(main),
        )
        .child(
            div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .truncate()
                .child(detail),
        )
}

impl Shell {
    // ---------- #21 users / authorized_keys / fail2ban ----------

    pub(crate) fn ops_users_section(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let mut col = div().flex().flex_col().gap_3().child(section_header(
            cx,
            "Users, keys and fail2ban",
            "ops-users-refresh",
            host_id,
        ));
        let Some(snap) = self
            .ops_center
            .per_host
            .get(&host_id)
            .and_then(|s| s.users.clone())
        else {
            return col.child(note(
                "Loading users… (Refresh if this stays empty while connected.)",
            ));
        };
        let login_users: Vec<_> = snap.users.iter().filter(|u| u.can_login).collect();
        col = col.child(caption(&format!(
            "Login users ({}) of {} accounts",
            login_users.len(),
            snap.users.len()
        )));
        for (index, user) in login_users.iter().take(100).enumerate() {
            let home = user.home.clone();
            let home_add = home.clone();
            let home_remove = home.clone();
            col = col.child(
                row_line(
                    format!("{} (uid {})", user.name, user.uid),
                    format!("{} · {}", user.home, user.shell),
                )
                .child(
                    tool_button(("ops-user-keys", index), IconName::KeyRound, "Keys").on_click(
                        cx.listener(move |this, _, _, cx| {
                            match veyhost_ops::users::build_list_authorized_keys_command(&home) {
                                Ok(command) => this.run_remote_command(
                                    host_id,
                                    &format!("authorized_keys in {home}"),
                                    command,
                                    false,
                                ),
                                Err(e) => this.status_message = Some(e.to_string()),
                            }
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button(("ops-user-add-key", index), IconName::Plus, "Add key").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.open_ops_dialog(
                                "Add an authorized key",
                                vec![
                                    OpsField::new("Home directory", home_add.clone(), "/home/user"),
                                    OpsField::new(
                                        "Public key line",
                                        "",
                                        "ssh-ed25519 AAAA… comment",
                                    ),
                                ],
                                OpsDialogAction::AddAuthorizedKey { host_id },
                            );
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button(
                        ("ops-user-remove-key", index),
                        IconName::Trash,
                        "Remove key",
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_ops_dialog(
                            "Remove an authorized key",
                            vec![
                                OpsField::new("Home directory", home_remove.clone(), "/home/user"),
                                OpsField::new("Public key line", "", "ssh-ed25519 AAAA… comment"),
                            ],
                            OpsDialogAction::RemoveAuthorizedKey { host_id },
                        );
                        cx.notify();
                    })),
                ),
            );
        }
        if !snap.groups.is_empty() {
            col = col.child(caption(&format!("Groups ({})", snap.groups.len())));
            for group in snap.groups.iter().take(50) {
                col = col.child(row_line(
                    format!("{} (gid {})", group.name, group.gid),
                    if group.members.is_empty() {
                        "no members".into()
                    } else {
                        group.members.join(", ")
                    },
                ));
            }
        }
        if !snap.recent_logins.is_empty() {
            col = col.child(caption("Recent logins"));
            for login in snap.recent_logins.iter().take(20) {
                col = col.child(row_line(
                    login.user.clone(),
                    format!("{} · {} · {}", login.tty, login.from, login.when),
                ));
            }
        }
        col = col.child(caption("fail2ban"));
        if !snap.fail2ban.installed {
            col = col.child(note(
                "fail2ban is not installed on this host (fail2ban-client not found).",
            ));
        } else if let Some(error) = &snap.fail2ban.error {
            col = col.child(note(&format!("fail2ban-client reported: {error}")));
        } else if snap.fail2ban.jails.is_empty() {
            col = col.child(note("fail2ban is running with no jails."));
        }
        for (jail_index, jail) in snap.fail2ban.jails.iter().enumerate() {
            col = col.child(row_line(
                format!("Jail {}", jail.name),
                format!(
                    "{} banned · {} currently failed",
                    jail.banned.len(),
                    jail.currently_failed
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "?".into())
                ),
            ));
            for (ban_index, address) in jail.banned.iter().take(100).enumerate() {
                let jail_name = jail.name.clone();
                let addr = address.clone();
                col = col.child(
                    row_line(address.clone(), format!("banned in {}", jail.name)).child(
                        tool_button(
                            ("ops-unban", jail_index * 1000 + ban_index),
                            IconName::Check,
                            "Unban",
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            match veyhost_ops::users::build_unban_command(&jail_name, &addr) {
                                Ok(command) => this.confirm_remote(
                                    host_id,
                                    format!("Unban {addr}"),
                                    format!(
                                        "Removes {addr} from the {} jail's ban list via fail2ban-client. It can be banned again by new failures.",
                                        jail_name
                                    ),
                                    command,
                                ),
                                Err(e) => this.status_message = Some(e.to_string()),
                            }
                            cx.notify();
                        })),
                    ),
                );
            }
        }
        col
    }

    // ---------- #22 package updates ----------

    pub(crate) fn ops_packages_section(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let mut col = div().flex().flex_col().gap_3().child(section_header(
            cx,
            "Package updates",
            "ops-packages-refresh",
            host_id,
        ));
        let Some(snap) = self
            .ops_center
            .per_host
            .get(&host_id)
            .and_then(|s| s.packages.clone())
        else {
            return col.child(note(
                "Loading updates… (listing never refreshes metadata behind your back)",
            ));
        };
        let Some(manager) = snap.manager else {
            return col.child(note(
                "No supported package manager found (apt, dnf or pacman).",
            ));
        };
        col = col.child(note(&format!(
            "{} · {} update(s) available{}",
            manager.label(),
            snap.updates.len(),
            match snap.reboot_required {
                Some(true) => " · reboot required",
                Some(false) => " · no reboot required",
                None => "",
            }
        )));
        if snap.reboot_required == Some(true) && !snap.reboot_packages.is_empty() {
            col = col.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(warning()))
                    .child(format!(
                        "Reboot required by: {}",
                        snap.reboot_packages.join(", ")
                    )),
            );
        }
        if !snap.updates.is_empty() {
            let command = veyhost_ops::packages::build_upgrade_command(manager, true);
            col = col.child(
                action_button(
                    "ops-packages-apply",
                    IconName::Download,
                    &format!("Apply {} update(s) with {}", snap.updates.len(), manager.label()),
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    // Confirm, then stream in the terminal: an
                    // upgrade can outlive any captured-exec timeout
                    // and the user must see/interrupt it live.
                    let command = command.clone();
                    if this.refuse_if_read_only(host_id, "package updates") {
                        cx.notify();
                        return;
                    }
                    this.confirm = Some(crate::shell::Confirm::RemoteAction {
                        host_id,
                        label: "Apply package updates".into(),
                        detail: format!(
                            "Runs in your terminal (make sure the shell prompt is idle):\n{command}\n\nsudo -n is used, so it fails immediately instead of hanging if this login cannot sudo without a password. Output streams in the terminal; nothing is applied unattended."
                        ),
                        command,
                        in_terminal: true,
                    });
                    cx.notify();
                })),
            );
        }
        for update in snap.updates.iter().take(200) {
            col = col.child(
                row_line(
                    update.name.clone(),
                    format!(
                        "{} → {}",
                        update.current.as_deref().unwrap_or("?"),
                        update.candidate.as_deref().unwrap_or("?")
                    ),
                )
                .when(update.security, |el| el.child(chip("security", danger()))),
            );
        }
        if snap.updates.len() > 200 {
            col = col.child(note(&format!("… {} updates total", snap.updates.len())));
        }
        col
    }

    // ---------- #23 certificates + rotation ----------

    pub(crate) fn ops_certs_section(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let mut col = div().flex().flex_col().gap_3().child(section_header(
            cx,
            "TLS certificates",
            "ops-certs-refresh",
            host_id,
        ));
        col = col.child(
            tool_button("ops-rotate-key", IconName::KeyRound, "Rotate SSH key…").on_click(
                cx.listener(move |this, _, _, cx| {
                    this.open_ops_dialog(
                        "Rotate an SSH key (install new, prove login, then remove old)",
                        vec![
                            OpsField::new("Home directory", "", "/home/user"),
                            OpsField::new("Old public key line", "", "ssh-ed25519 AAAA… old"),
                            OpsField::new("New public key line", "", "ssh-ed25519 AAAA… new"),
                        ],
                        OpsDialogAction::RotateKey { host_id },
                    );
                    cx.notify();
                }),
            ),
        );
        let Some(snap) = self
            .ops_center
            .per_host
            .get(&host_id)
            .and_then(|s| s.certs.clone())
        else {
            return col.child(note("Loading certificates…"));
        };
        if !snap.openssl_present {
            return col.child(note(
                "openssl is not installed on this host, so certificates cannot be read agentlessly.",
            ));
        }
        if snap.certificates.is_empty() {
            return col.child(note(
                "No certificates found in the usual locations (Let's Encrypt, /etc/ssl, nginx/Caddy paths).",
            ));
        }
        let now = chrono::Utc::now().timestamp();
        for cert in snap.certificates.iter().take(100) {
            use veyhost_ops::certs::Expiry;
            let (label, color) = match cert.expiry(now) {
                Expiry::Expired => ("expired".to_string(), danger()),
                Expiry::Critical => (
                    format!("{} day(s) left", cert.days_left(now).unwrap_or(0)),
                    danger(),
                ),
                Expiry::Warning => (
                    format!("{} day(s) left", cert.days_left(now).unwrap_or(0)),
                    warning(),
                ),
                Expiry::Ok => (
                    format!("{} day(s) left", cert.days_left(now).unwrap_or(0)),
                    success(),
                ),
                Expiry::Unknown => ("expiry unknown".to_string(), warning()),
            };
            col = col.child(
                row_line(
                    if cert.subject.is_empty() {
                        cert.path.clone()
                    } else {
                        cert.subject.clone()
                    },
                    format!(
                        "{}{} · {}",
                        if cert.lets_encrypt {
                            "Let's Encrypt · "
                        } else {
                            ""
                        },
                        cert.path,
                        cert.issuer
                    ),
                )
                .child(chip(label, color)),
            );
        }
        col.child(note(
            "Certificates expiring within 30 days are flagged here; issuing/renewing stays with your ACME client.",
        ))
    }
}

impl Shell {
    // ---------- #26 automation + #28 AI + #29 MCP ----------

    pub(crate) fn ops_automation_section(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let mut col = div().flex().flex_col().gap_3().child(
            div()
                .text_size(px(scaled(type_scale::HEADING)))
                .font_weight(FontWeight::SEMIBOLD)
                .child("Automation, AI and MCP"),
        );
        col = col.child(note("Runbooks with per-step approval live on the Monitor fleet card. Batch jobs run one command across connected hosts sequentially with a per-host report and cancellation; scheduled runs fire from this app only while it is open (nothing is installed on servers)."));
        col = col.child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(
                    tool_button("ops-batch-run", IconName::Play, "Batch run…").on_click(
                        cx.listener(|this, _, _, cx| {
                            this.open_ops_dialog(
                                "Batch run on every connected host",
                                vec![
                                    OpsField::new("Title", "", "e.g. uptime check"),
                                    OpsField::new("Command", "", "uptime"),
                                ],
                                OpsDialogAction::BatchRun,
                            );
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("ops-schedule-run", IconName::Clock, "Schedule…").on_click(
                        cx.listener(|this, _, _, cx| {
                            this.open_ops_dialog(
                                "Schedule a command on this host (app must stay open)",
                                vec![
                                    OpsField::new("Title", "", "e.g. disk check"),
                                    OpsField::new("Command", "", "df -h /"),
                                    OpsField::new("Every N minutes (min 5)", "60", "60"),
                                ],
                                OpsDialogAction::ScheduleRun,
                            );
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("ops-ai-command", IconName::Zap, "AI command (BYOK)…").on_click(
                        cx.listener(move |this, _, _, cx| {
                            let settings = this
                                .vault
                                .as_ref()
                                .map(|v| {
                                    (
                                        v.data.settings.ai_base_url.clone().unwrap_or_default(),
                                        v.data.settings.ai_model.clone().unwrap_or_default(),
                                        v.data.settings.ai_api_key.clone().unwrap_or_default(),
                                    )
                                })
                                .unwrap_or_default();
                            this.open_ops_dialog(
                                "Generate a command with your own API key",
                                vec![
                                    OpsField::new(
                                        "Endpoint base URL",
                                        settings.0,
                                        "https://api.openai.com/v1",
                                    ),
                                    OpsField::new("Model", settings.1, "gpt-4o-mini"),
                                    OpsField::new(
                                        "API key (stored in your encrypted vault)",
                                        settings.2,
                                        "sk-…",
                                    )
                                    .masked(),
                                    OpsField::new(
                                        "What should the command do?",
                                        "",
                                        "show the 10 largest files under /var",
                                    ),
                                ],
                                OpsDialogAction::AiCommand { host_id },
                            );
                            cx.notify();
                        }),
                    ),
                ),
        );
        if self.ops_center.ai_busy {
            col = col.child(busy_chip("ops-center-ai-busy", "Asking your AI endpoint…"));
        }
        if let Some(error) = &self.ops_center.ai_error {
            col = col.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(danger()))
                    .child(error.clone()),
            );
        }
        if let Some(pending) = &self.ops_center.ai_pending {
            let preview = pending.preview().to_string();
            col = col.child(
                card()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_4()
                    .child(caption(
                        "AI-generated command — nothing runs without your confirmation",
                    ))
                    .child(
                        div()
                            .font_family(MONO_FONT)
                            .text_size(px(scaled(type_scale::META)))
                            .child(preview),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                action_button(
                                    "ops-ai-confirm",
                                    IconName::Play,
                                    "Confirm and run",
                                    ButtonVariant::Primary,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(pending) = this.ops_center.ai_pending.take() {
                                            let command = pending.confirm();
                                            let target = this
                                                .ops_center
                                                .ai_host_id
                                                .take()
                                                .unwrap_or(host_id);
                                            this.confirm_remote(
                                                target,
                                                "Run AI-generated command".into(),
                                                format!("Runs exactly:\n{command}"),
                                                command,
                                            );
                                        }
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                action_button(
                                    "ops-ai-discard",
                                    IconName::X,
                                    "Discard",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.ops_center.ai_pending = None;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        }
        if let Some(batch) = &self.ops_center.batch {
            let mut card = card()
                .flex()
                .flex_col()
                .gap_1()
                .p_4()
                .child(caption(&format!(
                    "Batch: {} — {}",
                    batch.title,
                    batch.summary()
                )));
            for target in &batch.targets {
                card = card.child(row_line(
                    target.host_name.clone(),
                    format!(
                        "{:?}{} {}",
                        target.state,
                        target
                            .exit_code
                            .map(|c| format!(" · exit {c}"))
                            .unwrap_or_default(),
                        target.detail
                    ),
                ));
            }
            if !batch.is_done() {
                card = card.child(
                    action_button(
                        "ops-batch-cancel",
                        IconName::X,
                        "Cancel remaining",
                        ButtonVariant::Danger,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cancel_batch();
                        cx.notify();
                    })),
                );
            }
            col = col.child(card);
        }
        let scheduled = self
            .vault
            .as_ref()
            .map(|v| v.data.settings.scheduled_runs.clone())
            .unwrap_or_default();
        if !scheduled.is_empty() {
            col = col.child(caption("Scheduled runs (this app, while open)"));
            for (index, run) in scheduled.iter().enumerate() {
                let id = run.id.clone();
                col = col.child(
                    row_line(
                        run.title.clone(),
                        format!(
                            "{} · every {} min · {}",
                            run.command,
                            run.interval_minutes,
                            if run.enabled { "enabled" } else { "disabled" }
                        ),
                    )
                    .child(
                        tool_button(("ops-schedule-toggle", index), IconName::Pause, "Toggle")
                            .on_click(cx.listener({
                                let id = id.clone();
                                move |this, _, _, cx| {
                                    this.toggle_scheduled_run(&id);
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        tool_button(("ops-schedule-delete", index), IconName::Trash, "Delete")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.delete_scheduled_run(&id);
                                cx.notify();
                            })),
                    ),
                );
            }
        }
        let permission = self
            .vault
            .as_ref()
            .map(|v| v.data.settings.mcp_permission.clone())
            .unwrap_or_else(|| "read_only".into());
        let mut mcp = card().flex().flex_col().gap_2().p_4()
            .child(caption("MCP server and companion CLI (#29)"))
            .child(note("veyhost-cli mcp serves MCP over stdio (no network listener). Read-only is the default; approve-writes prompts on the terminal per write; full is opt-in. The CLI also lists hosts/snippets and quick-connects via system ssh."));
        let mut chips = div().flex().flex_wrap().gap_1();
        for (index, (value, label)) in [
            ("read_only", "Read-only (default)"),
            ("approve_writes", "Approve writes"),
            ("full", "Full (opt-in)"),
        ]
        .iter()
        .enumerate()
        {
            let value = value.to_string();
            chips = chips.child(
                choice_chip(
                    ("ops-mcp-perm", index),
                    label.to_string(),
                    permission == value,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(vault) = &mut this.vault {
                        vault.data.settings.mcp_permission = value.clone();
                    }
                    this.save_vault();
                    this.status_message = Some(format!(
                        "MCP permission set to {value}; restart veyhost-cli mcp to apply."
                    ));
                    cx.notify();
                })),
            );
        }
        mcp = mcp.child(chips);
        col.child(mcp)
    }
}

impl Shell {
    // ---------- #27 health / inventory / backup ----------

    pub(crate) fn ops_health_section(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let host_id = host.id.unwrap_or_default();
        let inventory = self
            .vault
            .as_ref()
            .and_then(|v| v.data.host(host_id))
            .map(|h| h.inventory.clone());
        let mut col = div().flex().flex_col().gap_3().child(
            div()
                .text_size(px(scaled(type_scale::HEADING)))
                .font_weight(FontWeight::SEMIBOLD)
                .child("Health, inventory and backup"),
        );
        let health = self.ops_center.health_last.get(&host_id).cloned();
        col = col.child(row_line(
            format!("{}:{}", host.address, host.port),
            health.unwrap_or_else(|| "health check not run yet".into()),
        ));
        col = col.child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(
                    tool_button("ops-health-check", IconName::Activity, "Check now").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.run_health_check(host_id);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("ops-inventory", IconName::FileText, "Inventory…").on_click(
                        cx.listener(move |this, _, _, cx| {
                            let inv = this
                                .vault
                                .as_ref()
                                .and_then(|v| v.data.host(host_id))
                                .map(|h| h.inventory.clone())
                                .unwrap_or_default();
                            this.open_ops_dialog(
                                "Server inventory",
                                vec![
                                    OpsField::new(
                                        "Provider",
                                        inv.provider.unwrap_or_default(),
                                        "Hetzner",
                                    ),
                                    OpsField::new(
                                        "Location",
                                        inv.location.unwrap_or_default(),
                                        "fsn1",
                                    ),
                                    OpsField::new(
                                        "Renewal date (YYYY-MM-DD)",
                                        inv.renewal_date
                                            .map(|d| d.format("%Y-%m-%d").to_string())
                                            .unwrap_or_default(),
                                        "2027-01-15",
                                    ),
                                    OpsField::new("Cost", inv.cost.unwrap_or_default(), "€9.99/mo"),
                                    OpsField::new("Notes", inv.notes.unwrap_or_default(), "notes"),
                                ],
                                OpsDialogAction::Inventory { host_id },
                            );
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("ops-backup", IconName::Save, "Back up config…").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.open_ops_dialog(
                                "Back up selected paths to a tar.gz on the server",
                                vec![
                                    OpsField::new(
                                        "Paths (comma-separated)",
                                        "/etc/nginx",
                                        "/etc/nginx, /etc/app.conf",
                                    ),
                                    OpsField::new(
                                        "Archive path",
                                        "/tmp/veyhost-backup.tar.gz",
                                        "/tmp/backup.tar.gz",
                                    ),
                                ],
                                OpsDialogAction::Backup { host_id },
                            );
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("ops-restore-backup", IconName::RotateCw, "Restore backup…")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_ops_dialog(
                                "Restore a backup archive over /",
                                vec![OpsField::new(
                                    "Archive path",
                                    "",
                                    "/tmp/veyhost-backup.tar.gz",
                                )],
                                OpsDialogAction::RestoreBackup { host_id },
                            );
                            cx.notify();
                        })),
                ),
        );
        if let Some(inv) = inventory {
            let renewal = inv.renewal_date.map(|d| {
                let days = veyhost_ops::health::renewal_days_left(
                    d.timestamp(),
                    chrono::Utc::now().timestamp(),
                );
                format!("{} ({days} day(s) left)", d.format("%Y-%m-%d"))
            });
            col = col.child(
                card()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_4()
                    .child(caption("Inventory"))
                    .child(note(&format!(
                        "Provider: {} · Location: {} · Renewal: {} · Cost: {}",
                        inv.provider.as_deref().unwrap_or("—"),
                        inv.location.as_deref().unwrap_or("—"),
                        renewal.as_deref().unwrap_or("—"),
                        inv.cost.as_deref().unwrap_or("—")
                    )))
                    .when_some(inv.notes, |el, notes| el.child(note(&notes))),
            );
        }
        col.child(note("Health checks run client-side (TCP to the SSH port, HTTP to port 80 when reachable) so a down SSH service is still observable; two consecutive failures raise a down alert, recovery is announced once. Backup archives stay on the server — download them from Files."))
    }

    // ---------- #30 kubernetes / web ----------

    pub(crate) fn ops_web_k8s_section(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let mut col = div().flex().flex_col().gap_3().child(section_header(
            cx,
            "Kubernetes and web servers",
            "ops-webk8s-refresh",
            host_id,
        ));
        let Some((k8s, web)) = self
            .ops_center
            .per_host
            .get(&host_id)
            .and_then(|s| s.web_k8s.clone())
        else {
            return col.child(note("Loading pods, services and sites…"));
        };
        col = col.child(caption("Kubernetes"));
        if !k8s.kubectl_present {
            col = col.child(note("kubectl is not installed/configured on this host."));
        } else if let Some(error) = &k8s.error {
            col = col.child(note(&format!("kubectl reported: {error}")));
        } else if k8s.pods.is_empty() {
            col = col.child(note("No pods found."));
        }
        for (index, pod) in k8s.pods.iter().take(200).enumerate() {
            let ns = pod.namespace.clone();
            let name = pod.name.clone();
            let ns_exec = ns.clone();
            let name_exec = name.clone();
            col = col.child(row_line(format!("{}/{}", pod.namespace, pod.name),
                format!("{} · {} · restarts {} · {}", pod.ready, pod.status, pod.restarts, pod.age))
                .child(tool_button(("ops-pod-logs", index), IconName::ScrollText, "Logs").on_click(cx.listener(move |this, _, _, cx| {
                    match veyhost_ops::web_k8s::build_pod_logs_command(&ns, &name, 200) {
                        Ok(command) => this.run_remote_command(host_id, &format!("Logs {ns}/{name}"), command, false),
                        Err(e) => this.status_message = Some(e.to_string()),
                    }
                    cx.notify();
                })))
                .child(tool_button(("ops-pod-exec", index), IconName::SquareTerminal, "Exec").on_click(cx.listener(move |this, _, _, cx| {
                    match veyhost_ops::web_k8s::build_pod_exec_command(&ns_exec, &name_exec) {
                        Ok(command) => {
                            if this.refuse_if_read_only(host_id, "pod exec") { cx.notify(); return; }
                            this.confirm = Some(crate::shell::Confirm::RemoteAction {
                                host_id,
                                label: format!("Exec into {ns_exec}/{name_exec}"),
                                detail: format!("Opens an interactive shell in the pod, typed into your terminal (prompt must be idle):\n{command}"),
                                command,
                                in_terminal: true,
                            });
                        }
                        Err(e) => this.status_message = Some(e.to_string()),
                    }
                    cx.notify();
                }))));
        }
        for service in k8s.services.iter().take(100) {
            col = col.child(row_line(
                format!("svc {}/{}", service.namespace, service.name),
                format!(
                    "{} · {} · {}",
                    service.service_type, service.cluster_ip, service.ports
                ),
            ));
        }
        col = col.child(caption("Web sites"));
        if web.servers_present.is_empty() && web.sites.is_empty() {
            col = col.child(note("No nginx/Apache/Caddy configuration found."));
        } else {
            col = col.child(note(&format!(
                "Servers present: {}",
                if web.servers_present.is_empty() {
                    "none detected".into()
                } else {
                    web.servers_present.join(", ")
                }
            )));
            for site in web.sites.iter().take(100) {
                col = col.child(row_line(
                    if site.names.is_empty() {
                        site.config_file.clone()
                    } else {
                        site.names.join(", ")
                    },
                    format!("{} · {}", site.server, site.config_file),
                ));
            }
        }
        col
    }
}

impl Shell {
    // ---------- #31 protocols ----------

    pub(crate) fn ops_protocols_section(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let host_id = host.id.unwrap_or_default();
        let record = self.vault.as_ref().and_then(|v| v.data.host(host_id));
        let (x11, trusted, display) = record
            .map(|h| (h.x11_forwarding, h.x11_trusted, h.x11_display.clone()))
            .unwrap_or((false, false, ":0".into()));
        let address = host.address.clone();
        let port = host.port;
        let mut col = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_size(px(scaled(type_scale::HEADING)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Protocols"),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        tool_button("ops-mosh", IconName::SquareTerminal, "Mosh to this host")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let username = this
                                    .vault
                                    .as_ref()
                                    .and_then(|v| v.data.host(host_id))
                                    .and_then(|h| {
                                        h.identity_id
                                            .and_then(|iid| {
                                                this.vault
                                                    .as_ref()
                                                    .and_then(|v| v.data.identity(Some(iid)))
                                            })
                                            .map(|i| i.username.clone())
                                            .or_else(|| h.username.clone())
                                    });
                                let target = match username {
                                    Some(user)
                                        if !user.starts_with('-') && !address.starts_with('-') =>
                                    {
                                        format!("{user}@{address}")
                                    }
                                    _ if !address.starts_with('-') => address.clone(),
                                    _ => {
                                        this.status_message =
                                            Some("Host address cannot start with '-'.".into());
                                        cx.notify();
                                        return;
                                    }
                                };
                                this.open_protocol_session(|id, cols, rows, tx| {
                                    crate::session_protocols::spawn_mosh_session_adhoc(
                                        id, target, port, cols, rows, tx,
                                    )
                                });
                            })),
                    )
                    .child(
                        tool_button("ops-telnet", IconName::SquareTerminal, "Telnet…").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Telnet session",
                                    vec![
                                        OpsField::new("Host", "", "switch.local"),
                                        OpsField::new("Port", "23", "23"),
                                    ],
                                    OpsDialogAction::Telnet,
                                );
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        tool_button("ops-serial", IconName::SquareTerminal, "Serial console…")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Serial console",
                                    vec![
                                        OpsField::new("Device", "", "/dev/ttyUSB0 or COM3"),
                                        OpsField::new("Baud", "115200", "115200"),
                                    ],
                                    OpsDialogAction::Serial,
                                );
                                cx.notify();
                            })),
                    ),
            )
            .child(caption("X11 forwarding (applies on next connection)"))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        tool_button(
                            "ops-x11-toggle",
                            if x11 { IconName::Check } else { IconName::X },
                            if x11 { "X11 on" } else { "X11 off" },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.update_host_x11(host_id, Some(!x11), None);
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            "ops-x11-trusted",
                            if trusted {
                                IconName::Check
                            } else {
                                IconName::X
                            },
                            if trusted {
                                "Trusted (-Y)"
                            } else {
                                "Untrusted (-X)"
                            },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.update_host_x11(host_id, None, Some(!trusted));
                            cx.notify();
                        })),
                    ),
            )
            .child(row_line("Local display".into(), display));
        col = col.child(note("Mosh runs your installed mosh client in a terminal tab, so roaming across network changes is the real mosh protocol; a missing client is reported in the tab. Telnet and serial open native terminal sessions. X11 forwarding reads the display cookie from your local xauth database and rejects server-opened X11 channels while disabled — only enable it for hosts you trust with your display."));
        col
    }

    pub(crate) fn update_host_x11(
        &mut self,
        host_id: Uuid,
        enabled: Option<bool>,
        trusted: Option<bool>,
    ) {
        if let Some(vault) = &mut self.vault
            && let Some(host) = vault.data.hosts.iter_mut().find(|h| h.id == host_id)
        {
            if let Some(enabled) = enabled {
                host.x11_forwarding = enabled;
            }
            if let Some(trusted) = trusted {
                host.x11_trusted = trusted;
            }
            host.updated_at = chrono::Utc::now();
        }
        self.save_vault();
        self.status_message = Some("X11 setting saved; it applies on the next connection.".into());
    }
}
