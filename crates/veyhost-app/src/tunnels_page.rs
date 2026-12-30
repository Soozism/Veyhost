//! Tunnels page (audit section 3 parity item 1): saved local /
//! remote / dynamic forwarding rules with live state and traffic.
//! Rules live in the encrypted vault (synced as `tunnel_rule`
//! records); running tunnels live in the host's session worker
//! over its existing SSH connection.

use std::collections::HashMap;

use gpui::{Context, Div, FontWeight, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_core::{TunnelKind, TunnelRule};

use crate::components::*;
use crate::session::SessionState;
use crate::shell::Shell;
use crate::theme::*;

pub(crate) struct TunnelsUi {
    /// rule_id -> (listen label, bytes_up, bytes_down, connections, active)
    pub running: HashMap<Uuid, (String, u64, u64, u64, u64)>,
    pub errors: HashMap<Uuid, String>,
    /// Add-form fields: name, listen port, destination host, dest port.
    pub fields: [String; 4],
    pub cursors: [usize; 4],
    pub kind: TunnelKind,
    pub host_index: usize,
    pub auto_start: bool,
    pub form_error: Option<String>,
}

impl Default for TunnelsUi {
    fn default() -> Self {
        Self {
            running: HashMap::new(),
            errors: HashMap::new(),
            fields: Default::default(),
            cursors: [0; 4],
            kind: TunnelKind::Local,
            host_index: 0,
            auto_start: false,
            form_error: None,
        }
    }
}

fn kind_label(kind: TunnelKind) -> &'static str {
    match kind {
        TunnelKind::Local => "Local",
        TunnelKind::Remote => "Remote",
        TunnelKind::Dynamic => "Dynamic (SOCKS5)",
    }
}

fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < 3 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

impl Shell {
    pub(crate) fn tunnels_page(&self, cx: &mut Context<Self>) -> Div {
        let hosts: Vec<(Uuid, String)> = self
            .vault
            .as_ref()
            .map(|v| {
                v.data
                    .hosts
                    .iter()
                    .map(|h| (h.id, h.name.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let rules: Vec<TunnelRule> = self
            .vault
            .as_ref()
            .map(|v| v.data.tunnels.clone())
            .unwrap_or_default();

        let mut page = div()
            .flex_1()
            .flex()
            .flex_col()
            .gap_3()
            .p_5()
            .bg(canvas_bg())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(icon(IconName::Waypoints, 20., accent()))
                    .child(
                        div()
                            .text_size(px(17.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Tunnels"),
                    )
                    .child(chip(
                        format!("{} saved · {} running", rules.len(), self.tunnels_ui.running.len()),
                        info(),
                    )),
            )
            .child(
                div()
                    .text_size(px(type_scale::BODY))
                    .text_color(rgb(text_muted()))
                    .child(
                        "Local, remote and dynamic (SOCKS5) port forwarding over the host's existing SSH connection. Auto-start rules start when their host connects.",
                    ),
            );

        if hosts.is_empty() {
            return page.child(
                div()
                    .text_color(rgb(text_muted()))
                    .child("Add a host first — tunnels belong to a host."),
            );
        }

        // ---- add form ----
        let host_index = self.tunnels_ui.host_index.min(hosts.len() - 1);
        let host_name = hosts[host_index].1.clone();
        let kind = self.tunnels_ui.kind;
        let placeholders = ["Name", "Listen port", "Destination host", "Dest port"];
        let mut form = card().flex().flex_col().gap_2().p_4().child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .child("New tunnel rule"),
        );
        let mut row = div().flex().items_center().gap_2().flex_wrap();
        row = row.child(
            tool_button(
                "tunnel-host-cycle",
                IconName::Server,
                &format!("Host: {host_name}"),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                let count = this.vault.as_ref().map(|v| v.data.hosts.len()).unwrap_or(1);
                this.tunnels_ui.host_index = (this.tunnels_ui.host_index + 1) % count.max(1);
                cx.notify();
            })),
        );
        row = row.child(
            tool_button(
                "tunnel-kind-cycle",
                IconName::Waypoints,
                &format!("Kind: {}", kind_label(kind)),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.tunnels_ui.kind = match this.tunnels_ui.kind {
                    TunnelKind::Local => TunnelKind::Remote,
                    TunnelKind::Remote => TunnelKind::Dynamic,
                    TunnelKind::Dynamic => TunnelKind::Local,
                };
                cx.notify();
            })),
        );
        let auto = self.tunnels_ui.auto_start;
        row = row.child(
            tool_button(
                "tunnel-autostart",
                if auto {
                    IconName::Check
                } else {
                    IconName::Play
                },
                if auto {
                    "Auto-start on"
                } else {
                    "Auto-start off"
                },
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.tunnels_ui.auto_start = !this.tunnels_ui.auto_start;
                cx.notify();
            })),
        );
        form = form.child(row);
        let mut fields_row = div().flex().items_center().gap_2().flex_wrap();
        for i in 0..4 {
            if kind == TunnelKind::Dynamic && i >= 2 {
                continue;
            }
            fields_row = fields_row.child(search_field(
                match i {
                    0 => "tunnel-field-name",
                    1 => "tunnel-field-listen",
                    2 => "tunnel-field-dest-host",
                    _ => "tunnel-field-dest-port",
                },
                &self.tunnel_focus[i],
                &self.tunnels_ui.fields[i],
                placeholders[i],
                if i == 0 { 180. } else { 140. },
                false,
                self.input_caret(
                    match i {
                        0 => "tunnel-name",
                        1 => "tunnel-listen",
                        2 => "tunnel-dest-host",
                        _ => "tunnel-dest-port",
                    },
                    &self.tunnels_ui.fields[i],
                    self.tunnels_ui.cursors[i],
                ),
            ));
        }
        fields_row = fields_row.child(
            action_button(
                "tunnel-add",
                IconName::Plus,
                "Add rule",
                ButtonVariant::Primary,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.tunnel_add_rule();
                cx.notify();
            })),
        );
        form = form.child(fields_row);
        if let Some(error) = &self.tunnels_ui.form_error {
            form = form.child(div().text_color(rgb(danger())).child(error.clone()));
        }
        page = page.child(form);

        // ---- rules list ----
        if rules.is_empty() {
            page = page.child(
                div()
                    .text_color(rgb(text_muted()))
                    .child("No tunnel rules yet. Add one above, or import from ~/.ssh/config on the Hosts page."),
            );
        }
        for (index, rule) in rules.iter().enumerate() {
            let host_name = hosts
                .iter()
                .find(|(id, _)| *id == rule.host_id)
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| "(deleted host)".into());
            let connected = self.term_sessions.iter().any(|s| {
                s.host_id == rule.host_id && s.is_shell() && s.state == SessionState::Connected
            });
            let running = self.tunnels_ui.running.get(&rule.id);
            let route = match rule.kind {
                TunnelKind::Local => format!(
                    "{}:{} → {}:{} via {host_name}",
                    rule.listen_host,
                    rule.listen_port,
                    rule.destination_host,
                    rule.destination_port
                ),
                TunnelKind::Remote => format!(
                    "{host_name}:{}:{} → {}:{}",
                    rule.listen_host,
                    rule.listen_port,
                    rule.destination_host,
                    rule.destination_port
                ),
                TunnelKind::Dynamic => {
                    format!(
                        "SOCKS5 {}:{} via {host_name}",
                        rule.listen_host, rule.listen_port
                    )
                }
            };
            let rule_id = rule.id;
            let is_running = running.is_some();
            let mut card_row = card()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .child(icon(IconName::Waypoints, 16., accent()))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.))
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(format!(
                            "{} · {}",
                            rule.name,
                            kind_label(rule.kind)
                        )))
                        .child(
                            div()
                                .text_size(px(type_scale::META))
                                .text_color(rgb(text_muted()))
                                .child(route),
                        ),
                );
            if rule.auto_start {
                card_row = card_row.child(chip("auto-start", info()));
            }
            if let Some((listen, up, down, conns, active)) = running {
                card_row = card_row.child(chip(
                    format!(
                        "● {listen} · ↑{} ↓{} · {conns} conns ({active} active)",
                        fmt_bytes(*up),
                        fmt_bytes(*down)
                    ),
                    success(),
                ));
            } else if let Some(error) = self.tunnels_ui.errors.get(&rule.id) {
                card_row = card_row.child(chip(format!("⚠ {error}"), danger()));
            } else if !connected {
                card_row = card_row.child(chip("host not connected", text_muted()));
            }
            card_row = card_row
                .child(
                    tool_button(
                        SharedString::from(format!("tunnel-toggle-{index}")),
                        if is_running {
                            IconName::Square
                        } else {
                            IconName::Play
                        },
                        if is_running { "Stop" } else { "Start" },
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if is_running {
                            this.tunnel_stop(rule_id);
                        } else {
                            this.tunnel_start(rule_id);
                        }
                        cx.notify();
                    })),
                )
                .child(
                    row_action(
                        SharedString::from(format!("tunnel-delete-{index}")),
                        IconName::Trash,
                        "Delete tunnel rule",
                        true,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tunnel_delete(rule_id);
                        cx.notify();
                    })),
                );
            page = page.child(card_row);
        }

        div()
            .flex_1()
            .flex()
            .flex_col()
            .min_h(px(0.))
            .child(crate::components::scroll_area(
                &self.scroll_state("tunnels-page"),
                div().flex_1().min_h(px(0.)),
                page,
            ))
    }

    pub(crate) fn tunnel_add_rule(&mut self) {
        let Some(vault) = &self.vault else { return };
        let hosts = &vault.data.hosts;
        if hosts.is_empty() {
            return;
        }
        let host = &hosts[self.tunnels_ui.host_index.min(hosts.len() - 1)];
        let (host_id, vault_id) = (host.id, host.vault_id);
        let fields = &self.tunnels_ui.fields;
        let parse_port = |text: &str| text.trim().parse::<u16>().ok().filter(|p| *p > 0);
        let Some(listen_port) = parse_port(&fields[1]) else {
            self.tunnels_ui.form_error = Some("Listen port must be 1-65535.".into());
            return;
        };
        let kind = self.tunnels_ui.kind;
        let (destination_host, destination_port) = if kind == TunnelKind::Dynamic {
            (String::new(), 0)
        } else {
            let Some(port) = parse_port(&fields[3]) else {
                self.tunnels_ui.form_error = Some("Destination port must be 1-65535.".into());
                return;
            };
            (fields[2].trim().to_string(), port)
        };
        let rule = TunnelRule {
            id: Uuid::new_v4(),
            vault_id,
            host_id,
            name: if fields[0].trim().is_empty() {
                format!("{} {listen_port}", kind_label(kind))
            } else {
                fields[0].trim().to_string()
            },
            kind,
            listen_host: "127.0.0.1".into(),
            listen_port,
            destination_host,
            destination_port,
            auto_start: self.tunnels_ui.auto_start,
        };
        if let Some(vault) = &mut self.vault {
            match vault.data.upsert_tunnel(rule) {
                Ok(()) => {
                    self.tunnels_ui.form_error = None;
                    self.tunnels_ui.fields = Default::default();
                    self.tunnels_ui.cursors = [0; 4];
                    self.save_vault();
                    self.status_message = Some("Tunnel rule saved".into());
                }
                Err(e) => self.tunnels_ui.form_error = Some(e.to_string()),
            }
        }
    }

    pub(crate) fn tunnel_start(&mut self, rule_id: Uuid) {
        let Some(rule) = self
            .vault
            .as_ref()
            .and_then(|v| v.data.tunnels.iter().find(|t| t.id == rule_id).cloned())
        else {
            return;
        };
        match self.term_sessions.iter().find(|s| {
            s.host_id == rule.host_id && s.is_shell() && s.state == SessionState::Connected
        }) {
            Some(session) => {
                self.tunnels_ui.errors.remove(&rule_id);
                session.tunnel_start(rule);
            }
            None => {
                self.tunnels_ui
                    .errors
                    .insert(rule_id, "connect to the host first".into());
            }
        }
    }

    pub(crate) fn tunnel_stop(&mut self, rule_id: Uuid) {
        let host_id = self
            .vault
            .as_ref()
            .and_then(|v| v.data.tunnels.iter().find(|t| t.id == rule_id))
            .map(|t| t.host_id);
        if let Some(host_id) = host_id
            && let Some(session) = self
                .term_sessions
                .iter()
                .find(|s| s.host_id == host_id && s.is_shell())
        {
            session.tunnel_stop(rule_id);
        }
        self.tunnels_ui.running.remove(&rule_id);
    }

    pub(crate) fn tunnel_delete(&mut self, rule_id: Uuid) {
        self.tunnel_stop(rule_id);
        if let Some(vault) = &mut self.vault
            && vault.data.delete_tunnel(rule_id)
        {
            self.save_vault();
            self.status_message = Some("Tunnel rule deleted".into());
        }
    }

    /// Auto-start rules for a host that just connected.
    pub(crate) fn tunnels_auto_start(&mut self, host_id: Uuid, session_id: u64) {
        let rules: Vec<TunnelRule> = self
            .vault
            .as_ref()
            .map(|v| {
                v.data
                    .tunnels
                    .iter()
                    .filter(|t| t.host_id == host_id && t.auto_start)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if rules.is_empty() {
            return;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == session_id) {
            for rule in rules {
                session.tunnel_start(rule);
            }
        }
    }
}
