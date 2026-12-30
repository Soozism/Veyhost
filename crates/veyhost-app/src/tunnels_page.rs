//! Tunnels page (audit section 3 parity item 1): saved local /
//! remote / dynamic forwarding rules with live state and traffic.
//! Rules live in the encrypted vault (synced as `tunnel_rule`
//! records); running tunnels live in the host's session worker
//! over its existing SSH connection.

use std::collections::{HashMap, HashSet};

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
    /// Rules the user started (or queued): restarted automatically
    /// when their host reconnects, so tunnel state matches what the
    /// user asked for instead of silently dying with a connection
    /// (issue #7 acceptance: state matches reality after reconnect).
    pub desired: HashSet<Uuid>,
    /// Rule being edited in the form, if any.
    pub editing: Option<Uuid>,
    /// Add-form fields: name, listen host, listen port,
    /// destination host, dest port.
    pub fields: [String; 5],
    pub cursors: [usize; 5],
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
            desired: HashSet::new(),
            editing: None,
            fields: Default::default(),
            cursors: [0; 5],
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

/// Rules to (re)start when `host_id` connects: auto-start rules
/// plus rules the user started/queued, minus ones already running
/// (a second session to the same host must not fight over the
/// listen port).
pub(crate) fn rules_to_start(
    rules: &[TunnelRule],
    host_id: Uuid,
    desired: &HashSet<Uuid>,
    running: &HashMap<Uuid, (String, u64, u64, u64, u64)>,
) -> Vec<TunnelRule> {
    rules
        .iter()
        .filter(|t| {
            t.host_id == host_id
                && (t.auto_start || desired.contains(&t.id))
                && !running.contains_key(&t.id)
        })
        .cloned()
        .collect()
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
        let placeholders = [
            "Name",
            "Listen host (127.0.0.1)",
            "Listen port",
            "Destination host",
            "Dest port",
        ];
        let mut form = card().flex().flex_col().gap_2().p_4().child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .child(if self.tunnels_ui.editing.is_some() {
                    "Edit tunnel rule"
                } else {
                    "New tunnel rule"
                }),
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
        for i in 0..5 {
            if kind == TunnelKind::Dynamic && i >= 3 {
                continue;
            }
            fields_row = fields_row.child(search_field(
                match i {
                    0 => "tunnel-field-name",
                    1 => "tunnel-field-listen-host",
                    2 => "tunnel-field-listen",
                    3 => "tunnel-field-dest-host",
                    _ => "tunnel-field-dest-port",
                },
                &self.tunnel_focus[i],
                &self.tunnels_ui.fields[i],
                placeholders[i],
                if i == 0 || i == 1 { 180. } else { 140. },
                false,
                self.input_caret(
                    match i {
                        0 => "tunnel-name",
                        1 => "tunnel-listen-host",
                        2 => "tunnel-listen",
                        3 => "tunnel-dest-host",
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
                if self.tunnels_ui.editing.is_some() {
                    "Save rule"
                } else {
                    "Add rule"
                },
                ButtonVariant::Primary,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.tunnel_add_rule();
                cx.notify();
            })),
        );
        if self.tunnels_ui.editing.is_some() {
            fields_row = fields_row.child(
                tool_button("tunnel-edit-cancel", IconName::X, "Cancel edit").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.tunnels_ui.editing = None;
                        this.tunnels_ui.fields = Default::default();
                        this.tunnels_ui.cursors = [0; 5];
                        this.tunnels_ui.form_error = None;
                        cx.notify();
                    }),
                ),
            );
        }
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
            } else if self.tunnels_ui.desired.contains(&rule.id) {
                card_row = card_row.child(chip("queued — starts on connect", info()));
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
                        SharedString::from(format!("tunnel-edit-{index}")),
                        IconName::Pencil,
                        "Edit tunnel rule",
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tunnel_edit(rule_id);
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
        let Some(listen_port) = parse_port(&fields[2]) else {
            self.tunnels_ui.form_error = Some("Listen port must be 1-65535.".into());
            return;
        };
        // Empty listen host keeps the safe loopback default; an
        // explicit 0.0.0.0 / LAN address is the user's choice
        // (needed e.g. for remote forwards reachable from outside).
        let listen_host = if fields[1].trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            fields[1].trim().to_string()
        };
        let kind = self.tunnels_ui.kind;
        let (destination_host, destination_port) = if kind == TunnelKind::Dynamic {
            (String::new(), 0)
        } else {
            let Some(port) = parse_port(&fields[4]) else {
                self.tunnels_ui.form_error = Some("Destination port must be 1-65535.".into());
                return;
            };
            if fields[3].trim().is_empty() {
                self.tunnels_ui.form_error = Some("Destination host is required.".into());
                return;
            }
            (fields[3].trim().to_string(), port)
        };
        let editing = self.tunnels_ui.editing;
        let rule = TunnelRule {
            id: editing.unwrap_or_else(Uuid::new_v4),
            vault_id,
            host_id,
            name: if fields[0].trim().is_empty() {
                format!("{} {listen_port}", kind_label(kind))
            } else {
                fields[0].trim().to_string()
            },
            kind,
            listen_host,
            listen_port,
            destination_host,
            destination_port,
            auto_start: self.tunnels_ui.auto_start,
        };
        let rule_id = rule.id;
        let was_desired = self.tunnels_ui.desired.contains(&rule_id);
        if editing.is_some() && self.tunnels_ui.running.contains_key(&rule_id) {
            // Restart with the new settings below instead of leaving
            // the old listener running under a changed rule.
            self.tunnel_stop(rule_id);
        }
        if let Some(vault) = &mut self.vault {
            match vault.data.upsert_tunnel(rule) {
                Ok(()) => {
                    self.tunnels_ui.form_error = None;
                    self.tunnels_ui.fields = Default::default();
                    self.tunnels_ui.cursors = [0; 5];
                    self.tunnels_ui.editing = None;
                    self.save_vault();
                    self.status_message = Some("Tunnel rule saved".into());
                    if was_desired {
                        self.tunnel_start(rule_id);
                    }
                }
                Err(e) => self.tunnels_ui.form_error = Some(e.to_string()),
            }
        }
    }

    pub(crate) fn tunnel_edit(&mut self, rule_id: Uuid) {
        let Some(vault) = &self.vault else { return };
        let Some(rule) = vault.data.tunnels.iter().find(|t| t.id == rule_id) else {
            return;
        };
        self.tunnels_ui.host_index = vault
            .data
            .hosts
            .iter()
            .position(|h| h.id == rule.host_id)
            .unwrap_or(0);
        self.tunnels_ui.kind = rule.kind;
        self.tunnels_ui.auto_start = rule.auto_start;
        self.tunnels_ui.fields = [
            rule.name.clone(),
            rule.listen_host.clone(),
            rule.listen_port.to_string(),
            rule.destination_host.clone(),
            if rule.destination_port == 0 {
                String::new()
            } else {
                rule.destination_port.to_string()
            },
        ];
        self.tunnels_ui.cursors = self.tunnels_ui.fields.each_ref().map(|f| f.len());
        self.tunnels_ui.editing = Some(rule_id);
        self.tunnels_ui.form_error = None;
    }

    pub(crate) fn tunnel_start(&mut self, rule_id: Uuid) {
        let Some(rule) = self
            .vault
            .as_ref()
            .and_then(|v| v.data.tunnels.iter().find(|t| t.id == rule_id).cloned())
        else {
            return;
        };
        // Remember the intent: queued while disconnected and
        // restarted after a reconnect (see rules_to_start).
        self.tunnels_ui.desired.insert(rule_id);
        if self.tunnels_ui.running.contains_key(&rule_id) {
            return;
        }
        match self.term_sessions.iter().find(|s| {
            s.host_id == rule.host_id && s.is_shell() && s.state == SessionState::Connected
        }) {
            Some(session) => {
                self.tunnels_ui.errors.remove(&rule_id);
                session.tunnel_start(rule);
            }
            None => {
                // Not an error: the chip shows "queued" and the
                // rule starts when the host connects.
                self.tunnels_ui.errors.remove(&rule_id);
                self.status_message = Some("Tunnel queued — starts when the host connects".into());
            }
        }
    }

    pub(crate) fn tunnel_stop(&mut self, rule_id: Uuid) {
        self.tunnels_ui.desired.remove(&rule_id);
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
        if self.tunnels_ui.editing == Some(rule_id) {
            self.tunnels_ui.editing = None;
        }
        if let Some(vault) = &mut self.vault
            && vault.data.delete_tunnel(rule_id)
        {
            self.save_vault();
            self.status_message = Some("Tunnel rule deleted".into());
        }
    }

    /// Auto-start + user-queued rules for a host that just
    /// connected (including reconnects).
    pub(crate) fn tunnels_auto_start(&mut self, host_id: Uuid, session_id: u64) {
        let rules: Vec<TunnelRule> = self
            .vault
            .as_ref()
            .map(|v| {
                rules_to_start(
                    &v.data.tunnels,
                    host_id,
                    &self.tunnels_ui.desired,
                    &self.tunnels_ui.running,
                )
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host_id: Uuid, auto_start: bool) -> TunnelRule {
        TunnelRule {
            id: Uuid::new_v4(),
            vault_id: Uuid::new_v4(),
            host_id,
            name: "t".into(),
            kind: TunnelKind::Local,
            listen_host: "127.0.0.1".into(),
            listen_port: 8080,
            destination_host: "localhost".into(),
            destination_port: 80,
            auto_start,
        }
    }

    #[test]
    fn reconnect_restarts_desired_and_autostart_not_others() {
        let host = Uuid::new_v4();
        let other = Uuid::new_v4();
        let auto = rule(host, true);
        let manual = rule(host, false);
        let idle = rule(host, false);
        let foreign = rule(other, true);
        let rules = vec![auto.clone(), manual.clone(), idle, foreign];
        let desired = HashSet::from([manual.id]);
        let started = rules_to_start(&rules, host, &desired, &HashMap::new());
        let ids: Vec<Uuid> = started.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![auto.id, manual.id]);
        // Already running (second session): not started again.
        let running = HashMap::from([(auto.id, ("127.0.0.1:8080".into(), 0, 0, 0, 0))]);
        let started = rules_to_start(&rules, host, &desired, &running);
        assert_eq!(started.len(), 1);
        assert_eq!(started[0].id, manual.id);
    }
}
