//! Host-form Connection section (#97 jump/proxy/agent, #103
//! read-only), Settings audit-log card (#103) and remote
//! file-tools dispatch (#99). Split out of forms.rs/shell.rs/
//! files.rs for the file-size guard (issue #79).

use gpui::{Context, Div, SharedString, div, prelude::*, px, rgb};
use uuid::Uuid;

use crate::forms::{HostForm, choice_chip};
use crate::shell::Shell;
use crate::theme::*;

impl Shell {
    /// Connection section (issues #97/#103): jump-host picker,
    /// proxy URL and agent-forwarding toggle (the read-only
    /// checkbox lives in forms.rs, issue #25). These
    /// map to the host record fields the SSH layer already
    /// honours; before this they were only settable via import.
    pub(crate) fn host_connection_section(&self, cx: &mut Context<Self>) -> Div {
        let form = self.host_form.as_ref().expect("host form open");
        let mut jump_chips = div().flex().flex_wrap().gap_1().child(
            choice_chip(
                "host-form-jump-none",
                "Direct (no jump)".into(),
                form.jump_host_id.is_none(),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(form) = &mut this.host_form {
                    form.jump_host_id = None;
                }
                cx.notify();
            })),
        );
        if let Some(vault) = &self.vault {
            for host in &vault.data.hosts {
                if Some(host.id) == form.editing {
                    continue;
                }
                let id = host.id;
                jump_chips = jump_chips.child(
                    choice_chip(
                        SharedString::from(format!("host-form-jump-{id}")),
                        format!("via {}", host.name),
                        form.jump_host_id == Some(id),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(form) = &mut this.host_form {
                            form.jump_host_id = Some(id);
                        }
                        cx.notify();
                    })),
                );
            }
        }
        let toggle = |id: &'static str,
                      label: &'static str,
                      on: bool,
                      cx: &mut Context<Self>,
                      apply: fn(&mut HostForm)| {
            choice_chip(
                id,
                format!("{label}: {}", if on { "on" } else { "off" }),
                on,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if let Some(form) = &mut this.host_form {
                    apply(form);
                }
                cx.notify();
            }))
        };
        let mut protocol_chips = div().flex().flex_wrap().gap_1();
        for protocol in veyhost_core::HostProtocol::ALL {
            protocol_chips = protocol_chips.child(
                choice_chip(
                    SharedString::from(format!("host-form-protocol-{}", protocol.label())),
                    protocol.label().into(),
                    form.protocol == protocol,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(form) = &mut this.host_form {
                        form.protocol = protocol;
                        if ["22", "23"].contains(&form.fields[2].trim()) {
                            form.fields[2] = protocol.default_port().to_string();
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
            .child(caption("Connection"))
            .child(protocol_chips);
        if form.protocol == veyhost_core::HostProtocol::Serial {
            section = section
                .child(self.host_auth_field(
                    cx,
                    11,
                    "Serial device",
                    "/dev/ttyUSB0, /dev/cu.usbserial-… or COM3",
                ))
                .child(self.host_auth_field(cx, 12, "Baud rate (8N1)", "115200"));
        }
        section
            .child(jump_chips)
            .child(self.host_auth_field(
                cx,
                10,
                "Proxy (optional)",
                "socks5://127.0.0.1:1080 or http://proxy:3128",
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_1()
                    .child(toggle("host-form-agent-fwd", "Agent forwarding", form.agent_forwarding, cx, |f| {
                        f.agent_forwarding = !f.agent_forwarding;
                    }))
                    .child(toggle("host-form-x11", "X11 forwarding", form.x11_forwarding, cx, |f| {
                        f.x11_forwarding = !f.x11_forwarding;
                    }))
                    .child(toggle("host-form-x11-trusted", "Trusted X11 (-Y)", form.x11_trusted, cx, |f| {
                        f.x11_trusted = !f.x11_trusted;
                    })),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("SSH is the full path (monitor/files/docker). Telnet and Serial are plain unencrypted terminals; Mosh uses the system mosh client (its own SSH config/agent). X11 forwarding lets the server talk to your local X server — untrusted unless Trusted is on. Agent forwarding lets the server use your local ssh-agent — leave off unless needed."),
            )
    }

    /// Local audit log viewer (issue #103): newest first, capped
    /// display; the log itself is bounded in the vault and never
    /// synced. Empty state is honest, not a fake history.
    pub(crate) fn audit_log_card(&self) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_2()
            .p_5()
            .max_w(px(820.))
            .child(caption("Audit log (this device only)"));
        let entries: Vec<String> = self
            .vault
            .as_ref()
            .map(|vault| {
                vault
                    .data
                    .audit_log
                    .entries
                    .iter()
                    .rev()
                    .take(30)
                    .map(|entry| {
                        let host = entry
                            .host_id
                            .and_then(|id| vault.data.host(id))
                            .map(|h| h.name.clone())
                            .unwrap_or_default();
                        format!(
                            "{} · {:?}{}{}{}",
                            entry.at.format("%Y-%m-%d %H:%M"),
                            entry.action,
                            if host.is_empty() {
                                String::new()
                            } else {
                                format!(" · {host}")
                            },
                            if entry.detail.is_empty() {
                                String::new()
                            } else {
                                format!(" · {}", entry.detail)
                            },
                            entry
                                .result
                                .as_ref()
                                .map(|r| format!(" · {r}"))
                                .unwrap_or_default()
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if entries.is_empty() {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("No audit entries yet. Connections, tunnels, destructive actions and read-only refusals are recorded here."),
            );
        }
        for entry in entries {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_secondary()))
                    .child(entry),
            );
        }
        card
    }

    /// Remote file tools (issue #99) dispatch: build the bounded
    /// command in veyhost-ops and run it captured. Preview,
    /// disk-usage and search are read-only; archive/extract
    /// mutate and are refused on read-only hosts (#103).
    pub(crate) fn files_tool(&mut self, host_id: Uuid, path: &str, is_dir: bool, tool: &str) {
        use veyhost_ops::file_tools as ft;
        let built = match tool {
            "preview" if is_dir => {
                ft::build_disk_usage_command(path, 50).map(|c| (c, "Disk usage".to_string(), false))
            }
            "preview" => ft::build_preview_command(path, 64 * 1024)
                .map(|c| (c, "Preview".to_string(), false)),
            "archive" => {
                let archive = format!("{}.tar.gz", path.trim_end_matches('/'));
                ft::build_archive_command(path, &archive)
                    .map(|c| (c, format!("Archive to {archive}"), true))
            }
            "extract" => {
                let dest = path
                    .rsplit_once('/')
                    .map(|(parent, _)| {
                        if parent.is_empty() {
                            "/".to_string()
                        } else {
                            parent.to_string()
                        }
                    })
                    .unwrap_or_else(|| "/".into());
                ft::build_extract_command(path, &dest)
                    .map(|c| (c, "Extract archive".to_string(), true))
            }
            "search" => {
                let (parent, name) = match path.trim_end_matches('/').rsplit_once('/') {
                    Some((parent, name)) => (
                        if parent.is_empty() {
                            "/".to_string()
                        } else {
                            parent.to_string()
                        },
                        name.to_string(),
                    ),
                    None => ("/".to_string(), path.to_string()),
                };
                ft::build_search_command(&parent, &name, 200)
                    .map(|c| (c, format!("Search {name}"), false))
            }
            _ => return,
        };
        match built {
            Ok((command, label, mutating)) => {
                self.run_remote_command(host_id, &label, command, mutating)
            }
            Err(e) => self.status_message = Some(e.to_string()),
        }
    }
}
