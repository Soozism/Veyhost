//! Ops center (issues #20-#23, #25-#31): one workspace tab wiring
//! the `veyhost-ops` backends that previously had no UI — remote
//! file tools, users/fail2ban, package updates, TLS certificates,
//! automation, health/inventory/backup, Kubernetes/web servers
//! and the extra protocols. Lightweight by construction: parsed
//! snapshots over the existing SSH exec path (no agent, nothing
//! installed on the server), capped lists, and every mutating
//! action goes through the shared confirmation dialog and the
//! read-only-host refusal before any server call.

use std::collections::HashMap;

use gpui::{Context, Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;

use crate::components::*;
use crate::forms::{choice_chip, form_field};
use crate::session::{OpsCenterFetch, OpsCenterSnapshot, OpsFetchKind, SessionState};
use crate::shell::{Confirm, HostInfo, Shell};
use crate::theme::*;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OpsSection {
    #[default]
    Files,
    Users,
    Packages,
    Certs,
    Automation,
    Health,
    WebK8s,
    Protocols,
}

impl OpsSection {
    pub(crate) const ALL: [(OpsSection, &'static str); 8] = [
        (OpsSection::Files, "Files"),
        (OpsSection::Users, "Users"),
        (OpsSection::Packages, "Updates"),
        (OpsSection::Certs, "Certificates"),
        (OpsSection::Automation, "Automation"),
        (OpsSection::Health, "Health"),
        (OpsSection::WebK8s, "K8s / Web"),
        (OpsSection::Protocols, "Protocols"),
    ];
}

/// Parsed snapshot state for one host, per section. `op` is the
/// in-flight fetch id (0 = none); stale results are ignored.
#[derive(Default)]
pub(crate) struct HostOpsCenter {
    pub owner_session: Option<u64>,
    pub disk_path: String,
    pub disk_usage: Vec<veyhost_ops::file_tools::DiskUsageEntry>,
    pub disk_loaded: bool,
    pub users: Option<veyhost_ops::users::UsersSnapshot>,
    pub packages: Option<veyhost_ops::packages::PackagesSnapshot>,
    pub certs: Option<veyhost_ops::certs::CertsSnapshot>,
    pub web_k8s: Option<(
        veyhost_ops::web_k8s::K8sSnapshot,
        veyhost_ops::web_k8s::WebSnapshot,
    )>,
    pub loading: bool,
    pub op: u64,
    pub error: Option<String>,
}

#[derive(Default)]
pub(crate) struct OpsCenterUi {
    pub section: OpsSection,
    pub per_host: HashMap<Uuid, HostOpsCenter>,
    pub dialog: Option<OpsDialog>,
    /// Batch job (#26) and its per-target op ids.
    pub batch: Option<veyhost_ops::runbooks::BatchJob>,
    pub batch_ops: HashMap<u64, usize>,
    /// Health trackers per host (#27), session-only.
    pub health: HashMap<Uuid, veyhost_ops::health::HealthTracker>,
    pub health_last: HashMap<Uuid, String>,
    /// AI command awaiting explicit confirmation (#28).
    pub ai_pending: Option<veyhost_ops::ai::PendingAiCommand>,
    /// Host the AI dialog was opened for: confirming runs there,
    /// not on whichever host is selected when the reply arrives.
    pub ai_host_id: Option<Uuid>,
    pub ai_busy: bool,
    pub ai_error: Option<String>,
    pub ai_rx: Option<futures::channel::oneshot::Receiver<Result<String, String>>>,
    pub ai_prompt: String,
    pub last_schedule_check: Option<std::time::Instant>,
    pub health_rx: Option<(
        Uuid,
        futures::channel::oneshot::Receiver<Result<String, String>>,
    )>,
}

/// One generic labelled-field dialog for ops actions. The action
/// enum carries everything submit needs; fields are plain text
/// (masked where `masked` says so, e.g. the AI API key).
pub(crate) struct OpsDialog {
    pub title: String,
    pub fields: Vec<OpsField>,
    pub active: usize,
    pub cursor: usize,
    pub cursor_field: usize,
    pub error: Option<String>,
    pub action: OpsDialogAction,
}

pub(crate) struct OpsField {
    pub label: &'static str,
    pub value: String,
    pub placeholder: &'static str,
    pub masked: bool,
}

impl OpsField {
    pub fn new(label: &'static str, value: impl Into<String>, placeholder: &'static str) -> Self {
        Self {
            label,
            value: value.into(),
            placeholder,
            masked: false,
        }
    }
    pub fn masked(mut self) -> Self {
        self.masked = true;
        self
    }
}

#[derive(Clone)]
pub(crate) enum OpsDialogAction {
    /// #20: fields [root, query]
    ContentSearch { host_id: Uuid },
    /// #20: fields [root, name pattern]
    NameSearch { host_id: Uuid },
    /// #20: fields [path]
    DiskUsage { host_id: Uuid },
    /// #20: fields [config path]
    ConfigSnapshot { host_id: Uuid },
    /// #20: fields [config path, snapshot path]
    ConfigDiff { host_id: Uuid },
    /// #20: fields [config path, snapshot path]
    ConfigRestore { host_id: Uuid },
    /// #21: fields [home, public key line]
    AddAuthorizedKey { host_id: Uuid },
    /// #21: fields [home, public key line]
    RemoveAuthorizedKey { host_id: Uuid },
    /// #23: fields [home, old key, new key]
    RotateKey { host_id: Uuid },
    /// #26: fields [title, command] — runs on every connected host.
    BatchRun,
    /// #26: fields [title, command, interval minutes]
    ScheduleRun,
    /// #27: fields [provider, location, renewal YYYY-MM-DD, cost, notes]
    Inventory { host_id: Uuid },
    /// #27: fields [paths comma-separated, archive path]
    Backup { host_id: Uuid },
    /// #27: fields [archive path]
    RestoreBackup { host_id: Uuid },
    /// #28: fields [endpoint, model, api key, prompt]
    AiCommand { host_id: Uuid },
    /// #31: fields [host, port]
    Telnet,
    /// #31: fields [device, baud]
    Serial,
}

fn stamp_now() -> String {
    chrono::Utc::now().format("%Y%m%d%H%M%S").to_string()
}

/// Human size for disk-usage rows.
pub(crate) fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Tree rows for disk usage: indent by depth below the scanned
/// root, share-of-total bar fraction in `0..=1`. Pure, tested.
pub(crate) fn disk_tree_rows(
    root: &str,
    entries: &[veyhost_ops::file_tools::DiskUsageEntry],
) -> Vec<(usize, String, u64, f32)> {
    let root = root.trim_end_matches('/');
    let total = entries
        .iter()
        .find(|e| e.path.trim_end_matches('/') == root)
        .map(|e| e.bytes)
        .unwrap_or_else(|| entries.iter().map(|e| e.bytes).max().unwrap_or(0));
    entries
        .iter()
        .map(|entry| {
            let rel = entry
                .path
                .strip_prefix(root)
                .unwrap_or(&entry.path)
                .trim_start_matches('/');
            let depth = if rel.is_empty() {
                0
            } else {
                rel.matches('/').count() + 1
            };
            let label = if rel.is_empty() {
                entry.path.clone()
            } else {
                rel.rsplit('/').next().unwrap_or(rel).to_string()
            };
            let share = if total > 0 {
                (entry.bytes as f32 / total as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            (depth, label, entry.bytes, share)
        })
        .collect()
}

impl Shell {
    pub(crate) fn ops_center_owner(&self, host_id: Uuid) -> Option<u64> {
        self.term_sessions
            .iter()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
            .map(|s| s.id)
    }

    /// Fetch the current section's snapshot when the Ops tab is
    /// shown and we have none for this connection. Called from
    /// `open_tab` and the ticker (via `ops_tick`).
    pub(crate) fn ensure_ops_center(&mut self, host_id: Uuid) -> bool {
        let owner = self.ops_center_owner(host_id);
        let state = self.ops_center.per_host.entry(host_id).or_default();
        if state.owner_session != owner {
            state.owner_session = owner;
            state.loading = false;
            if owner.is_some() {
                state.users = None;
                state.packages = None;
                state.certs = None;
                state.web_k8s = None;
                state.disk_loaded = false;
            }
        }
        if owner.is_none() {
            return false;
        }
        let needed = {
            let state = &self.ops_center.per_host[&host_id];
            if state.loading {
                false
            } else {
                match self.ops_center.section {
                    OpsSection::Users => state.users.is_none(),
                    OpsSection::Packages => state.packages.is_none(),
                    OpsSection::Certs => state.certs.is_none(),
                    OpsSection::WebK8s => state.web_k8s.is_none(),
                    _ => false,
                }
            }
        };
        if needed {
            self.ops_center_fetch(host_id);
            true
        } else {
            false
        }
    }

    pub(crate) fn ops_center_fetch(&mut self, host_id: Uuid) {
        let fetch = match self.ops_center.section {
            OpsSection::Users => OpsCenterFetch::Users,
            OpsSection::Packages => OpsCenterFetch::Packages,
            OpsSection::Certs => OpsCenterFetch::Certs,
            OpsSection::WebK8s => OpsCenterFetch::WebK8s,
            OpsSection::Files => {
                let path = self
                    .ops_center
                    .per_host
                    .get(&host_id)
                    .map(|s| s.disk_path.clone())
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "/".into());
                OpsCenterFetch::DiskUsage { path }
            }
            _ => return,
        };
        self.ops_center_fetch_kind(host_id, fetch);
    }

    pub(crate) fn ops_center_fetch_kind(&mut self, host_id: Uuid, fetch: OpsCenterFetch) {
        let Some(owner) = self.ops_center_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host first; ops never auto-connect.".into());
            return;
        };
        self.next_ops_op += 1;
        let op = self.next_ops_op;
        let state = self.ops_center.per_host.entry(host_id).or_default();
        state.owner_session = Some(owner);
        state.loading = true;
        state.op = op;
        state.error = None;
        if let OpsCenterFetch::DiskUsage { path } = &fetch {
            state.disk_path = path.clone();
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.ops_fetch(op, OpsFetchKind::Center(fetch));
        }
    }

    pub(crate) fn on_ops_center(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<OpsCenterSnapshot>, String>,
    ) {
        let Some(state) = self.ops_center.per_host.get_mut(&host_id) else {
            return;
        };
        if state.owner_session != Some(session_id) || state.op != op {
            return;
        }
        state.loading = false;
        match result {
            Ok(snapshot) => {
                state.error = None;
                match *snapshot {
                    OpsCenterSnapshot::DiskUsage(entries) => {
                        state.disk_usage = entries;
                        state.disk_loaded = true;
                    }
                    OpsCenterSnapshot::Users(snap) => state.users = Some(snap),
                    OpsCenterSnapshot::Packages(snap) => state.packages = Some(snap),
                    OpsCenterSnapshot::Certs(snap) => state.certs = Some(snap),
                    OpsCenterSnapshot::WebK8s(k8s, web) => state.web_k8s = Some((k8s, web)),
                }
            }
            Err(message) => state.error = Some(message),
        }
    }

    /// Confirm-gated mutating remote command (#25): the dialog
    /// names the consequence; read-only hosts refuse in
    /// `apply_confirm` and again in `run_remote_command`.
    pub(crate) fn confirm_remote(
        &mut self,
        host_id: Uuid,
        label: String,
        detail: String,
        command: String,
    ) {
        if self.refuse_if_read_only(host_id, &label) {
            return;
        }
        self.confirm = Some(Confirm::RemoteAction {
            host_id,
            label,
            detail,
            command,
            in_terminal: false,
        });
    }

    /// Type a command into the host's connected terminal and show
    /// it: live streamed output the user can interrupt (package
    /// upgrades #22, pod exec #30). Refused on read-only hosts;
    /// the confirm dialog warned the shell prompt must be idle.
    pub(crate) fn run_in_terminal(&mut self, host_id: Uuid, label: &str, command: &str) {
        if self.refuse_if_read_only(host_id, label) {
            return;
        }
        let Some(session) = self
            .term_sessions
            .iter()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
            .map(|s| s.id)
        else {
            self.status_message =
                Some("Not connected — connect to the host first; nothing was run.".into());
            return;
        };
        if let Some(s) = self.term_sessions.iter().find(|s| s.id == session) {
            s.send_input(format!("{command}\n").into_bytes());
        }
        self.audit_destructive(host_id, label);
        self.open_tab(crate::shell::Tab::Terminal);
        self.show_session(session);
        self.status_message = Some(format!(
            "{label} running in the terminal — output streams there."
        ));
    }

    pub(crate) fn open_ops_dialog(
        &mut self,
        title: &str,
        fields: Vec<OpsField>,
        action: OpsDialogAction,
    ) {
        self.ops_center.dialog = Some(OpsDialog {
            title: title.to_string(),
            fields,
            active: 0,
            cursor: 0,
            cursor_field: usize::MAX,
            error: None,
            action,
        });
    }

    fn ops_dialog_error(&mut self, message: String) {
        if let Some(dialog) = &mut self.ops_center.dialog {
            dialog.error = Some(message);
        }
    }

    pub(crate) fn submit_ops_dialog(&mut self) {
        let Some(dialog) = self.ops_center.dialog.take() else {
            return;
        };
        let values: Vec<String> = dialog
            .fields
            .iter()
            .map(|f| f.value.trim().to_string())
            .collect();
        let result = self.run_ops_dialog_action(dialog.action.clone(), &values);
        if let Err(message) = result {
            self.ops_center.dialog = Some(dialog);
            self.ops_dialog_error(message);
        }
    }

    fn run_ops_dialog_action(
        &mut self,
        action: OpsDialogAction,
        v: &[String],
    ) -> Result<(), String> {
        use veyhost_ops::file_tools as ft;
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        match action {
            OpsDialogAction::ContentSearch { host_id } => {
                let command = ft::build_content_search_command(&get(0), &get(1), 200)
                    .map_err(|e| e.to_string())?;
                self.run_remote_command(
                    host_id,
                    &format!("Content search {:?}", get(1)),
                    command,
                    false,
                );
            }
            OpsDialogAction::NameSearch { host_id } => {
                let command =
                    ft::build_search_command(&get(0), &get(1), 200).map_err(|e| e.to_string())?;
                self.run_remote_command(host_id, &format!("Find {:?}", get(1)), command, false);
            }
            OpsDialogAction::DiskUsage { host_id } => {
                // Validate before the round trip.
                ft::build_disk_usage_command(&get(0), 50).map_err(|e| e.to_string())?;
                self.ops_center_fetch_kind(host_id, OpsCenterFetch::DiskUsage { path: get(0) });
            }
            OpsDialogAction::ConfigSnapshot { host_id } => {
                let stamp = stamp_now();
                let command = ft::build_config_snapshot_command(&get(0), &stamp)
                    .map_err(|e| e.to_string())?;
                self.confirm_remote(
                    host_id,
                    format!("Snapshot {}", get(0)),
                    format!(
                        "Copies {} to {}.veyhost-{stamp}.bak on the server. The original is unchanged.",
                        get(0),
                        get(0)
                    ),
                    command,
                );
            }
            OpsDialogAction::ConfigDiff { host_id } => {
                let command =
                    ft::build_config_diff_command(&get(0), &get(1)).map_err(|e| e.to_string())?;
                self.run_remote_command(host_id, &format!("Diff {}", get(0)), command, false);
            }
            OpsDialogAction::ConfigRestore { host_id } => {
                let command = ft::build_config_restore_command(&get(0), &get(1), &stamp_now())
                    .map_err(|e| e.to_string())?;
                self.confirm_remote(
                    host_id,
                    format!("Restore {}", get(0)),
                    format!(
                        "Overwrites {} with {}. A pre-restore snapshot of the current file is kept beside it.",
                        get(0),
                        get(1)
                    ),
                    command,
                );
            }
            other => return self.run_ops_dialog_action_rest(other, v),
        }
        Ok(())
    }

    fn run_ops_dialog_action_rest(
        &mut self,
        action: OpsDialogAction,
        v: &[String],
    ) -> Result<(), String> {
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        match action {
            OpsDialogAction::AddAuthorizedKey { host_id } => {
                let command =
                    veyhost_ops::users::build_add_authorized_key_command(&get(0), &get(1))
                        .map_err(|e| e.to_string())?;
                self.confirm_remote(
                    host_id,
                    "Add authorized key".into(),
                    format!(
                        "Appends this key to {}/.ssh/authorized_keys; whoever holds the matching private key can then log in as that user.",
                        get(0)
                    ),
                    command,
                );
            }
            OpsDialogAction::RemoveAuthorizedKey { host_id } => {
                let command =
                    veyhost_ops::users::build_remove_authorized_key_command(&get(0), &get(1))
                        .map_err(|e| e.to_string())?;
                self.confirm_remote(
                    host_id,
                    "Remove authorized key".into(),
                    format!(
                        "Removes this key from {}/.ssh/authorized_keys. Existing sessions stay connected; new logins with that key will fail.",
                        get(0)
                    ),
                    command,
                );
            }
            OpsDialogAction::RotateKey { host_id } => {
                // Ordered plan (#23): install new first; removing
                // the old key is a separate confirmed step the
                // user takes only after proving login with the new
                // key (Remove key in Users, or re-run rotation).
                let plan = veyhost_ops::certs::plan_key_rotation(&get(0), &get(1), &get(2))
                    .map_err(|e| e.to_string())?;
                self.confirm_remote(
                    host_id,
                    "Rotate SSH key: install new key".into(),
                    "Step 1 of 2: installs the new key. Then connect with the new key to prove it works, and only then remove the old key (Users → Remove key). Removing the old key before proving the new one is how people lock themselves out.".into(),
                    plan.install_new_key,
                );
                self.status_message = Some(
                    "After confirming, prove login with the new key, then remove the old key in Users.".into(),
                );
            }
            OpsDialogAction::BatchRun => {
                if get(1).is_empty() {
                    return Err("Enter a command.".into());
                }
                let host_ids: Vec<Uuid> = self.hosts().iter().filter_map(|h| h.id).collect();
                self.start_batch(
                    if get(0).is_empty() {
                        "Batch run".into()
                    } else {
                        get(0)
                    },
                    get(1),
                    host_ids,
                );
            }
            OpsDialogAction::ScheduleRun => {
                let minutes: u32 = get(2)
                    .parse()
                    .map_err(|_| "Interval must be a number of minutes.".to_string())?;
                if get(1).is_empty() {
                    return Err("Enter a command.".into());
                }
                let host_id = self
                    .ops_host_id()
                    .ok_or_else(|| "Select a host first.".to_string())?;
                if let Some(vault) = &mut self.vault {
                    vault
                        .data
                        .settings
                        .scheduled_runs
                        .push(veyhost_store::ScheduledRunSetting {
                            id: Uuid::new_v4().to_string(),
                            title: if get(0).is_empty() {
                                "Scheduled run".into()
                            } else {
                                get(0)
                            },
                            command: get(1),
                            host_ids: vec![host_id.to_string()],
                            interval_minutes: minutes.max(5),
                            enabled: true,
                            last_run_unix: None,
                            created_unix: chrono::Utc::now().timestamp(),
                        });
                }
                self.save_vault();
                self.status_message = Some(format!(
                    "Scheduled every {} minutes while Veyhost is open.",
                    minutes.max(5)
                ));
            }
            OpsDialogAction::AiCommand { host_id } => {
                self.ops_center.ai_host_id = Some(host_id);
                self.request_ai_command(get(0), get(1), get(2), get(3))?;
            }
            OpsDialogAction::Inventory { host_id } => {
                let renewal = if get(2).is_empty() {
                    None
                } else {
                    Some(
                        chrono::NaiveDate::parse_from_str(&get(2), "%Y-%m-%d")
                            .map_err(|_| "Renewal date must be YYYY-MM-DD.".to_string())?
                            .and_hms_opt(0, 0, 0)
                            .expect("midnight")
                            .and_utc(),
                    )
                };
                let opt = |value: String| (!value.is_empty()).then_some(value);
                if let Some(vault) = &mut self.vault
                    && let Some(host) = vault.data.hosts.iter_mut().find(|h| h.id == host_id)
                {
                    host.inventory = veyhost_core::HostInventory {
                        provider: opt(get(0)),
                        location: opt(get(1)),
                        renewal_date: renewal,
                        cost: opt(get(3)),
                        notes: opt(get(4)),
                    };
                    host.updated_at = chrono::Utc::now();
                }
                self.save_vault();
                self.status_message = Some("Inventory saved in your vault.".into());
            }
            OpsDialogAction::Backup { host_id } => {
                let paths: Vec<String> = get(0)
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                let command = veyhost_ops::health::build_backup_command(&paths, &get(1))
                    .map_err(|e| e.to_string())?;
                self.confirm_remote(host_id, "Back up config".into(),
                    format!("Creates {} on the server containing: {}. Download it from Files afterwards.", get(1), paths.join(", ")),
                    command);
            }
            OpsDialogAction::RestoreBackup { host_id } => {
                let command = veyhost_ops::health::build_restore_command(&get(0))
                    .map_err(|e| e.to_string())?;
                self.confirm_remote(host_id, "Restore backup".into(),
                    format!("Extracts {} over / on the server, overwriting the backed-up paths byte-for-byte. This cannot be undone.", get(0)),
                    command);
            }
            OpsDialogAction::Telnet => {
                let host = get(0);
                if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err("Enter a valid Telnet host.".into());
                }
                let port: u16 = get(1)
                    .parse()
                    .map_err(|_| "Port must be 1-65535.".to_string())?;
                if port == 0 {
                    return Err("Port must be 1-65535.".into());
                }
                self.open_protocol_session(|id, cols, rows, tx| {
                    crate::session_protocols::spawn_telnet_session_adhoc(
                        id, host, port, cols, rows, tx,
                    )
                });
            }
            OpsDialogAction::Serial => {
                let baud: u32 = get(1)
                    .parse()
                    .map_err(|_| "Baud must be a number.".to_string())?;
                let config = veyhost_ops::protocols::SerialConfig {
                    device: get(0),
                    baud,
                    data_bits: 8,
                    parity: 'N',
                    stop_bits: 1,
                };
                config.validate().map_err(|e| e.to_string())?;
                let device = config.device.clone();
                self.open_protocol_session(|id, cols, rows, tx| {
                    crate::session_protocols::spawn_serial_session_adhoc(
                        id, device, baud, cols, rows, tx,
                    )
                });
            }
            _ => return Err("not available yet".into()),
        }
        Ok(())
    }

    pub(crate) fn ops_dialog_on_key(&mut self, key: &str, text: Option<&str>) -> bool {
        if self.confirm.is_some() || self.ops_center.dialog.is_none() {
            return false;
        }
        match key {
            "escape" => self.ops_center.dialog = None,
            "enter" => {
                let (active, count) = {
                    let d = self.ops_center.dialog.as_ref().expect("checked");
                    (d.active, d.fields.len())
                };
                if active + 1 < count {
                    if let Some(d) = &mut self.ops_center.dialog {
                        d.active += 1;
                    }
                } else {
                    self.submit_ops_dialog();
                }
            }
            "tab" | "down" => {
                if let Some(d) = &mut self.ops_center.dialog
                    && !d.fields.is_empty()
                {
                    d.active = (d.active + 1).min(d.fields.len() - 1);
                }
            }
            "up" => {
                if let Some(d) = &mut self.ops_center.dialog {
                    d.active = d.active.saturating_sub(1);
                }
            }
            _ => {
                if let Some(d) = &mut self.ops_center.dialog {
                    let active = d.active;
                    let mut cursor = d.cursor;
                    let cursor_field = d.cursor_field;
                    if let Some(field) = d.fields.get_mut(active) {
                        let mut pos = field_caret(cursor, cursor_field, active, &field.value);
                        text_edit(&mut field.value, &mut pos, key, text);
                        cursor = pos;
                    }
                    d.cursor = cursor;
                    d.cursor_field = active;
                }
            }
        }
        true
    }

    pub(crate) fn ops_dialog_view(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.ops_center.dialog.as_ref()?;
        let mut body = div().flex().flex_col().gap_3().child(
            div()
                .text_size(px(15.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(dialog.title.clone()),
        );
        for (index, field) in dialog.fields.iter().enumerate() {
            body = body.child(
                form_field(
                    ("ops-dialog-field", index),
                    field.label,
                    &field.value,
                    field.placeholder,
                    dialog.active == index,
                    field.masked,
                    (dialog.active == index).then(|| {
                        field_caret(dialog.cursor, dialog.cursor_field, index, &field.value)
                    }),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(d) = &mut this.ops_center.dialog {
                        d.active = index;
                    }
                    cx.notify();
                })),
            );
        }
        if let Some(error) = &dialog.error {
            body = body.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(danger()))
                    .child(error.clone()),
            );
        }
        body = body.child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .child(
                    action_button(
                        "ops-dialog-cancel",
                        IconName::X,
                        "Cancel",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ops_center.dialog = None;
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "ops-dialog-submit",
                        IconName::Check,
                        "Run",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.submit_ops_dialog();
                        cx.notify();
                    })),
                ),
        );
        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(scrim())
                .child(
                    body.w(px(560.))
                        .max_h(px(760.))
                        .p_5()
                        .rounded(px(radius::PANEL))
                        .bg(rgb(popover()))
                        .border_1()
                        .border_color(stroke_strong()),
                ),
        )
    }

    // ---------- page ----------

    pub(crate) fn ops_center_view(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let Some(host_id) = host.id else {
            return div().p_5().child("Select a saved host first.");
        };
        let section = self.ops_center.section;
        let mut chips = div().flex().flex_wrap().gap_1();
        for (index, (candidate, label)) in OpsSection::ALL.iter().enumerate() {
            let candidate = *candidate;
            chips = chips.child(
                choice_chip(
                    ("ops-section", index),
                    label.to_string(),
                    section == candidate,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ops_center.section = candidate;
                    this.ensure_ops_center(host_id);
                    cx.notify();
                })),
            );
        }
        let connected = self.ops_center_owner(host_id).is_some();
        let state = self.ops_center.per_host.get(&host_id);
        let mut page = div()
            .flex()
            .flex_col()
            .gap_3()
            .p_5()
            .child(chips)
            .when(!connected, |el| {
                el.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(warning()))
                        .child("Not connected — connect to this host to load live data. Nothing here auto-connects."),
                )
            })
            .when(state.is_some_and(|s| s.loading), |el| {
                el.child(busy_chip("ops-center-loading", "Loading…"))
            })
            .when_some(state.and_then(|s| s.error.clone()), |el, error| {
                el.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(danger()))
                        .child(error),
                )
            });
        let body = match section {
            OpsSection::Users => self.ops_users_section(cx, host_id),
            OpsSection::Packages => self.ops_packages_section(cx, host_id),
            OpsSection::Certs => self.ops_certs_section(cx, host_id),
            OpsSection::Automation => self.ops_automation_section(cx, host_id),
            OpsSection::Health => self.ops_health_section(cx, host),
            OpsSection::WebK8s => self.ops_web_k8s_section(cx, host_id),
            OpsSection::Protocols => self.ops_protocols_section(cx, host),
            _ => self.ops_files_section(cx, host_id),
        };
        page = page.child(scroll_area(
            &self.scroll_state("ops-center"),
            div().flex_1().min_h(px(0.)),
            body,
        ));
        page
    }

    fn ops_files_section(&self, cx: &mut Context<Self>, host_id: Uuid) -> Div {
        let state = self.ops_center.per_host.get(&host_id);
        let mut col = div().flex().flex_col().gap_3();
        col =
            col.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        tool_button("ops-content-search", IconName::Search, "Search content")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Search file contents",
                                    vec![
                                        OpsField::new("Root path", "/etc", "/etc"),
                                        OpsField::new("Fixed string", "", "text to find"),
                                    ],
                                    OpsDialogAction::ContentSearch { host_id },
                                );
                                cx.notify();
                            })),
                    )
                    .child(
                        tool_button("ops-name-search", IconName::Folder, "Find by name").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Find files by name",
                                    vec![
                                        OpsField::new("Root path", "/var", "/var"),
                                        OpsField::new("Name pattern", "*.log", "*.log"),
                                    ],
                                    OpsDialogAction::NameSearch { host_id },
                                );
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        tool_button("ops-disk-usage", IconName::HardDrive, "Disk usage").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Disk usage tree",
                                    vec![OpsField::new("Path", "/", "/var")],
                                    OpsDialogAction::DiskUsage { host_id },
                                );
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        tool_button("ops-config-snapshot", IconName::Save, "Snapshot config")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Snapshot a config file before editing",
                                    vec![OpsField::new("Config path", "", "/etc/nginx/nginx.conf")],
                                    OpsDialogAction::ConfigSnapshot { host_id },
                                );
                                cx.notify();
                            })),
                    )
                    .child(
                        tool_button("ops-config-diff", IconName::FileText, "Diff config").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Diff config against its snapshot",
                                    vec![
                                        OpsField::new("Config path", "", "/etc/nginx/nginx.conf"),
                                        OpsField::new(
                                            "Snapshot path",
                                            "",
                                            "/etc/nginx/nginx.conf.veyhost-….bak",
                                        ),
                                    ],
                                    OpsDialogAction::ConfigDiff { host_id },
                                );
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        tool_button("ops-config-restore", IconName::RotateCw, "Restore config")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_ops_dialog(
                                    "Restore config from snapshot",
                                    vec![
                                        OpsField::new("Config path", "", "/etc/nginx/nginx.conf"),
                                        OpsField::new(
                                            "Snapshot path",
                                            "",
                                            "/etc/nginx/nginx.conf.veyhost-….bak",
                                        ),
                                    ],
                                    OpsDialogAction::ConfigRestore { host_id },
                                );
                                cx.notify();
                            })),
                    ),
            );
        col = col.child(
            div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child("Preview, archive and extract live on each file's menu in Files. Search results open in the results panel; disk usage renders as a tree below."),
        );
        if let Some(state) = state.filter(|s| s.disk_loaded) {
            let root = if state.disk_path.is_empty() {
                "/"
            } else {
                &state.disk_path
            };
            let mut tree = card()
                .flex()
                .flex_col()
                .gap_1()
                .p_4()
                .child(caption(&format!(
                    "Disk usage — {root} (du totals, largest first)"
                )));
            if state.disk_usage.is_empty() {
                tree = tree.child(div().child("No readable entries under this path."));
            }
            for (depth, label, bytes, share) in disk_tree_rows(root, &state.disk_usage)
                .into_iter()
                .take(100)
            {
                tree = tree.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .pl(px(12. + depth as f32 * 16.))
                        .text_size(px(scaled(type_scale::BODY)))
                        .child(div().flex_1().truncate().child(label))
                        .child(
                            div()
                                .w(px(120.))
                                .h(px(6.))
                                .rounded_full()
                                .bg(rgb(inset()))
                                .child(
                                    div()
                                        .w(px(120. * share))
                                        .h(px(6.))
                                        .rounded_full()
                                        .bg(rgb(accent())),
                                ),
                        )
                        .child(div().w(px(90.)).child(fmt_bytes(bytes))),
                );
            }
            col = col.child(tree);
        }
        col
    }
}

impl Shell {
    // ---------- #26 batch jobs + scheduled runs ----------

    pub(crate) fn start_batch(&mut self, title: String, command: String, host_ids: Vec<Uuid>) {
        let hosts: Vec<(String, String)> = self
            .hosts()
            .iter()
            .filter(|h| h.id.is_some_and(|id| host_ids.contains(&id)))
            .map(|h| (h.id.expect("vault host").to_string(), h.name.clone()))
            .collect();
        if hosts.is_empty() {
            self.status_message = Some("Batch run: no hosts selected.".into());
            return;
        }
        self.ops_center.batch = Some(veyhost_ops::runbooks::BatchJob::new(
            Uuid::new_v4().to_string(),
            title,
            command,
            hosts,
        ));
        self.ops_center.batch_ops.clear();
        self.dispatch_next_batch();
    }

    fn dispatch_next_batch(&mut self) {
        use veyhost_ops::runbooks::BatchTargetState;
        loop {
            let Some(batch) = &self.ops_center.batch else {
                return;
            };
            if batch.cancelled {
                return;
            }
            let Some(index) = batch.next_queued() else {
                return;
            };
            let target = batch.targets[index].clone();
            let command = batch.command.clone();
            let Ok(host_id) = target.host_id.parse::<Uuid>() else {
                if let Some(batch) = &mut self.ops_center.batch {
                    batch.finish(index, BatchTargetState::Failed, None, "bad host id".into());
                }
                continue;
            };
            if self.host_read_only(host_id) {
                self.refuse_if_read_only(host_id, "batch run");
                if let Some(batch) = &mut self.ops_center.batch {
                    batch.finish(
                        index,
                        BatchTargetState::Failed,
                        None,
                        "read-only host: refused before any server call".into(),
                    );
                }
                continue;
            }
            let Some(owner) = self.ops_center_owner(host_id) else {
                if let Some(batch) = &mut self.ops_center.batch {
                    batch.finish(
                        index,
                        BatchTargetState::NotConnected,
                        None,
                        "no live session; never auto-connected".into(),
                    );
                }
                continue;
            };
            self.next_ops_op += 1;
            let op = self.next_ops_op;
            if let Some(batch) = &mut self.ops_center.batch {
                batch.targets[index].state = BatchTargetState::Running;
            }
            self.ops_center.batch_ops.insert(op, index);
            if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
                session.snippet_run(op, command);
            }
            return;
        }
    }

    pub(crate) fn batch_owns(&self, op: u64) -> bool {
        self.ops_center.batch_ops.contains_key(&op)
    }

    pub(crate) fn on_batch_done(
        &mut self,
        op: u64,
        result: Result<Box<crate::session::SnippetOutput>, String>,
    ) {
        use veyhost_ops::runbooks::BatchTargetState;
        let Some(index) = self.ops_center.batch_ops.remove(&op) else {
            return;
        };
        let (state, exit, detail) = match result {
            Ok(output) if output.timed_out => (
                BatchTargetState::Failed,
                output.exit_code,
                "timed out".into(),
            ),
            Ok(output) => {
                let first = output
                    .stdout
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .chars()
                    .take(120)
                    .collect::<String>();
                if output.exit_code == Some(0) {
                    (BatchTargetState::Succeeded, output.exit_code, first)
                } else {
                    (
                        BatchTargetState::Failed,
                        output.exit_code,
                        if first.is_empty() {
                            output.stderr.lines().next().unwrap_or_default().to_string()
                        } else {
                            first
                        },
                    )
                }
            }
            Err(message) => (BatchTargetState::Failed, None, message),
        };
        if let Some(batch) = &mut self.ops_center.batch {
            batch.finish(index, state, exit, detail);
            if batch.is_done() {
                self.status_message = Some(format!("Batch {}: {}", batch.title, batch.summary()));
            }
        }
        self.dispatch_next_batch();
    }

    pub(crate) fn cancel_batch(&mut self) {
        if let Some(batch) = &mut self.ops_center.batch {
            batch.cancel();
            self.status_message = Some(format!(
                "Batch {} cancelled: {}",
                batch.title,
                batch.summary()
            ));
        }
    }

    pub(crate) fn toggle_scheduled_run(&mut self, id: &str) {
        if let Some(vault) = &mut self.vault
            && let Some(run) = vault
                .data
                .settings
                .scheduled_runs
                .iter_mut()
                .find(|r| r.id == id)
        {
            run.enabled = !run.enabled;
        }
        self.save_vault();
    }

    pub(crate) fn delete_scheduled_run(&mut self, id: &str) {
        if let Some(vault) = &mut self.vault {
            vault.data.settings.scheduled_runs.retain(|r| r.id != id);
        }
        self.save_vault();
    }

    /// Ticker hook (#26/#28): fire due scheduled runs (checked at
    /// most every 30 s) and collect a finished AI request.
    pub(crate) fn ops_center_tick(&mut self) -> bool {
        let mut changed = false;
        // Collect a finished health check (#27): the result used
        // to be dropped on the floor, leaving "checking…" forever
        // and the flap-damping tracker never fed.
        if let Some((host_id, rx)) = &mut self.ops_center.health_rx {
            match rx.try_recv() {
                Ok(Some(result)) => {
                    let host_id = *host_id;
                    self.ops_center.health_rx = None;
                    let (ok, message) = match result {
                        Ok(message) => (true, message),
                        Err(message) => (false, message),
                    };
                    let event = self
                        .ops_center
                        .health
                        .entry(host_id)
                        .or_default()
                        .record(ok, (!ok).then(|| message.clone()));
                    self.ops_center.health_last.insert(host_id, message);
                    match event {
                        veyhost_ops::health::HealthEvent::WentDown => {
                            self.status_message =
                                Some("Health check: host is down (2 failures).".into());
                        }
                        veyhost_ops::health::HealthEvent::Recovered => {
                            self.status_message = Some("Health check: host recovered.".into());
                        }
                        veyhost_ops::health::HealthEvent::None => {}
                    }
                    changed = true;
                }
                Ok(None) => {}
                Err(_) => {
                    self.ops_center.health_rx = None;
                    changed = true;
                }
            }
        }
        if let Some(rx) = &mut self.ops_center.ai_rx {
            match rx.try_recv() {
                Ok(Some(result)) => {
                    self.ops_center.ai_rx = None;
                    self.ops_center.ai_busy = false;
                    match result {
                        Ok(command) => {
                            self.ops_center.ai_pending =
                                Some(veyhost_ops::ai::PendingAiCommand::new(
                                    command,
                                    self.ops_center.ai_prompt.clone(),
                                ));
                            self.ops_center.ai_error = None;
                        }
                        Err(message) => self.ops_center.ai_error = Some(message),
                    }
                    changed = true;
                }
                Ok(None) => {}
                Err(_) => {
                    self.ops_center.ai_rx = None;
                    self.ops_center.ai_busy = false;
                    self.ops_center.ai_error = Some("AI request was cancelled.".into());
                    changed = true;
                }
            }
        }
        let due_check = self
            .ops_center
            .last_schedule_check
            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(30));
        if due_check && self.vault.is_some() {
            self.ops_center.last_schedule_check = Some(std::time::Instant::now());
            let now = chrono::Utc::now().timestamp();
            let due: Vec<veyhost_store::ScheduledRunSetting> = self
                .vault
                .as_ref()
                .map(|v| {
                    v.data
                        .settings
                        .scheduled_runs
                        .iter()
                        .filter(|run| {
                            veyhost_ops::runbooks::ScheduledRun {
                                id: run.id.clone(),
                                title: run.title.clone(),
                                command: run.command.clone(),
                                host_ids: run.host_ids.clone(),
                                schedule: veyhost_ops::runbooks::Schedule::Interval {
                                    minutes: run.interval_minutes,
                                },
                                enabled: run.enabled,
                                last_run_unix: run.last_run_unix,
                            }
                            .is_due(now, run.created_unix)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            for run in due {
                if self.ops_center.batch.as_ref().is_some_and(|b| !b.is_done()) {
                    break;
                }
                if let Some(vault) = &mut self.vault
                    && let Some(stored) = vault
                        .data
                        .settings
                        .scheduled_runs
                        .iter_mut()
                        .find(|r| r.id == run.id)
                {
                    stored.last_run_unix = Some(now);
                }
                self.save_vault();
                let host_ids: Vec<Uuid> = run
                    .host_ids
                    .iter()
                    .filter_map(|id| id.parse().ok())
                    .collect();
                self.status_message = Some(format!("Scheduled run {} firing", run.title));
                self.start_batch(run.title, run.command, host_ids);
                changed = true;
            }
        }
        changed
    }

    /// Open a Telnet/serial/Mosh session tab (#31).
    pub(crate) fn open_protocol_session<F>(&mut self, spawn: F)
    where
        F: FnOnce(
            u64,
            u32,
            u32,
            futures::channel::mpsc::UnboundedSender<crate::session::SessionEvent>,
        ) -> crate::session::TermSession,
    {
        let (cols, rows) = self
            .active_session()
            .map(|s| (s.term.cols() as u32, s.term.rows() as u32))
            .unwrap_or((100, 30));
        let id = self.next_session_id;
        self.next_session_id += 1;
        let session = spawn(id, cols, rows, self.session_event_tx.clone());
        let name = session.host_name.clone();
        self.term_sessions.push(session);
        self.nav = 0;
        self.main_view = crate::shell::MainView::Workspace;
        self.tab = crate::shell::Tab::Terminal;
        self.show_session(id);
        self.status_message = Some(format!("{name} session opened"));
    }

    /// Client-side health check (#27): TCP to the SSH port plus
    /// a plain-HTTP probe on port 80, flap-damped by the tracker.
    pub(crate) fn run_health_check(&mut self, host_id: Uuid) {
        let Some(host) = self.hosts().iter().find(|h| h.id == Some(host_id)).cloned() else {
            return;
        };
        let (address, port) = (host.address.clone(), host.port);
        let (tx, rx) = futures::channel::oneshot::channel();
        self.ops_center.health_rx = Some((host_id, rx));
        self.ops_center
            .health_last
            .insert(host_id, "checking…".into());
        crate::session::runtime().spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let result = async {
                let tcp = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::net::TcpStream::connect((address.as_str(), port)),
                )
                .await;
                match tcp {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(format!("TCP {address}:{port} failed: {e}")),
                    Err(_) => return Err(format!("TCP {address}:{port} timed out")),
                }
                let mut http = String::from("HTTP not checked");
                if let Ok(Ok(mut stream)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::net::TcpStream::connect((address.as_str(), 80)),
                )
                .await
                {
                    if let Ok(probe) = veyhost_ops::health::build_http_probe(&address, "/") {
                        let _ = stream.write_all(probe.as_bytes()).await;
                        let mut buf = [0u8; 512];
                        if let Ok(Ok(n)) = tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            stream.read(&mut buf),
                        )
                        .await
                        {
                            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                            http = match veyhost_ops::health::http_probe_ok(&head) {
                                Some(true) => "HTTP up".into(),
                                Some(false) => "HTTP responding with an error status".into(),
                                None => "HTTP response unrecognized".into(),
                            };
                        }
                    }
                }
                Ok(format!("SSH port reachable · {http}"))
            }
            .await;
            let _ = tx.send(result);
        });
    }

    /// BYOK AI command generation (#28): the key goes only to the
    /// endpoint the user configured; the result is inert until
    /// the user confirms it in the Automation section.
    pub(crate) fn request_ai_command(
        &mut self,
        base_url: String,
        model: String,
        api_key: String,
        prompt: String,
    ) -> Result<(), String> {
        let endpoint = veyhost_ops::ai::AiEndpoint {
            base_url: base_url.trim().to_string(),
            model: model.trim().to_string(),
        };
        endpoint.validate()?;
        if prompt.trim().is_empty() {
            return Err("Describe what the command should do.".into());
        }
        if let Some(vault) = &mut self.vault {
            vault.data.settings.ai_base_url = Some(endpoint.base_url.clone());
            vault.data.settings.ai_model = Some(endpoint.model.clone());
            if !api_key.trim().is_empty() {
                vault.data.settings.ai_api_key = Some(api_key.trim().to_string());
            }
        }
        self.save_vault();
        let key = if api_key.trim().is_empty() {
            self.vault
                .as_ref()
                .and_then(|v| v.data.settings.ai_api_key.clone())
                .unwrap_or_default()
        } else {
            api_key.trim().to_string()
        };
        let url = endpoint.chat_completions_url();
        let body = veyhost_ops::ai::build_chat_request(&endpoint, &prompt, None);
        let (tx, rx) = futures::channel::oneshot::channel();
        self.ops_center.ai_rx = Some(rx);
        self.ops_center.ai_busy = true;
        self.ops_center.ai_error = None;
        self.ops_center.ai_prompt = prompt;
        crate::session::runtime().spawn(async move {
            let result = async {
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(60))
                    .build()
                    .map_err(|e| e.to_string())?;
                let mut request = client.post(&url).json(&body);
                if !key.is_empty() {
                    request = request.bearer_auth(&key);
                }
                let response = request.send().await.map_err(|e| e.to_string())?;
                let status = response.status();
                let value: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
                if !status.is_success() {
                    return Err(value
                        .pointer("/error/message")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("AI endpoint returned {status}")));
                }
                veyhost_ops::ai::parse_chat_response(&value)
            }
            .await;
            let _ = tx.send(result);
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_tree_indents_and_shares() {
        let entries = vec![
            veyhost_ops::file_tools::DiskUsageEntry {
                bytes: 1000,
                path: "/var".into(),
            },
            veyhost_ops::file_tools::DiskUsageEntry {
                bytes: 600,
                path: "/var/log".into(),
            },
            veyhost_ops::file_tools::DiskUsageEntry {
                bytes: 300,
                path: "/var/log/app".into(),
            },
        ];
        let rows = disk_tree_rows("/var", &entries);
        assert_eq!(rows[0].0, 0);
        assert_eq!(rows[1], (1, "log".into(), 600, 0.6));
        assert_eq!(rows[2].0, 2);
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_bytes(42), "42 B");
    }
}
