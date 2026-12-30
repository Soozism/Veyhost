//! Fleet surfaces (issues #105-#114): persistent local history +
//! incident timeline, multi-host exceptions, why-slow, capacity,
//! config drift, security posture, reactive runbooks and the
//! read-only AI context pack. Pure logic lives in
//! `veyhost_monitor::fleet`; this module owns app state, the local
//! store file and rendering into the existing Hosts/Monitor pages.
//! Nothing here installs anything on a server: the probe is one
//! read-only exec script, history/incidents stay in the data dir
//! and are never synced.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use gpui::{Context, Div, FontWeight, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_monitor::fleet::{
    AlertThresholds, DriftKind, FleetException, FleetProbe, FleetStore, HostHealth, Incident,
    IncidentKind, RunbookStep, RunbookStepState, capacity_report, config_drift, context_pack,
    fleet_exceptions, runbook_for_exception, security_posture, why_slow,
};

use crate::components::*;
use crate::monitor::MonitorState;
use crate::session::{SessionState, SnippetOutput};
use crate::shell::{HostInfo, Shell};
use crate::theme::*;

pub(crate) struct FleetUi {
    pub store: FleetStore,
    pub store_path: PathBuf,
    last_save: Option<Instant>,
    pub probes: HashMap<Uuid, FleetProbe>,
    pub probe_errors: HashMap<Uuid, String>,
    probe_pending: HashMap<Uuid, u64>,
    pub runbooks: HashMap<Uuid, Vec<RunbookStep>>,
    pub runbook_output: HashMap<Uuid, String>,
    runbook_pending: HashMap<u64, (Uuid, usize)>,
    drift_seen: HashMap<Uuid, String>,
}

impl FleetUi {
    pub fn load_in(data_dir: &std::path::Path) -> Self {
        let store_path = data_dir.join("fleet-history.json");
        Self {
            store: FleetStore::load(&store_path),
            store_path,
            last_save: None,
            probes: HashMap::new(),
            probe_errors: HashMap::new(),
            probe_pending: HashMap::new(),
            runbooks: HashMap::new(),
            runbook_output: HashMap::new(),
            runbook_pending: HashMap::new(),
            drift_seen: HashMap::new(),
        }
    }
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Shell {
    pub(crate) fn host_name(&self, host_id: Uuid) -> String {
        self.vault
            .as_ref()
            .and_then(|v| v.data.host(host_id))
            .map(|h| h.name.clone())
            .unwrap_or_else(|| "host".into())
    }

    /// Persist history/incidents/baselines locally, throttled:
    /// samples arrive every 2 s, the file is written at most once
    /// a minute (or immediately when `force`, e.g. an incident).
    pub(crate) fn save_fleet(&mut self, force: bool) {
        if !force
            && self
                .fleet
                .last_save
                .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        for (host_id, points) in &self.host_history {
            self.fleet
                .store
                .history
                .insert(host_id.to_string(), points.clone());
        }
        let path = self.fleet.store_path.clone();
        if self.fleet.store.save(&path, now_unix()).is_ok() {
            self.fleet.last_save = Some(Instant::now());
        }
    }

    /// Desktop notification for a fired/resolved alert (issue
    /// #13): exactly one per crossing because the engine fires
    /// once; the tag makes a resolve replace the firing notice
    /// where the platform supports it.
    pub(crate) fn notify_alert(
        &self,
        event: &veyhost_monitor::fleet::AlertEvent,
        cx: &mut gpui::Context<Self>,
    ) {
        cx.show_system_notification(gpui::SystemNotification {
            tag: format!("veyhost-alert-{}-{:?}", event.host, event.kind).into(),
            title: if event.firing {
                format!("Veyhost alert — {}", event.host).into()
            } else {
                format!("Veyhost alert resolved — {}", event.host).into()
            },
            body: event.message.clone().into(),
            actions: Vec::new(),
        });
    }

    /// Service-down / container-restarting flag alerts (issue
    /// #13), evaluated when those snapshots refresh. Only
    /// evaluates a flag whose data has actually loaded, so a
    /// never-opened tab cannot resolve a real alert.
    pub(crate) fn evaluate_flag_alerts(&mut self, host_id: Uuid, cx: &mut gpui::Context<Self>) {
        let Some(host_name) = self
            .vault
            .as_ref()
            .and_then(|v| v.data.host(host_id))
            .map(|h| h.name.clone())
        else {
            return;
        };
        let mut events = Vec::new();
        if let Some(snapshot) = self
            .ops
            .get(&host_id)
            .and_then(|ops| ops.services.snapshot.as_ref())
        {
            let failed: Vec<&str> = snapshot
                .services
                .iter()
                .filter(|s| s.active == "failed" || s.sub == "failed")
                .map(|s| s.name.as_str())
                .collect();
            if let Some(event) = self.alert_engine.evaluate_flag(
                &host_name,
                veyhost_monitor::fleet::AlertKind::ServiceDown,
                !failed.is_empty(),
                &format!("{}: failed service(s): {}", host_name, failed.join(", ")),
            ) {
                events.push(event);
            }
        }
        if let Some(snapshot) = self
            .docker
            .get(&host_id)
            .and_then(|docker| docker.snapshot.as_ref())
        {
            let restarting: Vec<&str> = snapshot
                .containers
                .iter()
                .filter(|c| c.state == veyhost_docker::ContainerState::Restarting)
                .map(|c| c.name.as_str())
                .collect();
            if let Some(event) = self.alert_engine.evaluate_flag(
                &host_name,
                veyhost_monitor::fleet::AlertKind::ContainerRestarting,
                !restarting.is_empty(),
                &format!(
                    "{}: restarting container(s): {}",
                    host_name,
                    restarting.join(", ")
                ),
            ) {
                events.push(event);
            }
        }
        for event in events {
            self.status_message = Some(event.message.clone());
            self.notify_alert(&event, cx);
            self.record_incident(
                &host_name,
                if event.firing {
                    IncidentKind::AlertFired
                } else {
                    IncidentKind::AlertResolved
                },
                event.message,
                "monitor",
            );
        }
    }

    pub(crate) fn record_incident(
        &mut self,
        host: &str,
        kind: IncidentKind,
        summary: String,
        link: &str,
    ) {
        if self.fleet.store.record_incident(Incident {
            unix_s: now_unix(),
            host: host.to_string(),
            kind,
            summary,
            link: link.to_string(),
        }) {
            self.save_fleet(true);
        }
    }

    /// Health for every host with a monitor snapshot, enriched
    /// with failed services / restarting containers when those
    /// pages have data (#108 — previously always empty).
    pub(crate) fn fleet_health(&self) -> Vec<(Uuid, HostHealth)> {
        self.monitors
            .iter()
            .filter_map(|(host_id, monitor)| {
                let snapshot = monitor.snapshot.as_ref()?;
                let name = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.data.host(*host_id))
                    .map(|h| h.name.clone())?;
                let failed_services = self
                    .ops
                    .get(host_id)
                    .and_then(|ops| ops.services.snapshot.as_ref())
                    .map(|snap| {
                        snap.services
                            .iter()
                            .filter(|s| s.active == "failed" || s.sub == "failed")
                            .map(|s| s.name.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                let restarting_containers = self
                    .docker
                    .get(host_id)
                    .and_then(|docker| docker.snapshot.as_ref())
                    .map(|snap| {
                        snap.containers
                            .iter()
                            .filter(|c| c.state == veyhost_docker::ContainerState::Restarting)
                            .map(|c| c.name.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                Some((
                    *host_id,
                    HostHealth {
                        host: name,
                        reachable: monitor.state == MonitorState::Live,
                        cpu_percent: snapshot.cpu_percent,
                        memory_percent: snapshot.mem.used_percent(),
                        disk_percent: snapshot
                            .headline_filesystem()
                            .map(|fs| fs.used_percent())
                            .unwrap_or(0.0),
                        failed_services,
                        restarting_containers,
                        cert_days_left: None,
                        disk_full_eta_unix: self
                            .host_history
                            .get(host_id)
                            .and_then(|h| veyhost_monitor::fleet::disk_full_eta_unix(h)),
                    },
                ))
            })
            .collect()
    }

    pub(crate) fn fleet_exceptions_now(&self) -> Vec<FleetException> {
        self.fleet_exceptions_for(&self.fleet_health())
    }

    /// Exceptions for an already-computed health list: the hosts
    /// page renders health and exceptions in the same frame and
    /// used to recompute health (service/container scans, disk
    /// ETA over history) just to derive the exceptions.
    pub(crate) fn fleet_exceptions_for(
        &self,
        health: &[(Uuid, HostHealth)],
    ) -> Vec<FleetException> {
        let health: Vec<HostHealth> = health.iter().map(|(_, h)| h.clone()).collect();
        fleet_exceptions(
            &health,
            &AlertThresholds {
                cpu_percent: f64::from(self.alert_cpu_percent),
                memory_percent: f64::from(self.alert_memory_percent),
                disk_percent: f64::from(self.alert_disk_percent),
                hysteresis_percent: 5.0,
            },
            now_unix(),
        )
    }

    // ---------- probe (#111/#114) ----------

    pub(crate) fn request_fleet_probe(&mut self, host_id: Uuid) {
        if self.fleet.probe_pending.contains_key(&host_id) {
            return;
        }
        let Some(session) = self
            .term_sessions
            .iter()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
        else {
            return;
        };
        self.next_ops_op += 1;
        let op = self.next_ops_op;
        session.fleet_probe(op);
        self.fleet.probe_pending.insert(host_id, op);
    }

    pub(crate) fn on_fleet_probe(
        &mut self,
        host_id: Uuid,
        op: u64,
        result: Result<Box<FleetProbe>, String>,
    ) {
        if self.fleet.probe_pending.get(&host_id) != Some(&op) {
            return;
        }
        self.fleet.probe_pending.remove(&host_id);
        match result {
            Ok(probe) => {
                self.fleet.probe_errors.remove(&host_id);
                let key = host_id.to_string();
                match self.fleet.store.config_baselines.get(&key) {
                    None => {
                        self.fleet
                            .store
                            .config_baselines
                            .insert(key, probe.fingerprints.clone());
                        self.save_fleet(true);
                    }
                    Some(baseline) => {
                        let drift = config_drift(baseline, &probe.fingerprints);
                        if !drift.is_empty() {
                            let signature = drift
                                .iter()
                                .map(|d| format!("{:?}:{}", d.kind, d.path))
                                .collect::<Vec<_>>()
                                .join(",");
                            if self.fleet.drift_seen.get(&host_id) != Some(&signature) {
                                self.fleet.drift_seen.insert(host_id, signature);
                                let host = self.host_name(host_id);
                                let paths = drift
                                    .iter()
                                    .map(|d| d.path.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                self.record_incident(
                                    &host,
                                    IncidentKind::ConfigDrift,
                                    format!("{host}: config drift in {paths}"),
                                    "monitor",
                                );
                            }
                        }
                    }
                }
                self.fleet.probes.insert(host_id, *probe);
            }
            Err(message) => {
                self.fleet.probe_errors.insert(host_id, message);
            }
        }
    }

    pub(crate) fn accept_config_baseline(&mut self, host_id: Uuid) {
        if let Some(probe) = self.fleet.probes.get(&host_id) {
            self.fleet
                .store
                .config_baselines
                .insert(host_id.to_string(), probe.fingerprints.clone());
            self.fleet.drift_seen.remove(&host_id);
            self.save_fleet(true);
            self.status_message = Some("Config baseline updated".into());
        }
    }

    // ---------- runbooks (#113) ----------

    pub(crate) fn generate_runbook(&mut self, host_id: Uuid) {
        let host = self.host_name(host_id);
        let steps: Vec<RunbookStep> = self
            .fleet_exceptions_now()
            .iter()
            .filter(|e| e.host == host)
            .flat_map(runbook_for_exception)
            .collect();
        if steps.is_empty() {
            self.status_message =
                Some("No runbook steps for this host's current exceptions".into());
        }
        self.fleet.runbooks.insert(host_id, steps);
        self.fleet.runbook_output.remove(&host_id);
    }

    pub(crate) fn runbook_step_action(&mut self, host_id: Uuid, index: usize, action: &str) {
        match action {
            "approve" => {
                if let Some(step) = self
                    .fleet
                    .runbooks
                    .get_mut(&host_id)
                    .and_then(|steps| steps.get_mut(index))
                {
                    step.approve();
                }
            }
            "reject" => {
                if let Some(step) = self
                    .fleet
                    .runbooks
                    .get_mut(&host_id)
                    .and_then(|steps| steps.get_mut(index))
                {
                    step.reject();
                }
            }
            "run" => {
                let command = self
                    .fleet
                    .runbooks
                    .get_mut(&host_id)
                    .and_then(|steps| steps.get_mut(index))
                    .and_then(|step| step.begin_run().then(|| step.command.clone()));
                let Some(command) = command else {
                    self.status_message = Some("Approve the runbook step before running it".into());
                    return;
                };
                let Some(session) = self.term_sessions.iter().find(|s| {
                    s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected
                }) else {
                    self.status_message = Some("Not connected — runbook step not run".into());
                    return;
                };
                self.next_ops_op += 1;
                let op = self.next_ops_op;
                session.snippet_run(op, command);
                self.fleet.runbook_pending.insert(op, (host_id, index));
                self.fleet.runbook_output.insert(host_id, "Running…".into());
            }
            _ => {}
        }
    }

    pub(crate) fn runbook_owns(&self, op: u64) -> bool {
        self.fleet.runbook_pending.contains_key(&op)
    }

    pub(crate) fn on_runbook_done(
        &mut self,
        op: u64,
        result: Result<Box<SnippetOutput>, String>,
    ) -> bool {
        let Some((host_id, _index)) = self.fleet.runbook_pending.remove(&op) else {
            return false;
        };
        let text = match result {
            Ok(output) => {
                let mut text = output.stdout.trim().to_string();
                if !output.stderr.trim().is_empty() {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(output.stderr.trim());
                }
                if text.is_empty() {
                    text = format!("(no output, exit {:?})", output.exit_code);
                }
                text.chars().take(4000).collect()
            }
            Err(message) => message,
        };
        self.fleet.runbook_output.insert(host_id, text);
        true
    }

    // ---------- safe ops preflight (#110) ----------

    // host_read_only: canonical definition in shell.rs (#103).

    pub(crate) fn preflight_text(
        &self,
        host_id: Uuid,
        action: &str,
        dependents: &[String],
    ) -> String {
        let snapshot_taken = self
            .fleet
            .store
            .config_baselines
            .contains_key(&host_id.to_string());
        let preflight = veyhost_monitor::fleet::safe_ops_preflight(
            self.host_read_only(host_id),
            action,
            dependents,
            snapshot_taken,
        );
        let mut text = String::new();
        for warning in &preflight.warnings {
            text.push_str(&format!("\n⚠ {warning}"));
        }
        if let Some(rollback) = &preflight.rollback {
            text.push_str(&format!("\nRollback: {rollback}."));
        }
        text
    }

    // ---------- rendering ----------

    fn fleet_line(label: &str, value: String, color: u32) -> Div {
        div()
            .flex()
            .items_start()
            .gap_2()
            .text_size(px(scaled(type_scale::BODY)))
            .child(
                div()
                    .w(px(110.))
                    .flex_shrink_0()
                    .text_color(rgb(text_muted()))
                    .child(label.to_string()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .text_color(rgb(color))
                    .child(value),
            )
    }

    /// Monitor-page fleet card (#107/#111/#112/#113/#114).
    pub(crate) fn fleet_card(&self, cx: &mut Context<Self>, host: &HostInfo) -> Option<Div> {
        let host_id = host.id?;
        let monitor = self.monitors.get(&host_id)?;
        let snapshot = monitor.snapshot.as_ref()?;
        let history: &[veyhost_monitor::fleet::StoredPoint] = self
            .host_history
            .get(&host_id)
            .map(|points| {
                let start = points.len().saturating_sub(720);
                &points[start..]
            })
            .unwrap_or(&[]);

        let mut card = card().flex().flex_col().gap_2().px_4().py_3().child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(icon(IconName::Activity, 15., text_secondary()))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(scaled(type_scale::BODY_STRONG)))
                        .child("Fleet insights"),
                )
                .child(div().flex_1())
                .child(
                    tool_button("fleet-probe-refresh", IconName::RefreshCw, "Re-probe").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.request_fleet_probe(host_id);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    tool_button("fleet-copy-pack", IconName::Copy, "Copy AI context pack")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(monitor) = this.monitors.get(&host_id)
                                && let Some(snapshot) = &monitor.snapshot
                            {
                                let pack = context_pack(
                                    &this.host_name(host_id),
                                    snapshot,
                                    &this.fleet_exceptions_now(),
                                );
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(pack));
                                this.status_message = Some(
                                    "Read-only AI context pack copied (no credentials)".into(),
                                );
                            }
                            cx.notify();
                        })),
                ),
        );

        let report = why_slow(snapshot, history);
        let evidence = if report.evidence.is_empty() {
            String::new()
        } else {
            format!(" — {}", report.evidence.join("; "))
        };
        card = card.child(Self::fleet_line(
            "Why slow?",
            format!("{}{evidence}", report.suspect),
            text(),
        ));

        let capacity = match capacity_report(history, now_unix()) {
            Some(report) => match (report.eta_unix, report.days_left) {
                (Some(eta), Some(days)) => format!(
                    "disk {:.0}% · {:+.2}%/day · forecast full in ~{days} days ({})",
                    report.current_percent,
                    report.growth_percent_per_day,
                    chrono::DateTime::from_timestamp(eta, 0)
                        .map(|t| t.format("%Y-%m-%d").to_string())
                        .unwrap_or_default()
                ),
                _ => format!(
                    "disk {:.0}% · {:+.2}%/day · no full-date forecast (flat or too far out)",
                    report.current_percent, report.growth_percent_per_day
                ),
            },
            None => "not enough local history yet for a forecast".into(),
        };
        card = card.child(Self::fleet_line("Capacity", capacity, text_secondary()));

        if let Some(error) = self.fleet.probe_errors.get(&host_id) {
            card = card.child(Self::fleet_line(
                "Posture",
                format!("probe failed: {error}"),
                warning(),
            ));
        } else if let Some(probe) = self.fleet.probes.get(&host_id) {
            let mut facts = probe.facts.clone();
            if facts.firewall_active.is_none()
                && let Some(ops) = self.ops.get(&host_id)
                && let Some(network) = &ops.network.snapshot
            {
                facts.firewall_active = network.firewalls.iter().find_map(|status| {
                    use veyhost_ops::network::FirewallStatus as F;
                    match status {
                        F::Ufw { active, .. } => Some(*active),
                        F::Firewalld { running } => Some(*running),
                        F::Nftables { rules, .. } | F::Iptables { rules, .. } => Some(*rules > 0),
                        F::NoneDetected => Some(false),
                        F::NoPermission { .. } | F::Unknown { .. } => None,
                    }
                });
            }
            let posture = security_posture(&facts);
            let mut text = format!("score {}/100", posture.score);
            if !posture.findings.is_empty() {
                text.push_str(&format!(" · {}", posture.findings.join("; ")));
            }
            if !posture.unknown.is_empty() {
                text.push_str(&format!(" · unknown: {}", posture.unknown.join(", ")));
            }
            card = card.child(Self::fleet_line(
                "Posture",
                text,
                if posture.score >= 80 {
                    success()
                } else if posture.score >= 50 {
                    warning()
                } else {
                    danger()
                },
            ));

            let baseline = self.fleet.store.config_baselines.get(&host_id.to_string());
            match baseline {
                Some(baseline) => {
                    let drift = config_drift(baseline, &probe.fingerprints);
                    if drift.is_empty() {
                        card = card.child(Self::fleet_line(
                            "Config drift",
                            format!("none ({} files tracked)", baseline.len()),
                            success(),
                        ));
                    } else {
                        let text = drift
                            .iter()
                            .map(|d| {
                                let kind = match d.kind {
                                    DriftKind::Changed => "changed",
                                    DriftKind::Added => "added",
                                    DriftKind::Removed => "removed",
                                };
                                format!("{kind}: {}", d.path)
                            })
                            .collect::<Vec<_>>()
                            .join("; ");
                        card = card
                            .child(Self::fleet_line("Config drift", text, warning()))
                            .child(
                                div().flex().child(
                                    tool_button(
                                        "fleet-accept-baseline",
                                        IconName::Check,
                                        "Accept as new baseline",
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.accept_config_baseline(host_id);
                                            cx.notify();
                                        },
                                    )),
                                ),
                            );
                    }
                }
                None => {
                    card = card.child(Self::fleet_line(
                        "Config drift",
                        "baseline recorded on first probe".into(),
                        text_muted(),
                    ));
                }
            }
        } else {
            card = card.child(Self::fleet_line(
                "Posture",
                "probe pending — runs once per connection".into(),
                text_muted(),
            ));
        }

        let mine: Vec<FleetException> = self
            .fleet_exceptions_now()
            .into_iter()
            .filter(|e| e.host == host.name)
            .collect();
        if !mine.is_empty() {
            let mut row = div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(chip("Exceptions", warning()));
            for exception in &mine {
                row = row.child(chip(
                    exception.message.clone(),
                    if exception.severity >= 3 {
                        danger()
                    } else {
                        warning()
                    },
                ));
            }
            row = row.child(
                tool_button("fleet-runbook-generate", IconName::ListChecks, "Runbook").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.generate_runbook(host_id);
                        cx.notify();
                    }),
                ),
            );
            card = card.child(row);
        }
        if let Some(steps) = self.fleet.runbooks.get(&host_id) {
            for (index, step) in steps.iter().enumerate() {
                let state = match step.state {
                    RunbookStepState::PendingApproval => "pending approval",
                    RunbookStepState::Approved => "approved",
                    RunbookStepState::Rejected => "rejected",
                    RunbookStepState::Done => "done",
                    RunbookStepState::Failed => "failed",
                };
                let mut row = div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(scaled(type_scale::BODY)))
                    .child(chip(state, text_muted()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .child(format!("{} — {}", step.title, step.command)),
                    );
                if step.state == RunbookStepState::PendingApproval {
                    row = row
                        .child(
                            tool_button(
                                ("fleet-runbook-approve", index),
                                IconName::Check,
                                "Approve",
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.runbook_step_action(host_id, index, "approve");
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            tool_button(("fleet-runbook-reject", index), IconName::X, "Reject")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.runbook_step_action(host_id, index, "reject");
                                    cx.notify();
                                })),
                        );
                }
                if step.state == RunbookStepState::Approved {
                    row = row.child(
                        tool_button(("fleet-runbook-run", index), IconName::Play, "Run").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.runbook_step_action(host_id, index, "run");
                                cx.notify();
                            }),
                        ),
                    );
                }
                card = card.child(row);
            }
            if let Some(output) = self.fleet.runbook_output.get(&host_id) {
                card = card.child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(surface()))
                        .font_family(MONO_FONT)
                        .text_size(px(11.5))
                        .text_color(rgb(text_secondary()))
                        .child(output.clone()),
                );
            }
        }

        Some(card)
    }

    /// Hosts-page incident timeline (#106), newest first.
    pub(crate) fn incident_timeline_card(&self) -> Option<Div> {
        if self.fleet.store.incidents.is_empty() {
            return None;
        }
        let mut card = card()
            .flex()
            .flex_col()
            .gap_1()
            .mx_5()
            .mb_3()
            .px_4()
            .py_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(IconName::Clock, 15., text_secondary()))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(scaled(type_scale::BODY_STRONG)))
                            .child("Incident timeline"),
                    )
                    .child(chip(
                        format!("{} recorded", self.fleet.store.incidents.len()),
                        text_muted(),
                    )),
            );
        for incident in self.fleet.store.incidents.iter().take(10) {
            let when = chrono::DateTime::from_timestamp(incident.unix_s, 0)
                .map(|t| {
                    t.with_timezone(&chrono::Local)
                        .format("%m-%d %H:%M")
                        .to_string()
                })
                .unwrap_or_default();
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(scaled(type_scale::BODY)))
                    .child(
                        div()
                            .w(px(86.))
                            .flex_shrink_0()
                            .text_color(rgb(text_muted()))
                            .child(when),
                    )
                    .child(chip(format!("{:?}", incident.kind), info()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .child(incident.summary.clone()),
                    )
                    .child(
                        div()
                            .text_color(rgb(text_faint()))
                            .child(incident.link.clone()),
                    ),
            );
        }
        Some(card)
    }
}
