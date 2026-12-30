//! Fleet-level logic over per-host snapshots (audit section 3,
//! original ideas 1-10): threshold alerts with hysteresis,
//! persistent downsampled history, exception dashboard, capacity
//! forecast, incident timeline, "why did it slow down", port map,
//! config drift, security posture, safe-ops preflight, fleet log
//! search, reactive runbooks and a read-only AI context pack.
//!
//! Everything here is pure and local: inputs are snapshots/values
//! the app already collected agentlessly; nothing is installed on
//! servers and no history leaves the device.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::collector::{HistoryPoint, ProcessInfo, Snapshot};

// ---------- alerts ----------

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AlertThresholds {
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub disk_percent: f64,
    /// Clear margin below the threshold before an alert resolves,
    /// so a value hovering at the line does not flap notifications.
    pub hysteresis_percent: f64,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cpu_percent: 90.0,
            memory_percent: 90.0,
            disk_percent: 85.0,
            hysteresis_percent: 5.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Cpu,
    Memory,
    Disk,
    ServiceDown,
    ContainerRestarting,
    HostUnreachable,
    CertificateExpiring,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub host: String,
    pub kind: AlertKind,
    /// True = firing now, false = resolved.
    pub firing: bool,
    pub value_percent: Option<f64>,
    pub message: String,
}

/// Stateful per-host alert evaluation: fires exactly once when a
/// threshold is crossed and once when it clears (issue #13
/// acceptance), instead of notifying every sample.
#[derive(Debug, Default)]
pub struct AlertEngine {
    active: BTreeMap<(String, AlertKind), ()>,
}

impl AlertEngine {
    pub fn evaluate(
        &mut self,
        host: &str,
        snapshot: &Snapshot,
        thresholds: &AlertThresholds,
    ) -> Vec<AlertEvent> {
        let mut events = Vec::new();
        let checks = [
            (
                AlertKind::Cpu,
                snapshot.cpu_percent,
                thresholds.cpu_percent,
                "CPU",
            ),
            (
                AlertKind::Memory,
                Some(snapshot.mem.used_percent()),
                thresholds.memory_percent,
                "Memory",
            ),
            (
                AlertKind::Disk,
                snapshot.headline_filesystem().map(|fs| fs.used_percent()),
                thresholds.disk_percent,
                "Disk",
            ),
        ];
        for (kind, value, limit, label) in checks {
            let Some(value) = value else { continue };
            let key = (host.to_string(), kind);
            let is_active = self.active.contains_key(&key);
            if !is_active && value >= limit {
                self.active.insert(key, ());
                events.push(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: true,
                    value_percent: Some(value),
                    message: format!("{host}: {label} at {value:.0}% (limit {limit:.0}%)"),
                });
            } else if is_active && value < limit - thresholds.hysteresis_percent {
                self.active.remove(&key);
                events.push(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: false,
                    value_percent: Some(value),
                    message: format!("{host}: {label} back to {value:.0}%"),
                });
            }
        }
        events
    }

    /// Boolean conditions (service down, container restarting,
    /// unreachable, cert expiring) with the same fire-once rule.
    pub fn evaluate_flag(
        &mut self,
        host: &str,
        kind: AlertKind,
        condition: bool,
        message: &str,
    ) -> Option<AlertEvent> {
        let key = (host.to_string(), kind);
        match (condition, self.active.contains_key(&key)) {
            (true, false) => {
                self.active.insert(key, ());
                Some(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: true,
                    value_percent: None,
                    message: message.into(),
                })
            }
            (false, true) => {
                self.active.remove(&key);
                Some(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: false,
                    value_percent: None,
                    message: format!("{host}: resolved"),
                })
            }
            _ => None,
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }
}

// ---------- persistent history ----------

/// One downsampled, persistable history point (local file/vault,
/// never synced by default). Timestamps are Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StoredPoint {
    pub unix_s: i64,
    pub cpu_percent: Option<f64>,
    pub memory_percent: f64,
    pub disk_percent: f64,
    pub load_per_core: f64,
}

impl StoredPoint {
    pub fn from_history(unix_s: i64, point: &HistoryPoint) -> Self {
        Self {
            unix_s,
            cpu_percent: point.cpu.map(|f| f * 100.0),
            memory_percent: point.memory * 100.0,
            disk_percent: point.disk * 100.0,
            load_per_core: point.load_per_core,
        }
    }
}

/// Keep at most one point per `bucket_s`, averaging each bucket, and
/// drop points older than `retention_s`. Bounds local history size
/// (e.g. 60 s buckets x 7 days = ~10k points/host).
pub fn downsample(
    points: &[StoredPoint],
    bucket_s: i64,
    retention_s: i64,
    now_unix_s: i64,
) -> Vec<StoredPoint> {
    let mut buckets: BTreeMap<i64, Vec<&StoredPoint>> = BTreeMap::new();
    for point in points {
        if now_unix_s - point.unix_s > retention_s {
            continue;
        }
        let bucket = point.unix_s.div_euclid(bucket_s.max(1)) * bucket_s.max(1);
        buckets.entry(bucket).or_default().push(point);
    }
    buckets
        .into_iter()
        .map(|(unix_s, group)| {
            let n = group.len() as f64;
            let cpu: Vec<f64> = group.iter().filter_map(|p| p.cpu_percent).collect();
            StoredPoint {
                unix_s,
                cpu_percent: if cpu.is_empty() {
                    None
                } else {
                    Some(cpu.iter().sum::<f64>() / cpu.len() as f64)
                },
                memory_percent: group.iter().map(|p| p.memory_percent).sum::<f64>() / n,
                disk_percent: group.iter().map(|p| p.disk_percent).sum::<f64>() / n,
                load_per_core: group.iter().map(|p| p.load_per_core).sum::<f64>() / n,
            }
        })
        .collect()
}

// ---------- capacity forecast ----------

/// Linear-regression forecast of when disk usage reaches 100%,
/// from stored history. `None` when usage is flat/falling or there
/// is too little data — never a fabricated date.
pub fn disk_full_eta_unix(points: &[StoredPoint]) -> Option<i64> {
    if points.len() < 3 {
        return None;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().map(|p| p.unix_s as f64).sum::<f64>() / n;
    let mean_y = points.iter().map(|p| p.disk_percent).sum::<f64>() / n;
    let (mut num, mut den) = (0.0, 0.0);
    for p in points {
        let dx = p.unix_s as f64 - mean_x;
        num += dx * (p.disk_percent - mean_y);
        den += dx * dx;
    }
    if den == 0.0 {
        return None;
    }
    let slope = num / den; // percent per second
    if slope <= 1e-9 {
        return None;
    }
    let last = points.iter().max_by_key(|p| p.unix_s)?;
    if last.disk_percent >= 100.0 {
        return Some(last.unix_s);
    }
    let seconds_left = (100.0 - last.disk_percent) / slope;
    if seconds_left > 10.0 * 365.25 * 86_400.0 {
        return None; // beyond a decade: not actionable, don't claim it
    }
    Some(last.unix_s + seconds_left as i64)
}

// ---------- fleet exceptions ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostHealth {
    pub host: String,
    pub reachable: bool,
    pub cpu_percent: Option<f64>,
    pub memory_percent: f64,
    pub disk_percent: f64,
    pub failed_services: Vec<String>,
    pub restarting_containers: Vec<String>,
    /// Days until the soonest certificate expires, if known.
    pub cert_days_left: Option<i64>,
    pub disk_full_eta_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetException {
    pub host: String,
    pub severity: u8, // 0 info .. 3 critical
    pub message: String,
}

/// Only the abnormal hosts (idea 4): a healthy fleet yields an
/// empty list, which is the point of the dashboard.
pub fn fleet_exceptions(
    hosts: &[HostHealth],
    thresholds: &AlertThresholds,
    now_unix_s: i64,
) -> Vec<FleetException> {
    let mut out = Vec::new();
    for host in hosts {
        if !host.reachable {
            out.push(FleetException {
                host: host.host.clone(),
                severity: 3,
                message: "unreachable".into(),
            });
            continue;
        }
        if host.disk_percent >= thresholds.disk_percent {
            out.push(FleetException {
                host: host.host.clone(),
                severity: if host.disk_percent >= 95.0 { 3 } else { 2 },
                message: format!("disk {:.0}% full", host.disk_percent),
            });
        } else if let Some(eta) = host.disk_full_eta_unix {
            let days = (eta - now_unix_s) / 86_400;
            if (0..30).contains(&days) {
                out.push(FleetException {
                    host: host.host.clone(),
                    severity: 1,
                    message: format!("disk forecast full in ~{days} days"),
                });
            }
        }
        if host.memory_percent >= thresholds.memory_percent {
            out.push(FleetException {
                host: host.host.clone(),
                severity: 2,
                message: format!("memory {:.0}%", host.memory_percent),
            });
        }
        if let Some(cpu) = host.cpu_percent
            && cpu >= thresholds.cpu_percent
        {
            out.push(FleetException {
                host: host.host.clone(),
                severity: 2,
                message: format!("CPU {cpu:.0}%"),
            });
        }
        for service in &host.failed_services {
            out.push(FleetException {
                host: host.host.clone(),
                severity: 2,
                message: format!("service failed: {service}"),
            });
        }
        for container in &host.restarting_containers {
            out.push(FleetException {
                host: host.host.clone(),
                severity: 2,
                message: format!("container restarting: {container}"),
            });
        }
        if let Some(days) = host.cert_days_left
            && days < 21
        {
            out.push(FleetException {
                host: host.host.clone(),
                severity: if days < 7 { 3 } else { 1 },
                message: format!("certificate expires in {days} days"),
            });
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.host.cmp(&b.host)));
    out
}

// ---------- incident timeline ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    ResourceSpike,
    ContainerRestart,
    ServiceError,
    FailedLogin,
    AlertFired,
    AlertResolved,
    ConfigDrift,
    HostDown,
    HostUp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub unix_s: i64,
    pub host: String,
    pub kind: IncidentKind,
    pub summary: String,
    /// Deep-link target inside the app, e.g. `docker:<container>`,
    /// `service:<unit>`, `logs:<unit>`, `monitor`.
    pub link: String,
}

/// Merge incidents from all sources into one timeline, newest
/// first, de-duplicated on (time, host, summary).
pub fn incident_timeline(mut incidents: Vec<Incident>) -> Vec<Incident> {
    incidents.sort_by(|a, b| b.unix_s.cmp(&a.unix_s).then(a.host.cmp(&b.host)));
    incidents.dedup_by(|a, b| a.unix_s == b.unix_s && a.host == b.host && a.summary == b.summary);
    incidents
}

// ---------- why did it slow down ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlowdownReport {
    pub suspect: String,
    pub evidence: Vec<String>,
}

/// Compare the current snapshot with the host's own baseline
/// (median of stored history) and name the main suspect with
/// evidence (idea 3). Honest `None`-style report when nothing
/// stands out.
pub fn why_slow(current: &Snapshot, baseline: &[StoredPoint]) -> SlowdownReport {
    let mut evidence = Vec::new();
    let median = |mut values: Vec<f64>| -> Option<f64> {
        if values.is_empty() {
            return None;
        }
        values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        Some(values[values.len() / 2])
    };
    let base_cpu = median(baseline.iter().filter_map(|p| p.cpu_percent).collect());
    let base_mem = median(baseline.iter().map(|p| p.memory_percent).collect());
    let top_cpu = current
        .processes
        .iter()
        .filter_map(|p| p.cpu_percent.map(|cpu| (cpu, p)))
        .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let top_mem = current.processes.iter().max_by(|a, b| {
        a.mem_percent
            .partial_cmp(&b.mem_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    if let (Some(cpu), Some(base)) = (current.cpu_percent, base_cpu) {
        evidence.push(format!("CPU {cpu:.0}% vs baseline {base:.0}%"));
        if cpu > base + 30.0
            && let Some((proc_cpu, proc_)) = top_cpu
        {
            return SlowdownReport {
                suspect: format!("{} (pid {})", proc_.command, proc_.pid),
                evidence: {
                    evidence.push(format!("top process uses {proc_cpu:.0}% of a core"));
                    evidence
                },
            };
        }
    }
    let mem = current.mem.used_percent();
    if let Some(base) = base_mem {
        evidence.push(format!("memory {mem:.0}% vs baseline {base:.0}%"));
        if mem > base + 25.0
            && let Some(proc_) = top_mem
        {
            return SlowdownReport {
                suspect: format!("{} (pid {})", proc_.command, proc_.pid),
                evidence: {
                    evidence.push(format!(
                        "top process holds {:.0}% of RAM",
                        proc_.mem_percent
                    ));
                    evidence
                },
            };
        }
    }
    if let Some(fs) = current.headline_filesystem()
        && fs.used_percent() >= 95.0
    {
        evidence.push(format!(
            "{} is {:.0}% full",
            fs.mount_point,
            fs.used_percent()
        ));
        return SlowdownReport {
            suspect: format!("disk {}", fs.mount_point),
            evidence,
        };
    }
    SlowdownReport {
        suspect: "nothing stands out against this host's baseline".into(),
        evidence,
    }
}

// ---------- port map ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortBinding {
    pub port: u16,
    pub process: Option<String>,
    pub container: Option<String>,
    pub service: Option<String>,
    pub firewall_open: Option<bool>,
}

/// Build the live port map (idea 5) from listening ports joined
/// with process/container/service/firewall facts the app gathered.
/// A suggested tunnel is offered for ports that are bound but not
/// firewall-open (reachable only via SSH forwarding).
pub fn suggested_tunnel_port(binding: &PortBinding) -> Option<u16> {
    match binding.firewall_open {
        Some(false) => Some(binding.port),
        _ => None,
    }
}

// ---------- config drift ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigFingerprint {
    pub path: String,
    /// Hex SHA-256 of file content, computed by the caller over
    /// SFTP/exec; content itself is never stored here.
    pub sha256_hex: String,
    pub unix_s: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftEntry {
    pub path: String,
    pub kind: DriftKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    Changed,
    Added,
    Removed,
}

pub fn config_drift(before: &[ConfigFingerprint], after: &[ConfigFingerprint]) -> Vec<DriftEntry> {
    let before_map: BTreeMap<&str, &str> = before
        .iter()
        .map(|f| (f.path.as_str(), f.sha256_hex.as_str()))
        .collect();
    let after_map: BTreeMap<&str, &str> = after
        .iter()
        .map(|f| (f.path.as_str(), f.sha256_hex.as_str()))
        .collect();
    let mut out = Vec::new();
    for (path, hash) in &after_map {
        match before_map.get(path) {
            None => out.push(DriftEntry {
                path: path.to_string(),
                kind: DriftKind::Added,
            }),
            Some(old) if old != hash => out.push(DriftEntry {
                path: path.to_string(),
                kind: DriftKind::Changed,
            }),
            _ => {}
        }
    }
    for path in before_map.keys() {
        if !after_map.contains_key(path) {
            out.push(DriftEntry {
                path: path.to_string(),
                kind: DriftKind::Removed,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

// ---------- security posture ----------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PostureFacts {
    pub password_auth_enabled: Option<bool>,
    pub root_login_enabled: Option<bool>,
    pub pending_security_updates: Option<u32>,
    pub firewall_active: Option<bool>,
    pub failed_logins_24h: Option<u32>,
    pub cert_days_left: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureReport {
    /// 0..=100; unknown facts do not count for or against.
    pub score: u8,
    pub findings: Vec<String>,
    pub unknown: Vec<String>,
}

pub fn security_posture(facts: &PostureFacts) -> PostureReport {
    let mut score: i32 = 100;
    let mut findings = Vec::new();
    let mut unknown = Vec::new();
    let mut check = |known: bool, bad: bool, points: i32, finding: &str, name: &str| {
        if !known {
            unknown.push(name.to_string());
        } else if bad {
            score -= points;
            findings.push(finding.to_string());
        }
    };
    check(
        facts.password_auth_enabled.is_some(),
        facts.password_auth_enabled == Some(true),
        20,
        "SSH password authentication is enabled",
        "password auth",
    );
    check(
        facts.root_login_enabled.is_some(),
        facts.root_login_enabled == Some(true),
        20,
        "SSH root login is enabled",
        "root login",
    );
    check(
        facts.firewall_active.is_some(),
        facts.firewall_active == Some(false),
        15,
        "no active firewall detected",
        "firewall",
    );
    check(
        facts.pending_security_updates.is_some(),
        facts.pending_security_updates.is_some_and(|n| n > 0),
        15,
        "security updates are pending",
        "security updates",
    );
    check(
        facts.failed_logins_24h.is_some(),
        facts.failed_logins_24h.is_some_and(|n| n > 100),
        10,
        "many failed logins in the last 24h",
        "failed logins",
    );
    check(
        facts.cert_days_left.is_some(),
        facts.cert_days_left.is_some_and(|d| d < 21),
        10,
        "a certificate expires within 21 days",
        "certificate expiry",
    );
    PostureReport {
        score: score.clamp(0, 100) as u8,
        findings,
        unknown,
    }
}

// ---------- safe ops preflight ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Preflight {
    pub allowed: bool,
    pub warnings: Vec<String>,
    /// Rollback path description, when one exists.
    pub rollback: Option<String>,
}

/// Preflight for a destructive operation (idea 6): read-only hosts
/// refuse outright; dependents and missing rollback are warnings
/// the confirmation dialog must show.
pub fn safe_ops_preflight(
    read_only: bool,
    action: &str,
    dependents: &[String],
    config_snapshot_taken: bool,
) -> Preflight {
    if read_only {
        return Preflight {
            allowed: false,
            warnings: vec![format!("host is read-only: '{action}' refused")],
            rollback: None,
        };
    }
    let mut warnings = Vec::new();
    if !dependents.is_empty() {
        warnings.push(format!("dependents affected: {}", dependents.join(", ")));
    }
    if !config_snapshot_taken {
        warnings.push("no config snapshot taken before this change".into());
    }
    Preflight {
        allowed: true,
        warnings,
        rollback: config_snapshot_taken.then(|| "restore the pre-change config snapshot".into()),
    }
}

// ---------- fleet log search + runbooks + context pack ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogHit {
    pub host: String,
    pub line: String,
}

/// Search already-fetched log lines across hosts (idea 9).
/// Case-insensitive substring; bounded results.
pub fn search_fleet_logs<'a>(
    logs: impl IntoIterator<Item = (&'a str, &'a [String])>,
    query: &str,
    limit: usize,
) -> Vec<LogHit> {
    let query = query.to_lowercase();
    if query.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (host, lines) in logs {
        for line in lines {
            if line.to_lowercase().contains(&query) {
                out.push(LogHit {
                    host: host.into(),
                    line: line.clone(),
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunbookStepState {
    PendingApproval,
    Approved,
    Rejected,
    Done,
    Failed,
}

/// A reactive runbook step: nothing executes without explicit
/// approval of that step (idea 9/10 safety rule).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunbookStep {
    pub title: String,
    pub command: String,
    pub state: RunbookStepState,
}

impl RunbookStep {
    pub fn new(title: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            command: command.into(),
            state: RunbookStepState::PendingApproval,
        }
    }
    pub fn approve(&mut self) -> bool {
        if self.state == RunbookStepState::PendingApproval {
            self.state = RunbookStepState::Approved;
            true
        } else {
            false
        }
    }
    pub fn reject(&mut self) -> bool {
        if self.state == RunbookStepState::PendingApproval {
            self.state = RunbookStepState::Rejected;
            true
        } else {
            false
        }
    }
    /// Only an approved step may run; running consumes the approval.
    pub fn begin_run(&mut self) -> bool {
        if self.state == RunbookStepState::Approved {
            self.state = RunbookStepState::Done;
            true
        } else {
            false
        }
    }
}

/// Read-only context pack for AI/MCP (idea 10): operational facts
/// only — no credentials, no vault content, no command output
/// beyond what the caller explicitly includes.
pub fn context_pack(host: &str, snapshot: &Snapshot, exceptions: &[FleetException]) -> String {
    let mut out = format!(
        "Host: {host}\nOS: {} ({})\nUptime: {:.1}h\nCPU: {}\nMemory: {:.0}%\nLoad/core: {:.2}\n",
        snapshot.host.os,
        snapshot.host.kernel,
        snapshot.uptime_s / 3600.0,
        snapshot
            .cpu_percent
            .map(|c| format!("{c:.0}%"))
            .unwrap_or_else(|| "unknown".into()),
        snapshot.mem.used_percent(),
        if snapshot.core_count == 0 {
            snapshot.load.one
        } else {
            snapshot.load.one / snapshot.core_count as f64
        },
    );
    if let Some(fs) = snapshot.headline_filesystem() {
        out.push_str(&format!(
            "Disk {}: {:.0}% used\n",
            fs.mount_point,
            fs.used_percent()
        ));
    }
    let mine: Vec<&FleetException> = exceptions.iter().filter(|e| e.host == host).collect();
    if mine.is_empty() {
        out.push_str("Exceptions: none\n");
    } else {
        out.push_str("Exceptions:\n");
        for e in mine {
            out.push_str(&format!("- [sev {}] {}\n", e.severity, e.message));
        }
    }
    out.push_str(
        "Note: read-only context. Every command needs explicit user approval before execution.\n",
    );
    out
}

// ---------- process tree / actions (parity item 6) ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessNode {
    pub pid: u32,
    pub command: String,
    pub cpu_percent: Option<f64>,
    pub mem_percent: f64,
    pub children: Vec<ProcessNode>,
}

/// Build a process forest from a flat snapshot list. Orphans
/// (parent not in the list) become roots; cycles cannot occur from
/// real ppids but are guarded by a visited set.
pub fn process_tree(processes: &[ProcessInfo]) -> Vec<ProcessNode> {
    fn build(
        pid: u32,
        by_parent: &BTreeMap<u32, Vec<&ProcessInfo>>,
        by_pid: &BTreeMap<u32, &ProcessInfo>,
        visited: &mut std::collections::HashSet<u32>,
    ) -> Option<ProcessNode> {
        if !visited.insert(pid) {
            return None;
        }
        let proc_ = by_pid.get(&pid)?;
        let children = by_parent
            .get(&pid)
            .map(|kids| {
                kids.iter()
                    .filter_map(|kid| build(kid.pid, by_parent, by_pid, visited))
                    .collect()
            })
            .unwrap_or_default();
        Some(ProcessNode {
            pid,
            command: proc_.command.clone(),
            cpu_percent: proc_.cpu_percent,
            mem_percent: proc_.mem_percent,
            children,
        })
    }
    let by_pid: BTreeMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut by_parent: BTreeMap<u32, Vec<&ProcessInfo>> = BTreeMap::new();
    for proc_ in processes {
        by_parent.entry(proc_.ppid).or_default().push(proc_);
    }
    let mut visited = std::collections::HashSet::new();
    processes
        .iter()
        .filter(|p| p.ppid == 0 || !by_pid.contains_key(&p.ppid))
        .filter_map(|root| build(root.pid, &by_parent, &by_pid, &mut visited))
        .collect()
}

/// Shell command for a process action. PID is numeric-only by type;
/// priority is clamped to the nice range.
pub fn process_action_command(pid: u32, action: ProcessAction) -> String {
    match action {
        ProcessAction::Terminate => format!("kill -TERM {pid}"),
        ProcessAction::Kill => format!("kill -KILL {pid}"),
        ProcessAction::Renice(nice) => format!("renice {} -p {pid}", nice.clamp(-20, 19)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessAction {
    Terminate,
    Kill,
    Renice(i32),
}

/// Parse `ss -tlnp`-style output into port -> process name, for
/// process port display and the port map. Tolerates missing
/// process info (unprivileged).
pub fn parse_listening_ports(ss_output: &str) -> Vec<PortBinding> {
    let mut out = Vec::new();
    for line in ss_output.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let local = fields[3];
        let Some((_, port)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let process = line
            .split("users:((\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .map(str::to_string);
        out.push(PortBinding {
            port,
            process,
            container: None,
            service: None,
            firewall_open: None,
        });
    }
    out.sort_by_key(|b| b.port);
    out.dedup_by_key(|b| b.port);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::tests_support::sample_snapshot;

    fn point(unix_s: i64, disk: f64) -> StoredPoint {
        StoredPoint {
            unix_s,
            cpu_percent: Some(10.0),
            memory_percent: 50.0,
            disk_percent: disk,
            load_per_core: 0.5,
        }
    }

    #[test]
    fn alert_fires_once_and_clears_with_hysteresis() {
        let mut engine = AlertEngine::default();
        let thresholds = AlertThresholds::default();
        let mut snap = sample_snapshot();
        snap.mem.total_bytes = 100;
        snap.mem.available_bytes = 5; // 95% used
        let events = engine.evaluate("web", &snap, &thresholds);
        assert_eq!(events.len(), 1);
        assert!(events[0].firing);
        // Still high: no repeat.
        assert!(engine.evaluate("web", &snap, &thresholds).is_empty());
        // 88% is below 90 but inside hysteresis: still active.
        snap.mem.available_bytes = 12;
        assert!(engine.evaluate("web", &snap, &thresholds).is_empty());
        // 80%: clears.
        snap.mem.available_bytes = 20;
        let events = engine.evaluate("web", &snap, &thresholds);
        assert_eq!(events.len(), 1);
        assert!(!events[0].firing);
    }

    #[test]
    fn forecast_and_downsample() {
        let points: Vec<StoredPoint> = (0..10)
            .map(|i| point(i * 86_400, 50.0 + i as f64 * 5.0))
            .collect();
        let eta = disk_full_eta_unix(&points).unwrap();
        // 95% at day 9, +5%/day -> full ~day 10.
        assert!((eta - 10 * 86_400).abs() < 86_400);
        let flat: Vec<StoredPoint> = (0..5).map(|i| point(i * 3600, 50.0)).collect();
        assert_eq!(disk_full_eta_unix(&flat), None);
        let down = downsample(&points, 86_400, 7 * 86_400, 9 * 86_400);
        assert!(down.len() <= 8);
    }

    #[test]
    fn exceptions_only_abnormal() {
        let healthy = HostHealth {
            host: "a".into(),
            reachable: true,
            cpu_percent: Some(10.0),
            memory_percent: 40.0,
            disk_percent: 50.0,
            failed_services: vec![],
            restarting_containers: vec![],
            cert_days_left: Some(90),
            disk_full_eta_unix: None,
        };
        let sick = HostHealth {
            host: "b".into(),
            reachable: false,
            ..healthy.clone()
        };
        let out = fleet_exceptions(&[healthy, sick], &AlertThresholds::default(), 0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "b");
    }

    #[test]
    fn drift_posture_preflight_runbook() {
        let before = vec![ConfigFingerprint {
            path: "/etc/ssh/sshd_config".into(),
            sha256_hex: "aa".into(),
            unix_s: 0,
        }];
        let after = vec![ConfigFingerprint {
            path: "/etc/ssh/sshd_config".into(),
            sha256_hex: "bb".into(),
            unix_s: 1,
        }];
        assert_eq!(config_drift(&before, &after)[0].kind, DriftKind::Changed);

        let report = security_posture(&PostureFacts {
            password_auth_enabled: Some(true),
            root_login_enabled: Some(false),
            ..Default::default()
        });
        assert_eq!(report.score, 80);
        assert!(!report.unknown.is_empty());

        assert!(!safe_ops_preflight(true, "rm", &[], false).allowed);
        assert!(
            safe_ops_preflight(false, "restart", &["api".into()], true)
                .rollback
                .is_some()
        );

        let mut step = RunbookStep::new("restart", "systemctl restart api");
        assert!(!step.begin_run()); // no approval, no run
        assert!(step.approve());
        assert!(step.begin_run());
    }

    #[test]
    fn timeline_search_and_ports() {
        let incidents = incident_timeline(vec![
            Incident {
                unix_s: 2,
                host: "a".into(),
                kind: IncidentKind::HostDown,
                summary: "down".into(),
                link: "monitor".into(),
            },
            Incident {
                unix_s: 5,
                host: "a".into(),
                kind: IncidentKind::HostUp,
                summary: "up".into(),
                link: "monitor".into(),
            },
        ]);
        assert_eq!(incidents[0].unix_s, 5);

        let logs = vec![
            ("a", vec!["Error: disk full".to_string()]),
            ("b", vec!["ok".to_string()]),
        ];
        let refs: Vec<(&str, &[String])> = logs.iter().map(|(h, l)| (*h, l.as_slice())).collect();
        assert_eq!(search_fleet_logs(refs, "error", 10).len(), 1);

        let ss = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\n\
LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*\n";
        let ports = parse_listening_ports(ss);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].process.as_deref(), Some("sshd"));
        assert_eq!(ports[1].port, 5432);
    }

    #[test]
    fn why_slow_names_top_process() {
        let mut snap = sample_snapshot();
        snap.cpu_percent = Some(97.0);
        let baseline: Vec<StoredPoint> = (0..5).map(|i| point(i * 60, 50.0)).collect();
        let report = why_slow(&snap, &baseline);
        assert!(!report.evidence.is_empty());
    }
}
