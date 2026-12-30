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
///
/// Active state is one bitmask per host, looked up by borrowed
/// name: the steady state (nothing crossing) allocates nothing.
/// The previous `(String, AlertKind)` key allocated the host
/// name three times per sample just to look it up.
#[derive(Debug, Default)]
pub struct AlertEngine {
    active: BTreeMap<String, u8>,
}

fn alert_bit(kind: AlertKind) -> u8 {
    1 << (kind as u8)
}

impl AlertEngine {
    pub fn evaluate(
        &mut self,
        host: &str,
        snapshot: &Snapshot,
        thresholds: &AlertThresholds,
    ) -> Vec<AlertEvent> {
        self.evaluate_values(
            host,
            snapshot.cpu_percent,
            Some(snapshot.mem.used_percent()),
            snapshot.headline_filesystem().map(|fs| fs.used_percent()),
            thresholds,
        )
    }

    /// [`AlertEngine::evaluate`] from the three percentages
    /// alone, so callers that already hold the snapshot inside
    /// other state do not have to clone it to release a borrow.
    pub fn evaluate_values(
        &mut self,
        host: &str,
        cpu_percent: Option<f64>,
        memory_percent: Option<f64>,
        disk_percent: Option<f64>,
        thresholds: &AlertThresholds,
    ) -> Vec<AlertEvent> {
        let mut events = Vec::new();
        let checks = [
            (AlertKind::Cpu, cpu_percent, thresholds.cpu_percent, "CPU"),
            (
                AlertKind::Memory,
                memory_percent,
                thresholds.memory_percent,
                "Memory",
            ),
            (
                AlertKind::Disk,
                disk_percent,
                thresholds.disk_percent,
                "Disk",
            ),
        ];
        let original = self.active.get(host).copied().unwrap_or(0);
        let mut mask = original;
        for (kind, value, limit, label) in checks {
            let Some(value) = value else { continue };
            let bit = alert_bit(kind);
            if mask & bit == 0 && value >= limit {
                mask |= bit;
                events.push(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: true,
                    value_percent: Some(value),
                    message: format!("{host}: {label} at {value:.0}% (limit {limit:.0}%)"),
                });
            } else if mask & bit != 0 && value < limit - thresholds.hysteresis_percent {
                mask &= !bit;
                events.push(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: false,
                    value_percent: Some(value),
                    message: format!("{host}: {label} back to {value:.0}%"),
                });
            }
        }
        if mask != original {
            if mask == 0 {
                self.active.remove(host);
            } else {
                self.active.insert(host.to_string(), mask);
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
        let bit = alert_bit(kind);
        let mask = self.active.get(host).copied().unwrap_or(0);
        match (condition, mask & bit != 0) {
            (true, false) => {
                self.active.insert(host.to_string(), mask | bit);
                Some(AlertEvent {
                    host: host.into(),
                    kind,
                    firing: true,
                    value_percent: None,
                    message: message.into(),
                })
            }
            (false, true) => {
                if mask & !bit == 0 {
                    self.active.remove(host);
                } else {
                    self.active.insert(host.to_string(), mask & !bit);
                }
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
        self.active
            .values()
            .map(|mask| mask.count_ones() as usize)
            .sum()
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
    let bucket_s = bucket_s.max(1);
    // Stored history is time-ordered, so buckets arrive in
    // order and one accumulator suffices. The BTreeMap-of-Vecs
    // version allocated a Vec per bucket plus one per bucket's
    // cpu values (21,840 allocations for 10k points, measured)
    // and ran on every save/prune.
    if points.is_sorted_by(|a, b| a.unix_s <= b.unix_s) {
        #[derive(Default)]
        struct Acc {
            bucket: i64,
            n: f64,
            cpu_sum: f64,
            cpu_n: f64,
            memory: f64,
            disk: f64,
            load: f64,
        }
        impl Acc {
            fn finish(self) -> StoredPoint {
                StoredPoint {
                    unix_s: self.bucket,
                    cpu_percent: (self.cpu_n > 0.0).then(|| self.cpu_sum / self.cpu_n),
                    memory_percent: self.memory / self.n,
                    disk_percent: self.disk / self.n,
                    load_per_core: self.load / self.n,
                }
            }
        }
        let mut out = Vec::with_capacity(
            points
                .len()
                .min((retention_s.max(0) / bucket_s + 1) as usize),
        );
        let mut acc: Option<Acc> = None;
        for point in points {
            if now_unix_s - point.unix_s > retention_s {
                continue;
            }
            let bucket = point.unix_s.div_euclid(bucket_s) * bucket_s;
            match &mut acc {
                Some(current) if current.bucket == bucket => {
                    current.n += 1.0;
                    if let Some(cpu) = point.cpu_percent {
                        current.cpu_sum += cpu;
                        current.cpu_n += 1.0;
                    }
                    current.memory += point.memory_percent;
                    current.disk += point.disk_percent;
                    current.load += point.load_per_core;
                }
                _ => {
                    if let Some(done) = acc.take() {
                        out.push(done.finish());
                    }
                    acc = Some(Acc {
                        bucket,
                        n: 1.0,
                        cpu_sum: point.cpu_percent.unwrap_or(0.0),
                        cpu_n: if point.cpu_percent.is_some() {
                            1.0
                        } else {
                            0.0
                        },
                        memory: point.memory_percent,
                        disk: point.disk_percent,
                        load: point.load_per_core,
                    });
                }
            }
        }
        if let Some(done) = acc.take() {
            out.push(done.finish());
        }
        return out;
    }
    let mut buckets: BTreeMap<i64, Vec<&StoredPoint>> = BTreeMap::new();
    for point in points {
        if now_unix_s - point.unix_s > retention_s {
            continue;
        }
        let bucket = point.unix_s.div_euclid(bucket_s) * bucket_s;
        buckets.entry(bucket).or_default().push(point);
    }
    buckets
        .into_iter()
        .map(|(unix_s, group)| {
            let n = group.len() as f64;
            let (cpu_sum, cpu_n) = group
                .iter()
                .filter_map(|p| p.cpu_percent)
                .fold((0.0, 0.0), |(sum, count), cpu| (sum + cpu, count + 1.0));
            StoredPoint {
                unix_s,
                cpu_percent: (cpu_n > 0.0).then(|| cpu_sum / cpu_n),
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
    let (slope, last) = disk_regression(points)?;
    eta_from_slope(slope, last)
}

/// Least-squares slope (percent/second) of disk use plus the
/// newest point, in one pass. Called from render paths
/// (fleet exceptions, capacity card), so it must not make four
/// passes over up to 10k stored points per host per frame.
/// x is centered on the first point to keep the sums small.
fn disk_regression(points: &[StoredPoint]) -> Option<(f64, &StoredPoint)> {
    if points.len() < 3 {
        return None;
    }
    let origin = points[0].unix_s as f64;
    let (mut n, mut sx, mut sy, mut sxx, mut sxy) = (0.0, 0.0, 0.0, 0.0, 0.0);
    let mut last = &points[0];
    for p in points {
        let x = p.unix_s as f64 - origin;
        n += 1.0;
        sx += x;
        sy += p.disk_percent;
        sxx += x * x;
        sxy += x * p.disk_percent;
        if p.unix_s > last.unix_s {
            last = p;
        }
    }
    let den = n * sxx - sx * sx;
    if den == 0.0 {
        return None;
    }
    let slope = (n * sxy - sx * sy) / den;
    Some((slope, last))
}

fn eta_from_slope(slope: f64, last: &StoredPoint) -> Option<i64> {
    if slope <= 1e-9 {
        return None;
    }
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
        // Same element a full sort would put at len/2, in O(n):
        // this runs on the Monitor render path.
        let mid = values.len() / 2;
        let (_, median, _) = values.select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
        Some(*median)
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
    /// Bind address as reported (`127.0.0.1`, `0.0.0.0`, `[::]`).
    #[serde(default)]
    pub bind: Option<String>,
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
    let mut before_map: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::with_capacity(before.len());
    before_map.extend(
        before
            .iter()
            .map(|f| (f.path.as_str(), f.sha256_hex.as_str())),
    );
    let mut after_map: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::with_capacity(after.len());
    after_map.extend(
        after
            .iter()
            .map(|f| (f.path.as_str(), f.sha256_hex.as_str())),
    );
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
            if contains_case_insensitive(line, &query) {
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

/// Case-insensitive substring test against an already-lowercased
/// query. ASCII queries (the norm for log search) scan bytes
/// directly — ASCII bytes never occur inside a multibyte UTF-8
/// sequence, so this is exact for any haystack — instead of
/// allocating a lowercased copy of every line (50k allocations
/// for 50k lines, measured).
pub fn contains_case_insensitive(haystack: &str, query_lower: &str) -> bool {
    if !query_lower.is_ascii() {
        return haystack.to_lowercase().contains(query_lower);
    }
    let (hay, needle) = (haystack.as_bytes(), query_lower.as_bytes());
    if needle.len() > hay.len() {
        return false;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        // Advance to the next candidate first byte.
        match hay[i..=hay.len() - needle.len()]
            .iter()
            .position(|b| b.eq_ignore_ascii_case(&first))
        {
            Some(offset) => {
                i += offset;
                if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                    return true;
                }
                i += 1;
            }
            None => return false,
        }
    }
    false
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

// ---------- capacity report (#112) ----------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapacityReport {
    pub current_percent: f64,
    pub growth_percent_per_day: f64,
    pub eta_unix: Option<i64>,
    pub days_left: Option<i64>,
}

/// Disk capacity from stored history: current use, growth rate and
/// the forecast full date. `None` with too little history; a flat
/// or shrinking disk reports no ETA instead of a fabricated date.
pub fn capacity_report(points: &[StoredPoint], now_unix_s: i64) -> Option<CapacityReport> {
    if points.len() < 3 {
        return None;
    }
    let first = points.iter().min_by_key(|p| p.unix_s)?;
    let last = points.iter().max_by_key(|p| p.unix_s)?;
    let span_days = (last.unix_s - first.unix_s) as f64 / 86_400.0;
    if span_days <= 0.0 {
        return None;
    }
    let eta = disk_regression(points).and_then(|(slope, last)| eta_from_slope(slope, last));
    Some(CapacityReport {
        current_percent: last.disk_percent,
        growth_percent_per_day: (last.disk_percent - first.disk_percent) / span_days,
        eta_unix: eta,
        days_left: eta.map(|eta| (eta - now_unix_s) / 86_400),
    })
}

// ---------- port map join (#109) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortExposure {
    /// Bound to loopback only: reachable via SSH tunnel, not the LAN.
    Loopback,
    /// Bound to a wildcard/public address.
    Public,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortMapRow {
    pub binding: PortBinding,
    pub exposure: PortExposure,
    /// One-click tunnel suggestion: loopback or firewall-closed
    /// ports are exactly the ones forwarding helps with.
    pub suggested_tunnel_port: Option<u16>,
}

pub fn port_exposure(bind: Option<&str>) -> PortExposure {
    match bind.map(str::trim) {
        Some("127.0.0.1" | "::1" | "[::1]" | "localhost") => PortExposure::Loopback,
        Some(addr) if addr.starts_with("127.") => PortExposure::Loopback,
        Some("") | None => PortExposure::Unknown,
        Some(_) => PortExposure::Public,
    }
}

/// Join listening sockets with container/service/firewall facts
/// (already merged into `PortBinding`s by the caller), de-duplicated
/// by port preferring the row that knows the most, sorted by port.
pub fn build_port_map(bindings: Vec<PortBinding>) -> Vec<PortMapRow> {
    let score = |b: &PortBinding| {
        b.process.is_some() as u8
            + b.container.is_some() as u8
            + b.service.is_some() as u8
            + b.firewall_open.is_some() as u8
            + b.bind.is_some() as u8
    };
    let mut by_port: std::collections::HashMap<u16, (u8, PortBinding)> =
        std::collections::HashMap::with_capacity(bindings.len());
    for binding in bindings {
        let binding_score = score(&binding);
        match by_port.get(&binding.port) {
            Some((existing_score, _)) if *existing_score >= binding_score => {}
            _ => {
                by_port.insert(binding.port, (binding_score, binding));
            }
        }
    }
    let mut rows: Vec<PortMapRow> = by_port
        .into_values()
        .map(|(_, binding)| {
            let exposure = port_exposure(binding.bind.as_deref());
            let suggested =
                if exposure == PortExposure::Loopback || binding.firewall_open == Some(false) {
                    Some(binding.port)
                } else {
                    suggested_tunnel_port(&binding)
                };
            PortMapRow {
                binding,
                exposure,
                suggested_tunnel_port: suggested,
            }
        })
        .collect();
    rows.sort_by_key(|row| row.binding.port);
    rows
}

// ---------- reactive runbooks (#113) ----------

fn safe_unit_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':')))
    .then_some(name)
}

/// Diagnostic, read-only runbook steps for one fleet exception.
/// Every step still needs explicit approval before it runs
/// (`RunbookStep`); nothing here mutates the host.
pub fn runbook_for_exception(exception: &FleetException) -> Vec<RunbookStep> {
    let message = exception.message.as_str();
    if let Some(service) = message.strip_prefix("service failed: ") {
        let unit = safe_unit_name(service.trim());
        return vec![
            RunbookStep::new(
                "Service status",
                unit.map(|u| format!("systemctl status {u} --no-pager -n 50"))
                    .unwrap_or_else(|| "systemctl --failed --no-pager".into()),
            ),
            RunbookStep::new(
                "Recent service logs",
                unit.map(|u| format!("journalctl -u {u} --no-pager -n 100"))
                    .unwrap_or_else(|| "journalctl -p err --no-pager -n 100".into()),
            ),
        ];
    }
    if let Some(container) = message.strip_prefix("container restarting: ") {
        let name = safe_unit_name(container.trim());
        return vec![
            RunbookStep::new(
                "Container state",
                name.map(|n| format!("docker inspect --format '{{{{.State.Status}}}} {{{{.State.ExitCode}}}} {{{{.RestartCount}}}}' {n}"))
                    .unwrap_or_else(|| "docker ps -a".into()),
            ),
            RunbookStep::new(
                "Recent container logs",
                name.map(|n| format!("docker logs --tail 100 {n}"))
                    .unwrap_or_else(|| "docker ps -a".into()),
            ),
        ];
    }
    if message.starts_with("disk") {
        return vec![
            RunbookStep::new("Filesystem usage", "df -h"),
            RunbookStep::new(
                "Largest directories",
                "du -x -d 1 /var /home 2>/dev/null | sort -h | tail -20",
            ),
            RunbookStep::new("Journal size", "journalctl --disk-usage"),
        ];
    }
    if message.starts_with("memory") || message.starts_with("CPU") {
        return vec![
            RunbookStep::new("Top processes", "ps aux --sort=-%cpu | head -20"),
            RunbookStep::new("Memory pressure", "free -h; vmstat 1 3"),
        ];
    }
    if message == "unreachable" {
        return vec![RunbookStep::new(
            "Reachability from the host itself",
            "uptime; ip -brief address",
        )];
    }
    if message.starts_with("certificate") {
        return vec![RunbookStep::new(
            "Certificate files",
            "ls -la /etc/letsencrypt/live 2>/dev/null; ls -la /etc/ssl/certs | head",
        )];
    }
    Vec::new()
}

// ---------- fleet probe: config drift + posture facts (#111/#114) ----------

/// Read-only POSIX sh probe, streamed over one SSH exec channel:
/// SHA-256 of well-known config files (content never leaves the
/// host), effective sshd auth settings, and the 24 h failed-login
/// count. Unknown facts stay unknown — never guessed defaults.
pub const FLEET_PROBE_SCRIPT: &str = r#"for f in /etc/ssh/sshd_config /etc/hosts /etc/resolv.conf /etc/fstab /etc/crontab /etc/nginx/nginx.conf /etc/docker/daemon.json /etc/systemd/system.conf; do
  if [ -r "$f" ]; then
    h=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
    [ -n "$h" ] && printf 'config %s %s\n' "$h" "$f"
  fi
done
pw=unknown; root=unknown
if command -v sshd >/dev/null 2>&1; then
  out=$(sshd -T 2>/dev/null)
  if [ -n "$out" ]; then
    pw=$(printf '%s\n' "$out" | awk '$1=="passwordauthentication"{print $2; exit}')
    root=$(printf '%s\n' "$out" | awk '$1=="permitrootlogin"{print $2; exit}')
  fi
fi
if [ -z "$pw" ] || [ "$pw" = unknown ]; then
  pw=$(awk 'tolower($1)=="passwordauthentication"{print tolower($2); exit}' /etc/ssh/sshd_config 2>/dev/null)
fi
if [ -z "$root" ] || [ "$root" = unknown ]; then
  root=$(awk 'tolower($1)=="permitrootlogin"{print tolower($2); exit}' /etc/ssh/sshd_config 2>/dev/null)
fi
printf 'posture password_auth %s\n' "${pw:-unknown}"
printf 'posture root_login %s\n' "${root:-unknown}"
if command -v journalctl >/dev/null 2>&1; then
  out=$(journalctl --since=-24h -u ssh -u sshd --no-pager -q 2>&1 | head -c 262144)
  case "$out" in
    *"not seeing messages"*|*"Permission denied"*|*"No journal files"*)
      printf 'posture failed_logins_24h unknown\n' ;;
    *)
      n=$(printf '%s\n' "$out" | grep -ci 'failed password')
      printf 'posture failed_logins_24h %s\n' "${n:-0}" ;;
  esac
else
  printf 'posture failed_logins_24h unknown\n'
fi
"#;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FleetProbe {
    pub fingerprints: Vec<ConfigFingerprint>,
    pub facts: PostureFacts,
}

fn yes_no(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// Parse [`FLEET_PROBE_SCRIPT`] output. Malformed lines are
/// ignored; a root-login value other than plain `yes`
/// (`prohibit-password`, `forced-commands-only`) is not "root
/// login enabled" for posture purposes.
pub fn parse_fleet_probe(output: &str, unix_s: i64) -> FleetProbe {
    let mut probe = FleetProbe::default();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some("config"), Some(hash), Some(path), None)
                if hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit()) =>
            {
                probe.fingerprints.push(ConfigFingerprint {
                    path: path.to_string(),
                    sha256_hex: hash.to_ascii_lowercase(),
                    unix_s,
                });
            }
            (Some("posture"), Some("password_auth"), Some(value), None) => {
                probe.facts.password_auth_enabled = yes_no(value);
            }
            (Some("posture"), Some("root_login"), Some(value), None) => {
                probe.facts.root_login_enabled = match value.to_ascii_lowercase().as_str() {
                    "yes" => Some(true),
                    "no" | "prohibit-password" | "forced-commands-only" | "without-password" => {
                        Some(false)
                    }
                    _ => None,
                };
            }
            (Some("posture"), Some("failed_logins_24h"), Some(value), None) => {
                probe.facts.failed_logins_24h = value.parse().ok();
            }
            _ => {}
        }
    }
    probe.fingerprints.sort_by(|a, b| a.path.cmp(&b.path));
    probe.fingerprints.dedup_by(|a, b| a.path == b.path);
    probe
}

// ---------- persistent fleet store (#105/#106/#111) ----------

/// Local-only fleet state: downsampled history, incident timeline
/// and config baselines, keyed by host id. Stored as one JSON file
/// in the app data dir — never synced, nothing leaves the device.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FleetStore {
    #[serde(default)]
    pub history: BTreeMap<String, Vec<StoredPoint>>,
    #[serde(default)]
    pub incidents: Vec<Incident>,
    #[serde(default)]
    pub config_baselines: BTreeMap<String, Vec<ConfigFingerprint>>,
}

pub const HISTORY_BUCKET_S: i64 = 60;
pub const HISTORY_RETENTION_S: i64 = 7 * 86_400;
pub const INCIDENT_CAP: usize = 500;

impl FleetStore {
    /// Missing or corrupt file = empty store, never a startup
    /// failure (history is a convenience, not vault data).
    pub fn load(path: &std::path::Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Prune to retention/caps, then write atomically
    /// (tmp + rename) so a crash cannot corrupt the store.
    pub fn save(&mut self, path: &std::path::Path, now_unix_s: i64) -> std::io::Result<()> {
        self.prune(now_unix_s);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).unwrap_or_default())?;
        std::fs::rename(&tmp, path)
    }

    pub fn prune(&mut self, now_unix_s: i64) {
        for points in self.history.values_mut() {
            *points = downsample(points, HISTORY_BUCKET_S, HISTORY_RETENTION_S, now_unix_s);
        }
        self.history.retain(|_, points| !points.is_empty());
        self.incidents = incident_timeline(std::mem::take(&mut self.incidents));
        self.incidents.truncate(INCIDENT_CAP);
        for baseline in self.config_baselines.values_mut() {
            baseline.truncate(64);
        }
    }

    /// Record an incident, suppressing an identical host+summary
    /// repeat within a minute (alert flapping / reconnect loops).
    pub fn record_incident(&mut self, incident: Incident) -> bool {
        let duplicate = self.incidents.iter().any(|existing| {
            existing.host == incident.host
                && existing.summary == incident.summary
                && (existing.unix_s - incident.unix_s).abs() < 60
        });
        if duplicate {
            return false;
        }
        self.incidents.push(incident);
        self.incidents = incident_timeline(std::mem::take(&mut self.incidents));
        self.incidents.truncate(INCIDENT_CAP);
        true
    }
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
        by_parent: &std::collections::HashMap<u32, Vec<&ProcessInfo>>,
        by_pid: &std::collections::HashMap<u32, &ProcessInfo>,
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
    // Hash maps, not BTreeMaps: display order comes from input
    // order (roots and children are pushed in process order),
    // never from map iteration.
    let mut by_pid: std::collections::HashMap<u32, &ProcessInfo> =
        std::collections::HashMap::with_capacity(processes.len());
    by_pid.extend(processes.iter().map(|p| (p.pid, p)));
    let mut by_parent: std::collections::HashMap<u32, Vec<&ProcessInfo>> =
        std::collections::HashMap::with_capacity(processes.len());
    for proc_ in processes {
        by_parent.entry(proc_.ppid).or_default().push(proc_);
    }
    let mut visited = std::collections::HashSet::with_capacity(processes.len());
    processes
        .iter()
        .filter(|p| p.ppid == 0 || !by_pid.contains_key(&p.ppid))
        .filter_map(|root| build(root.pid, &by_parent, &by_pid, &mut visited))
        .collect()
}

/// Flatten a process forest to `(pid, depth)` in display order
/// (issue #100 tree view): parents before children, depth for
/// indentation. Every pid in the forest appears exactly once.
pub fn flatten_process_tree(roots: &[ProcessNode]) -> Vec<(u32, usize)> {
    fn walk(node: &ProcessNode, depth: usize, out: &mut Vec<(u32, usize)>) {
        out.push((node.pid, depth));
        for child in &node.children {
            walk(child, depth + 1, out);
        }
    }
    let mut out = Vec::new();
    for root in roots {
        walk(root, 0, &mut out);
    }
    out
}

/// Display order for the process tree view as `(index, depth)`
/// pairs into `processes`: parents before children, roots and
/// children in input order, orphans as roots, cycle-safe.
/// Unlike [`process_tree`] + [`flatten_process_tree`] this clones
/// no command strings and builds no nested nodes — the table
/// renders rows straight from the snapshot by index.
pub fn process_tree_order(processes: &[ProcessInfo]) -> Vec<(usize, usize)> {
    let mut by_pid: std::collections::HashMap<u32, usize> =
        std::collections::HashMap::with_capacity(processes.len());
    by_pid.extend(processes.iter().enumerate().map(|(i, p)| (p.pid, i)));
    let mut children: std::collections::HashMap<u32, Vec<usize>> =
        std::collections::HashMap::with_capacity(processes.len());
    for (index, proc_) in processes.iter().enumerate() {
        children.entry(proc_.ppid).or_default().push(index);
    }
    let mut out = Vec::with_capacity(processes.len());
    let mut visited = std::collections::HashSet::with_capacity(processes.len());
    // Iterative pre-order DFS: tree depth is server-controlled
    // and must not be able to overflow the stack.
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for (index, proc_) in processes.iter().enumerate() {
        if proc_.ppid != 0 && by_pid.contains_key(&proc_.ppid) {
            continue;
        }
        stack.push((index, 0));
        while let Some((index, depth)) = stack.pop() {
            if !visited.insert(processes[index].pid) {
                continue;
            }
            out.push((index, depth));
            if let Some(kids) = children.get(&processes[index].pid) {
                stack.extend(kids.iter().rev().map(|&kid| (kid, depth + 1)));
            }
        }
    }
    out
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

/// Descendant pids of `root` (excluding root), deepest first so
/// children are signalled before parents that might respawn
/// them (issue #12 terminate-tree). Cycle-safe.
pub fn descendant_pids(processes: &[crate::ProcessInfo], root: u32) -> Vec<u32> {
    let mut children: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::with_capacity(processes.len());
    for proc in processes {
        children.entry(proc.ppid).or_default().push(proc.pid);
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::with_capacity(processes.len());
    seen.insert(root);
    // Iterative post-order (deepest first); recursion depth
    // would be server-controlled.
    let mut stack: Vec<(u32, bool)> = vec![(root, false)];
    while let Some((pid, expanded)) = stack.pop() {
        if expanded {
            if pid != root {
                out.push(pid);
            }
            continue;
        }
        stack.push((pid, true));
        if let Some(kids) = children.get(&pid) {
            for kid in kids.iter().rev() {
                if seen.insert(*kid) {
                    stack.push((*kid, false));
                }
            }
        }
    }
    out
}

/// Signal a whole process tree: descendants first, root last,
/// one `kill` invocation (issue #12). Empty tree = root only.
pub fn process_tree_command(root: u32, descendants: &[u32], kill: bool) -> String {
    let signal = if kill { "-KILL" } else { "-TERM" };
    let mut pids: Vec<String> = descendants.iter().map(u32::to_string).collect();
    pids.push(root.to_string());
    format!("kill {signal} {}", pids.join(" "))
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
        let mut fields = line.split_whitespace();
        // Local Address:Port is the 4th column; a 5th must exist.
        let Some(local) = fields.nth(3) else { continue };
        if fields.next().is_none() {
            continue;
        }
        let Some((bind, port)) = local.rsplit_once(':') else {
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
            bind: Some(bind.to_string()),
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
    #[test]
    fn descendant_pids_deepest_first_and_tree_command() {
        let mk = |pid: u32, ppid: u32| crate::ProcessInfo {
            pid,
            ppid,
            uid: 0,
            user: "root".into(),
            state: "S".into(),
            threads: 1,
            rss_bytes: 0,
            command: "x".into(),
            cpu_percent: None,
            mem_percent: 0.0,
            io_read_bytes: None,
            io_write_bytes: None,
            io_read_rate: None,
            io_write_rate: None,
        };
        let procs = vec![mk(1, 0), mk(2, 1), mk(3, 2), mk(4, 1), mk(9, 0)];
        let desc = super::descendant_pids(&procs, 1);
        assert_eq!(desc.len(), 3);
        assert!(desc.iter().position(|p| *p == 3) < desc.iter().position(|p| *p == 2));
        assert_eq!(
            super::process_tree_command(1, &desc, false),
            format!(
                "kill -TERM {} 1",
                desc.iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        );
        assert_eq!(super::process_tree_command(9, &[], true), "kill -KILL 9");
    }

    #[test]
    fn tree_order_matches_flattened_tree() {
        let mk = |pid: u32, ppid: u32| crate::ProcessInfo {
            pid,
            ppid,
            uid: 0,
            user: "root".into(),
            state: "S".into(),
            threads: 1,
            rss_bytes: 0,
            command: format!("p{pid}"),
            cpu_percent: None,
            mem_percent: 0.0,
            io_read_bytes: None,
            io_write_bytes: None,
            io_read_rate: None,
            io_write_rate: None,
        };
        // Roots, orphans, a cycle (7<->8) and a self-parent (9).
        let procs = vec![
            mk(1, 0),
            mk(2, 1),
            mk(3, 2),
            mk(4, 1),
            mk(5, 99),
            mk(6, 5),
            mk(7, 8),
            mk(8, 7),
            mk(9, 9),
        ];
        let order = process_tree_order(&procs);
        let flat = flatten_process_tree(&process_tree(&procs));
        let order_pids: Vec<(u32, usize)> = order.iter().map(|&(i, d)| (procs[i].pid, d)).collect();
        assert_eq!(order_pids, flat);
        assert_eq!(
            order_pids,
            vec![(1, 0), (2, 1), (3, 2), (4, 1), (5, 0), (6, 1)]
        );
    }

    #[test]
    fn downsample_sorted_and_unsorted_agree() {
        let points: Vec<StoredPoint> = (0..30)
            .map(|i| StoredPoint {
                unix_s: i * 20,
                cpu_percent: if i % 3 == 0 { None } else { Some(i as f64) },
                memory_percent: 50.0 + i as f64,
                disk_percent: 60.0,
                load_per_core: 0.5,
            })
            .collect();
        let sorted = downsample(&points, 60, 86_400, 600);
        let mut shuffled = points.clone();
        shuffled.reverse();
        shuffled.swap(3, 20);
        assert_eq!(sorted, downsample(&shuffled, 60, 86_400, 600));
        assert_eq!(sorted.len(), 10);
    }

    #[test]
    fn alert_evaluate_values_and_active_count() {
        let mut engine = AlertEngine::default();
        let thresholds = AlertThresholds::default();
        let events = engine.evaluate_values("web", Some(95.0), Some(95.0), None, &thresholds);
        assert_eq!(events.len(), 2);
        assert_eq!(engine.active_count(), 2);
        // Steady state: no repeats.
        assert!(
            engine
                .evaluate_values("web", Some(96.0), Some(96.0), None, &thresholds)
                .is_empty()
        );
        assert!(
            engine
                .evaluate_flag("web", AlertKind::HostUnreachable, true, "down")
                .is_some()
        );
        assert_eq!(engine.active_count(), 3);
        let events = engine.evaluate_values("web", Some(10.0), Some(10.0), None, &thresholds);
        assert_eq!(events.len(), 2);
        assert_eq!(engine.active_count(), 1);
        assert!(
            engine
                .evaluate_flag("web", AlertKind::HostUnreachable, false, "down")
                .is_some()
        );
        assert_eq!(engine.active_count(), 0);
    }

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
    fn flatten_tree_depths() {
        let node = |pid, children| ProcessNode {
            pid,
            command: format!("p{pid}"),
            cpu_percent: None,
            mem_percent: 0.0,
            children,
        };
        let roots = vec![node(
            1,
            vec![node(2, vec![node(3, vec![])]), node(4, vec![])],
        )];
        assert_eq!(
            flatten_process_tree(&roots),
            vec![(1, 0), (2, 1), (3, 2), (4, 1)]
        );
    }

    #[test]
    fn why_slow_names_top_process() {
        let mut snap = sample_snapshot();
        snap.cpu_percent = Some(97.0);
        let baseline: Vec<StoredPoint> = (0..5).map(|i| point(i * 60, 50.0)).collect();
        let report = why_slow(&snap, &baseline);
        assert!(!report.evidence.is_empty());
    }
    #[test]
    fn capacity_portmap_runbook() {
        let points: Vec<StoredPoint> = (0..10)
            .map(|i| point(i * 86_400, 50.0 + i as f64 * 5.0))
            .collect();
        let report = capacity_report(&points, 9 * 86_400).unwrap();
        assert!((report.growth_percent_per_day - 5.0).abs() < 0.01);
        assert_eq!(report.days_left, Some(1));
        assert!(capacity_report(&points[..2], 0).is_none());

        let rows = build_port_map(vec![
            PortBinding {
                port: 5432,
                bind: Some("127.0.0.1".into()),
                process: Some("postgres".into()),
                container: None,
                service: None,
                firewall_open: None,
            },
            PortBinding {
                port: 5432,
                bind: None,
                process: None,
                container: Some("db".into()),
                service: None,
                firewall_open: None,
            },
            PortBinding {
                port: 22,
                bind: Some("0.0.0.0".into()),
                process: Some("sshd".into()),
                container: None,
                service: Some("ssh".into()),
                firewall_open: Some(true),
            },
        ]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].binding.port, 22);
        assert_eq!(rows[0].exposure, PortExposure::Public);
        assert_eq!(rows[0].suggested_tunnel_port, None);
        assert_eq!(rows[1].exposure, PortExposure::Loopback);
        assert_eq!(rows[1].suggested_tunnel_port, Some(5432));
        assert_eq!(rows[1].binding.process.as_deref(), Some("postgres"));

        let steps = runbook_for_exception(&FleetException {
            host: "a".into(),
            severity: 2,
            message: "service failed: api.service".into(),
        });
        assert_eq!(steps.len(), 2);
        assert!(steps[0].command.contains("api.service"));
        // Hostile names are never interpolated into a command.
        let steps = runbook_for_exception(&FleetException {
            host: "a".into(),
            severity: 2,
            message: "service failed: x; rm -rf /".into(),
        });
        assert!(!steps[0].command.contains("rm -rf"));
        assert!(
            runbook_for_exception(&FleetException {
                host: "a".into(),
                severity: 1,
                message: "something else".into(),
            })
            .is_empty()
        );
    }

    #[test]
    fn probe_parse_and_store_round_trip() {
        let hash = "a".repeat(64);
        let out = format!(
            "config {hash} /etc/ssh/sshd_config\n\
             config notahash /etc/hosts\n\
             posture password_auth yes\n\
             posture root_login prohibit-password\n\
             posture failed_logins_24h 12\n\
             garbage line\n"
        );
        let probe = parse_fleet_probe(&out, 42);
        assert_eq!(probe.fingerprints.len(), 1);
        assert_eq!(probe.facts.password_auth_enabled, Some(true));
        assert_eq!(probe.facts.root_login_enabled, Some(false));
        assert_eq!(probe.facts.failed_logins_24h, Some(12));
        assert!(FLEET_PROBE_SCRIPT.contains("sha256sum"));
        assert!(!FLEET_PROBE_SCRIPT.contains("rm "));

        let dir = std::env::temp_dir().join(format!("veyhost-fleet-test-{}", std::process::id()));
        let path = dir.join("fleet.json");
        let mut store = FleetStore::default();
        store.history.insert(
            "host-1".into(),
            (0..5).map(|i| point(i * 3600, 50.0)).collect(),
        );
        let incident = Incident {
            unix_s: 100,
            host: "web".into(),
            kind: IncidentKind::AlertFired,
            summary: "web: CPU at 95%".into(),
            link: "monitor".into(),
        };
        assert!(store.record_incident(incident.clone()));
        assert!(!store.record_incident(incident)); // repeat suppressed
        store
            .config_baselines
            .insert("host-1".into(), probe.fingerprints);
        store.save(&path, 5 * 3600).unwrap();
        let loaded = FleetStore::load(&path);
        assert_eq!(loaded.incidents.len(), 1);
        assert_eq!(loaded.history["host-1"].len(), 5);
        assert_eq!(loaded.config_baselines["host-1"].len(), 1);
        // Corrupt file loads as empty, never panics.
        std::fs::write(&path, b"{nope").unwrap();
        assert_eq!(FleetStore::load(&path), FleetStore::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
