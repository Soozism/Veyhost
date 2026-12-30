//! Agentless collector protocol: an ephemeral POSIX sh + awk script run
//! over an SSH exec channel, streaming one JSON object per line.
//!
//! The script is delivered on the exec channel's stdin to `exec sh`, so
//! nothing is written to the server, no file is created, and the script
//! text never appears in the server's process list (the collector shows
//! up honestly as `sh` / `awk -f /dev/fd/3` / `sleep`). It reads `/proc`
//! and `/sys` only, plus `df -P -k -l` for local filesystems. It exits
//! when the channel closes (awk dies by SIGPIPE and the script follows),
//! when the sshd session process that launched it dies (parent check
//! each iteration, so a dropped connection cannot orphan it), or on
//! HUP/TERM/INT. Requires a Linux server with `sh`, `awk` (gawk and
//! mawk both verified; busybox awk may truncate process command lines
//! at the first NUL, leaving argv[0]) and `df`.
//!
//! Wire format v1 (compact arrays, one object per line):
//! `{"v":1,"hz":100,"uptime":…,"load":[1,5,15,running,threads],
//! "cpu":[[user,nice,system,idle,iowait,irq,softirq,steal], …cores],
//! "mem":[total,free,available,buffers,cached,swap_total,swap_free] (kB),
//! "net":[[name,rx_bytes,rx_packets,rx_errors,tx_bytes,tx_packets,tx_errors]],
//! "disk":[[name,reads,sectors_read,writes,sectors_written,io_ms]],
//! "fs":[[source,total_kb,used_kb,avail_kb,mount]],
//! "temp":[[label,millidegrees_c]], "freq_khz":…|null,
//! "users":[name], "reboot_required":bool,
//! "pending_updates":…|null, "smart":[[device,1|0|null]],
//! "host":[hostname,kernel,os,cpu_model,os_id,os_id_like,os_version],
//! "procs":[[pid,ppid,uid,user,state,utime,stime,threads,rss_kb,command]]}`
//! A fatal collector problem is `{"v":1,"error":"…"}` and exit code 3.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use serde::Deserialize;

use crate::{CpuTimes, FilesystemUsage, LoadAvg, MemInfo, NetInterface, ParseError, Result};

/// The collector script as embedded at compile time. Do not send
/// this verbatim: a Windows checkout with `core.autocrlf` embeds
/// CRLF line endings, and dash on the server chokes on the `\r`
/// (`trap: PIPE\r: bad trap`, then a syntax error). Send
/// [`collector_script_bytes`] instead. (`.gitattributes` also pins
/// `*.sh` to LF; the runtime strip is the half that cannot be
/// defeated by checkout settings.)
pub const COLLECTOR_SCRIPT: &str = include_str!("collector.sh");

/// Strip every carriage return from a script about to run under a
/// POSIX shell on a remote server, so CRLF (or stray CR) line
/// endings from the build machine's checkout can never reach `sh`.
/// Borrows when the script is already LF-only, the normal case.
pub fn normalize_script_line_endings(script: &str) -> Cow<'_, [u8]> {
    if script.as_bytes().contains(&b'\r') {
        Cow::Owned(script.bytes().filter(|byte| *byte != b'\r').collect())
    } else {
        Cow::Borrowed(script.as_bytes())
    }
}

/// The collector script bytes to write to the exec channel's stdin:
/// [`COLLECTOR_SCRIPT`] with line endings normalized to LF.
pub fn collector_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(COLLECTOR_SCRIPT)
}

/// Sample cadences the collector accepts (issue #90): 2 s while
/// the user watches, slower in the background. The script
/// re-validates against the same allowlist.
pub const SAMPLE_INTERVALS_SECS: [u64; 3] = [2, 10, 15];

/// Collector script bytes for a sample cadence: an assignment
/// line the script reads, then the LF-normalized script.
/// Values outside [`SAMPLE_INTERVALS_SECS`] fall back to 2 s —
/// a cadence bug must never become a busy loop on the server.
pub fn collector_script_bytes_with_interval(secs: u64) -> Vec<u8> {
    let secs = if SAMPLE_INTERVALS_SECS.contains(&secs) {
        secs
    } else {
        2
    };
    let mut bytes = format!("veyhost_interval={secs}\n").into_bytes();
    bytes.extend_from_slice(&collector_script_bytes());
    bytes
}

/// Exec command that runs the collector: the user's shell only has to
/// parse `exec sh` (works in sh/bash/zsh/fish/csh), then the script
/// arrives on stdin and EOF marks its end.
pub const COLLECTOR_COMMAND: &str = "exec sh";

/// Windows collector (issue #11): PowerShell/CIM script emitting
/// the same wire format. Delivered as `-EncodedCommand`
/// (base64 UTF-16LE) so no quoting survives the SSH exec string
/// and nothing is written on the server.
pub const WINDOWS_COLLECTOR_SCRIPT: &str = include_str!("collector.ps1");

/// Exec command that runs the Windows collector at the live
/// cadence. Prefer [`windows_collector_command_with_interval`]:
/// the collector must slow down with the same cadence policy as
/// Linux instead of polling CIM every 2 s forever.
pub fn windows_collector_command() -> String {
    windows_collector_command_with_interval(2)
}

/// Exec command that runs the Windows collector at a sample
/// cadence. Values outside [`SAMPLE_INTERVALS_SECS`] fall back
/// to 2 s, matching the Linux script's allowlist.
pub fn windows_collector_command_with_interval(secs: u64) -> String {
    let secs = if SAMPLE_INTERVALS_SECS.contains(&secs) {
        secs
    } else {
        2
    };
    let script = format!("$veyhostInterval = {secs}\n{WINDOWS_COLLECTOR_SCRIPT}");
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    format!(
        "powershell -NoProfile -NonInteractive -EncodedCommand {}",
        base64_encode(&utf16)
    )
}

/// RFC 4648 base64 with padding (for `-EncodedCommand` only;
/// small enough to keep in-tree instead of a dependency).
fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Sample cadence of the collector script.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);

/// One raw collector sample. Counters are cumulative; rates and
/// percentages come from [`derive`] against the previous sample.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Sample {
    pub v: u32,
    /// USER_HZ of the server (clock ticks per second for CPU times).
    pub hz: u64,
    #[serde(rename = "uptime")]
    pub uptime_s: f64,
    pub load: LoadAvg,
    /// Aggregate first, then one entry per core.
    pub cpu: Vec<CpuTimes>,
    pub mem: MemKb,
    pub net: Vec<NetInterface>,
    pub disk: Vec<DiskCounters>,
    pub fs: Vec<FsKb>,
    pub temp: Vec<TempReading>,
    pub freq_khz: Option<u64>,
    pub host: HostFacts,
    pub procs: Vec<ProcSample>,
    /// Logged-in usernames (`who`), de-duplicated; empty when
    /// nobody is logged in or from an older collector.
    #[serde(default)]
    pub users: Vec<String>,
    /// `/var/run/reboot-required` present (Debian/Ubuntu).
    #[serde(default)]
    pub reboot_required: bool,
    /// Pending package updates when the server reports them
    /// cheaply (update-notifier stamp); `None` = unknown, never
    /// invented as zero (issue #11).
    #[serde(default)]
    pub pending_updates: Option<u32>,
    /// SMART health per device when `smartctl` exists:
    /// `(device, Some(true)=PASSED, Some(false)=FAILED,
    /// None=verdict unreadable)`. Empty when absent (#11).
    #[serde(default, deserialize_with = "de_smart")]
    pub smart: Vec<(String, Option<bool>)>,
}

/// SMART wire form is `[[device, 1|0|null]]` (awk-friendly);
/// JSON booleans are accepted too (PowerShell collector).
fn de_smart<'de, D>(deserializer: D) -> std::result::Result<Vec<(String, Option<bool>)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Verdict {
        Bool(bool),
        Num(i64),
        Null,
    }
    let rows = Vec::<(String, Verdict)>::deserialize(deserializer)?;
    Ok(rows
        .into_iter()
        .map(|(device, verdict)| {
            let verdict = match verdict {
                Verdict::Bool(b) => Some(b),
                Verdict::Num(1) => Some(true),
                Verdict::Num(0) => Some(false),
                _ => None,
            };
            (device, verdict)
        })
        .collect())
}

/// `/proc/meminfo` figures in kB, in wire order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct MemKb {
    pub total: u64,
    pub free: u64,
    pub available: u64,
    pub buffers: u64,
    pub cached: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

impl MemKb {
    pub fn to_mem_info(&self) -> MemInfo {
        MemInfo {
            total_bytes: self.total.saturating_mul(1024),
            free_bytes: self.free.saturating_mul(1024),
            available_bytes: self.available.saturating_mul(1024),
            buffers_bytes: self.buffers.saturating_mul(1024),
            cached_bytes: self.cached.saturating_mul(1024),
            swap_total_bytes: self.swap_total.saturating_mul(1024),
            swap_free_bytes: self.swap_free.saturating_mul(1024),
        }
    }
}

/// Whole-disk counters from `/proc/diskstats`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DiskCounters {
    pub name: String,
    pub reads_completed: u64,
    pub sectors_read: u64,
    pub writes_completed: u64,
    pub sectors_written: u64,
    pub io_time_ms: u64,
}

/// One `df -P -k -l` row (local filesystems, 1 kB blocks).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FsKb {
    pub filesystem: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub available_kb: u64,
    pub mount_point: String,
}

/// One thermal sensor reading.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TempReading {
    pub label: String,
    pub millidegrees_c: i64,
}

/// Static-ish host facts, repeated per sample (cheap, always fresh).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HostFacts {
    pub hostname: String,
    pub kernel: String,
    /// `PRETTY_NAME` from `/etc/os-release`; empty when unavailable.
    pub os: String,
    /// First `model name` from `/proc/cpuinfo`; empty on some arches.
    pub cpu_model: String,
    /// `ID` from `/etc/os-release` (issue #35 distro detection);
    /// empty when unavailable or from an older collector.
    #[serde(default)]
    pub os_id: String,
    /// `ID_LIKE` tokens, space-separated as reported.
    #[serde(default)]
    pub os_id_like: String,
    /// `VERSION_ID` from `/etc/os-release`; empty when absent.
    #[serde(default)]
    pub os_version: String,
}

/// One process row. `utime`/`stime` are cumulative USER_HZ ticks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProcSample {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    /// Username from `/etc/passwd`, or the numeric uid for NSS users.
    pub user: String,
    /// Single-letter state from `/proc/<pid>/stat` (R, S, D, Z, …).
    pub state: String,
    pub utime: u64,
    pub stime: u64,
    pub threads: u64,
    pub rss_kb: u64,
    /// Full command line, or `[comm]` for kernel threads.
    pub command: String,
    /// Cumulative bytes read from storage (`/proc/<pid>/io`
    /// read_bytes); `None` when unreadable (other users'
    /// processes without privilege) or from an older collector
    /// (issue #12).
    #[serde(default)]
    pub io_read_bytes: Option<u64>,
    #[serde(default)]
    pub io_write_bytes: Option<u64>,
}

/// Parse one collector output line. Non-JSON noise (a login shell's
/// startup files can print before `exec sh` runs) is the caller's to
/// skip: this returns `Err` for anything that is not a valid sample,
/// with [`ParseError::Collector`] for the script's own fatal report.
pub fn parse_sample_line(line: &str) -> Result<Sample> {
    let line = line.trim();
    #[derive(Deserialize)]
    struct ErrorLine {
        error: String,
    }
    // Happy path parses once (#93): the collector error line is
    // only tried after a sample parse fails, instead of every
    // 2 s sample paying for a doomed ErrorLine parse first.
    let sample: Sample = match serde_json::from_str(line) {
        Ok(sample) => sample,
        Err(e) => {
            if let Ok(err) = serde_json::from_str::<ErrorLine>(line) {
                return Err(ParseError::Collector(err.error));
            }
            return Err(ParseError::InvalidSample(e.to_string()));
        }
    };
    if sample.v != 1 {
        return Err(ParseError::InvalidSample(format!(
            "unsupported collector protocol version {}",
            sample.v
        )));
    }
    if sample.cpu.is_empty() || sample.mem.total == 0 || sample.hz == 0 {
        return Err(ParseError::InvalidSample(
            "sample is missing cpu, memory or clock-tick data".into(),
        ));
    }
    Ok(sample)
}

/// Per-interface throughput derived from two samples.
#[derive(Debug, Clone, PartialEq)]
pub struct NetRate {
    pub name: String,
    pub rx_bytes_per_s: f64,
    pub tx_bytes_per_s: f64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// Per-disk throughput derived from two samples (512-byte sectors).
#[derive(Debug, Clone, PartialEq)]
pub struct DiskRate {
    pub name: String,
    pub read_bytes_per_s: f64,
    pub write_bytes_per_s: f64,
    /// Share of wall time the device was busy, 0..=100.
    pub util_percent: f64,
}

/// One process with derived CPU/memory shares.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub user: String,
    pub state: String,
    pub threads: u64,
    pub rss_bytes: u64,
    pub command: String,
    /// Percent of one core (top-style; can exceed 100). `None` on the
    /// first sample or for a process that just appeared — never faked.
    pub cpu_percent: Option<f64>,
    /// RSS as a percent of total memory.
    pub mem_percent: f64,
    /// Cumulative storage I/O, when readable (issue #12).
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    /// Storage I/O rates since the previous sample (B/s);
    /// `None` on first sighting, never faked.
    pub io_read_rate: Option<f64>,
    pub io_write_rate: Option<f64>,
}

impl ProcessInfo {
    /// Human state label for the table/inspector.
    pub fn state_label(&self) -> &'static str {
        match self.state.as_str() {
            "R" => "Running",
            "S" => "Sleeping",
            "D" => "Disk wait",
            "Z" => "Zombie",
            "T" | "t" => "Stopped",
            "X" | "x" => "Dead",
            "I" => "Idle",
            _ => "Unknown",
        }
    }
}

/// A display-ready snapshot: absolute values plus rates against the
/// previous sample. Rate fields are `None`/empty until a second sample
/// arrives, so the UI can say "collecting" instead of inventing 0%.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    /// Aggregate CPU busy percent; `None` on the first sample.
    pub cpu_percent: Option<f64>,
    pub per_core_percent: Vec<Option<f64>>,
    pub core_count: usize,
    pub mem: MemInfo,
    pub swap_used_percent: f64,
    pub load: LoadAvg,
    pub uptime_s: f64,
    pub net: Vec<NetRate>,
    /// Total throughput excluding loopback; `None` on the first sample.
    pub net_rx_bytes_per_s: Option<f64>,
    pub net_tx_bytes_per_s: Option<f64>,
    pub disk: Vec<DiskRate>,
    /// Local filesystems, pseudo-filesystems filtered, deduplicated,
    /// largest first.
    pub filesystems: Vec<FilesystemUsage>,
    /// (label, degrees C), hottest first.
    pub temperatures: Vec<(String, f64)>,
    pub freq_mhz: Option<f64>,
    pub host: HostFacts,
    pub processes: Vec<ProcessInfo>,
    /// Logged-in usernames, de-duplicated.
    pub users: Vec<String>,
    /// A reboot is pending (package updates require it).
    pub reboot_required: bool,
    /// Pending package updates, when reported (issue #11).
    pub pending_updates: Option<u32>,
    /// SMART health per device, when smartctl exists (#11).
    pub smart: Vec<(String, Option<bool>)>,
}

impl Snapshot {
    /// The filesystem mounted at `/`, when reported.
    pub fn root_filesystem(&self) -> Option<&FilesystemUsage> {
        self.filesystems.iter().find(|fs| fs.mount_point == "/")
    }

    /// Disk usage shown in the overview band: root, else the largest.
    pub fn headline_filesystem(&self) -> Option<&FilesystemUsage> {
        self.root_filesystem().or_else(|| self.filesystems.first())
    }
}

const PSEUDO_SOURCES: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "ramfs",
    "autofs",
    "binfmt_misc",
    "hugetlbfs",
    "nsfs",
    "efivarfs",
    "selinuxfs",
];

fn derive_filesystems(fs: &[FsKb]) -> Vec<FilesystemUsage> {
    let mut rows: Vec<FilesystemUsage> = Vec::with_capacity(fs.len());
    for row in fs {
        if row.total_kb == 0 || PSEUDO_SOURCES.contains(&row.filesystem.as_str()) {
            continue;
        }
        if row.mount_point.starts_with("/proc")
            || row.mount_point.starts_with("/sys")
            || row.mount_point.starts_with("/dev/")
            || row.mount_point == "/dev"
            // Bind mounts under /run (container/auth plumbing) repeat
            // their parent tmpfs; /run itself stays.
            || row.mount_point.starts_with("/run/")
            // Single-file bind mounts (e.g. /etc/hosts in containers).
            || row.mount_point.starts_with("/etc/")
        {
            continue;
        }
        let usage = FilesystemUsage {
            filesystem: row.filesystem.clone(),
            total_bytes: row.total_kb.saturating_mul(1024),
            used_bytes: row.used_kb.saturating_mul(1024),
            available_bytes: row.available_kb.saturating_mul(1024),
            mount_point: row.mount_point.clone(),
        };
        // Bind mounts repeat the same filesystem; keep the shortest
        // mount path for identical figures.
        match rows.iter_mut().find(|r| {
            r.filesystem == usage.filesystem
                && r.total_bytes == usage.total_bytes
                && r.used_bytes == usage.used_bytes
                && r.available_bytes == usage.available_bytes
        }) {
            Some(existing) => {
                if usage.mount_point.len() < existing.mount_point.len() {
                    existing.mount_point = usage.mount_point;
                }
            }
            None => rows.push(usage),
        }
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.total_bytes));
    rows
}

/// Derive a snapshot from `cur`, using `prev` (and the wall time
/// between the samples) for every rate. Counter resets (interface or
/// disk reappearing) saturate to zero instead of going negative.
pub fn derive(prev: Option<&Sample>, cur: &Sample, elapsed: Duration) -> Snapshot {
    let secs = elapsed.as_secs_f64();
    let have_prev = prev.is_some() && secs > 0.05;

    // Guard both sides (issue #60): parse_sample_line rejects an
    // empty cpu list, but derive() is public and a hostile or
    // truncated sample must yield None, never an index panic.
    let cpu_percent = if have_prev {
        match (prev.and_then(|p| p.cpu.first()), cur.cpu.first()) {
            (Some(before), Some(now)) => Some(before.usage_percent(now)),
            _ => None,
        }
    } else {
        None
    };
    let per_core_percent: Vec<Option<f64>> = cur
        .cpu
        .iter()
        .skip(1)
        .enumerate()
        .map(|(i, core)| {
            if have_prev {
                prev.unwrap()
                    .cpu
                    .get(i + 1)
                    .map(|before| before.usage_percent(core))
            } else {
                None
            }
        })
        .collect();

    let mem = cur.mem.to_mem_info();
    let swap_used_percent = if mem.swap_total_bytes == 0 {
        0.0
    } else {
        mem.swap_total_bytes.saturating_sub(mem.swap_free_bytes) as f64
            / mem.swap_total_bytes as f64
            * 100.0
    };

    let mut net = Vec::with_capacity(if have_prev { cur.net.len() } else { 0 });
    let (mut total_rx, mut total_tx) = (0.0_f64, 0.0_f64);
    if have_prev {
        let prev_net = &prev.unwrap().net;
        let mut before: HashMap<&str, &NetInterface> = HashMap::with_capacity(prev_net.len());
        before.extend(prev_net.iter().map(|n| (n.name.as_str(), n)));
        for iface in &cur.net {
            let (rx, tx) = match before.get(iface.name.as_str()) {
                Some(old) => (
                    iface.rx_bytes.saturating_sub(old.rx_bytes) as f64 / secs,
                    iface.tx_bytes.saturating_sub(old.tx_bytes) as f64 / secs,
                ),
                None => (0.0, 0.0),
            };
            if iface.name != "lo" {
                total_rx += rx;
                total_tx += tx;
            }
            net.push(NetRate {
                name: iface.name.clone(),
                rx_bytes_per_s: rx,
                tx_bytes_per_s: tx,
                rx_errors: iface.rx_errors,
                tx_errors: iface.tx_errors,
            });
        }
        // Busiest interface first; loopback last.
        net.sort_by(|a, b| {
            let key = |n: &NetRate| (n.name == "lo", -(n.rx_bytes_per_s + n.tx_bytes_per_s));
            key(a)
                .partial_cmp(&key(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }

    let mut disk = Vec::with_capacity(if have_prev { cur.disk.len() } else { 0 });
    if have_prev {
        let prev_disk = &prev.unwrap().disk;
        let mut before: HashMap<&str, &DiskCounters> = HashMap::with_capacity(prev_disk.len());
        before.extend(prev_disk.iter().map(|d| (d.name.as_str(), d)));
        for dev in &cur.disk {
            let (read, write, util) = match before.get(dev.name.as_str()) {
                Some(old) => (
                    dev.sectors_read.saturating_sub(old.sectors_read) as f64 * 512.0 / secs,
                    dev.sectors_written.saturating_sub(old.sectors_written) as f64 * 512.0 / secs,
                    (dev.io_time_ms.saturating_sub(old.io_time_ms) as f64 / (secs * 1000.0)
                        * 100.0)
                        .min(100.0),
                ),
                None => (0.0, 0.0, 0.0),
            };
            disk.push(DiskRate {
                name: dev.name.clone(),
                read_bytes_per_s: read,
                write_bytes_per_s: write,
                util_percent: util,
            });
        }
        disk.sort_by(|a, b| {
            (b.read_bytes_per_s + b.write_bytes_per_s)
                .partial_cmp(&(a.read_bytes_per_s + a.write_bytes_per_s))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }

    let mut temperatures: Vec<(String, f64)> = cur
        .temp
        .iter()
        .map(|t| (t.label.clone(), t.millidegrees_c as f64 / 1000.0))
        .collect();
    temperatures.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    let prev_procs: HashMap<u32, &ProcSample> = if have_prev {
        let prev_procs = &prev.unwrap().procs;
        let mut map = HashMap::with_capacity(prev_procs.len());
        map.extend(prev_procs.iter().map(|p| (p.pid, p)));
        map
    } else {
        HashMap::new()
    };
    let processes = cur
        .procs
        .iter()
        .map(|p| {
            let cpu_percent = if have_prev {
                prev_procs.get(&p.pid).map(|old| {
                    let delta_ticks = p
                        .utime
                        .saturating_add(p.stime)
                        .saturating_sub(old.utime.saturating_add(old.stime));
                    delta_ticks as f64 / cur.hz as f64 / secs * 100.0
                })
            } else {
                None
            };
            let io_rate = |cur_v: Option<u64>, prev_v: Option<u64>| -> Option<f64> {
                match (have_prev, cur_v, prev_v) {
                    (true, Some(c), Some(o)) if secs > 0.0 => {
                        Some(c.saturating_sub(o) as f64 / secs)
                    }
                    _ => None,
                }
            };
            let old = prev_procs.get(&p.pid);
            ProcessInfo {
                pid: p.pid,
                ppid: p.ppid,
                uid: p.uid,
                user: p.user.clone(),
                state: p.state.clone(),
                threads: p.threads,
                rss_bytes: p.rss_kb.saturating_mul(1024),
                command: p.command.clone(),
                cpu_percent,
                mem_percent: if mem.total_bytes == 0 {
                    0.0
                } else {
                    p.rss_kb as f64 * 1024.0 / mem.total_bytes as f64 * 100.0
                },
                io_read_bytes: p.io_read_bytes,
                io_write_bytes: p.io_write_bytes,
                io_read_rate: io_rate(p.io_read_bytes, old.and_then(|o| o.io_read_bytes)),
                io_write_rate: io_rate(p.io_write_bytes, old.and_then(|o| o.io_write_bytes)),
            }
        })
        .collect();

    Snapshot {
        cpu_percent,
        per_core_percent,
        core_count: cur.cpu.len().saturating_sub(1),
        mem,
        swap_used_percent,
        load: cur.load,
        uptime_s: cur.uptime_s,
        net,
        net_rx_bytes_per_s: have_prev.then_some(total_rx),
        net_tx_bytes_per_s: have_prev.then_some(total_tx),
        disk,
        filesystems: derive_filesystems(&cur.fs),
        temperatures,
        freq_mhz: cur.freq_khz.map(|khz| khz as f64 / 1000.0),
        host: cur.host.clone(),
        processes,
        users: cur.users.clone(),
        reboot_required: cur.reboot_required,
        pending_updates: cur.pending_updates,
        smart: cur.smart.clone(),
    }
}

/// Which metric a history series extracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    Cpu,
    Memory,
    Disk,
    Network,
    Load,
}

/// One history point, timestamped in caller-supplied monotonic seconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HistoryPoint {
    pub t: f64,
    /// Fractions 0..=1 (load is load-per-core, can exceed 1).
    pub cpu: Option<f64>,
    pub memory: f64,
    pub disk: f64,
    /// Total rx+tx bytes/s excluding loopback.
    pub network_bps: Option<f64>,
    pub load_per_core: f64,
}

impl HistoryPoint {
    pub fn from_snapshot(t: f64, snapshot: &Snapshot) -> Self {
        Self {
            t,
            cpu: snapshot.cpu_percent.map(|p| p / 100.0),
            memory: snapshot.mem.used_percent() / 100.0,
            disk: snapshot
                .headline_filesystem()
                .map(|fs| fs.used_percent() / 100.0)
                .unwrap_or(0.0),
            network_bps: match (snapshot.net_rx_bytes_per_s, snapshot.net_tx_bytes_per_s) {
                (Some(rx), Some(tx)) => Some(rx + tx),
                _ => None,
            },
            load_per_core: if snapshot.core_count == 0 {
                snapshot.load.one
            } else {
                snapshot.load.one / snapshot.core_count as f64
            },
        }
    }

    fn value(&self, metric: Metric) -> Option<f64> {
        match metric {
            Metric::Cpu => self.cpu,
            Metric::Memory => Some(self.memory),
            Metric::Disk => Some(self.disk),
            Metric::Network => self.network_bps,
            Metric::Load => Some(self.load_per_core),
        }
    }
}

/// Bounded in-memory history (local only; syncing history is issue
/// #13). Charts resample it at render time: with flowing motion the
/// resample instant advances continuously so the curve glides between
/// 2-second samples; with reduced motion it is pinned to the newest
/// sample so the chart steps. Points before monitoring started are
/// `None`, never a fabricated flat line.
#[derive(Debug, Clone)]
pub struct History {
    points: VecDeque<HistoryPoint>,
    capacity: usize,
}

impl Default for History {
    fn default() -> Self {
        // 150 points at 2 s = 5 minutes.
        Self::new(150)
    }
}

impl History {
    pub fn new(capacity: usize) -> Self {
        Self {
            points: VecDeque::new(),
            capacity: capacity.max(2),
        }
    }

    pub fn push(&mut self, point: HistoryPoint) {
        if let Some(last) = self.points.back()
            && point.t <= last.t
        {
            return;
        }
        self.points.push_back(point);
        while self.points.len() > self.capacity {
            self.points.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.points.clear();
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    pub fn last_time(&self) -> Option<f64> {
        self.points.back().map(|p| p.t)
    }

    /// Peak network throughput in the window, for chart scaling.
    pub fn network_peak_bps(&self, now: f64, window_s: f64) -> f64 {
        // Points are time-ordered: scan from the newest and stop
        // at the window edge instead of filtering the whole deque.
        self.points
            .iter()
            .rev()
            .take_while(|p| p.t >= now - window_s)
            .filter_map(|p| p.network_bps)
            .fold(0.0, f64::max)
    }

    /// Resample `metric` into `count` chart values over the last
    /// `window_s` seconds ending at `now`, linearly interpolated
    /// between samples. Values are raw (fractions, or bytes/s for
    /// network); the caller normalizes. `None` where no data exists
    /// yet or the metric had no rate at that point.
    pub fn series(
        &self,
        metric: Metric,
        now: f64,
        window_s: f64,
        count: usize,
        reduced_motion: bool,
    ) -> Vec<Option<f32>> {
        let mut out = Vec::new();
        self.series_into(metric, now, window_s, count, reduced_motion, &mut out);
        out
    }

    /// [`History::series`] into a reused buffer: the chart flow
    /// resamples five series at frame cadence, so the buffer
    /// must not allocate per frame. One sweep over the points —
    /// the previous version re-scanned the deque from the back
    /// for every output value, O(count x history).
    pub fn series_into(
        &self,
        metric: Metric,
        now: f64,
        window_s: f64,
        count: usize,
        reduced_motion: bool,
        out: &mut Vec<Option<f32>>,
    ) {
        out.clear();
        if count == 0 {
            return;
        }
        out.reserve(count);
        let end = if reduced_motion {
            self.last_time().unwrap_or(now)
        } else {
            now
        };
        let start = end - window_s;
        // Cursor: index of the last point at or before the
        // current query time; query times ascend with i.
        let mut cursor: Option<usize> = None;
        let mut previous_t = f64::NEG_INFINITY;
        for i in 0..count {
            let t = if count == 1 {
                end
            } else {
                start + window_s * i as f64 / (count - 1) as f64
            };
            if t < previous_t {
                // Negative window: query times descend, the
                // sweep cursor must restart.
                cursor = None;
            }
            previous_t = t;
            while let Some(next) = self.points.get(cursor.map_or(0, |c| c + 1)) {
                if next.t <= t {
                    cursor = Some(cursor.map_or(0, |c| c + 1));
                } else {
                    break;
                }
            }
            let value = cursor.and_then(|index| {
                let point = &self.points[index];
                let v0 = point.value(metric)?;
                match self
                    .points
                    .get(index + 1)
                    .and_then(|after| after.value(metric).map(|v1| (after.t, v1)))
                {
                    Some((t1, v1)) if t1 > point.t => {
                        Some(v0 + (v1 - v0) * (t - point.t) / (t1 - point.t))
                    }
                    _ => Some(v0),
                }
            });
            out.push(value.map(|v| v as f32));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    pub(crate) fn sample_snapshot() -> Snapshot {
        let sample = parse_sample_line(tests::SAMPLE_JSON).unwrap();
        derive(None, &sample, Duration::from_secs(2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SAMPLE_JSON: &str = r#"{"v":1,"hz":100,"uptime":123456.78,"load":[0.52,0.58,0.59,2,1234],"cpu":[[4705,356,1742,123456,89,0,321,45],[2400,180,900,61000,40,0,160,20],[2305,176,842,62456,49,0,161,25]],"mem":[16384000,1024000,8192000,512000,4096000,2097152,1048576],"net":[["lo",1000,10,0,1000,10,0],["eth0",987654321,123456,2,555444333,65432,1]],"disk":[["sda",1000,200000,500,100000,30000],["sda1",900,190000,400,90000,28000]],"fs":[["/dev/sda1",104857600,52428800,52428800,"/"],["tmpfs",8192000,0,8192000,"/dev/shm"],["proc",0,0,0,"/proc"],["/dev/sda1",104857600,52428800,52428800,"/var/lib/bind"]],"temp":[["coretemp Package id 0",55000],["acpitz",40000]],"freq_khz":3400000,"host":["web-1","6.8.0-45-generic","Ubuntu 24.04.1 LTS","Intel(R) Core(TM) i7","ubuntu","debian","24.04"],"procs":[[1,0,0,"root","S",100,50,1,12000,"/sbin/init splash"],[4242,1,1000,"deploy","R",5000,1000,12,512000,"/usr/bin/app --config /etc/app.toml"],[99,2,0,"root","S",0,10,1,0,"[kworker/0:1H]"]]}"#;

    #[test]
    fn parses_collector_sample() {
        let sample = parse_sample_line(SAMPLE_JSON).unwrap();
        assert_eq!(sample.cpu.len(), 3);
        assert_eq!(sample.cpu[0].user, 4705);
        assert_eq!(sample.mem.total, 16_384_000);
        assert_eq!(sample.net[1].name, "eth0");
        assert_eq!(sample.net[1].tx_bytes, 555_444_333);
        assert_eq!(sample.host.hostname, "web-1");
        assert_eq!(sample.host.os_id, "ubuntu");
        assert_eq!(sample.host.os_id_like, "debian");
        assert_eq!(sample.host.os_version, "24.04");
        assert_eq!(sample.procs[1].user, "deploy");
        assert_eq!(sample.procs[2].command, "[kworker/0:1H]");
        assert_eq!(sample.freq_khz, Some(3_400_000));
    }

    #[test]
    fn users_and_reboot_required_parse_with_defaults() {
        // Older collector: fields absent -> empty/false.
        let sample = parse_sample_line(SAMPLE_JSON).unwrap();
        assert!(sample.users.is_empty());
        assert!(!sample.reboot_required);
        let with = SAMPLE_JSON.replace(
            r#""procs":"#,
            r#""users":["deploy","root"],"reboot_required":true,"procs":"#,
        );
        let sample = parse_sample_line(&with).unwrap();
        assert_eq!(sample.users, vec!["deploy", "root"]);
        assert!(sample.reboot_required);
        let snap = derive(None, &sample, Duration::from_secs(2));
        assert_eq!(snap.users, vec!["deploy", "root"]);
        assert!(snap.reboot_required);
    }

    #[test]
    fn pending_updates_and_smart_parse() {
        let sample = parse_sample_line(SAMPLE_JSON).unwrap();
        assert_eq!(sample.pending_updates, None);
        assert!(sample.smart.is_empty());
        let with = SAMPLE_JSON.replace(
            r#""procs":"#,
            r#""pending_updates":17,"smart":[["sda",1],["nvme0n1",0],["sdb",null]],"procs":"#,
        );
        let sample = parse_sample_line(&with).unwrap();
        assert_eq!(sample.pending_updates, Some(17));
        assert_eq!(
            sample.smart,
            vec![
                ("sda".to_string(), Some(true)),
                ("nvme0n1".to_string(), Some(false)),
                ("sdb".to_string(), None),
            ]
        );
        let snap = derive(None, &sample, Duration::from_secs(2));
        assert_eq!(snap.pending_updates, Some(17));
        assert_eq!(snap.smart.len(), 3);
    }

    #[test]
    fn windows_collector_sample_parses_and_derives() {
        let json = r#"{"v":1,"hz":100,"uptime":86400.0,"load":[2.0,2.0,2.0,0,180],"cpu":[[120,0,0,80,0,0,0,0],[60,0,0,40,0,0,0,0],[60,0,0,40,0,0,0,0]],"mem":[16777216,8388608,8388608,0,0,4194304,4194304],"net":[["Intel NIC",1000000,1000,0,500000,500,0]],"disk":[["0 C:",1000,200000,500,100000,30000]],"fs":[["C:",104857600,52428800,52428800,"C:"]],"temp":[],"freq_khz":3400000,"host":["WIN-SRV","10.0.20348","Microsoft Windows Server 2022","Intel Xeon","windows","","10.0.20348"],"procs":[[4,0,0,"-","R",5000,0,120,8192,"System"],[1234,900,0,"-","S",250,0,12,512000,"server.exe --run"]],"users":[],"reboot_required":true}"#;
        let first = parse_sample_line(json).unwrap();
        assert_eq!(first.host.os_id, "windows");
        assert!(first.reboot_required);
        let second = parse_sample_line(&json.replace("[120,0,0,80", "[240,0,0,160")).unwrap();
        let snap = derive(Some(&first), &second, Duration::from_secs(2));
        assert_eq!(snap.core_count, 2);
        assert!(snap.cpu_percent.is_some_and(|p| (p - 60.0).abs() < 0.1));
        assert_eq!(snap.filesystems[0].mount_point, "C:");
    }

    #[test]
    fn windows_collector_command_is_encoded() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"f"), "Zg==");
        let command = windows_collector_command();
        assert!(command.starts_with("powershell -NoProfile -NonInteractive -EncodedCommand "));
        assert!(!command.contains('\n'));
        // Cadence is embedded; outside the allowlist falls back
        // to the 2 s command, never a busy loop.
        assert_ne!(windows_collector_command_with_interval(10), command);
        assert_ne!(windows_collector_command_with_interval(15), command);
        assert_eq!(windows_collector_command_with_interval(0), command);
        assert_eq!(windows_collector_command_with_interval(60), command);
        assert!(WINDOWS_COLLECTOR_SCRIPT.contains("Start-Sleep -Seconds $veyhostInterval"));
    }

    #[test]
    fn process_io_rates_derive_and_old_shape_parses() {
        // Old collector shape (no io fields) still parses (#12).
        let first = parse_sample_line(SAMPLE_JSON).unwrap();
        assert!(first.procs.iter().all(|p| p.io_read_bytes.is_none()));
        let with_io = SAMPLE_JSON.replace(r#"app.toml"]"#, r#"app.toml",1000000,2000000]"#);
        assert_ne!(with_io, SAMPLE_JSON, "fixture must contain the app proc");
        let a = parse_sample_line(&with_io).unwrap();
        let b =
            parse_sample_line(&with_io.replace(",1000000,2000000]", ",3000000,2000000]")).unwrap();
        let snap = derive(Some(&a), &b, Duration::from_secs(2));
        let app = snap
            .processes
            .iter()
            .find(|p| p.command.contains("app"))
            .unwrap();
        assert_eq!(app.io_read_rate, Some(1_000_000.0));
        assert_eq!(app.io_write_rate, Some(0.0));
    }

    #[test]
    fn older_collector_host_array_still_parses() {
        // Samples from a collector without the distro fields
        // (4-element host array) parse with empty detection.
        let old = SAMPLE_JSON.replace(r#","ubuntu","debian","24.04"]"#, "]");
        let sample = parse_sample_line(&old).unwrap();
        assert_eq!(sample.host.os, "Ubuntu 24.04.1 LTS");
        assert_eq!(sample.host.os_id, "");
        assert_eq!(sample.host.os_version, "");
    }

    #[test]
    fn rejects_noise_error_and_wrong_version() {
        assert!(parse_sample_line("Welcome to Ubuntu").is_err());
        match parse_sample_line(r#"{"v":1,"error":"no /proc/stat"}"#) {
            Err(ParseError::Collector(msg)) => assert_eq!(msg, "no /proc/stat"),
            other => panic!("expected collector error, got {other:?}"),
        }
        assert!(parse_sample_line(&SAMPLE_JSON.replace("\"v\":1", "\"v\":2")).is_err());
    }

    #[test]
    fn first_snapshot_has_no_invented_rates() {
        let sample = parse_sample_line(SAMPLE_JSON).unwrap();
        let snap = derive(None, &sample, Duration::from_secs(2));
        assert_eq!(snap.cpu_percent, None);
        assert_eq!(snap.per_core_percent, vec![None, None]);
        assert_eq!(snap.net_rx_bytes_per_s, None);
        assert!(snap.processes.iter().all(|p| p.cpu_percent.is_none()));
        // Absolute values are real from the first sample.
        assert!((snap.mem.used_percent() - 50.0).abs() < 0.01);
        assert!((snap.swap_used_percent - 50.0).abs() < 0.01);
        assert_eq!(snap.core_count, 2);
        assert_eq!(snap.temperatures[0].1, 55.0);
        // Pseudo-filesystems and bind duplicates are filtered.
        assert_eq!(snap.filesystems.len(), 1);
        assert_eq!(snap.headline_filesystem().unwrap().mount_point, "/");
    }

    #[test]
    fn derived_rates_match_counter_deltas() {
        let first = parse_sample_line(SAMPLE_JSON).unwrap();
        let mut second = first.clone();
        // 2 s later: aggregate busy +100 of +400 ticks = 25%.
        second.cpu[0].user += 100;
        second.cpu[0].idle += 300;
        second.cpu[1].user += 50;
        second.cpu[1].idle += 150;
        second.cpu[2].idle += 200;
        // eth0: +2 MB rx, +1 MB tx over 2 s; lo excluded from totals.
        second.net[0].rx_bytes += 10_000_000;
        second.net[1].rx_bytes += 2_000_000;
        second.net[1].tx_bytes += 1_000_000;
        // sda: +4096 sectors read, +2048 written, +1000 ms busy.
        second.disk[0].sectors_read += 4096;
        second.disk[0].sectors_written += 2048;
        second.disk[0].io_time_ms += 1000;
        // app process: +100 ticks at hz=100 over 2 s = 50% of one core.
        second.procs[1].utime += 100;

        let snap = derive(Some(&first), &second, Duration::from_secs(2));
        assert!((snap.cpu_percent.unwrap() - 25.0).abs() < 0.001);
        assert!((snap.per_core_percent[0].unwrap() - 25.0).abs() < 0.001);
        assert!((snap.per_core_percent[1].unwrap() - 0.0).abs() < 0.001);
        assert!((snap.net_rx_bytes_per_s.unwrap() - 1_000_000.0).abs() < 0.001);
        assert!((snap.net_tx_bytes_per_s.unwrap() - 500_000.0).abs() < 0.001);
        assert_eq!(snap.net[0].name, "eth0");
        let sda = &snap.disk[0];
        assert!((sda.read_bytes_per_s - 4096.0 * 512.0 / 2.0).abs() < 0.001);
        assert!((sda.util_percent - 50.0).abs() < 0.001);
        let app = snap.processes.iter().find(|p| p.pid == 4242).unwrap();
        assert!((app.cpu_percent.unwrap() - 50.0).abs() < 0.001);
        assert!(app.mem_percent > 3.0 && app.mem_percent < 3.2);
        assert_eq!(app.state_label(), "Running");
    }

    #[test]
    fn history_interpolates_and_steps_with_reduced_motion() {
        let mut history = History::new(10);
        let point = |t: f64, cpu: f64| HistoryPoint {
            t,
            cpu: Some(cpu),
            memory: 0.5,
            disk: 0.5,
            network_bps: Some(1000.0),
            load_per_core: 0.25,
        };
        history.push(point(100.0, 0.0));
        history.push(point(102.0, 1.0));
        // Flowing: at t=103 the window [101,103] interpolates.
        let flowing = history.series(Metric::Cpu, 103.0, 2.0, 3, false);
        assert_eq!(flowing, vec![Some(0.5), Some(1.0), Some(1.0)]);
        // Reduced motion pins the end to the newest sample (t=102).
        let stepped = history.series(Metric::Cpu, 103.0, 2.0, 3, true);
        assert_eq!(stepped, vec![Some(0.0), Some(0.5), Some(1.0)]);
        // Before monitoring started there is no data, not a flat line.
        let early = history.series(Metric::Cpu, 100.0, 10.0, 3, false);
        assert_eq!(early[0], None);
        assert_eq!(early[2], Some(0.0));
        // Capacity is bounded.
        for i in 0..20 {
            history.push(point(104.0 + i as f64, 0.5));
        }
        assert_eq!(history.len(), 10);
        // series_into reuses the buffer and matches series().
        let mut buffer = Vec::with_capacity(72);
        history.series_into(Metric::Cpu, 130.0, 60.0, 72, false, &mut buffer);
        assert_eq!(buffer, history.series(Metric::Cpu, 130.0, 60.0, 72, false));
        let capacity = buffer.capacity();
        history.series_into(Metric::Memory, 130.0, 60.0, 72, false, &mut buffer);
        assert_eq!(buffer.capacity(), capacity, "no realloc on reuse");
        history.series_into(Metric::Cpu, 130.0, 60.0, 0, false, &mut buffer);
        assert!(buffer.is_empty());
    }

    #[test]
    fn interval_script_allowlist_and_fallback() {
        for secs in SAMPLE_INTERVALS_SECS {
            let bytes = collector_script_bytes_with_interval(secs);
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.starts_with(&format!("veyhost_interval={secs}\n")));
            assert!(text.contains("sleep \"$veyhost_interval\""));
            assert!(!text.contains('\r'));
        }
        // Outside the allowlist: fall back to 2s, never busy-loop.
        for bad in [0, 1, 3, 60, u64::MAX] {
            let text = String::from_utf8(collector_script_bytes_with_interval(bad)).unwrap();
            assert!(text.starts_with("veyhost_interval=2\n"), "secs={bad}");
        }
        // The script itself re-validates (defense in depth).
        assert!(COLLECTOR_SCRIPT.contains("case ${veyhost_interval:-2} in 2|10|15)"));
    }

    #[test]
    fn normalize_strips_cr_and_borrows_when_lf_only() {
        // LF-only input is borrowed, byte-identical.
        let lf = "trap 'exit 0' PIPE\necho ok\n";
        assert!(matches!(
            normalize_script_line_endings(lf),
            Cow::Borrowed(bytes) if bytes == lf.as_bytes()
        ));
        // CRLF and stray CR both normalize to LF-only.
        assert_eq!(
            normalize_script_line_endings("a\r\nb\rc\r\n").as_ref(),
            b"a\nbc\n"
        );
        // The embedded collector as shipped is already LF-only, so
        // the bytes we send never carry a carriage return.
        assert!(!collector_script_bytes().contains(&b'\r'));
    }

    /// Run the real collector script locally (Linux only) and parse
    /// its output: proves the sh/awk program and the wire format agree
    /// on this machine, the same check the live SSH test does remotely.
    #[cfg(target_os = "linux")]
    #[test]
    fn collector_script_runs_and_parses_locally() {
        run_collector_and_parse(&collector_script_bytes());
    }

    /// Regression (Windows autocrlf checkout): the collector embedded
    /// with CRLF endings made dash on the server die with
    /// `trap: PIPE\r: bad trap` + a syntax error. The CRLF form must
    /// normalize back to the exact LF script and run.
    #[cfg(target_os = "linux")]
    #[test]
    fn crlf_collector_script_normalizes_and_runs_locally() {
        let crlf = COLLECTOR_SCRIPT.replace('\n', "\r\n");
        assert!(crlf.contains("\r\n"));
        let normalized = normalize_script_line_endings(&crlf);
        assert!(!normalized.contains(&b'\r'));
        assert_eq!(normalized.as_ref(), collector_script_bytes().as_ref());
        run_collector_and_parse(&normalized);
    }

    #[cfg(target_os = "linux")]
    fn run_collector_and_parse(script: &[u8]) {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};

        let mut child = Command::new("sh")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh");
        child.stdin.as_mut().unwrap().write_all(script).unwrap();
        drop(child.stdin.take());
        let stdout = child.stdout.take().unwrap();
        // Bounded wait for the first line: a blocking read would
        // hang CI forever if the collector wedged before printing.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(stdout).lines();
            let _ = tx.send(lines.next());
            // Dropping `lines` here closes stdout, which is exactly
            // the SIGPIPE shutdown exercised below.
        });
        let first = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Some(Ok(first))) => first,
            other => {
                let _ = child.kill();
                panic!("no first sample line within 10s: {other:?}");
            }
        };
        let sample = parse_sample_line(&first).expect("parse first sample");
        assert!(sample.cpu.len() >= 2, "aggregate plus at least one core");
        assert!(sample.mem.total > 0);
        assert!(!sample.procs.is_empty());
        assert!(
            sample.procs.iter().any(|p| p.pid == std::process::id()),
            "collector sees this test process"
        );
        // The reader thread closed stdout after the first line;
        // that must end the collector via SIGPIPE within a sample
        // interval or two.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll collector") {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("collector did not exit after its stdout closed");
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(status.success() || status.code() == Some(141));
    }
    #[test]
    fn derive_tolerates_empty_cpu_and_absurd_counters() {
        // Issue #60: no index panic, no overflow panic.
        let mut first = parse_sample_line(SAMPLE_JSON).unwrap();
        let mut second = first.clone();
        first.cpu.clear();
        second.cpu.clear();
        second.mem.total = u64::MAX;
        second.mem.swap_total = 1;
        second.mem.swap_free = u64::MAX;
        second.procs[0].utime = u64::MAX;
        second.procs[0].stime = u64::MAX;
        second.procs[0].rss_kb = u64::MAX;
        let snap = derive(Some(&first), &second, Duration::from_secs(2));
        assert_eq!(snap.cpu_percent, None);
        assert_eq!(snap.mem.total_bytes, u64::MAX);
        assert_eq!(snap.swap_used_percent, 0.0);
    }
}
