//! Agentless monitoring parsers.
//!
//! Veyhost installs nothing on the server. A collector running over the SSH
//! connection reads `/proc` and `/sys` and streams raw text/JSON back; this
//! crate turns that raw output into typed samples. Parsers are pure
//! functions over `&str` so they are unit-tested against realistic fixtures
//! from several distributions. The [`collector`] module holds the
//! ephemeral sh+awk collector script, its JSON-lines wire format, rate
//! derivation and the bounded chart history.

use serde::{Deserialize, Serialize};

pub mod collector;
pub mod fleet;

pub use collector::{
    COLLECTOR_COMMAND, COLLECTOR_SCRIPT, DiskCounters, DiskRate, FsKb, History, HistoryPoint,
    HostFacts, MemKb, Metric, NetRate, ProcSample, ProcessInfo, SAMPLE_INTERVAL,
    SAMPLE_INTERVALS_SECS, Sample, Snapshot, TempReading, WINDOWS_COLLECTOR_SCRIPT,
    collector_script_bytes, collector_script_bytes_with_interval, derive,
    normalize_script_line_endings, parse_sample_line, windows_collector_command,
    windows_collector_command_with_interval,
};

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("missing field: {0}")]
    MissingField(&'static str),
    #[error("invalid number in field {field}: {value}")]
    InvalidNumber { field: &'static str, value: String },
    /// The collector script itself reported a fatal problem.
    #[error("collector error: {0}")]
    Collector(String),
    /// A collector line was not a valid v1 sample.
    #[error("invalid collector sample: {0}")]
    InvalidSample(String),
}

pub type Result<T> = std::result::Result<T, ParseError>;

fn parse_u64(field: &'static str, value: &str) -> Result<u64> {
    value.parse::<u64>().map_err(|_| ParseError::InvalidNumber {
        field,
        value: value.to_string(),
    })
}

fn parse_f64(field: &'static str, value: &str) -> Result<f64> {
    // Reject NaN/inf (issue #60): remote text like "inf" parses
    // as f64 and would poison every derived percentage/sort.
    let parsed = value
        .parse::<f64>()
        .map_err(|_| ParseError::InvalidNumber {
            field,
            value: value.to_string(),
        })?;
    if parsed.is_finite() {
        Ok(parsed)
    } else {
        Err(ParseError::InvalidNumber {
            field,
            value: value.to_string(),
        })
    }
}

/// Remote u64 that must fit u32 (pid/uid): refuse truncation
/// instead of silently wrapping to a different process/user.
fn parse_u32(field: &'static str, value: &str) -> Result<u32> {
    let parsed = parse_u64(field, value)?;
    u32::try_from(parsed).map_err(|_| ParseError::InvalidNumber {
        field,
        value: value.to_string(),
    })
}

/// CPU time counters from one `cpu` line of `/proc/stat`, in USER_HZ ticks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    pub fn total(&self) -> u64 {
        // Saturating (issue #60): counters are server-controlled;
        // absurd values must not overflow-panic the client.
        [
            self.user,
            self.nice,
            self.system,
            self.idle,
            self.iowait,
            self.irq,
            self.softirq,
            self.steal,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }

    pub fn busy(&self) -> u64 {
        self.total()
            .saturating_sub(self.idle)
            .saturating_sub(self.iowait)
    }

    /// Busy percentage between two samples. Returns 0 when no time passed.
    pub fn usage_percent(&self, later: &CpuTimes) -> f64 {
        let (total, later_total) = (self.total(), later.total());
        let total_delta = later_total.saturating_sub(total);
        if total_delta == 0 {
            return 0.0;
        }
        let busy = total.saturating_sub(self.idle).saturating_sub(self.iowait);
        let later_busy = later_total
            .saturating_sub(later.idle)
            .saturating_sub(later.iowait);
        (later_busy.saturating_sub(busy) as f64 / total_delta as f64) * 100.0
    }
}

/// Parsed `/proc/stat`: aggregate plus per-core counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStat {
    pub total: CpuTimes,
    pub cores: Vec<CpuTimes>,
}

fn parse_cpu_line<'a>(fields: impl Iterator<Item = &'a str>) -> Result<CpuTimes> {
    // Counters after the label; missing trailing counters are 0
    // (older kernels report fewer).
    let mut values = [0u64; 8];
    for (slot, field) in values.iter_mut().zip(fields) {
        *slot = parse_u64("cpu", field)?;
    }
    Ok(CpuTimes {
        user: values[0],
        nice: values[1],
        system: values[2],
        idle: values[3],
        iowait: values[4],
        irq: values[5],
        softirq: values[6],
        steal: values[7],
    })
}

pub fn parse_proc_stat(input: &str) -> Result<ProcStat> {
    let mut stat = ProcStat::default();
    let mut seen_total = false;
    for line in input.lines() {
        // Only the label is read for non-cpu lines: the `intr`
        // line carries thousands of counters on many-core hosts
        // and must not be split just to be skipped.
        let mut fields = line.split_whitespace();
        let Some(label) = fields.next() else { continue };
        if label == "cpu" {
            stat.total = parse_cpu_line(fields)?;
            seen_total = true;
        } else if label.starts_with("cpu")
            && label.len() > 3
            && label[3..].bytes().all(|c| c.is_ascii_digit())
        {
            stat.cores.push(parse_cpu_line(fields)?);
        }
    }
    if !seen_total {
        return Err(ParseError::MissingField("cpu"));
    }
    Ok(stat)
}

/// Memory figures from `/proc/meminfo`, converted to bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemInfo {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub buffers_bytes: u64,
    pub cached_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

impl MemInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        (self.used_bytes() as f64 / self.total_bytes as f64) * 100.0
    }
}

pub fn parse_meminfo(input: &str) -> Result<MemInfo> {
    let mut mem = MemInfo::default();
    let mut seen_total = false;
    for line in input.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        // Only the seven keys we keep are parsed; the other ~40
        // lines of meminfo are skipped by name alone.
        let slot = match key {
            "MemTotal" => {
                seen_total = true;
                &mut mem.total_bytes
            }
            "MemFree" => &mut mem.free_bytes,
            "MemAvailable" => &mut mem.available_bytes,
            "Buffers" => &mut mem.buffers_bytes,
            "Cached" => &mut mem.cached_bytes,
            "SwapTotal" => &mut mem.swap_total_bytes,
            "SwapFree" => &mut mem.swap_free_bytes,
            _ => continue,
        };
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        *slot = parse_u64("meminfo", value)?.saturating_mul(1024);
    }
    if !seen_total {
        return Err(ParseError::MissingField("MemTotal"));
    }
    if mem.available_bytes == 0 {
        // Very old kernels lack MemAvailable; approximate it.
        mem.available_bytes = mem
            .free_bytes
            .saturating_add(mem.buffers_bytes)
            .saturating_add(mem.cached_bytes);
    }
    Ok(mem)
}

/// Load averages from `/proc/loadavg`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    pub running: u64,
    pub total_threads: u64,
}

pub fn parse_loadavg(input: &str) -> Result<LoadAvg> {
    let mut fields = input.split_whitespace();
    let (Some(one), Some(five), Some(fifteen), Some(running_total)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(ParseError::MissingField("loadavg"));
    };
    let (running, total_threads) = match running_total.split_once('/') {
        Some((r, t)) => (
            parse_u64("loadavg.running", r)?,
            parse_u64("loadavg.total", t)?,
        ),
        None => (0, 0),
    };
    Ok(LoadAvg {
        one: parse_f64("loadavg.1", one)?,
        five: parse_f64("loadavg.5", five)?,
        fifteen: parse_f64("loadavg.15", fifteen)?,
        running,
        total_threads,
    })
}

/// One interface row from `/proc/net/dev`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetInterface {
    pub name: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
}

pub fn parse_net_dev(input: &str) -> Result<Vec<NetInterface>> {
    let mut interfaces = Vec::new();
    for line in input.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name == "Inter-|" {
            continue;
        }
        // Pick the six counters we keep without collecting all
        // sixteen fields into a Vec per interface.
        let (mut rx_bytes, mut rx_packets, mut rx_errors) = (None, None, None);
        let (mut tx_bytes, mut tx_packets, mut tx_errors) = (None, None, None);
        let mut count = 0;
        for (index, field) in rest.split_whitespace().enumerate() {
            count = index + 1;
            match index {
                0 => rx_bytes = Some(field),
                1 => rx_packets = Some(field),
                2 => rx_errors = Some(field),
                8 => tx_bytes = Some(field),
                9 => tx_packets = Some(field),
                10 => tx_errors = Some(field),
                _ => {}
            }
        }
        if count < 16 {
            continue;
        }
        interfaces.push(NetInterface {
            name: name.to_string(),
            rx_bytes: parse_u64("net.rx_bytes", rx_bytes.unwrap_or_default())?,
            rx_packets: parse_u64("net.rx_packets", rx_packets.unwrap_or_default())?,
            rx_errors: parse_u64("net.rx_errors", rx_errors.unwrap_or_default())?,
            tx_bytes: parse_u64("net.tx_bytes", tx_bytes.unwrap_or_default())?,
            tx_packets: parse_u64("net.tx_packets", tx_packets.unwrap_or_default())?,
            tx_errors: parse_u64("net.tx_errors", tx_errors.unwrap_or_default())?,
        });
    }
    Ok(interfaces)
}

/// One filesystem row from `df -P -B1` output (POSIX format, 1-byte blocks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemUsage {
    pub filesystem: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub mount_point: String,
}

impl FilesystemUsage {
    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        (self.used_bytes as f64 / self.total_bytes as f64) * 100.0
    }
}

pub fn parse_df(input: &str) -> Result<Vec<FilesystemUsage>> {
    let mut rows = Vec::new();
    for line in input.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(filesystem), Some(total), Some(used), Some(available), Some(_capacity)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        // Mount points may contain spaces; everything after the
        // capacity column belongs to the mount point.
        let Some(first) = fields.next() else { continue };
        let mut mount_point = String::from(first);
        for part in fields {
            mount_point.push(' ');
            mount_point.push_str(part);
        }
        rows.push(FilesystemUsage {
            filesystem: filesystem.to_string(),
            total_bytes: parse_u64("df.total", total)?,
            used_bytes: parse_u64("df.used", used)?,
            available_bytes: parse_u64("df.available", available)?,
            mount_point,
        });
    }
    Ok(rows)
}

/// Uptime in seconds from `/proc/uptime`.
pub fn parse_uptime(input: &str) -> Result<f64> {
    let first = input
        .split_whitespace()
        .next()
        .ok_or(ParseError::MissingField("uptime"))?;
    parse_f64("uptime", first)
}

/// One whole-disk row from `/proc/diskstats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskStat {
    pub name: String,
    pub reads_completed: u64,
    pub sectors_read: u64,
    pub writes_completed: u64,
    pub sectors_written: u64,
    pub io_time_ms: u64,
}

pub fn parse_diskstats(input: &str) -> Result<Vec<DiskStat>> {
    let mut rows = Vec::new();
    for line in input.lines() {
        let (mut name, mut reads, mut sectors_read) = (None, None, None);
        let (mut writes, mut sectors_written, mut io_time) = (None, None, None);
        let mut count = 0;
        for (index, field) in line.split_whitespace().enumerate() {
            count = index + 1;
            match index {
                2 => name = Some(field),
                3 => reads = Some(field),
                5 => sectors_read = Some(field),
                7 => writes = Some(field),
                9 => sectors_written = Some(field),
                12 => io_time = Some(field),
                _ => {}
            }
        }
        if count < 14 {
            continue;
        }
        rows.push(DiskStat {
            name: name.unwrap_or_default().to_string(),
            reads_completed: parse_u64("diskstats.reads", reads.unwrap_or_default())?,
            sectors_read: parse_u64("diskstats.sectors_read", sectors_read.unwrap_or_default())?,
            writes_completed: parse_u64("diskstats.writes", writes.unwrap_or_default())?,
            sectors_written: parse_u64(
                "diskstats.sectors_written",
                sectors_written.unwrap_or_default(),
            )?,
            io_time_ms: parse_u64("diskstats.io_time", io_time.unwrap_or_default())?,
        });
    }
    Ok(rows)
}

/// Fields Veyhost uses from `/proc/<pid>/stat`. `comm` may contain
/// spaces and parentheses; it sits between the first `(` and last `)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessStat {
    pub pid: u32,
    pub comm: String,
    pub state: String,
    pub ppid: u32,
    pub utime: u64,
    pub stime: u64,
    pub threads: u64,
    pub start_time: u64,
}

pub fn parse_proc_pid_stat(input: &str) -> Result<ProcessStat> {
    let line = input.trim();
    let open = line
        .find('(')
        .ok_or(ParseError::MissingField("stat.comm"))?;
    let close = line
        .rfind(')')
        .ok_or(ParseError::MissingField("stat.comm"))?;
    if close <= open {
        return Err(ParseError::MissingField("stat.comm"));
    }
    let pid: u32 = line[..open]
        .trim()
        .parse()
        .map_err(|_| ParseError::InvalidNumber {
            field: "stat.pid",
            value: line[..open].trim().to_string(),
        })?;
    // Fields after comm start at field 3 (state) of the man page.
    // Pick the seven we keep without collecting all ~52 fields.
    let (mut state, mut ppid, mut utime, mut stime, mut threads, mut start_time) =
        (None, None, None, None, None, None);
    let mut count = 0;
    for (index, field) in line[close + 1..].split_whitespace().enumerate() {
        count = index + 1;
        match index {
            0 => state = Some(field),
            1 => ppid = Some(field),
            11 => utime = Some(field),
            12 => stime = Some(field),
            17 => threads = Some(field),
            19 => start_time = Some(field),
            _ => {}
        }
    }
    if count < 20 {
        return Err(ParseError::MissingField("stat.fields"));
    }
    Ok(ProcessStat {
        pid,
        comm: line[open + 1..close].to_string(),
        state: state.unwrap_or_default().to_string(),
        ppid: parse_u32("stat.ppid", ppid.unwrap_or_default())?,
        utime: parse_u64("stat.utime", utime.unwrap_or_default())?,
        stime: parse_u64("stat.stime", stime.unwrap_or_default())?,
        threads: parse_u64("stat.threads", threads.unwrap_or_default())?,
        start_time: parse_u64("stat.start_time", start_time.unwrap_or_default())?,
    })
}

/// Fields Veyhost uses from `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatus {
    pub uid: u32,
    pub rss_kb: u64,
    pub threads: u64,
}

pub fn parse_proc_status(input: &str) -> Result<ProcStatus> {
    let mut status = ProcStatus::default();
    let mut seen_uid = false;
    for line in input.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        // Match the key first: only three of ~50 lines parse.
        if !matches!(key, "Uid" | "VmRSS" | "Threads") {
            continue;
        }
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        match key {
            "Uid" => {
                status.uid = parse_u32("status.uid", value)?;
                seen_uid = true;
            }
            "VmRSS" => status.rss_kb = parse_u64("status.rss", value)?,
            _ => status.threads = parse_u64("status.threads", value)?,
        }
    }
    if !seen_uid {
        return Err(ParseError::MissingField("Uid"));
    }
    Ok(status)
}

/// Decode `/proc/<pid>/cmdline` (NUL-separated argv). Empty for kernel
/// threads; the caller substitutes `[comm]`.
pub fn parse_cmdline(input: &[u8]) -> String {
    let text = String::from_utf8_lossy(input);
    let mut out = String::with_capacity(text.len());
    for arg in text.split('\0').filter(|arg| !arg.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(arg);
    }
    out
}

/// One thermal sensor: label plus millidegrees Celsius, as read from
/// `/sys/class/thermal/thermal_zone*/{type,temp}` or hwmon equivalents.
pub fn parse_thermal(label: &str, millidegrees: &str) -> Result<(String, f64)> {
    let value: i64 = millidegrees
        .trim()
        .parse()
        .map_err(|_| ParseError::InvalidNumber {
            field: "thermal.temp",
            value: millidegrees.trim().to_string(),
        })?;
    Ok((label.trim().to_string(), value as f64 / 1000.0))
}

/// `PRETTY_NAME` from `/etc/os-release`, quotes stripped.
pub fn parse_os_release(input: &str) -> Option<String> {
    for line in input.lines() {
        if let Some(value) = line.strip_prefix("PRETTY_NAME=") {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_STAT: &str = "\
cpu  4705 356 1742 123456 89 0 321 45 0 0
cpu0 2400 180 900 61000 40 0 160 20 0 0
cpu1 2305 176 842 62456 49 0 161 25 0 0
intr 123456 0 0
ctxt 987654
btime 1735689600
";

    #[test]
    fn parses_proc_stat() {
        let stat = parse_proc_stat(PROC_STAT).unwrap();
        assert_eq!(stat.cores.len(), 2);
        assert_eq!(stat.total.user, 4705);
        assert_eq!(stat.total.idle, 123456);
        assert_eq!(stat.cores[1].steal, 25);
    }

    #[test]
    fn cpu_usage_between_samples() {
        let a = CpuTimes {
            user: 100,
            idle: 900,
            ..Default::default()
        };
        let b = CpuTimes {
            user: 200,
            idle: 1800,
            ..Default::default()
        };
        // 100 busy ticks out of 1000 total ticks.
        assert!((a.usage_percent(&b) - 10.0).abs() < f64::EPSILON);
        assert_eq!(a.usage_percent(&a), 0.0);
    }

    #[test]
    fn parses_meminfo() {
        let input = "\
MemTotal:       16384000 kB
MemFree:         1024000 kB
MemAvailable:    8192000 kB
Buffers:          512000 kB
Cached:          4096000 kB
SwapTotal:       2097152 kB
SwapFree:        2097152 kB
";
        let mem = parse_meminfo(input).unwrap();
        assert_eq!(mem.total_bytes, 16_384_000 * 1024);
        assert_eq!(mem.used_bytes(), (16_384_000 - 8_192_000) * 1024);
        assert!((mem.used_percent() - 50.0).abs() < 0.01);
    }

    #[test]
    fn parses_loadavg() {
        let load = parse_loadavg("0.52 0.58 0.59 2/1234 56789\n").unwrap();
        assert_eq!(load.one, 0.52);
        assert_eq!(load.running, 2);
        assert_eq!(load.total_threads, 1234);
    }

    #[test]
    fn parses_net_dev() {
        let input = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1234567    8901    0    0    0     0          0         0  1234567    8901    0    0    0     0       0          0
  eth0: 987654321  123456    2    0    0     0          0         0 555444333   65432    1    0    0     0       0          0
";
        let ifaces = parse_net_dev(input).unwrap();
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[1].name, "eth0");
        assert_eq!(ifaces[1].rx_bytes, 987_654_321);
        assert_eq!(ifaces[1].tx_bytes, 555_444_333);
        assert_eq!(ifaces[1].rx_errors, 2);
    }

    #[test]
    fn parses_df() {
        let input = "\
Filesystem     1B-blocks        Used   Available Use% Mounted on
/dev/sda1    107374182400 53687091200 53687091200  50% /
tmpfs          8589934592           0  8589934592   0% /dev/shm
/dev/sdb1     214748364800 100000000000 114748364800  47% /mnt/my disk
";
        let rows = parse_df(input).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].mount_point, "/");
        assert!((rows[0].used_percent() - 50.0).abs() < 0.01);
        assert_eq!(rows[2].mount_point, "/mnt/my disk");
    }

    #[test]
    fn parses_uptime_and_rejects_garbage() {
        assert_eq!(parse_uptime("123456.78 987654.32\n").unwrap(), 123456.78);
        assert!(parse_proc_stat("nonsense\n").is_err());
        assert!(parse_meminfo("Foo: 1 kB\n").is_err());
    }
    #[test]
    fn parses_diskstats() {
        let input = "   8       0 sda 1000 0 200000 5000 500 0 100000 3000 0 30000 8000 0 0 0 0\n   8       1 sda1 900 0 190000 4500 400 0 90000 2500 0 28000 7000 0 0 0 0\n";
        let rows = parse_diskstats(input).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "sda");
        assert_eq!(rows[0].sectors_read, 200_000);
        assert_eq!(rows[0].io_time_ms, 30_000);
    }

    #[test]
    fn parses_proc_pid_stat_with_hostile_comm() {
        // comm with spaces and parentheses: fields must still align.
        let input = "4242 (my (weird) proc) R 1 4242 4242 0 -1 4194560 100 0 0 0 5000 1000 0 0 20 0 12 0 987654 1000000 128000\n";
        let stat = parse_proc_pid_stat(input).unwrap();
        assert_eq!(stat.pid, 4242);
        assert_eq!(stat.comm, "my (weird) proc");
        assert_eq!(stat.state, "R");
        assert_eq!(stat.ppid, 1);
        assert_eq!(stat.utime, 5000);
        assert_eq!(stat.stime, 1000);
        assert_eq!(stat.threads, 12);
        assert_eq!(stat.start_time, 987_654);
        assert!(parse_proc_pid_stat("garbage").is_err());
    }

    #[test]
    fn parses_proc_status_cmdline_thermal_os_release() {
        let status = parse_proc_status(
            "Name:\tapp\nUid:\t1000\t1000\t1000\t1000\nVmRSS:\t 512000 kB\nThreads:\t12\n",
        )
        .unwrap();
        assert_eq!(status.uid, 1000);
        assert_eq!(status.rss_kb, 512_000);
        assert_eq!(status.threads, 12);
        assert_eq!(
            parse_cmdline(b"/usr/bin/app\0--config\0/etc/app.toml\0"),
            "/usr/bin/app --config /etc/app.toml"
        );
        assert_eq!(parse_cmdline(b""), "");
        assert_eq!(
            parse_thermal("coretemp Package id 0", "55000\n").unwrap(),
            ("coretemp Package id 0".to_string(), 55.0)
        );
        assert_eq!(
            parse_os_release("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n").as_deref(),
            Some("Ubuntu 24.04.1 LTS")
        );
        assert_eq!(parse_os_release("ID=alpine\n"), None);
    }
    #[test]
    fn parsers_reject_non_finite_and_truncating_numbers() {
        // Issue #60.
        assert!(parse_loadavg("inf 0.5 0.5 1/100 42\n").is_err());
        assert!(parse_loadavg("NaN 0.5 0.5 1/100 42\n").is_err());
        assert!(parse_meminfo("MemTotal: 18446744073709551615 kB\n").is_ok());
        let stat =
            "1 (init) S 4294967296 1 1 0 -1 4194560 100 0 0 0 10 5 0 0 20 0 1 0 100 1000 100";
        assert!(parse_proc_pid_stat(stat).is_err());
        assert!(parse_proc_status("Uid:\t4294967296\n").is_err());
        let cpu = CpuTimes {
            user: u64::MAX,
            idle: u64::MAX,
            ..Default::default()
        };
        assert_eq!(cpu.total(), u64::MAX);
        assert_eq!(cpu.busy(), 0);
    }
}
