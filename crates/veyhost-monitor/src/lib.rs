//! Agentless monitoring parsers.
//!
//! Veyhost installs nothing on the server. A collector running over the SSH
//! connection reads `/proc` and `/sys` and streams raw text/JSON back; this
//! crate turns that raw output into typed samples. Parsers are pure
//! functions over `&str` so they are unit-tested against realistic fixtures
//! from several distributions.

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("missing field: {0}")]
    MissingField(&'static str),
    #[error("invalid number in field {field}: {value}")]
    InvalidNumber { field: &'static str, value: String },
}

pub type Result<T> = std::result::Result<T, ParseError>;

fn parse_u64(field: &'static str, value: &str) -> Result<u64> {
    value.parse::<u64>().map_err(|_| ParseError::InvalidNumber {
        field,
        value: value.to_string(),
    })
}

fn parse_f64(field: &'static str, value: &str) -> Result<f64> {
    value.parse::<f64>().map_err(|_| ParseError::InvalidNumber {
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
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }

    pub fn busy(&self) -> u64 {
        self.total() - self.idle - self.iowait
    }

    /// Busy percentage between two samples. Returns 0 when no time passed.
    pub fn usage_percent(&self, later: &CpuTimes) -> f64 {
        let total_delta = later.total().saturating_sub(self.total());
        if total_delta == 0 {
            return 0.0;
        }
        let busy_delta = later.busy().saturating_sub(self.busy());
        (busy_delta as f64 / total_delta as f64) * 100.0
    }
}

/// Parsed `/proc/stat`: aggregate plus per-core counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStat {
    pub total: CpuTimes,
    pub cores: Vec<CpuTimes>,
}

fn parse_cpu_line(parts: &[&str]) -> Result<CpuTimes> {
    // parts[0] is the label ("cpu" / "cpu0"); counters follow.
    let get = |i: usize| -> Result<u64> {
        match parts.get(i + 1) {
            Some(v) => parse_u64("cpu", v),
            None => Ok(0),
        }
    };
    Ok(CpuTimes {
        user: get(0)?,
        nice: get(1)?,
        system: get(2)?,
        idle: get(3)?,
        iowait: get(4)?,
        irq: get(5)?,
        softirq: get(6)?,
        steal: get(7)?,
    })
}

pub fn parse_proc_stat(input: &str) -> Result<ProcStat> {
    let mut stat = ProcStat::default();
    let mut seen_total = false;
    for line in input.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(label) = parts.first() else { continue };
        if *label == "cpu" {
            stat.total = parse_cpu_line(&parts)?;
            seen_total = true;
        } else if label.starts_with("cpu")
            && label[3..].chars().all(|c| c.is_ascii_digit())
            && label.len() > 3
        {
            stat.cores.push(parse_cpu_line(&parts)?);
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
        let mut fields = rest.split_whitespace();
        let Some(value) = fields.next() else { continue };
        let kib = parse_u64("meminfo", value)?;
        let bytes = kib * 1024;
        match key {
            "MemTotal" => {
                mem.total_bytes = bytes;
                seen_total = true;
            }
            "MemFree" => mem.free_bytes = bytes,
            "MemAvailable" => mem.available_bytes = bytes,
            "Buffers" => mem.buffers_bytes = bytes,
            "Cached" => mem.cached_bytes = bytes,
            "SwapTotal" => mem.swap_total_bytes = bytes,
            "SwapFree" => mem.swap_free_bytes = bytes,
            _ => {}
        }
    }
    if !seen_total {
        return Err(ParseError::MissingField("MemTotal"));
    }
    if mem.available_bytes == 0 {
        // Very old kernels lack MemAvailable; approximate it.
        mem.available_bytes = mem.free_bytes + mem.buffers_bytes + mem.cached_bytes;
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
    let parts: Vec<&str> = input.split_whitespace().collect();
    if parts.len() < 4 {
        return Err(ParseError::MissingField("loadavg"));
    }
    let (running, total_threads) = match parts[3].split_once('/') {
        Some((r, t)) => (
            parse_u64("loadavg.running", r)?,
            parse_u64("loadavg.total", t)?,
        ),
        None => (0, 0),
    };
    Ok(LoadAvg {
        one: parse_f64("loadavg.1", parts[0])?,
        five: parse_f64("loadavg.5", parts[1])?,
        fifteen: parse_f64("loadavg.15", parts[2])?,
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
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 16 {
            continue;
        }
        interfaces.push(NetInterface {
            name: name.to_string(),
            rx_bytes: parse_u64("net.rx_bytes", fields[0])?,
            rx_packets: parse_u64("net.rx_packets", fields[1])?,
            rx_errors: parse_u64("net.rx_errors", fields[2])?,
            tx_bytes: parse_u64("net.tx_bytes", fields[8])?,
            tx_packets: parse_u64("net.tx_packets", fields[9])?,
            tx_errors: parse_u64("net.tx_errors", fields[10])?,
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
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        rows.push(FilesystemUsage {
            filesystem: fields[0].to_string(),
            total_bytes: parse_u64("df.total", fields[1])?,
            used_bytes: parse_u64("df.used", fields[2])?,
            available_bytes: parse_u64("df.available", fields[3])?,
            // Mount points may contain spaces; everything after the
            // capacity column belongs to the mount point.
            mount_point: fields[5..].join(" "),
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
}
