//! Repeatable monitor measurements: collector sample parse +
//! derive, chart history resampling, fleet helpers, /proc parsers.
//! Run: cargo run --release -p veyhost-monitor --example perf
//!
//! Each metric prints wall time plus heap allocations/bytes per
//! iteration from a counting global allocator, so allocation
//! regressions are visible even on a noisy machine.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use veyhost_monitor::fleet::{
    AlertEngine, AlertThresholds, StoredPoint, downsample, flatten_process_tree, process_tree,
    search_fleet_logs,
};
use veyhost_monitor::{
    History, HistoryPoint, Metric, derive, parse_df, parse_diskstats, parse_meminfo, parse_net_dev,
    parse_proc_stat, parse_sample_line,
};

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every operation to `System` unchanged; the
// counters are relaxed atomics and never read inside allocation.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn counters() -> (usize, usize) {
    (
        ALLOCS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
    )
}

fn measure(name: &str, iters: usize, mut body: impl FnMut()) {
    body();
    let (allocs0, bytes0) = counters();
    let start = Instant::now();
    for _ in 0..iters {
        body();
    }
    let elapsed = start.elapsed();
    let (allocs1, bytes1) = counters();
    println!(
        "{name}_us={:.1} {name}_allocs={:.1} {name}_bytes={:.0}",
        elapsed.as_secs_f64() * 1e6 / iters as f64,
        (allocs1 - allocs0) as f64 / iters as f64,
        (bytes1 - bytes0) as f64 / iters as f64,
    );
}

/// A large-host collector line: 32 cores, 2000 processes.
fn sample_json() -> String {
    let mut cpu = String::from("[[470500,35600,174200,12345600,8900,0,32100,4500]");
    for core in 0..32 {
        cpu.push_str(&format!(
            ",[{},{},90000,6100000,4000,0,16000,2000]",
            240_000 + core,
            18_000 + core
        ));
    }
    cpu.push(']');
    let mut procs = String::new();
    for pid in 1..=2000u32 {
        if pid > 1 {
            procs.push(',');
        }
        procs.push_str(&format!(
            "[{pid},{},1000,\"deploy\",\"S\",{},500,4,51200,\"/usr/bin/worker --config /etc/app/worker.toml --shard {pid}\",1000000,2000000]",
            pid / 10,
            pid * 10
        ));
    }
    format!(
        "{{\"v\":1,\"hz\":100,\"uptime\":123456.78,\"load\":[0.52,0.58,0.59,2,1234],\
         \"cpu\":{cpu},\"mem\":[16384000,1024000,8192000,512000,4096000,2097152,1048576],\
         \"net\":[[\"lo\",1000,10,0,1000,10,0],[\"eth0\",987654321,123456,2,555444333,65432,1]],\
         \"disk\":[[\"sda\",1000,200000,500,100000,30000],[\"sdb\",900,190000,400,90000,28000]],\
         \"fs\":[[\"/dev/sda1\",104857600,52428800,52428800,\"/\"],[\"tmpfs\",8192000,0,8192000,\"/dev/shm\"]],\
         \"temp\":[[\"coretemp Package id 0\",55000]],\"freq_khz\":3400000,\
         \"host\":[\"web-1\",\"6.8.0\",\"Ubuntu 24.04.1 LTS\",\"Intel i7\",\"ubuntu\",\"debian\",\"24.04\"],\
         \"procs\":[{procs}]}}"
    )
}

fn main() {
    let json = sample_json();
    println!("sample_json_bytes={}", json.len());
    measure("parse_sample_2k_procs", 200, || {
        let _ = std::hint::black_box(parse_sample_line(&json).map(|s| s.procs.len()));
    });
    let prev = parse_sample_line(&json).unwrap();
    let mut cur = prev.clone();
    for proc_ in &mut cur.procs {
        proc_.utime += 10;
    }
    measure("derive_2k_procs", 200, || {
        std::hint::black_box(
            derive(Some(&prev), &cur, Duration::from_secs(2))
                .processes
                .len(),
        );
    });
    measure("parse_derive_2k_procs", 200, || {
        let sample = parse_sample_line(&json).unwrap();
        std::hint::black_box(
            derive(Some(&prev), &sample, Duration::from_secs(2))
                .processes
                .len(),
        );
    });

    // Chart history: 150 points (5 min at 2 s), five series of 72
    // resampled at chart-frame cadence while the Monitor tab flows.
    let mut history = History::default();
    for i in 0..150 {
        history.push(HistoryPoint {
            t: i as f64 * 2.0,
            cpu: Some(0.5),
            memory: 0.6,
            disk: 0.5,
            network_bps: Some(1_000_000.0),
            load_per_core: 0.25,
        });
    }
    measure("history_series_5x72", 2000, || {
        for metric in [
            Metric::Cpu,
            Metric::Memory,
            Metric::Disk,
            Metric::Network,
            Metric::Load,
        ] {
            std::hint::black_box(history.series(metric, 300.0, 180.0, 72, false));
        }
        std::hint::black_box(history.network_peak_bps(300.0, 180.0));
    });

    // Persistent history prune: 7 days of 60 s buckets.
    let points: Vec<StoredPoint> = (0..10_080)
        .map(|i| StoredPoint {
            unix_s: i * 60,
            cpu_percent: Some(10.0),
            memory_percent: 50.0,
            disk_percent: 60.0,
            load_per_core: 0.5,
        })
        .collect();
    measure("downsample_10k", 200, || {
        std::hint::black_box(downsample(&points, 60, 7 * 86_400, 10_080 * 60).len());
    });

    // Process tree build + flatten for the tree view (2k procs).
    let snapshot = derive(Some(&prev), &cur, Duration::from_secs(2));
    measure("process_tree_2k", 200, || {
        let forest = process_tree(&snapshot.processes);
        std::hint::black_box(flatten_process_tree(&forest).len());
    });

    // Fleet log search over 10 hosts x 5000 lines.
    let logs: Vec<(String, Vec<String>)> = (0..10)
        .map(|host| {
            (
                format!("host-{host}"),
                (0..5000)
                    .map(|i| format!("2026-12-30T12:00:00Z INFO worker request {i} handled ok"))
                    .collect(),
            )
        })
        .collect();
    measure("search_fleet_logs_50k", 50, || {
        let refs: Vec<(&str, &[String])> = logs
            .iter()
            .map(|(h, l)| (h.as_str(), l.as_slice()))
            .collect();
        std::hint::black_box(search_fleet_logs(refs, "error", 100).len());
    });

    // Alert evaluation per sample (steady state, nothing firing).
    let mut engine = AlertEngine::default();
    let thresholds = AlertThresholds::default();
    measure("alert_evaluate", 10_000, || {
        std::hint::black_box(engine.evaluate("web-1", &snapshot, &thresholds).len());
    });

    // Raw /proc parsers (collector-free paths).
    let mut proc_stat = String::from("cpu  4705 356 1742 123456 89 0 321 45 0 0\n");
    for core in 0..32 {
        proc_stat.push_str(&format!("cpu{core} 2400 180 900 61000 40 0 160 20 0 0\n"));
    }
    proc_stat.push_str("intr 123456 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\nctxt 987654\n");
    measure("parse_proc_stat_32c", 10_000, || {
        let _ = std::hint::black_box(parse_proc_stat(&proc_stat).map(|s| s.cores.len()));
    });
    let meminfo = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\n\
        MemAvailable:    8192000 kB\nBuffers:          512000 kB\nCached:          4096000 kB\n\
        SwapCached:            0 kB\nActive:          4000000 kB\nInactive:        3000000 kB\n\
        SwapTotal:       2097152 kB\nSwapFree:        2097152 kB\nDirty:               100 kB\n\
        Writeback:             0 kB\nAnonPages:       2000000 kB\nMapped:           500000 kB\n\
        Shmem:             10000 kB\nSlab:             300000 kB\n";
    measure("parse_meminfo", 10_000, || {
        let _ = std::hint::black_box(parse_meminfo(meminfo).map(|m| m.total_bytes));
    });
    let net_dev = "Inter-|   Receive  |  Transmit\n face |bytes packets errs\n\
        lo: 1234567 8901 0 0 0 0 0 0 1234567 8901 0 0 0 0 0 0\n\
        eth0: 987654321 123456 2 0 0 0 0 0 555444333 65432 1 0 0 0 0 0\n";
    measure("parse_net_dev", 10_000, || {
        let _ = std::hint::black_box(parse_net_dev(net_dev).map(|v| v.len()));
    });
    let df = "Filesystem 1B-blocks Used Available Use% Mounted on\n\
        /dev/sda1 107374182400 53687091200 53687091200 50% /\n\
        tmpfs 8589934592 0 8589934592 0% /dev/shm\n\
        /dev/sdb1 214748364800 100000000000 114748364800 47% /mnt/my disk\n";
    measure("parse_df", 10_000, || {
        let _ = std::hint::black_box(parse_df(df).map(|v| v.len()));
    });
    let diskstats = "8 0 sda 1000 0 200000 5000 500 0 100000 3000 0 30000 8000 0 0 0 0\n\
        8 16 sdb 900 0 190000 4500 400 0 90000 2500 0 28000 7000 0 0 0 0\n";
    measure("parse_diskstats", 10_000, || {
        let _ = std::hint::black_box(parse_diskstats(diskstats).map(|v| v.len()));
    });
}
