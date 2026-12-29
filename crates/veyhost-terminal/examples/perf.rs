//! Repeatable terminal throughput measurements (issue #38).
//! Run: cargo run --release -p veyhost-terminal --example perf

use std::time::Instant;
use veyhost_terminal::Terminal;

fn main() {
    // Flood: 20 MiB of colored lines, fed in 64 KiB PTY-sized chunks.
    let line = "\x1b[32m2026-12-28T12:00:00Z\x1b[0m INFO  worker request handled in 3ms path=/api/v1/hosts status=200\r\n";
    let mut payload = Vec::new();
    while payload.len() < 20 * 1024 * 1024 {
        payload.extend_from_slice(line.as_bytes());
    }
    let mut term = Terminal::new(182, 45);
    let start = Instant::now();
    for chunk in payload.chunks(64 * 1024) {
        std::hint::black_box(term.feed(chunk));
    }
    let flood = start.elapsed();
    println!(
        "flood_feed_mib_s={:.1}",
        payload.len() as f64 / 1_048_576.0 / flood.as_secs_f64()
    );

    // Snapshot cost at focus-mode geometry (182x45), full of text.
    let start = Instant::now();
    let mut cells = 0usize;
    for _ in 0..2000 {
        let snap = term.snapshot();
        cells += snap.rows.iter().map(|r| r.len()).sum::<usize>();
    }
    let snap = start.elapsed();
    println!(
        "snapshot_182x45_us={:.1} cells={cells}",
        snap.as_secs_f64() * 1e6 / 2000.0
    );

    // Reused-buffer snapshot (the app's per-frame path).
    let mut buffer = veyhost_terminal::Snapshot::default();
    term.snapshot_into(&mut buffer);
    let start = Instant::now();
    for _ in 0..2000 {
        term.snapshot_into(&mut buffer);
        std::hint::black_box(&buffer);
    }
    println!(
        "snapshot_reused_us={:.1}",
        start.elapsed().as_secs_f64() * 1e6 / 2000.0
    );

    // Idle snapshot of a mostly-empty screen.
    let empty = Terminal::new(182, 45);
    let start = Instant::now();
    for _ in 0..2000 {
        std::hint::black_box(empty.snapshot());
    }
    println!(
        "snapshot_empty_us={:.1}",
        start.elapsed().as_secs_f64() * 1e6 / 2000.0
    );
}
