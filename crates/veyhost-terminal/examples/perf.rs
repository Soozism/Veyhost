//! Repeatable terminal throughput measurements (issue #38).
//! Run: cargo run --release -p veyhost-terminal --example perf
//!
//! Each metric prints wall time plus heap allocations/bytes per
//! iteration from a counting global allocator, so allocation
//! regressions are visible even on a noisy machine.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use veyhost_terminal::cast::{Cast, CastHeader, CastRecorder};
use veyhost_terminal::osc133::{Osc133Scanner, ShellIntegration, ShellMark, strip_escapes};
use veyhost_terminal::telnet::TelnetFilter;
use veyhost_terminal::{MouseButton, Terminal, encode_mouse, encode_paste};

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

/// Run `body` `iters` times; print µs/iter and allocs/bytes per iter.
fn measure(name: &str, iters: usize, mut body: impl FnMut()) {
    body(); // warm up caches/allocators outside the measurement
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
    measure("snapshot_reused", 2000, || {
        term.snapshot_into(&mut buffer);
        std::hint::black_box(&buffer);
    });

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
    let mut empty_buffer = veyhost_terminal::Snapshot::default();
    empty.snapshot_into(&mut empty_buffer);
    measure("snapshot_empty_reused", 2000, || {
        empty.snapshot_into(&mut empty_buffer);
        std::hint::black_box(&empty_buffer);
    });

    // Scrollback search recompute over a full 10k-line history,
    // one match per line (the debounced refresh path).
    let mut search_term = Terminal::new(120, 40);
    for i in 0..10_500 {
        search_term.feed(format!("line {i} needle in a haystack of log text\r\n").as_bytes());
    }
    measure("search_10k", 50, || {
        std::hint::black_box(search_term.set_search("needle"));
    });
    // Search with a match in every word: match-count cap path.
    let mut dense = Terminal::new(120, 40);
    for _ in 0..10_500 {
        dense.feed(b"a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a\r\n");
    }
    measure("search_dense_10k", 20, || {
        std::hint::black_box(dense.set_search("a"));
    });

    // OSC 133 scan + escape stripping over a 64 KiB colored chunk
    // (every output chunk pays the scan; command output also pays
    // the strip until the capture cap).
    let mut chunk = Vec::new();
    while chunk.len() < 64 * 1024 {
        chunk.extend_from_slice(line.as_bytes());
    }
    let mut scanner = Osc133Scanner::new();
    measure("osc133_scan_64k", 2000, || {
        std::hint::black_box(scanner.feed(&chunk));
    });
    measure("strip_escapes_64k", 5, || {
        std::hint::black_box(strip_escapes(&chunk));
    });
    let mut integration = ShellIntegration::default();
    integration.apply(ShellMark::OutputStart);
    integration.feed_output(&chunk); // fills past the capture cap
    measure("feed_output_capped_64k", 5, || {
        integration.feed_output(&chunk);
        std::hint::black_box(&integration);
    });

    // Cast recording of invalid-UTF-8 output (binary spew): the
    // pending tail must not grow or rescan.
    measure("cast_record_invalid_64k", 20, || {
        let mut recorder = CastRecorder::new(CastHeader::new(80, 24));
        let bad = [0xffu8; 1024];
        for i in 0..64 {
            recorder.record_output(i as f64, &bad);
        }
        std::hint::black_box(recorder.finish().events.len());
    });

    // Cast export + import of a 5k-event recording.
    let mut recorder = CastRecorder::new(CastHeader::new(120, 40));
    for i in 0..5000 {
        recorder.record_output(i as f64 / 10.0, line.as_bytes());
    }
    let cast = recorder.finish();
    measure("cast_to_string_5k", 50, || {
        std::hint::black_box(cast.to_cast_string());
    });
    let cast_text = cast.to_cast_string();
    measure("cast_parse_5k", 50, || {
        let _ = std::hint::black_box(Cast::parse(&cast_text).map(|c| c.events.len()));
    });

    // Large bracketed paste (256 KiB of lines).
    let paste = "echo hello world\n".repeat(16_384);
    measure("encode_paste_256k", 200, || {
        std::hint::black_box(encode_paste(&paste, true));
    });

    // Telnet filter over plain data (no IAC) and mouse encoding
    // (motion events flood while dragging in vim/htop).
    let mut filter = TelnetFilter::new();
    measure("telnet_feed_64k", 2000, || {
        std::hint::black_box(filter.feed(&chunk));
    });
    measure("encode_mouse_10k", 200, || {
        for i in 0..10_000 {
            std::hint::black_box(encode_mouse(
                MouseButton::Left,
                i % 182,
                i % 45,
                true,
                true,
                false,
                false,
                false,
                true,
            ));
        }
    });
}
