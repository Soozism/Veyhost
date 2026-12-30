# Performance (issue #38)

Measurement-first. Repeatable tools:

- `scripts/perf/measure-idle.sh [binary] [seconds] [env...]` —
  startup-to-window, idle CPU (% of one core), RSS, binary size.
  Needs a display; Xvfb + software GL (`LIBGL_ALWAYS_SOFTWARE=1`)
  is what the numbers below used, so repaint-heavy numbers are a
  pessimistic bound — a real GPU composites far cheaper.
- `cargo run --release -p veyhost-terminal --example perf` —
  terminal flood throughput and snapshot cost.

Environment for the table: Linux VM, 1.5 shared CPUs, Xvfb
1920×1200, window 1460×900, release build. Windows numbers are
sooz's to confirm (Mica, real GPU, Segoe UI Variable).

Note (2026-12-28): the "demo" rows below are historical — demo mode
was removed entirely, so those workloads no longer exist; the
ticker/repaint rules they motivated still apply to the real
monitor chart flow.

## Baseline → after (2026-12-28)

| Metric | Baseline | After | Notes |
| --- | --- | --- | --- |
| Release binary | 52,592,048 B | 38,994,168 B (−25.9 %) | strip + thin LTO |
| Startup to window | ~0.12 s | 0.127 s | locked gate; unchanged within noise |
| Idle CPU, locked gate | 1.20 % core | 0.4–0.6 % core | ticker woke every 33 ms; residual is GPUI/software-GL housekeeping |
| Idle RSS, locked gate | 165.3 MiB | 163.0–164.8 MiB | GPUI + fonts + icon bundle |
| Idle CPU, demo monitor (chart flow, software GL) | 55.8 % core | 53.7 % core active; ~0 inactive | 30 fps full-shell repaint while visible+active by design; pauses when window inactive |
| Idle CPU, demo + glass + Midnight (software GL) | — | 70.7 % core, RSS 184.5 MiB | translucency costs ~+17 pts under software GL; real GPU/Mica expected far cheaper — Windows check needed |
| Idle RSS, demo | 182.0 MiB | 182.2 MiB | |
| Terminal flood feed | 61.3 MiB/s | 61.6 MiB/s | alacritty parser bound; unchanged |
| Terminal snapshot 182×45 | 746.9 µs | 158.7 µs reused buffer (272.7 µs fresh) | no String per cell |
| Terminal snapshot empty | 741.2 µs | 271.6 µs | |

## What changed

1. **Adaptive ticker.** The shell ticker woke every 33 ms
   forever. Now: frame rate only for real animation (demo or
   live-monitor chart flow, pending terminal resize), 100 ms
   with a live terminal, 250 ms on Docker/Files, 1 s for
   data-age text, 5 s fully idle (auto-lock check). While the
   window is inactive it wakes 1×/s and never repaints; chart
   flow and demo animation pause. Activation repaints once.
2. **Terminal snapshot.** `CellSnapshot` carried a `String` per
   cell (~8k allocations per frame at 182×45). Now `char` plus
   a rare boxed zero-width suffix; `snapshot_into` reuses the
   frame buffer via an `Rc` cache in the shell. Paint resolves
   each cell's colors once per frame instead of per comparison.
3. **Derived-list caches.** Files pane `visible()` cloned and
   sorted the whole listing on every render/keystroke; now
   cached behind `Rc`, keyed by listing/view parameters.
   Compose grouping was recomputed on every Docker render
   (including the sub-view count); now computed once when a
   snapshot arrives.
4. **Docker stats fan-out bounded** to 8 concurrent SSH
   channels (was one per running container every 2 s poll —
   45 channels on sooz's server). Container sort uses cached
   lowercase keys.
5. **Release profile:** `strip = true`, `lto = "thin"`.
   `panic` stays unwind (crash-log hook + GPUI expect it);
   `codegen-units` stays default so release builds on user
   machines stay tolerable.

## Reviewed, deliberately unchanged

- **Argon2id** parameters are the crate defaults
  (m=19 MiB, t=2, p=1) = OWASP first recommendation. Unlock
  latency is the security budget; not weakened.
- **Docker poll / monitor collector** while their tab is open:
  freshness is the feature. Since issue #90 the collector
  cadence follows attention — 2 s for the watched host on the
  Monitor tab, 10 s for other hosts/tabs, 15 s while the
  window is inactive (slow-down debounced 3 s, speed-up
  immediate; stale threshold scales with cadence).
- **Chart flow 33 ms** while the monitor/demo is visible and
  the window active: the Argus flow is the product feel. The
  cost is bounded by pausing when inactive/reduced-motion.
- **List virtualization:** process table is capped at 100
  rows; Docker renders all rows (45 on sooz's server is fine);
  files panes render all entries but now from a cached view.
  GPUI `uniform_list` needs a `'static` closure that cannot
  borrow the shell, so adopting it means restructuring row
  builders around an entity read — deferred until a real
  listing size hurts, noted here rather than faked.
- **RSS floor** is GPUI + font-kit + the bundled Lucide icon
  set; no app-level leak found (snapshot/file caches are
  bounded by geometry/listing size).

## Still to verify on Windows

Idle CPU/RAM with Mica + glass on, chart flow on a real GPU,
terminal flood repaint, Docker table with 45 running
containers, startup from a cold disk cache.

## Audit 2026-12-29 sections 2-3 follow-up (#86-#117)

Implemented on `feat/86-117-optimizations`:

- Monitor chart flow 30 fps -> 10 fps interpolation (data is 2 s).
  Since issue #86 the five overview charts are separate GPUI
  entities: interpolation repaints only the charts, the shell
  re-renders on samples (2 s) / the 1 s age tick / interaction.
  Sorted process rows are cached between samples (keyed by
  sample, query, sort, tree mode) instead of re-sorting per frame.
- Docker poll 2 s -> 5 s (daemon events still refresh instantly),
  `GET /info` cached 60 s in the session worker, info+containers
  fetched concurrently when the cache is stale, no polling while
  the window is inactive.
- Render caps instead of full virtualization: files pane renders a
  300-row window around the cursor (selection/drag computed once,
  was O(rows x selected)), Docker containers capped at 200 rows,
  Docker logs render the last 300 lines. True totals stay visible.
  GPUI `uniform_list` remains deferred (needs entity restructure).
  Superseded by issue #89 below for Files/Docker logs.
- Issue #89: Files panes and Docker logs are true `uniform_list`
  virtualization — only visible rows are built, every entry/line
  is reachable by scrolling, and the app overlay scrollbar drives
  the list handle. Rows are fixed-height: symlink targets ride
  inline after the file name, long log lines truncate (search
  still matches full text). Filtered log lines are cached between
  renders keyed by stream/line-count/query; follow mode pins to
  the bottom, keyboard cursor movement scrolls the cursor into
  view. Docker containers keep the 200-row cap.
- Terminal output feed capped at 256 KiB per frame with a bounded
  8 MiB pending queue drained by the ticker; input stays
  responsive under an output flood.
- Docker filter matching is allocation-free (`contains_ci`).
- Build: `[profile.dist]` (fat LTO, codegen-units=1) used by the
  release workflow, light dev profile (line-tables-only debuginfo),
  Tokio trimmed from `full` to the used features, sha2 unified at
  0.11 where the hkdf pin allows, CI/release Cargo cache
  (registry+git+target keyed by Cargo.lock), binary-size gate
  (`scripts/perf/check-binary-size.sh`, 48 MiB budget), Android
  minify/shrink-resources + split-per-ABI APKs.

Not yet measured: dist-profile binary size and chart-flow CPU on
Windows/real GPU — the size gate will report the first number in
CI; do not quote an improvement until then.

Issue #91 follow-up: sha2/hkdf/hmac/digest unified to one
version each (vault hkdf 0.12->0.13, sha2 0.10->0.11), guarded
by `scripts/check-duplicate-deps.py` in CI. Workspace rand
0.9->0.10 aligns with russh/postgres; rand 0.9 (gpui) and 0.8
(zed-scap) remain transitive-only, as do ring's getrandom 0.2
and x25519-dalek's rand_core 0.6. Release Android now ships
split-per-ABI APKs like mobile CI already did; Android
minify/shrink-resources were already on. Binary-size delta not
measured locally (fat-LTO dist build); the 48 MiB gate reports
it in CI.

## Deep audit 2026-12-30 (dev)

Three branch-per-group passes merged to dev: terminal/monitor,
docker/files, shell/idle. Repeatable harnesses:
`veyhost-terminal/examples/perf.rs`, `veyhost-monitor/examples/perf.rs`,
`veyhost-docker/examples/docker_perf.rs`, `veyhost-sftp/examples/sftp_perf.rs`.

Headline before -> after (allocation counts reliable; wall time on a
contended 1.5-CPU VM indicative):
- Terminal snapshot 182x45 reused: 47 allocs -> 0; skipped entirely
  when generation unchanged. `strip_escapes` 64KiB: ~719ms quadratic
  -> 0.8ms. OSC133 scan 64KiB 773->99us, 0 allocs. Flood 6.9->10.6 MiB/s.
- Monitor parse+derive 2000 procs 35->8.5ms; downsample 10k
  21840 allocs -> 1; fleet log search 50k 50002 allocs -> 2;
  collector.sh first sample median 207->99ms.
- Docker usage marking 2000x2000: 414/510ms -> 21/34ms; log demux
  26-38 -> 40-45 MiB/s; pull progress coalesced; resources fetched
  concurrently; render caps 200 rows.
- Idle (Xvfb software GL): fresh 1.07% -> 0.60% core; seeded big
  vault+fleet RSS 220.1 -> 196.9 MiB. Ticker deadline-driven:
  quiet terminal 100ms -> 5s, Docker/Files 250ms -> 1s, inactive
  1s -> 5s. Hosts filter ~12x faster, allocation-free.
- Remaining steady idle CPU under Xvfb is GPUI/X11 platform loop,
  not the shell ticker. Windows retest required for real GPU/Mica.
