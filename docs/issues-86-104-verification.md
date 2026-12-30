# Issues #86–#104 verification (2026-12-30)

Verified against `dev` (merge `5bf028e`, feat/86-117-optimizations) by
reading the code paths, not the commit messages. The earlier merge
landed real engines plus several core-only helpers that were never
wired into the UI; this branch (`feat/verify-86-104`) wires the
lightweight missing parts and records what remains external.

Status key: **done** = present on dev and verified in code;
**implemented** = added/wired on this branch; **partial** = core
present, named remainder; **blocked-external** = needs a platform,
provider, hardware, or owner decision.

| # | Issue | Status | Evidence / remainder |
|---|---|---|---|
| 86 | Monitor 30fps full-shell; separate chart entities | partial | Chart flow is 10fps (`CHART_FRAME_MS=100`), repaint only while active+visible. Separate GPUI chart entities / process-row cache NOT done (entity restructure). |
| 87 | Docker poll channels; cache info, events stats | done | 5s poll, `info` cached 60s in session worker, info+containers concurrent, daemon-events stream refreshes on change, stats fan-out bounded (pre-existing semaphore). |
| 88 | Terminal feed cap + dirty-row tracking | implemented | Feed cap 256KiB/frame + 8MiB pending queue was on dev. Dirty-row tracking added: `Snapshot::dirty_rows` diffs vs previous buffer contents (tested). GPUI canvas still paints all rows (cleared per frame). |
| 89 | Virtualize Files/Docker Logs | partial | Render caps on dev: Files 300-row window around cursor, Docker 200 containers, logs last 300 lines, true totals shown. True `uniform_list` virtualization deferred (needs entity restructure), as documented in performance.md. |
| 90 | Background cadence when inactive | partial | Ticker 1s + no repaints inactive; Docker polling stops inactive. Monitor collector on the server still samples every 2s per connected host (history/alerts keep flowing); slowing it needs a collector protocol change/restart on focus change. |
| 91 | Binary size profile, dedupe deps, APK split/minify | partial | `[profile.dist]` fat LTO, Tokio trimmed, Android minify/shrink + `--split-per-abi` in mobile.yml. sha2 still two versions (0.10 via hkdf pin, 0.11 elsewhere) and rand three (transitive); dedupe blocked on upstream pins. Dist size unmeasured until CI gate runs. |
| 92 | CI cargo cache + light dev profile | done | actions/cache in ci.yml + release.yml keyed by Cargo.lock; `[profile.dev] debug="line-tables-only"`. |
| 93 | Micro-opts | implemented | Docker filter allocation-free (`contains_ci`) was on dev. Added: monitor sample parses once on the happy path (error line only on failure); vault file written compact instead of pretty JSON. Vault save still runs on the UI thread (encryption+atomic write); moving it off-thread needs save-ordering design. |
| 94 | performance.md + size gate | done | Audit follow-up section in docs/performance.md; `scripts/perf/check-binary-size.sh` wired into release.yml (48MiB budget). Numbers for dist profile still unmeasured (stated in the doc). |
| 95 | Tunnels local/remote/dynamic + auto-start + traffic | done | Engine in veyhost-ssh/tunnels.rs (SOCKS5 dynamic, remote forward + cancel cleanup), Tunnels page CRUD, auto-start on connect, 1s traffic-counter polling while running. Not live-tested against a real server in this audit. |
| 96 | Session restore + auto-reconnect | done | Workspace tabs persisted in vault, restored once after unlock (missing hosts dropped), reconnect with bounded exponential backoff (1s→16s, 5 attempts), user-initiated close does not reconnect. |
| 97 | Jump picker UI, proxy, agent forwarding, interactive auth | implemented | SSH layer already honoured jump/proxy/agent (no direct fallback) and keyboard-interactive answers only a single password prompt once. Missing UI added: host-form Connection section (jump picker chips, proxy URL field with validation, agent-forwarding toggle default off). Multi-hop jump chains still only via ssh_config import (form picks first hop). |
| 98 | ssh_config + PuTTY import/export | implemented | ssh_config import/export was wired. PuTTY was parser-only: added `export_putty_reg`, content-detecting `parse_any_import`, Import/Export PuTTY buttons in Settings (~/putty-sessions.reg / ~/veyhost-putty.reg). Round-trip tested. |
| 99 | SFTP preview/search/archive/disk usage | implemented | Command builders existed in veyhost-ops/file_tools but had no UI. Wired into the remote Files context menu: Preview (64KiB), Disk usage, Archive (.tar.gz), Extract here, Search-this-name; output via the captured-exec results panel. Search is name-based under the parent dir (no free-text query field yet). |
| 100 | Process actions, tree, per-process ports | implemented | Core helpers existed unwired. Added: Tree toggle (parent/child order + indent, disabled while searching), selected-process Terminate/Kill (confirm dialog naming consequence), Renice +5, Ports (`ss -tlnp` filtered by pid). |
| 101 | OSC 133 + local autocomplete, then AI BYOK | implemented (AI) / partial (OSC 133 surfacing, ghost-text) | AI BYOK implemented on `feat/remaining-101-117`: Settings → AI card (endpoint/model/key, device-local in encrypted vault, never synced), chat-completions call, generated command preview with Insert/Run/Discard confirmation gate, read-only host gate, audit entry naming model only. OSC 133 scanner wired into session state but not surfaced in UI; autocomplete chips in Snippets; terminal ghost-text not done. No live AI endpoint or GUI click-test. |
| 102 | Global command palette + shortcuts page | implemented | Shortcuts page existed (single registry). Palette was host-search only: Enter now falls back to navigation commands (docker/files/tunnels/settings/shortcuts/snippets/…) via tested `palette_command` matcher. No visual command list dropdown yet. |
| 103 | Read-only host + audit log + biometric lock | implemented / blocked-external (biometric prompt) | Read-only enforcement + audit viewer as before. Biometric: vault device-secret wrap slot implemented and tested (distinct AAD, wrong secret refused, never synced), Settings enable/remove + gate button wired, but the platform prompt-backed secret store refuses with the exact per-OS blocker (Windows Hello, macOS LocalAuthentication + Developer ID signing #117, Linux fprintd/polkit decision) instead of faking it with a plain keyring. Slot is never created until a real prompt exists. |
| 104 | Mosh, serial/Telnet, X11 | implemented / not live-tested | Host protocol model (SSH/Telnet/Serial/Mosh) + host-form protocol/serial/X11 controls. Telnet transport over TCP with IAC filter + NAWS; Serial 8N1 open (Unix termios, Windows `mode` + COM port); Mosh via system `mosh` client in local PTY (honest error if missing, vault identity not passed); X11 forwarding over russh (`-X` untrusted via `xauth generate`, refuses rather than upgrading; `-Y` trusted), server X11 channels relayed to local display. Jump/proxy refused for non-SSH instead of bypassed. No real Telnet/serial device/mosh server/X11 server test available. |

## Tests

New unit tests: dirty rows, Telnet filter (3), proxy URL round-trip,
PuTTY export round-trip + format detection, palette matcher,
process-tree flatten. Touched-crate suites run on this branch; app
crate compile-checked (GPUI UI not click-tested — no display in the
audit environment, and no real SSH server was available for
tunnel/process/file-tool live checks).
