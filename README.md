# Veyhost

A native Rust desktop app that combines a Termius-class SSH client with
dedicated-UI server operations: agentless OS monitoring, Docker management,
systemd/services, logs, network, and the general tasks of running a server —
plus an end-to-end-encrypted sync server so connection data is shared across
the user's devices (and, later, their team) without the server ever seeing
plaintext secrets.

The UI direction follows Argus and RustyFiles: GPUI, dense tables, live
charts, dual panes, and a hard rule that the UI thread never blocks on I/O.

## Status

Foundation in progress. What exists today:

| Crate | What it does | State |
|---|---|---|
| `veyhost-core` | Domain model: hosts, groups, tags, identities, snippets, tunnels, vaults, workspaces, known hosts; validation | Implemented + tested |
| `veyhost-vault` | Argon2id KDF, XChaCha20-Poly1305 record encryption, vault-key wrapping, recovery keys | Implemented + tested |
| `veyhost-monitor` | Agentless collector (POSIX sh + awk script streamed over SSH exec stdin, JSON lines every 2s, nothing persisted on the server) plus parsers/derivation for CPU per-core, memory/swap, load, network/disk rates, filesystems, temperatures, processes, and chart history | Implemented + tested; collector verified live against OpenSSH |
| `veyhost-sync` | Sync protocol types: encrypted record envelopes, revisions, tombstones, delta push/pull, field merge | Implemented + tested |
| `veyhost-server` | Axum sync server: accounts (Argon2 password hashing), devices, vaults, encrypted record push/pull on SQLite | Implemented + integration-tested |
| `veyhost-ssh` | russh connection layer: classified connect errors, async TOFU host-key decisions, password/keyboard-interactive/key (incl. passphrase) auth, PTY + exec channels, jump hosts | Implemented; integration-tested against an in-process russh server and verified live against OpenSSH sshd |
| `veyhost-store` | Local encrypted vault file (Argon2id-wrapped vault key, XChaCha20-Poly1305 payload, recovery-key slot, atomic writes), host/group/tag/identity CRUD and search, Ed25519 generation and private-key import validation | Implemented + tested |
| `veyhost-sftp` | SFTP over the existing SSH connection (`russh-sftp`, stream-generic): remote list/stat/mkdir/rename/delete/chmod, recursive transfer engine with progress, pause/cancel, conflict decisions (overwrite/skip/rename/resume) and per-file errors, local filesystem listing/ops | Implemented + tested; integration-tested against an in-process russh SFTP server and verified live against OpenSSH (checksum round-trips, resume, permission-denied) |
| `veyhost-docker` | Docker/Podman Engine API client over the daemon Unix socket forwarded through SSH (`direct-streamlocal`, direct HTTP/1.1 per request instead of bollard — see crate docs): socket discovery with missing/permission-denied/forwarding-refused classification, version/info/list/stats/inspect, lifecycle actions, multiplexed log streaming, exec hijack, daemon events, images (list/pull-progress/remove/prune), volumes and networks (list/inspect/create/remove/prune) with exact prune previews, Compose project discovery from labels with up/down/restart/pull/aggregated logs over existing containers | Implemented + tested; integration-tested against a faithful fake daemon and through in-process russh streamlocal + jump host; verified live against a real Podman 4.9.3 API service over OpenSSH (containers list/inspect/logs/remove/events; images/volumes/networks list + in-use marking + prune previews, volume/network create-inspect-remove, Compose discovery — the VM blocks actually running containers and has no registry, so running-container Compose lifecycle and a successful registry pull are fake-daemon-verified only, see design.md Stages E/F; `examples/live_podman.rs` reruns the live check) |
| `veyhost-terminal` | Terminal emulation on `alacritty_terminal`: grid snapshots with abstract colors, selection, scrollback, key/paste/mouse encoding | Implemented + tested |
| `veyhost-ops` | Agentless ops backend over SSH exec: journalctl log queries/stream parsing with honest failure classification (no systemd / no permission / no entries), network snapshot script + parser (listening ports, connections, interfaces, ufw/firewalld/nftables/iptables firewall state), systemd services/timers snapshot + service-action commands, snippet variable extraction/expansion | Implemented + tested; verified live against OpenSSH + systemd (see Stage G) |
| `veyhost-app` | GPUI desktop shell in the Argus/RustyFiles Fluent language: merged sidebar, overview band with flowing charts, Monitor/Terminal/Docker/Files/Services/Logs/Network layouts, inspector, status bar | Stage A: create/unlock vault gate with auto-lock, real host CRUD with groups/tags/search, identity keychain, inline host-form authentication (password / private key import-paste-generate / saved identity / none, created or updated in the vault behind the scenes, shared credentials forked on edit, same-login reuse hint) and a connect-time password prompt with save-to-vault for hosts without a credential (`docs/screenshots/stage-ux-*.png`). Stage B: real SSH terminal — connect from the vault (password/key/passphrase, jump hosts), TOFU host-key prompt with pins in the encrypted vault and a blocking changed-key warning, session tabs, scrollback, copy/paste, resize, honest connection errors; screenshot-verified live against OpenSSH on Linux/Xvfb (`docs/screenshots/stage-a-*.png`, `stage-b-*.png`); excluded from default workspace builds. Stage C: agentless live monitoring — collector on a separate exec channel of the same SSH connection, Monitor tab with overview band/flowing charts/detail cards, real sortable process table with inspector, sidebar mini-bars, pause/resume, stale/disconnected states with data age, honest not-connected state (`docs/screenshots/stage-c-*.png`). Stage D: dual-pane SFTP file manager (issue #6) — local \| remote panes over the same SSH connection, breadcrumb/path entry, sorting, multi-select, keyboard navigation (F6/Tab, arrows, Enter, Backspace, F5/F7, Del), drag-and-drop between panes plus explicit transfer buttons and context menu, transfer queue/status center with per-file and overall progress, speed/ETA, pause/resume/cancel, conflict prompt (overwrite/skip/rename/resume-from-partial, apply-to-all), mkdir/rename/delete-with-confirmation/chmod, hidden-files toggle, remote edit in the system editor with re-upload on save; screenshot-verified live against OpenSSH (`docs/screenshots/stage-d-*.png`). Stage E: Docker/Podman containers (issue #16) over the daemon socket forwarded through the SSH connection — slim daemon line (issue 3 calm redesign: no summary cards, inspector/logs drawer closed by default, row actions on hover/selection), state/health chips, live CPU/memory, ports/uptime, start/stop/restart/pause/unpause/kill/remove with consequence-naming confirmations, logs pane (follow/tail/search/timestamps, stderr separated), exec shell as a terminal tab, inspector inspect with secret-env masking + reveal, mounts/networks/labels/port bindings, daemon-event chip; screenshot-verified against real Podman over OpenSSH (`docs/screenshots/stage-e-*.png`); running-container stats/logs/exec verified against the fake-daemon integration tests, real-daemon running-container verification pending a machine that can run containers. Stage F: Docker sub-views Containers/Images/Volumes/Networks/Compose with live counts — image list (tags/size/created/in-use/dangling), pull with progress, remove with in-use blocking (no force), volume/network list/inspect/create/remove, prune with an exact preview dialog (what will be deleted + reclaimable estimate) and an exact post-prune report, Compose projects grouped from `com.docker.compose.*` labels with per-project/service up/down/restart/pull and prefixed aggregated logs; up starts existing containers in depends_on order and down removes containers + project networks keeping volumes — recreating containers from a compose file needs Compose tooling and is not done via the Engine API (stated in the UI); screenshot-verified against real Podman over OpenSSH (`docs/screenshots/stage-f-*.png`). Stage G: real Services/Logs/Network pages and the Snippets panel (issues #8/#14/#15/#19) over exec channels of the existing SSH connection — Services search + All/Running/Failed/Enabled filters, state/enabled/description table, start/stop/restart/enable/disable with consequence-naming confirmations and refresh-after-action, timers section; Logs unit/priority (All, ≤0–≤7)/since/lines filters, follow streaming with display pause + buffered count, client search, 2000-entry cap with note; Network listening ports/connections/interfaces plus honest firewall cards (none detected / no permission / unknown, never silent sudo); Snippets search/list/new/edit/delete in the vault, variable prompts with defaults and expanded-command preview, run in the current terminal, exec on the current host, or on multiple hosts with per-host results (exit code, stdout/stderr; hosts without a live session are reported not-connected, never silently skipped or auto-connected). Ops tabs fetch on open/host switch/reconnect, stale results are ignored, disconnected snapshots stay visible and labelled. Verified live against local OpenSSH + systemd on Linux/Xvfb: all five service actions on a harmless test unit, log follow/pause/resume with fresh journal entries, network/firewall honesty, snippet exec/terminal/multi-host runs (`docs/screenshots/ops-*.png`); non-root systemctl could not reach the system bus in the test VM, so service actions were verified over a root SSH login, and Windows/real-server acceptance is still open |

Not yet implemented: terminal splits/broadcast/search and local terminal
(rest of issue #5), proxies, agent/certificate/interactive auth and
automatic reconnect (rest of #4), jump-host selection in the host form,
tunnels,
sync of the local vault (issue #10), ssh-config import, team vaults,
mobile. Of files (issue #6): in-app text/image preview, remote
search, archive handling and disk-usage views are not done (remote
search/archives are a separate issue); remote edit polls the temp
copy every second instead of an OS file watcher, and `$EDITOR` is
split on whitespace (no shell quoting). Of monitoring: logged-in users, recent/failed logins, pending
updates, reboot-required, SMART and Windows/PowerShell hosts (rest of
#11), process actions/tree view/per-process I/O/open ports (rest of
#12), and multi-host dashboard, persistent history and threshold
alerts (#13) are not done; history is in-memory only, filesystems are
local mounts only (`df -l`), and temperature/frequency appear only
when the server exposes them. A real host with no session shows its
stored connection details and pinned host key — no simulated metrics. There
is no demo/sample mode: every host and metric comes from the user's vault
and servers, and empty states say so. The left sidebar collapses to an icon
rail (the Collapse/Expand button on the sidebar itself or Ctrl+B,
persisted in the vault settings). There is no right sidebar rail:
workspace sections switch via the sub-tabs (all seven, at every
width), the focus-mode switcher and Ctrl+1..7, and the Inspector
toggles from its button in the workspace header. Snippets opens as a
panel from the Zap button in the top bar (next to the theme toggle)
and in the focus-mode bar (saved commands from the vault, issue #8). First
run asks the user to create an encrypted vault.

A panic writes `crash.log` next to the vault file (timestamp, message,
location, backtrace) and the next launch shows a banner naming it until
dismissed — a double-clicked GUI build has no terminal to report to.

The vault file lives in the platform data directory
(`%APPDATA%\Veyhost` on Windows, `~/Library/Application Support/Veyhost`
on macOS, `$XDG_DATA_HOME/veyhost` or `~/.local/share/veyhost` on Linux);
`VEYHOST_DATA_DIR` overrides it. Private keys are imported into the
encrypted vault, never referenced by path.
See `docs/issues.md` for the full deliverable list and `docs/features.md`
for the approved feature checklist.

## Architecture

- **One SSH connection per host**, many channels: PTY, SFTP, exec
  (monitoring/ops), Docker socket forwarding (`direct-streamlocal` to
  `/var/run/docker.sock`, so the Docker port is never exposed), tunnels.
- **Agentless monitoring**: a small collector runs over the SSH connection
  and streams `/proc` data; nothing is installed on the server.
- **Zero-knowledge sync**: records are encrypted on the client with a
  per-vault key (XChaCha20-Poly1305); the vault key is wrapped by a KEK
  derived from the master password (Argon2id) and by a recovery key. The
  server stores only ciphertext envelopes. It never connects to users'
  servers.
- **Offline-first**: the local encrypted store is the source of truth on
  each device; sync is delta-based with revisions, tombstones and
  field-level conflict merge.

Full design: [`docs/design.md`](docs/design.md).

## Build and test

```sh
cargo test            # default workspace members (excludes the GPUI app)
cargo run -p veyhost-server   # sync server on 127.0.0.1:8787
cargo run -p veyhost-app      # desktop shell (needs GUI system libraries)
```

Server configuration: `VEYHOST_BIND` (default `127.0.0.1:8787`),
`VEYHOST_DB` (default `veyhost-server.db`).

On Windows, build the app with the MSVC toolchain:

```powershell
cargo run -p veyhost-app
```

## License

Licensing is undecided. This repository is private; no license is granted
until the owner chooses one.
