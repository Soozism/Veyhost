# Veyhost

A native Rust desktop app that combines a Termius-class SSH client with
dedicated-UI server operations: agentless OS monitoring, Docker management,
systemd/services, logs, network, and the general tasks of running a server —
plus an end-to-end-encrypted sync server so connection data is shared across
the user's devices and their team (shared team vaults with roles) without
the server ever seeing
plaintext secrets.

The UI direction follows Argus and RustyFiles: GPUI, dense tables, live
charts, dual panes, and a hard rule that the UI thread never blocks on I/O.

## Download and install

Releases are published on the
[GitHub Releases page](https://github.com/Soozism/Veyhost/releases)
from version tags. Pick one file for your platform:

| Platform | Download |
|---|---|
| Windows x86_64 | `veyhost-<version>-windows-x86_64.msi` (recommended; per-user, no admin). `-setup.exe` is the same install via NSIS; `-portable.zip` needs no install and keeps its data beside the exe |
| macOS Apple Silicon / Intel | `Veyhost-<version>-macos-aarch64.dmg` / `…-macos-x86_64.dmg` (drag to Applications), or `-portable.zip` |
| Linux x86_64 / ARM64 | `Veyhost-<version>-x86_64.AppImage` / `…-aarch64.AppImage` (self-updating) or `veyhost_<version>_amd64.deb` / `…_arm64.deb`; `.tar.gz` and `-portable.zip` also available |
| Android | `veyhost-<version>-android.apk` (sideload; no Play Store listing yet) |
| iOS | No installable build yet — distribution needs Apple Developer signing/TestFlight, not set up; CI only proves it compiles |

The bare `-portable` / `-portable.exe` files are self-update
artifacts the app downloads itself for portable installs; you do
not need them by hand. Verify any download against the release's
`SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt` on Linux/macOS,
`Get-FileHash` on Windows).

> **⚠️ Builds are not code-signed yet.** No Authenticode
> certificate, no Apple Developer ID/notarization, and the Android
> APK is debug-signed until release signing is configured. Expect
> warnings, and check the checksum above because of them:
>
> - **Windows SmartScreen:** "Windows protected your PC" →
>   **More info** → **Run anyway**.
> - **macOS Gatekeeper:** right-click `Veyhost.app` → **Open** →
>   **Open** (a plain double-click is blocked), or allow it in
>   System Settings → Privacy & Security.
> - **Android:** allow "install unknown apps" for your
>   browser/file manager. A future properly signed build may not
>   upgrade over the debug-signed one in place.
>
> Auto-update is still integrity-checked: the app verifies an
> Ed25519-signed manifest against a pinned release key and the
> SHA-256 of every artifact before applying an update
> (`docs/packaging.md`).

## Status

Foundation in progress. What exists today:

| Crate | What it does | State |
|---|---|---|
| `veyhost-core` | Domain model: hosts, groups, tags, identities, snippets, tunnels, vaults, workspaces, known hosts; validation | Implemented + tested |
| `veyhost-vault` | Argon2id KDF, XChaCha20-Poly1305 record encryption, vault-key wrapping, recovery keys, X25519 sharing keypairs + per-member team-key wrapping (HKDF-SHA256) | Implemented + tested |
| `veyhost-monitor` | Agentless collector (POSIX sh + awk script streamed over SSH exec stdin, JSON lines every 2s, nothing persisted on the server) plus parsers/derivation for CPU per-core, memory/swap, load, network/disk rates, filesystems, temperatures, processes, chart history, and the fleet logic (alerts/history/incidents/exceptions/why-slow/port map/drift/posture/preflight/runbooks/context pack, issues #105-#114) | Implemented + tested; collector verified live against OpenSSH |
| `veyhost-sync` | Sync protocol + HTTP client: encrypted record envelopes, revisions, tombstones, delta push/pull, field merge, account/device/vault API, team vault roles/invites/key-rotation API | Implemented + tested |
| `veyhost-server` | Axum sync server: accounts (Argon2id), device-bound hashed expiring session tokens, login/register rate limits, devices + revoke, wrapped-key vault slots, team vault membership/roles with server-side Viewer push rejection and atomic removal rotation, encrypted record push/pull on SQLite or PostgreSQL (`VEYHOST_DATABASE_URL`), native TLS or reverse proxy, passkey (WebAuthn) sign-in: browser ceremony page + single-use ticket/poll flow, pure-Rust ES256/EdDSA verification (no OpenSSL) | Implemented + integration-tested; live-verified (two devices, two team accounts, plaintext scan, TLS, passkey enroll/login with a synthetic authenticator) |
| `veyhost-ssh` | russh connection layer: classified connect errors, async TOFU host-key decisions, password/keyboard-interactive/key (incl. passphrase) auth, OpenSSH user-certificate auth (local expiry/principal checks), FIDO2 security-key signing via ssh-agent (sk-ssh-ed25519/sk-ecdsa, hardware-pending) and ssh-agent auth, PTY + exec channels, jump hosts, SOCKS5/HTTP CONNECT proxies (fail-closed: a configured proxy is never bypassed), startup command, per-host environment and opt-in agent forwarding (issue #80) | Implemented; integration-tested against an in-process russh server, certificate auth verified live against OpenSSH sshd with a test CA, security-key path verified with a fake agent signing the PROTOCOL.u2f payload plus a real ssh-agent |
| `veyhost-store` | Local encrypted vault file (Argon2id-wrapped vault key, XChaCha20-Poly1305 payload, recovery-key slot, atomic writes), host/group/tag/identity CRUD and search, Ed25519 generation, private-key/certificate/security-key import validation (cert key-match + validity, sk- key check) with certificate/security-key facts for the UI | Implemented + tested |
| `veyhost-sftp` | SFTP over the existing SSH connection (`russh-sftp`, stream-generic): remote list/stat/mkdir/rename/delete/chmod, recursive transfer engine with progress, pause/cancel, conflict decisions (overwrite/skip/rename/resume) and per-file errors, local filesystem listing/ops, streamed server-to-server transfers (issue #124 peer pane) | Implemented + tested; integration-tested against in-process russh SFTP servers (incl. two-server peer copy/skip/resume) and verified live against OpenSSH (checksum round-trips, resume, permission-denied) |
| `veyhost-docker` | Docker/Podman Engine API client over the daemon Unix socket forwarded through SSH (`direct-streamlocal`, direct HTTP/1.1 per request instead of bollard — see crate docs): socket discovery with missing/permission-denied/forwarding-refused classification, version/info/list/stats/inspect, lifecycle actions, multiplexed log streaming, exec hijack, daemon events, images (list/pull-progress/remove/prune), volumes and networks (list/inspect/create/remove/prune) with exact prune previews, Compose project discovery from labels with up/down/restart/pull/aggregated logs over existing containers | Implemented + tested; integration-tested against a faithful fake daemon and through in-process russh streamlocal + jump host; verified live against a real Podman 4.9.3 API service over OpenSSH (containers list/inspect/logs/remove/events; images/volumes/networks list + in-use marking + prune previews, volume/network create-inspect-remove, Compose discovery — the VM blocks actually running containers and has no registry, so running-container Compose lifecycle and a successful registry pull are fake-daemon-verified only, see design.md Stages E/F; `examples/live_podman.rs` reruns the live check) |
| `veyhost-terminal` | Terminal emulation on `alacritty_terminal`: grid snapshots with abstract colors, selection, scrollback + case-insensitive search (wrap-spanning matches, highlight state), key/paste/mouse encoding, asciinema cast v2 recording (output-only) + replay player, local shell PTY (`portable-pty`, ConPTY on Windows) | Implemented + tested; local shell echo/resize and cast record→export→parse→replay verified live (`examples/record_demo.rs`) |
| `veyhost-ops` | Agentless ops backend over SSH exec: journalctl log queries/stream parsing with honest failure classification (no systemd / no permission / no entries), network snapshot script + parser (listening ports, connections, interfaces, ufw/firewalld/nftables/iptables firewall state), systemd services/timers snapshot + service-action commands, snippet variable extraction/expansion | Implemented + tested; verified live against OpenSSH + systemd (see Stage G) |
| `veyhost-update` | Auto-update client: Ed25519-signed manifest check (pinned release key, channel + semver), SHA-256/size-verified download, staged apply with rollback + restart, installer hand-off, portable-mode detection (marker/`data/` beside exe), `veyhost-manifest` keygen/sign/verify/hash tool | Implemented + tested; end-to-end verified against a local test server with real artifacts (tampered artifact + wrong key refused) |
| `veyhost-app` | GPUI desktop shell in the Argus/RustyFiles Fluent language: merged sidebar, overview band with flowing charts, Monitor/Terminal/Docker/Files/Services/Logs/Network layouts, inspector, status bar | Stage A: create/unlock vault gate with auto-lock, real host CRUD with groups/tags/search, identity keychain, inline host-form authentication (password / private key import-paste-generate / saved identity / none, created or updated in the vault behind the scenes, shared credentials forked on edit, same-login reuse hint) and a connect-time password prompt with save-to-vault for hosts without a credential (`docs/screenshots/stage-ux-*.png`). Stage B: real SSH terminal — connect from the vault (password/key/passphrase, jump hosts), TOFU host-key prompt with pins in the encrypted vault and a blocking changed-key warning, session tabs, scrollback, copy/paste, resize, honest connection errors; screenshot-verified live against OpenSSH on Linux/Xvfb (`docs/screenshots/stage-a-*.png`, `stage-b-*.png`); excluded from default workspace builds. Stage C: agentless live monitoring — collector on a separate exec channel of the same SSH connection, Monitor tab with overview band/flowing charts/detail cards, real sortable process table with inspector, sidebar mini-bars, pause/resume, stale/disconnected states with data age, honest not-connected state (`docs/screenshots/stage-c-*.png`). Stage D: dual-pane SFTP file manager (issue #6) — local \| remote panes over the same SSH connection, breadcrumb/path entry, sorting, multi-select, keyboard navigation (F6/Tab, arrows, Enter, Backspace, F5/F7, Del), drag-and-drop between panes plus explicit transfer buttons and context menu, transfer queue/status center with per-file and overall progress, speed/ETA, pause/resume/cancel, conflict prompt (overwrite/skip/rename/resume-from-partial, apply-to-all), mkdir/rename/delete-with-confirmation/chmod, hidden-files toggle, remote edit in the system editor with re-upload on save; screenshot-verified live against OpenSSH (`docs/screenshots/stage-d-*.png`). Stage E: Docker/Podman containers (issue #16) over the daemon socket forwarded through the SSH connection — slim daemon line (issue 3 calm redesign: no summary cards, inspector/logs drawer closed by default, row actions on hover/selection), state/health chips, live CPU/memory, ports/uptime, start/stop/restart/pause/unpause/kill/remove with consequence-naming confirmations, logs pane (follow/tail/search/timestamps, stderr separated), exec shell as a terminal tab, inspector inspect with secret-env masking + reveal, mounts/networks/labels/port bindings, daemon-event chip; screenshot-verified against real Podman over OpenSSH (`docs/screenshots/stage-e-*.png`); running-container stats/logs/exec verified against the fake-daemon integration tests, real-daemon running-container verification pending a machine that can run containers. Stage F: Docker sub-views Containers/Images/Volumes/Networks/Compose with live counts — image list (tags/size/created/in-use/dangling), pull with progress, remove with in-use blocking (no force), volume/network list/inspect/create/remove, prune with an exact preview dialog (what will be deleted + reclaimable estimate) and an exact post-prune report, Compose projects grouped from `com.docker.compose.*` labels with per-project/service up/down/restart/pull and prefixed aggregated logs; up starts existing containers in depends_on order and down removes containers + project networks keeping volumes — recreating containers from a compose file needs Compose tooling and is not done via the Engine API (stated in the UI); screenshot-verified against real Podman over OpenSSH (`docs/screenshots/stage-f-*.png`). Stage G: real Services/Logs/Network pages and the Snippets panel (issues #8/#14/#15/#19) over exec channels of the existing SSH connection — Services search + All/Running/Failed/Enabled filters, state/enabled/description table, start/stop/restart/enable/disable with consequence-naming confirmations and refresh-after-action, timers section; Logs unit/priority (All, ≤0–≤7)/since/lines filters, follow streaming with display pause + buffered count, client search, 2000-entry cap with note; Network listening ports/connections/interfaces plus honest firewall cards (none detected / no permission / unknown, never silent sudo); Snippets search/list/new/edit/delete in the vault, variable prompts with defaults and expanded-command preview, run in the current terminal, exec on the current host, or on multiple hosts with per-host results (exit code, stdout/stderr; hosts without a live session are reported not-connected, never silently skipped or auto-connected). Ops tabs fetch on open/host switch/reconnect, stale results are ignored, disconnected snapshots stay visible and labelled. Verified live against local OpenSSH + systemd on Linux/Xvfb: all five service actions on a harmless test unit, log follow/pause/resume with fresh journal entries, network/firewall honesty, snippet exec/terminal/multi-host runs (`docs/screenshots/ops-*.png`); non-root systemctl could not reach the system bus in the test VM, so service actions were verified over a root SSH login, and Windows/real-server acceptance is still open. Stage Team Vaults (issue #24): Settings → Team vaults card (create, invite by account email with pending-until-accept, members with Owner/Admin/Editor/Viewer roles, role change / member removal with key rotation / invite cancel behind consequence confirmations, share-a-host copy with confirmation, team conflicts), shared hosts on the Hosts page with team/role badge and Viewer read-only enforcement in UI + data layer + server, per-account X25519 sharing keys with per-member wrapped team keys, atomic rotation re-encrypting every record on removal; verified live with two accounts (viewer edit refused locally and raw push 403, editor edit syncs, removed member cannot decrypt post-rotation records, server-DB plaintext scan incl. team name) (`docs/sync.md`, `docs/screenshots/stage-team-*.png`). Stage Sync (issues #9/#10): Settings → Sync card (register/sign-in, self-hosted server URL with hosted default, device list + revoke with confirm, conflict resolution Mine/Theirs with secret masking, second-device vault adoption behind confirm + master password), status-bar sync state replacing the old placeholder, offline-first delta sync (revisions/tombstones/field merge) of hosts/groups/tags/identities/snippets/known-hosts/settings, zero-knowledge server (ciphertext + Argon2id-wrapped vault key only); verified live against the real server with two data dirs both ways, wrong-password refusal, revoke, TLS, and a server-DB plaintext scan (`docs/sync.md`, `docs/screenshots/stage-sync-*.png`); Windows acceptance still open. Stage 3 (issue #3): Certificate and Security key identity kinds in Keys (certificate key ID/principals/validity/CA shown, security key labelled hardware-pending), passkey sign-in + enroll/list/delete in Settings → Sync via the system browser; screenshot-verified on Xvfb against a local server (`docs/screenshots/stage3-*.png`). Stage 5: packaging + auto-update — Linux tarball/.deb/AppImage/portable zip built and verified here, Windows MSI (WiX) + NSIS and macOS .app/DMG definitions/scripts, portable builds per OS (data beside exe), Settings → Updates card (self-hosted manifest URL + channel public key, check/download/apply with explicit clicks), GitHub Actions release workflow for all three OSes signing the update manifest; Windows/macOS builds and code signing/notarization not yet run (no certificates) — see `docs/packaging.md`. Stage 4 (issue #5): split panes (right/down, drag divider + Ctrl+Alt+Arrow resize, Alt+Arrow directional focus, per-pane PTY resize, max 16 panes; tabs swap hidden sessions into the focused pane), broadcast input to marked sessions (banner + pane badges/borders + tab on/off marks, per-recipient key/paste encoding), scrollback search (Ctrl+Shift+S, highlight all + current, Enter/Shift+Enter/F3 next/prev with count), local terminal (system shell PTY — PowerShell/cmd on Windows, `$SHELL` on Unix — in the same tab/pane system), session recording as asciinema cast v2 (output only, never keystrokes; REC indicators, save-dialog export, cast kept in memory) and a replay viewer (play/pause/restart/±10s/speed/seek bar, open external `.cast`); verified live against OpenSSH (two-pane split + broadcast executing in both) and the local shell (split/search/record/replay, xdotool divider drag + Alt+Arrow focus) on Linux/Xvfb (`docs/screenshots/stage4-*.png`); Windows ConPTY/PowerShell acceptance still open |

Mobile companion (Stage 6, `mobile/`, Flutter Android/iOS): sign in to the
sync server, unlock the zero-knowledge vault on-device (Argon2id +
XChaCha20-Poly1305, byte-compatible with `veyhost-vault`), browse
personal + team hosts/snippets, SSH terminal with TOFU pins and jump
hosts, snippet exec runs, device list/revoke, invite accept/decline.
Read/connect/run only — editing stays on desktop. Verified with
analyze + tests (incl. Rust crypto vectors), live against a real
`veyhost-server` seeded from desktop and a real OpenSSH `sshd`; APK/iOS
builds run in CI (`.github/workflows/mobile.yml`), real-device and
store signing still open — see `docs/mobile.md`.

Not yet implemented: tab restore on launch (rest of issue #5), interactive auth and
automatic reconnect (rest of #4), jump-host selection in the host form,
tunnels,
ssh-config import, realtime sync notifications, 2FA (TOTP),
team-vault ownership transfer / leaving a vault / inviting emails without
an account. Of files (issue #6): in-app text/image preview, remote
search, archive handling and disk-usage views are not done (remote
search/archives are a separate issue); remote edit polls the temp
copy every second instead of an OS file watcher, and `$EDITOR` is
split on whitespace (no shell quoting). Of monitoring: logged-in users,
pending updates, reboot-required, SMART and Windows/PowerShell hosts
(rest of #11) and per-process I/O (rest of #12) are not done;
filesystems are local mounts only (`df -l`), and
temperature/frequency appear only when the server exposes them.
Fleet features (issues #105-#114): the Hosts page shows a fleet
summary, exception chips (thresholds, failed services, restarting
containers, disk-full forecast) and a persisted incident timeline;
threshold alerts fire once with hysteresis and are recorded as
incidents; downsampled history (1-minute buckets, 7 days) persists
locally in `fleet-history.json` in the data dir and is never synced.
The Monitor tab adds why-slow (against the host's own baseline),
capacity forecast, security posture and config-drift (one read-only
probe per connection: config SHA-256 hashes and sshd auth facts —
content never leaves the host), approval-gated diagnostic runbooks,
and a copyable read-only AI context pack (no credentials). The
Network tab joins listening ports with process/container/service/
firewall state and suggests tunnels for loopback or firewall-closed
ports; Logs search also covers other hosts' already-loaded journals.
Destructive confirmations carry a safe-ops preflight (read-only
hosts refuse, dependents and rollback state named). Certificate
expiry and pending-security-update facts are not collected yet and
show as unknown in the posture score. A real host with no session shows its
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
`VEYHOST_DATA_DIR` overrides it, and portable builds keep it in `data/` beside the executable (marker file `veyhost.portable`). Private keys are imported into the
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
`VEYHOST_DATABASE_URL` (`postgres://…` for PostgreSQL, unset for
SQLite), `VEYHOST_DB` (SQLite path, default `veyhost-server.db`),
`VEYHOST_TLS_CERT` + `VEYHOST_TLS_KEY` for native TLS,
`VEYHOST_ALLOW_REGISTRATION=0` to close registration. Full
protocol/security/self-hosting reference:
[`docs/sync.md`](docs/sync.md).

Self-host the sync server with PostgreSQL in one command
(issue #85):

```sh
cp .env.example .env   # set POSTGRES_PASSWORD in .env
docker compose up -d --build
curl http://127.0.0.1:8787/health
```

The compose stack binds the server to localhost only (put an
HTTPS reverse proxy in front), keeps PostgreSQL on an internal
network with a named volume, and health-checks both services.
Details, backup and upgrade notes: [`docs/sync.md`](docs/sync.md).

On Windows, build the app with the MSVC toolchain:

```powershell
cargo run -p veyhost-app
```

## Security

Found a security problem? Please report it privately through
GitHub Security Advisories, not as a public issue — see
[`SECURITY.md`](SECURITY.md).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) — branch off `dev`, never
push to `main` directly, and report security problems privately
([`SECURITY.md`](SECURITY.md)), never as a public issue.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
