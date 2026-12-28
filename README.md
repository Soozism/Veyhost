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
| `veyhost-terminal` | Terminal emulation on `alacritty_terminal`: grid snapshots with abstract colors, selection, scrollback, key/paste/mouse encoding | Implemented + tested |
| `veyhost-app` | GPUI desktop shell in the Argus/RustyFiles Fluent language: merged sidebar, overview band with flowing charts, Monitor/Terminal/Docker/Files/Services/Logs/Network layouts, inspector, status bar | Stage A: create/unlock vault gate with auto-lock, real host CRUD with groups/tags/search, identity keychain. Stage B: real SSH terminal — connect from the vault (password/key/passphrase, jump hosts), TOFU host-key prompt with pins in the encrypted vault and a blocking changed-key warning, session tabs, scrollback, copy/paste, resize, honest connection errors; demo data is opt-in, labelled, and never mixes with real records; screenshot-verified live against OpenSSH on Linux/Xvfb (`docs/screenshots/stage-a-*.png`, `stage-b-*.png`); excluded from default workspace builds. Stage C: agentless live monitoring — collector on a separate exec channel of the same SSH connection, Monitor tab with overview band/flowing charts/detail cards, real sortable process table with inspector, sidebar mini-bars, pause/resume, stale/disconnected states with data age, honest not-connected state (`docs/screenshots/stage-c-*.png`) |

Not yet implemented: terminal splits/broadcast/search and local terminal
(rest of issue #5), proxies, agent/certificate/interactive auth and
automatic reconnect (rest of #4), jump-host selection in the host form,
SFTP, tunnels, Docker/service/log data wiring,
sync of the local vault (issue #10), ssh-config import, team vaults,
mobile. Of monitoring: logged-in users, recent/failed logins, pending
updates, reboot-required, SMART and Windows/PowerShell hosts (rest of
#11), process actions/tree view/per-process I/O/open ports (rest of
#12), and multi-host dashboard, persistent history and threshold
alerts (#13) are not done; history is in-memory only, filesystems are
local mounts only (`df -l`), and temperature/frequency appear only
when the server exposes them. A real host with no session shows its
stored connection details and pinned host key — no simulated metrics. The shell
layouts render demo data only when the user opts in, behind the visible
Demo-data badge; first run asks the user to create an encrypted vault.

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
