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
| `veyhost-monitor` | Parsers for `/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/net/dev`, `df`, uptime | Implemented + tested |
| `veyhost-sync` | Sync protocol types: encrypted record envelopes, revisions, tombstones, delta push/pull, field merge | Implemented + tested |
| `veyhost-server` | Axum sync server: accounts (Argon2 password hashing), devices, vaults, encrypted record push/pull on SQLite | Implemented + integration-tested |
| `veyhost-ssh` | russh connection layer: host-key verification callback, password/key auth, exec channels | Compile-checked; not yet tested against a live SSH server |
| `veyhost-app` | GPUI desktop shell in the Argus/RustyFiles Fluent language: merged sidebar, overview band with flowing charts, Monitor/Terminal/Docker/Files/Services/Logs/Network layouts, inspector, status bar | UI shell, dark+light themes, keyboard navigation; demo data is opt-in (off by default, toggle in title bar); screenshot-verified on Linux/Xvfb, see `docs/screenshots/`; excluded from default workspace builds |

Not yet implemented: real terminal rendering, SFTP, tunnels, monitoring
collectors, Docker/service/log data wiring, team vaults, mobile. The shell
layouts above render demo data only when the user opts in, behind the visible Demo-data badge; first run starts on an honest empty state.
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
