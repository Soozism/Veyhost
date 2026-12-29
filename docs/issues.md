# Veyhost — GitHub issues

One issue per deliverable feature, in dependency/priority order. Titles name the
deliverable only (no phase or time planning). `issues.json` is the machine-readable
manifest with the same content for API creation.

## 1. GPUI desktop shell with rail, host sidebar, workspace tabs and status bar

Labels: `ui`, `desktop`

## Context
Veyhost's UI follows Argus and RustyFiles: GPUI, dense data, live charts, and a UI thread that never blocks on I/O. Every feature surface hangs off this shell.

## Scope
- GPUI window with navigation rail (Hosts, Files, Monitor, Docker, Snippets, Keys, Tunnels, Settings)
- Contextual host sidebar with live status and per-host CPU/memory mini-bars
- Per-host workspace with Terminal/Files/Monitor/Docker/Services/Logs/Network sub-tabs
- Inspector panel for the selected host/process/container/file
- Bottom panel for transfers, tunnels and jobs; live status bar
- Command palette (Ctrl+K) and configurable keyboard shortcuts
- Light/dark theme, system accent, Fluent/Mica appearance on Windows
- Virtualized lists/tables; all I/O on Tokio tasks, UI renders snapshots only

## Acceptance criteria
- [ ] Shell renders on Windows and Linux with empty states (no invented data)
- [ ] Rail, tabs and palette navigate without freezing during simulated I/O load
- [ ] A 10,000-row table scrolls without dropping frames noticeably

## Out of scope
- Terminal rendering, SFTP, monitoring and Docker content (their own issues)

## Dependencies
- None

## 2. Hosts, groups, tags and vault organization

Labels: `core`, `desktop`

## Context
Termius parity starts with organizing servers: hosts inside nested groups and vaults, searchable and taggable.

## Scope
- Create/edit/delete hosts with name, hostname, port, identity, group, tags, startup command, environment, keepalive
- Nested groups and multiple vaults (personal/work)
- Search, sort and filter by group/tag/status
- Import hosts from ~/.ssh/config with preview; export back to ssh config
- Import sessions from PuTTY

## Acceptance criteria
- [ ] A host can be created, grouped, tagged, found by search and edited
- [ ] ssh config import maps HostName/User/Port/IdentityFile/ProxyJump correctly on fixture files

## Out of scope
- Sync of these records (sync issues)
- Connecting to hosts (SSH engine issue)

## Dependencies
- GPUI desktop shell with rail, host sidebar, workspace tabs and status bar

## 3. Identity keychain and SSH key generation

Labels: `core`, `security`

## Context
Identities are reusable logins shared by many hosts and hold the most sensitive data in the product.

## Scope
- Identities with password, private key, certificate, passphrase, agent and interactive auth
- Generate Ed25519/RSA keys inside the app; import existing keys
- SSH agent and Pageant support on Windows
- Secrets exist only inside encrypted vault records; zeroized in memory when locked

## Acceptance criteria
- [ ] An identity can be created for each auth type and attached to multiple hosts
- [ ] Generated Ed25519 key authenticates against a test OpenSSH server
- [ ] No secret appears in logs or on disk outside encrypted records

## Out of scope
- Team sharing of identities (team vaults issue)

## Dependencies
- Hosts, groups, tags and vault organization

## 4. SSH connection engine with jump hosts, proxies and host-key verification

Labels: `ssh`, `core`

## Context
One connection per host carries PTY, SFTP, exec, Docker socket and tunnel channels. This engine is the foundation every server feature uses.

## Scope
- Connect with password/key/certificate/agent auth via russh
- Multi-hop jump hosts (ProxyJump) and SOCKS5 / HTTP CONNECT proxies
- Keepalive, automatic reconnect with backoff, startup command, environment
- Host-key TOFU: fingerprint prompt for unknown keys, loud warning for changed keys, known-hosts store in the vault
- Agent forwarding only when explicitly enabled per host
- Connection actor per host multiplexing channels

## Acceptance criteria
- [ ] Connects to a real OpenSSH server directly and through a jump host
- [ ] Changed host key blocks connection until the user decides
- [ ] Dropped connection reconnects and restores channels

## Out of scope
- Terminal UI, SFTP UI and tunnel UI (their own issues)

## Dependencies
- Identity keychain and SSH key generation

## 5. Terminal with tabs, splits, broadcast input and local terminal

Labels: `terminal`, `desktop`

## Context
The terminal is the core Termius surface and must render at frame latency via alacritty_terminal cells drawn by GPUI.

## Scope
- PTY sessions in tabs with horizontal/vertical splits
- Broadcast input to multiple sessions
- Themes, fonts, search, selection/copy/paste
- Session logging and tab restore on launch
- Local terminal (system shell) in the same tab system

## Acceptance criteria
- [ ] vim, htop and tmux render and respond correctly over SSH
- [x] Split panes resize the remote PTY correctly
- [x] Broadcast sends keystrokes to all selected sessions

Stage 4 (2026-12-28) delivered the rest of the scope except tab
restore on launch: horizontal/vertical splits with drag/keyboard
resize and directional focus, broadcast with banner/pane/tab
indicators, scrollback search with highlight + next/prev, local
terminal (system shell PTY), and session recording as asciinema
cast v2 (output only) with export and a replay viewer. Verified
live against OpenSSH and the local shell on Linux/Xvfb
(`docs/screenshots/stage4-*.png`); Windows ConPTY acceptance open.

## Out of scope
- Shell integration, autocomplete and AI (advanced terminal issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification
- GPUI desktop shell with rail, host sidebar, workspace tabs and status bar

## 6. SFTP dual-pane file manager with transfer queue

Labels: `files`, `desktop`

## Context
RustyFiles-style dual panes (local | remote) over the existing SSH connection.

## Scope
- Browse local and remote filesystems side by side
- Drag and drop, multi-select, create/rename/delete, chmod
- Transfer queue with progress, pause/resume and resume of partial files
- Edit remote files in a local editor, upload on save
- File preview for text and images

## Acceptance criteria
- [ ] Upload and download of a large file shows progress and can pause/resume
- [ ] Editing a remote file uploads the new version on save
- [ ] Permissions can be viewed and changed

## Out of scope
- Remote search, disk usage and archives (remote file tools issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 7. Port forwarding manager for local, remote and dynamic tunnels

Labels: `ssh`, `desktop`

## Context
Tunnels are saved per host in Termius; Veyhost adds a dedicated UI with live state.

## Scope
- Local, remote and dynamic (SOCKS5) forwarding rules per host
- Start/stop rules, auto-start on connect, live status and traffic counters
- Rules sync inside the vault

## Acceptance criteria
- [ ] A local forward reaches a service only reachable from the server
- [ ] A dynamic forward works as a SOCKS5 proxy
- [ ] Tunnel state in the UI matches reality after reconnect

## Out of scope
- Firewall changes on the server (network issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 8. Snippets with variables and multi-host execution

Labels: `core`, `desktop`

## Context
Saved commands with {{variable}} placeholders, runnable on one or many hosts.

## Scope
- Snippet library with tags and search
- Built-in variables (host, hostname, port, user, date, time) and prompted variables
- Run on multiple hosts concurrently with per-host output, exit code and duration
- Insert snippet into the active terminal without executing

## Acceptance criteria
- [ ] A snippet with a prompted variable runs on three hosts and reports each result
- [ ] Cancelling stops remaining hosts

## Out of scope
- Scheduled snippet execution (runbooks and jobs issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 9. Sync server accounts, devices, sessions and deployment

Labels: `server`, `sync`, `security`

## Context
Connection data is shared on a server from the start. The server is zero-knowledge: it stores accounts, devices and opaque encrypted records only.

## Scope
- Account registration/login with Argon2 password hashing
- 2FA and passkey support; rotating session tokens
- Device registration and remote device revocation
- One Rust binary (Axum) + database, Docker Compose one-command deployment
- Same protocol for hosted and self-hosted installs; server address configurable in the client

## Acceptance criteria
- [ ] A fresh self-hosted install comes up with one compose command
- [ ] A revoked device can no longer sync
- [ ] Server database contains no plaintext host names, usernames or secrets

## Out of scope
- Record encryption and sync protocol (personal vault sync issue)
- Team vaults

## Dependencies
- None

## 10. End-to-end encrypted personal vault sync

Labels: `sync`, `security`, `desktop`

## Context
Hosts, identities, snippets, tunnels, known hosts, notes and settings follow the user across devices, encrypted before they leave the client.

## Scope
- Per-vault random key; records encrypted with XChaCha20-Poly1305 including metadata
- Vault key wrapped by Argon2id-derived KEK from the master password, plus a recovery-key slot
- Offline-first local encrypted store; delta sync with revisions and tombstones
- Field-level merge for concurrent edits; conflicts surfaced, never silently dropped
- Realtime change notification over WebSocket
- Session logs and monitoring history do not sync unless explicitly enabled

## Acceptance criteria
- [ ] A host created on one device appears on a second device after sync
- [ ] Editing the same host on two offline devices merges or reports a conflict
- [ ] Wrong master password and tampered ciphertext fail decryption
- [ ] Recovery key unlocks the vault on a new device

## Out of scope
- Team/shared vaults (team vaults issue)

## Dependencies
- Sync server accounts, devices, sessions and deployment
- Hosts, groups, tags and vault organization
- Identity keychain and SSH key generation

## 11. Agentless OS monitoring collector and host dashboard

Labels: `monitor`, `desktop`

## Context
Monitoring the connected operating system with a dedicated UI, without installing anything on the server.

## Scope
- Collector over an SSH exec channel streaming /proc and /sys data as JSON lines
- CPU total and per-core, load, frequency and temperature when available, live charts
- RAM/swap, filesystems, disk I/O, per-interface network rates
- OS/kernel, uptime, logged-in users, recent and failed logins
- Pending updates, reboot-required flag, SMART status when tools exist
- Windows servers via OpenSSH + PowerShell/CIM counters

## Acceptance criteria
- [ ] Dashboard shows live values matching top/free/df on a real Linux server
- [ ] Nothing is written or installed on the monitored server
- [ ] Parsers are fixture-tested against Debian/Ubuntu/RHEL/Alpine output

## Out of scope
- Process management (process manager issue)
- Alerts and history (multi-host issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 12. Process manager with tree view and controls

Labels: `monitor`, `desktop`

## Context
Argus-style process table for the remote server.

## Scope
- Searchable, sortable process table and process tree
- Per-process CPU, memory, disk and network usage
- Kill, terminate tree, change priority
- Details: command line, user, open ports of the process

## Acceptance criteria
- [ ] Killing a process from the UI ends it on the server (with confirmation)
- [ ] Tree view reflects parent/child relationships correctly

## Out of scope
- Service management (systemd issue)

## Dependencies
- Agentless OS monitoring collector and host dashboard

## 13. Multi-host dashboard, resource history and threshold alerts

Labels: `monitor`, `desktop`

## Context
One grid for the whole fleet instead of opening hosts one by one.

## Scope
- Grid of all hosts with CPU/memory/disk, service and container status
- Local resource history with charts
- Threshold alerts (CPU, memory, disk, service down, container restarting) with desktop notifications

## Acceptance criteria
- [ ] Dashboard updates live for at least five connected hosts
- [ ] Crossing a configured threshold fires exactly one notification until it clears

## Out of scope
- Syncing monitoring history between devices

## Dependencies
- Agentless OS monitoring collector and host dashboard

## 14. systemd services, timers and cron schedules

Labels: `ops`, `desktop`

## Context
General server management: services and schedules without memorizing systemctl syntax.

## Scope
- List units and timers with state; start/stop/restart/enable/disable
- Per-service status and recent journal output
- View and edit user and system cron schedules and systemd timers

## Acceptance criteria
- [ ] Restarting a service from the UI is reflected in systemctl status
- [ ] A cron entry edited in the UI runs on schedule

## Out of scope
- Journal browsing (logs issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 15. Journal and log viewer with filtering and follow

Labels: `ops`, `desktop`

## Context
Logs are where server problems are diagnosed; they deserve a dedicated UI.

## Scope
- journalctl browsing filtered by unit, priority and time range
- Live follow with search highlighting
- Common log files opened via SFTP

## Acceptance criteria
- [ ] Following a service log shows new lines in realtime
- [ ] Priority and unit filters match journalctl output

## Out of scope
- Container logs (Docker containers issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 16. Docker containers management with logs, exec and inspect

Labels: `docker`, `desktop`

## Context
Docker management with a dedicated UI, reached through the SSH connection so the Docker port is never exposed.

## Scope
- Docker API over the server's Unix socket forwarded through SSH (direct-streamlocal); direct HTTP client instead of bollard (justified in `veyhost-docker` crate docs)
- Container list with live state and per-container CPU/memory
- Start/stop/restart/pause/kill/remove with confirmation
- Logs with follow and search; exec terminal inside a container
- Inspect: env, mounts, ports, networks, healthcheck
- Daemon events and summary stats; Podman via the same path

## Acceptance criteria
- [ ] Containers on a real Docker host list, start, stop and log correctly
  (implemented Stage E; list/inspect/logs/remove/events verified live
  against real Podman 4.9.3 over OpenSSH, start/stop/stats/exec
  verified against fake-daemon integration tests — the build VM
  blocks running containers (keyring/userns/fuse), so running-
  container verification on a real Docker/Podman host is pending)
- [ ] Exec opens a working shell inside a container
  (implemented; hijack round-trip verified in integration tests,
  real-container shell pending as above)
- [x] No Docker TCP port is opened on the server
  (socket forwarded via SSH direct-streamlocal only)

## Out of scope
- Images/volumes/networks and Compose (their own issues)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification
- Terminal with tabs, splits, broadcast input and local terminal

## 17. Docker images, volumes and networks

Labels: `docker`, `desktop`

## Context
The rest of the Docker object model in the same dedicated UI.

## Scope
- Image list, pull with progress, remove, prune
- Volume and network list, inspect, remove with confirmation
- Dangling/unused resource reporting

## Acceptance criteria
- [ ] Pulling an image shows progress and completes
- [ ] Prune reports exactly what it removed

## Out of scope
- Compose projects (Compose issue)

## Dependencies
- Docker containers management with logs, exec and inspect

## 18. Docker Compose projects

Labels: `docker`, `desktop`

## Context
Most self-hosted servers run Compose stacks; manage them as projects, not loose containers.

## Scope
- Project and service discovery from container labels
- Up/down/pull/restart per project or service
- Aggregated logs per project and per service

## Acceptance criteria
- [ ] A Compose project can be pulled and restarted from the UI
- [ ] Aggregated logs interleave services with clear prefixes

## Out of scope
- Editing compose files (remote file tools issue)

## Dependencies
- Docker containers management with logs, exec and inspect

## 19. Network overview, firewall and server-side network tools

Labels: `ops`, `desktop`

## Context
What is listening, who is connected, and whether the firewall agrees.

## Scope
- Listening ports with owning process; active connections
- Interfaces, routes and DNS configuration
- ufw/firewalld rules: read first, then edit with confirmation
- Ping, dig, traceroute and port tests run from the server

## Acceptance criteria
- [ ] Listening-port list matches ss output including process names
- [ ] A firewall rule added in the UI appears in ufw/firewalld status

## Out of scope
- Tunnel management (port forwarding issue)

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 20. Remote file tools: search, disk usage, archives and preview

Labels: `files`, `desktop`

## Context
Beyond SFTP transfer: find and understand files on the server.

## Scope
- Remote file search by name and content
- Disk usage per path with tree visualization
- Create/extract archives on the server
- Config file versioning with diff before edit

## Acceptance criteria
- [ ] Searching finds files matching find/grep results on the server
- [ ] Disk usage tree matches du totals

## Out of scope
- Basic transfer (SFTP issue)

## Dependencies
- SFTP dual-pane file manager with transfer queue

## 21. Users, authorized_keys and fail2ban

Labels: `ops`, `security`, `desktop`

## Context
Account and access hygiene on the server.

## Scope
- List users and groups; recent logins
- View and edit authorized_keys per user
- fail2ban status, banned addresses, unban

## Acceptance criteria
- [ ] Adding a key via the UI allows login with that key
- [ ] Unbanning an address is reflected in fail2ban-client status

## Out of scope
- Creating/deleting system users

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 22. Package updates for apt, dnf and pacman

Labels: `ops`, `desktop`

## Context
See and apply OS updates with live output and explicit confirmation.

## Scope
- List available updates per package manager
- Install/update with streamed output and confirmation
- Reboot-required detection after updates

## Acceptance criteria
- [ ] Update list matches the package manager's own output
- [ ] Applying updates streams output and reports the result honestly

## Out of scope
- Unattended/automatic updates

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 23. TLS certificates, expiry warnings and key rotation

Labels: `ops`, `security`, `desktop`

## Context
Expired certificates and stale keys cause avoidable outages.

## Scope
- Discover TLS certificates (including Let's Encrypt) and expiry dates
- Expiry warnings in the UI and notifications
- One-click SSH key rotation for a host identity

## Acceptance criteria
- [ ] Certificate list shows correct expiry for fixture and real certs
- [ ] After rotation, login works with the new key and the old key is removed

## Out of scope
- Issuing new certificates

## Dependencies
- Users, authorized_keys and fail2ban

## 24. Team vaults with roles and key rotation on member removal

Labels: `sync`, `security`, `server`

## Context
Shared connection data for a team, still zero-knowledge for the server.

## Scope
- Shared vaults with Owner/Admin/Editor/Viewer roles
- Per-user X25519 keypair; vault key wrapped for each member
- Invitations and member removal with vault-key rotation and record re-encryption
- Read-only members cannot push changes

## Acceptance criteria
- [ ] A shared host appears for every member and for nobody else
- [ ] A removed member cannot decrypt records created after removal
- [ ] Server still stores only ciphertext

## Out of scope
- Billing and organization management

## Dependencies
- End-to-end encrypted personal vault sync

## 25. Read-only hosts, destructive-action confirmation, vault auto-lock and audit

Labels: `security`, `desktop`

## Context
Guardrails for production servers and for the vault itself.

## Scope
- Per-host read-only mode refusing destructive operations
- Confirmation for kill, container/volume removal, service restart, package updates
- Vault auto-lock; unlock with Windows Hello / Touch ID
- Local audit history of commands and operations run from the app

## Acceptance criteria
- [ ] Read-only host refuses a container removal before any server call
- [ ] Vault locks after the configured idle time and requires re-unlock
- [ ] Audit history lists operations with host, action and result

## Out of scope
- Server-side audit for team vaults

## Dependencies
- End-to-end encrypted personal vault sync

## 26. Runbooks, batch jobs and scheduled execution

Labels: `ops`, `desktop`

## Context
Repeatable operations across hosts, run deliberately or on a schedule.

## Scope
- Per-host runbooks executed step by step with confirmation per step
- Batch execution across hosts with a job queue, progress and result report
- Scheduled snippet/runbook execution from the app

## Acceptance criteria
- [ ] A runbook pauses for confirmation between steps
- [ ] A batch job reports per-host success/failure and can be cancelled

## Out of scope
- Server-side scheduling (cron issue covers server schedules)

## Dependencies
- Snippets with variables and multi-host execution

## 27. Health checks, server inventory, config backup and restore

Labels: `ops`, `desktop`

## Context
Know which servers exist, whether they are up, and recover their configuration.

## Scope
- Client-side health checks (port/HTTP) with down alerts
- Inventory metadata: provider, location, renewal date, cost, notes
- Backup and restore of selected server config/data with UI

## Acceptance criteria
- [ ] A stopped service triggers a down alert and recovery notice
- [ ] Backup then restore reproduces the selected files byte-for-byte

## Out of scope
- Full system imaging

## Dependencies
- Multi-host dashboard, resource history and threshold alerts

## 28. Advanced terminal: shell integration, autocomplete, AI commands and session recording

Labels: `terminal`, `desktop`

## Context
Termius-class extras on top of the core terminal.

## Scope
- Shell integration (OSC 133): command blocks, jump between commands, copy one command's output
- Local autocomplete from history and snippets
- AI command generation with the user's own API key (BYOK), confirmation before execution
- Session recording and playback

## Acceptance criteria
- [ ] Command blocks are detected in bash/zsh with shell integration
- [ ] AI-generated commands never execute without explicit confirmation

## Out of scope
- Cloud AI service of our own

## Dependencies
- Terminal with tabs, splits, broadcast input and local terminal

## 29. MCP server and companion CLI

Labels: `integration`

## Context
Let AI agents and scripts use Veyhost under the user's control.

## Scope
- Built-in MCP server with configurable permission levels (read-only by default)
- Operations require user approval according to the configured level
- Companion CLI for quick connect and snippet execution from the system terminal

## Acceptance criteria
- [ ] An MCP client can list hosts and read monitoring data with read-only permission
- [ ] A write operation without approval is refused

## Out of scope
- Unauthenticated remote access to the MCP server

## Dependencies
- Agentless OS monitoring collector and host dashboard

## 30. Kubernetes and web-server modules

Labels: `ops`, `desktop`

## Context
For servers that run clusters or host websites.

## Scope
- Kubernetes pods/services/logs/exec for clusters reachable from the host
- Nginx/Caddy/Apache sites list and status

## Acceptance criteria
- [ ] Pods and logs list correctly against a test cluster
- [ ] Web sites list matches the server configuration

## Out of scope
- Cluster provisioning

## Dependencies
- Docker containers management with logs, exec and inspect

## 31. Mosh, Telnet, serial and X11 forwarding

Labels: `ssh`, `desktop`

## Context
Remaining Termius protocols for completeness.

## Scope
- Mosh sessions with roaming
- Telnet and serial console sessions
- X11 forwarding per host

## Acceptance criteria
- [ ] Mosh session survives a network change
- [ ] Serial console connects to a test device/PTY

## Out of scope
- RDP/VNC graphical sessions

## Dependencies
- SSH connection engine with jump hosts, proxies and host-key verification

## 32. Auto-update, portable mode and mobile app

Labels: `desktop`, `mobile`

## Context
Distribution polish and the same vault on the phone.

## Scope
- In-app updates with signed releases
- Portable mode on Windows
- Mobile app using the same account and encrypted vault

## Acceptance criteria
- [ ] An update installs and preserves vault data
- [ ] Hosts created on desktop appear in the mobile app after sync

## Out of scope
- App-store billing

## Dependencies
- End-to-end encrypted personal vault sync
