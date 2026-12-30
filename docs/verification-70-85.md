# Verification: issues #70–#85 (audit 2026-12-29, medium UI / low debt / server)

Re-audited against `dev` on 2026-12-30. Most of this range had
already landed (`fix/70-78-ui`, `fix/79-83-debt-tests`,
`feat/84-85-postgres-compose`, all merged into `dev`); this pass
checked every sub-claim in the issue bodies against the current
tree, fixed what had regressed or was still missing, and records
what remains deliberately open. GUI behaviour is code-verified
here, not screenshot-verified; real Windows/screen-reader checks
stay with the owner's test pass.

## UI

- **#70 tab layers / duplicated Hosts / search entries** — Done.
  One title-bar host filter (no second sidebar field,
  `shell_types.rs`), sidebar keeps nav + host list without the
  duplicated Hosts surface, workspace sections are one underline
  tab row (`workspace.rs`).
- **#71 inspector space / duplicated info** — Done. Inspector is
  closed by default on every tab (`VEYHOST_INSPECTOR=1` opts in
  for screenshots), one compact 272px pane, identity block not
  repeated in the header.
- **#72 semantic accessibility / keyboard focus** — Mostly done,
  completed here. `aria_selected`/`aria_expanded`/`aria_toggled`
  on tabs, nav, switches and disclosures; one focus handle per
  window control. Live regions were the missing piece: the
  status-bar message already carried `Role::Status`; this pass
  adds `Role::Status` to the shared busy chip and `Role::Alert`
  to the crash banner. Still open: an actual screen-reader pass
  (NVDA/VoiceOver) — cannot be done from this machine.
- **#73 RTL/Persian** — Done for chrome. `i18n.rs` translates
  navigation, workspace sections, title bar, inspector and
  Settings labels; layout mirrors (sidebar/inspector swap, rows
  reverse). User/server data stays LTR by design. Strings
  outside the chrome (dialogs, ops pages) still fall back to
  English — visible, never blank.
- **#74 window state / close confirm / tab overflow /
  breakpoints** — Done. Geometry persists (debounced) in the
  appearance settings and restores on launch; quitting or
  closing with live sessions asks first (`allow_close`);
  session tabs scroll horizontally with shrink-proof tabs;
  layout breakpoints live in one scale (`theme::breakpoints`).
- **#75 shortcuts page** — Done. Settings → Keyboard shortcuts
  renders the single registry in `shortcuts.rs` (also Ctrl+/);
  a test keeps categories grouped.
- **#76 primary hover / theme toggle / glass contrast** — Done.
  Accent hover/pressed fills keep `on_accent` ≥ 4.5:1 (tested);
  title-bar button, Settings and Ctrl+Shift+L all call the one
  `toggle_theme`; glass alphas clear 4.5:1 over pure white and
  pure black backdrops (tested), high-contrast preset never
  translucent.
- **#77 terminal customization** — Done. Font choice, size
  (10–20), cursor shape override and light terminal schemes in
  Settings, persisted; the Settings cursor wins over the remote
  DECSCUSR shape.
- **#78 issue numbers / dead bell / busy states / UI scale** —
  Done. No internal issue numbers in user-visible strings, the
  bell is gone, one busy button variant + one busy chip, UI
  scale 90/100/110/125% persisted.

## Debt / model / vault / repo / tests

- **#79 god objects / duplicated sync / mobile crypto** —
  Regressed, fixed here. Later merges had grown `shell.rs`,
  `session.rs`, `data.rs` and `sync.rs` past their
  `scripts/check-file-size.sh` caps, so the CI guard was red.
  Extracted cohesive slices instead of raising caps:
  `settings_page.rs` (Settings page out of `shell.rs`),
  `session_local.rs` (local files ops + editor launch),
  `quick_connect.rs` (target parsing out of `data.rs`),
  `sync_snapshot.rs` (snapshot merge-back out of `sync.rs`);
  caps ratcheted down to the new sizes. Personal/team sync
  already share one merge/dirty/conflict machinery
  (`RecordScope`). Still open: the files remain large (slices,
  not a rewrite, by design) and mobile still carries its own
  crypto implementation.
- **#80 proxy/tunnel/startup/agent-forwarding ignored** — Done.
  Proxy (SOCKS5/HTTP CONNECT, fail-closed — a configured proxy
  is never bypassed), startup command, per-host environment and
  opt-in agent forwarding are honoured and validated; malformed
  synced values refuse the connection instead of connecting
  direct. Tunnel rules persist, sync and run from the Tunnels
  page.
- **#81 pin hostname / single prompt / tmp naming / ACL** —
  Done. Pins normalise hostnames (`pins.rs`, one pin per server
  across spellings), host-key prompts queue, vault writes use an
  unpredictable temp name + directory fsync, Windows ACL is
  explicit owner-only.
- **#82 repo hygiene** — Mostly done. CONTRIBUTING, issue/PR
  templates, CODEOWNERS and Dependabot exist; screenshots have
  a policy + size ratchet in CI (~20 MB, only down). Still
  open: 57 of 141 screenshots are not referenced by any doc
  (policy says delete; left for the owner rather than deleting
  in bulk here), and historical commit identity
  (`sooz@localhost`, unsigned) cannot change without a history
  rewrite.
- **#83 tests** — Done as scoped. Deterministic fuzz/property
  tests cover the hand-written parsers (core, monitor, ops,
  terminal cast, sync merge, passkey CBOR); adversarial-server
  tests exist for sync record tampering, team-key substitution
  and SFTP download containment. App-layer unit tests remain
  thin relative to its size; GUI paths are covered by the
  owner's manual pass, not automation.

## Server

- **#84 PostgreSQL backend** — Done with one deliberate
  exception. `VEYHOST_DATABASE_URL` selects PostgreSQL
  (SQLite stays the default), schema is created/migrated at
  startup, rows are byte-identical between backends, reconnect
  after idle-connection death, statement timeout, credential-
  free logs, gated integration test in CI. Exception: there is
  no connection *pool* — one dedicated DB thread owns one
  connection and handlers serialize on the `AppState` mutex,
  which is what makes multi-statement transactions safe in
  this design. Pooling only pays off together with removing
  that mutex (per-handler connections + row-lock discipline
  everywhere); that is a redesign, not a lightweight add-on,
  and is not done here.
- **#85 Docker Compose** — Done. `Dockerfile` +
  `docker-compose.yml` bring up server + PostgreSQL with
  named volumes, healthchecks (server `/health` also checks
  the database), env config via `.env.example`, PostgreSQL
  unpublished on an internal network, server bound to
  localhost by default with reverse-proxy/TLS notes in
  `docs/sync.md`.
