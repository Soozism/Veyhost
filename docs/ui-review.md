# UI review — design-skill pass (2026-12-28)

Reviewed with sooz's design skills: `gpui_ui_design`, `rust_ui_design`,
`design_system`, `ui_design_direction`, `ui_design_review`,
`ui_motion_design`, `famous_product_design`. Scope: the GPUI shell
(commit `9e71582`) plus a brief pass over the non-UI crates.
Screenshots: `docs/screenshots/shell-*-{dark,light}.png`,
`shell-narrow-dark.png` (960×640), `shell-large-dark.png` (1920×1080)
(the unsuffixed `shell-*.png` originals were deleted as
unreferenced under issue #82).

> Superseded in part (2026-12-28): demo mode was removed entirely
> (rows 2/5/8/11/12 describe the then-current opt-in demo), the left
> sidebar became collapsible (Ctrl+B), and Snippets moved from the
> left sidebar to a top-bar panel. See the closing section of
> `docs/design.md`. The table below is the historical record.

## Findings and fixes

| # | Severity | Finding (rule / skill) | Fix | Status |
|---|----------|------------------------|-----|--------|
| 1 | Medium | All-caps labels everywhere (HOSTS, PRODUCTION, table headers) — generated-look tell; Fluent/Argus use sentence case (`ui_design_direction`, `famous_product_design`) | Sentence case throughout; only true abbreviations stay caps (CPU, PID, SSH, OS). `caption()` no longer uppercases. | Fixed |
| 2 | High | No focus rings / keyboard navigation at all (`gpui_ui_design`, `ui_design_review`: visible focus, logical tab order, keyboard alternatives) | Focus handles with explicit tab indices (palette → demo → theme → nav → add host → host filter → hosts → tabs → process search); 2px `focus_ring` token via GPUI `focus_visible`; Tab/Shift+Tab, arrows + Enter/Space on nav/hosts/tabs, Ctrl+1..7 tabs, Ctrl+K search, Ctrl+Shift+L theme, Ctrl+Q quit; roles + aria labels on interactive elements. | Fixed |
| 3 | High | Dark theme only; skills require light+dark from one token contract, screenshot-verified (`design_system`, `rust_ui_design`) | Full light palette in the same `Theme` contract; Dark/Light/System preference (System follows `window.appearance()`), title-bar toggle + Settings page; both themes screenshot-verified for Monitor/Docker/Terminal/Files/empty. Terminal surface stays dark in both themes (terminal convention). | Fixed |
| 4 | High | Only default window size verified; inspector would crush content when narrow (`rust_ui_design`: regions with min/preferred sizes) | `window_min_size` 880×560; inspector collapses below 1180px and when nothing is selected; header actions collapse to icon buttons (with tooltips) below 1180px; palette search shrinks; metric numerals shrink/truncate. Verified 960×640 and 1920×1080. | Fixed |
| 5 | High | Empty state: inspector void, duplicate empty messages, status bar claimed "Vault unlocked / Synced" with no account — misleading (`ui_design_review`: honest states) | Single empty composition ("Connect your first server" + Add host / Import from ~/.ssh/config / Preview with demo data); inspector hidden; status bar says "Not connected · Vault unlocked · Not signed in". | Fixed |
| 6 | Low | Inspector actions pinned to the bottom with dead space (`ui_design_review`: proximity) | Actions sit directly under the meta/chart cards. | Fixed |
| 7 | High | Icon-only row actions without names/tooltips; destructive actions (Power, stop/remove) equal weight, no confirmation; competing primary buttons (`ui_design_review`, `famous_product_design`: one primary per view) | Every icon button has tooltip + aria label; `ButtonVariant::{Primary,Secondary,Danger}`; Power/stop/restart/remove/service-restart open a confirmation dialog naming the consequence; one primary per view (Add host in empty state, New container in Docker; header/inspector actions are secondary). | Fixed |
| 8 | Medium | `main.rs` 2263-line monolith (`gpui_ui_design`: builder-style components, modules) | Split into `main.rs` (bootstrap + keybindings), `shell.rs` (state, title bar, sidebar, overlays), `workspace.rs` (header, Monitor), `views.rs` (Terminal/Docker/Files/Services/Logs/Network), `inspector.rs`, `components.rs`, `theme.rs`, `charts.rs`, `demo.rs`. `scripts/check-tokens.sh` fails on raw hex outside `theme.rs`. | Fixed |
| 9 | Medium | Charts jumped every 480ms; no reduced-motion (`ui_motion_design`: 100–250ms micro, honor reduced motion, never animate keyboard actions) | Fractional phase interpolation at ~33ms frames so curves flow (Argus); Reduce motion toggle (Settings + `VEYHOST_REDUCED_MOTION=1`) steps at sample rate; keyboard actions never animate. | Fixed |
| 10 | Medium | Contrast unverified (`ui_design_review`: 4.5:1 body, 3:1 large/state) | Measured WCAG ratios for both themes; fixed failures: dark faint text raised, danger chip text lightened, primary-button background deepened (white text 3.74→5.22:1). Ratios recorded in `docs/design.md`. | Fixed |
| 11 | High | Demo data ON by default — sample data must be opt-in, never presented as real | First run starts empty with demo OFF; opt-in via empty-state button, title-bar switch, Settings, or `VEYHOST_DEMO=1` (screenshots). Badge stays unmistakable; demo hosts carry a "Demo data" chip. | Fixed |
| 12 | High | Fake controls: static search fields, dead buttons (`ui_design_review`: no fake controls) | Palette/host-filter/process searches are real inputs filtering live; log level/unit chips filter; Docker row actions mutate state (stop/start/restart/remove with confirmation); service actions wired; transfer pause/resume + live progress; terminal split renders a second pane; Copy writes the clipboard; not-yet-built features (ssh-config import, image pull, container create) report their issue number in the status bar instead of pretending. Add-host dialog validates and adds a real host entry. | Fixed |
| 13 | Medium | Token architecture was ad-hoc constants (`design_system`: semantic tokens + scales) | `theme.rs` is now a semantic contract: canvas/sidebar/surface/raised/inset/popover/terminal, text/secondary/muted/faint/placeholder/disabled, accent/accent_deep/on_accent/focus_ring, success/warning/danger/info, cpu/memory/disk/network/gpu, stroke/hover/pressed/selection/scrim; spacing, radius, type and motion scales. Documented with a component catalogue in `docs/design.md`. | Fixed |
| 14 | Low | Non-UI crates (state outside view, no I/O in render, cancellation) | State lives in `Shell`, render only reads snapshots; no I/O in render. `unwrap` only in tests; the two `expect`s are justified invariants. Operation ids/cancellation belong to the SSH/Docker issues (#5/#16) when real I/O lands — nothing cheap to fix now without scope creep. | Noted |

## Verification

- `cargo fmt --all` clean; `cargo clippy --all-targets -- -D warnings`
  clean; `cargo clippy -p veyhost-app --all-targets -- -D warnings` clean;
  `cargo test` green; `scripts/check-tokens.sh` green.
- Screenshots inspected individually: Monitor/Docker/Terminal/Files/empty
  in dark and light, narrow 960×640, large 1920×1080. Iterated on narrow
  overflow (header buttons, palette width, metric numeral wrap) and a
  rename artifact ("cpu() %" table header).

## Remaining / unverified

- Real Windows look: Mica backdrop, system accent, Segoe UI Variable
  rendering and tooltip behavior need sooz's Windows machine — Linux/Xvfb
  screenshots cannot prove them.
- Screen-reader pass: roles/aria labels are set, but no assistive-tech
  verification yet (GPUI accesskit on Windows).
- Hover/pressed transitions are instant state changes, not animated
  120–200ms fades; GPUI 0.3 has no built-in transition helper for this —
  revisit if it feels abrupt on Windows.
- Long lists (processes/containers/files) are not virtualized yet; fine at
  demo scale, required before real data (#11/#16).
