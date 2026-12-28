# Themes, terminal schemes and glass (issues #36/#37)

## App theme presets

Settings → Appearance offers four presets. **Fluent** is the original
dark/light pair and follows the Dark/Light/System preference
(Ctrl+Shift+L toggles dark/light and returns to Fluent). **Midnight**
(deep navy), **Sepia** (warm paper) and **High contrast** (near-black,
yellow accent) are complete fixed token sets in
`crates/veyhost-app/src/theme.rs`.

Clicking a preset card previews it live across the whole window;
nothing is saved until **Apply preview**. **Cancel preview** restores
the applied preset. The same preview/apply contract applies to the
terminal color scheme.

## Terminal color schemes

One Dark (the original palette), Solarized Dark, Gruvbox Dark and
Tokyo Night, independent of the app preset. Each scheme defines the
terminal background, text, muted text, accent, ANSI 16 colors, cursor
and selection. Gruvbox normal red uses the bright value because the
canonical `#cc241d` is only 2.7:1 on its background.

Contrast is verified by unit tests in `theme.rs`: preset text roles
clear WCAG AA 4.5:1 on canvas/sidebar/surface, the focus ring clears
3:1, scheme text/muted clear 4.5:1, and chromatic ANSI colors clear
3:1 on the scheme background. Status and metric roles (accent,
success, warning, danger, info, cpu, memory, disk, network, gpu)
also clear 4.5:1 on canvas/sidebar/surface/raised/inset and on
their own 14% chip tint (audit 2026-12-28 fixed dark gpu, light
disk, and sepia cpu/disk, which were below 4.5:1).

Token contract: surfaces layer canvas → sidebar → surface → raised
(hover/elevated) with inset for wells and popover for floating
panels; text roles are text/secondary/muted/faint (all AA);
accent is spent only on selection, primary action and focus ring;
status/metric hues are semantic and identical in meaning across
presets. Feature code references roles only — `check-tokens.sh`
fails raw hex outside `theme.rs`/`distro.rs`.

## Persistence

Appearance is not a secret, so it is stored in `appearance.settings`
next to the encrypted vault (plain `key=value`, tolerant parsing,
atomic save via temp file + rename) rather than inside the vault: the
theme must apply on the unlock gate before any password is typed.
Keys: `theme_pref`, `preset`, `terminal_scheme`, `glass`.

Screenshot affordances (not persisted): `VEYHOST_THEME`,
`VEYHOST_PRESET`, `VEYHOST_TERMINAL_SCHEME`, `VEYHOST_GLASS`.

## Glass material

Settings → Appearance → Glass toggles translucent chrome over a
blurred backdrop (`WindowBackgroundAppearance::Blurred` — acrylic
blur-behind on Windows, blurred backdrop elsewhere), applied at
window creation and live on toggle.

Alpha is single-layer by contract: in glass mode the root paints
nothing, sidebar/title/inspector are 45% alpha, canvas 55%, cards
82%, popovers and terminal opaque. The first version stacked
78% canvas under 72% sidebar (≈94% effective) over Mica and looked
fully opaque on Windows (sooz, 2026-12-28); both the stacking and
Mica's subtlety were the bug. Pixel proof on Linux/Xvfb (no
compositor, alpha composites over black): sidebar 36→16
(=36×0.45), canvas 28→15 (=28×0.55) in
`docs/screenshots/glass-{on,off}.png`.

Not yet verified on a real Windows machine: acrylic rendering
needs a check on the user's PC. Where no backdrop exists the
surfaces stay translucent over an opaque window.
