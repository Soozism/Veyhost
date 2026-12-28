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
3:1 on the scheme background.

## Persistence

Appearance is not a secret, so it is stored in `appearance.settings`
next to the encrypted vault (plain `key=value`, tolerant parsing,
atomic save via temp file + rename) rather than inside the vault: the
theme must apply on the unlock gate before any password is typed.
Keys: `theme_pref`, `preset`, `terminal_scheme`, `glass`.

Screenshot affordances (not persisted): `VEYHOST_THEME`,
`VEYHOST_PRESET`, `VEYHOST_TERMINAL_SCHEME`, `VEYHOST_GLASS`.

## Glass material

Settings → Glass toggles translucent chrome surfaces (canvas 78%,
sidebar 72%, cards 88% alpha) over the platform backdrop, applied at
window creation and live on toggle via GPUI
`WindowBackgroundAppearance`: **Mica on Windows 11**, a blurred
backdrop where the platform supports it, and plain translucency over
an opaque window where neither is available — the Settings copy says
exactly this. Cards and the terminal stay near-opaque so text remains
readable.

Not yet verified on a real Windows 11 machine: Mica rendering and the
visual result need a check on the user's PC.
