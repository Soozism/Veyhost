#!/usr/bin/env bash
# Focus-handle guard (issue #33): every rendered element owns a
# unique FocusHandle; no handle may be tracked by two elements.
#
# GPUI's accessibility layer calls `set_focus` once per element
# that tracks the currently focused handle. Two co-rendered
# elements sharing one handle therefore panic on Windows with
# "set_focus called more than once in a single frame" — exactly
# how pressing the terminal fullscreen button crashed: the
# workspace header and the terminal footer both tracked the same
# `focus_mode_focus`. Linux screenshot runs never saw it because
# no assistive technology was connected to activate the a11y
# tree, so this script is the guard.
#
# Rule: a scalar `*_focus*` field may appear as `&self.<field>`
# (the form focus_ring / search_field / track_focus take) at ONE
# render site in the whole app. Reading `.is_focused(window)` and
# cloning for `window.focus(..)` are not render sites and stay
# free. A control that renders in two places gets two fields
# (e.g. `focus_mode_focus_workspace` / `_terminal` / `_focusbar`)
# plus an any-instance `*_focused(window)` helper for key routing.
# There is no allowlist: "mutually exclusive today" is how the
# crash happened.
#
# Vec pools (nav/host/tab/proc-sort rows) may have one indexed
# render site each; the index must come from the row identity,
# never a clamped or constant index — `host_focus[i.min(15)]`
# silently shared one handle across every host past the pool.
set -euo pipefail
cd "$(dirname "$0")/.."
src=crates/veyhost-app/src
fail=0

# Scalar focus fields declared on Shell.
fields=$(grep -oE 'pub [a-z0-9_]*focus[a-z0-9_]*: FocusHandle' "$src/shell.rs" \
    | awk '{print $2}' | tr -d ':')
for field in $fields; do
    # `window.focus(&self.x, cx)` moves focus; it does not track.
    sites=$(grep -rnE "&(self|this)\.${field}([^a-z0-9_]|$)" "$src" --include='*.rs' \
        | grep -v 'window\.focus(' || true)
    count=$(printf '%s' "$sites" | grep -c . || true)
    if [ "$count" -gt 1 ]; then
        echo "Focus handle '$field' tracked at $count render sites (must be 1):" >&2
        echo "$sites" >&2
        fail=1
    fi
done

# Vec focus pools: one indexed render site each.
pools=$(grep -oE 'pub [a-z0-9_]*focus[a-z0-9_]*: Vec<FocusHandle>' "$src/shell.rs" \
    | awk '{print $2}' | tr -d ':')
for pool in $pools; do
    sites=$(grep -rnE "&(self|this)\.${pool}\[" "$src" --include='*.rs' || true)
    count=$(printf '%s' "$sites" | grep -c . || true)
    if [ "$count" -gt 1 ]; then
        echo "Focus pool '$pool' rendered from $count sites (must be 1):" >&2
        echo "$sites" >&2
        fail=1
    fi
done

# Clamped or constant pool indexing shares a handle across rows.
bad_index=$(grep -rnE '_focus\[[^]]*(\.min\(|\.clamp\(|^[0-9])' "$src" --include='*.rs' || true)
bad_index="$bad_index$(grep -rnE '_focus\[[0-9]+\]' "$src" --include='*.rs' || true)"
if [ -n "$bad_index" ]; then
    echo "Clamped/constant focus-pool index (shares one handle across rows):" >&2
    echo "$bad_index" >&2
    fail=1
fi

# track_focus on a local variable hides which handle is tracked.
# Two justified sites only: the focus_ring definition itself
# (components.rs) and the files pane, whose local is matched on
# PaneSide so local/remote panes each track their own handle.
locals=$(grep -rnE 'track_focus\(&[a-z_][a-z0-9_]*\)' "$src" --include='*.rs' \
    | grep -v 'components.rs.*track_focus(handle)' \
    | grep -v 'files.rs.*track_focus(&focus_handle)' || true)
if [ -n "$locals" ]; then
    echo "track_focus on an unreviewed local handle:" >&2
    echo "$locals" >&2
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "focus handle check ok: one render site per handle"
