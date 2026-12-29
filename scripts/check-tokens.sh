#!/usr/bin/env bash
# Design-system guard: raw hex colors live only in theme.rs.
# Feature code must use semantic tokens (canvas(), text_muted(), …).
# One documented exception: src/distro.rs holds distro brand
# colours (issue #35) — external facts, not theme roles, and they
# must not shift with the light/dark theme. The allowlist is that
# one file by name; do not widen it.
set -euo pipefail
cd "$(dirname "$0")/.."
hits=$(grep -rnE '0x[0-9a-fA-F]{6,8}' crates/veyhost-app/src --include='*.rs' | grep -v 'src/theme.rs' | grep -v 'src/distro.rs' || true)
if [ -n "$hits" ]; then
  echo "Raw hex colors outside theme.rs (distro.rs brand table excepted):" >&2
  echo "$hits" >&2
  exit 1
fi
echo "token check ok: no raw hex outside theme.rs (distro.rs brand table excepted)"
