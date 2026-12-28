#!/usr/bin/env bash
# Design-system guard: raw hex colors live only in theme.rs.
# Feature code must use semantic tokens (canvas(), text_muted(), …).
set -euo pipefail
cd "$(dirname "$0")/.."
hits=$(grep -rnE '0x[0-9a-fA-F]{6,8}' crates/veyhost-app/src --include='*.rs' | grep -v 'src/theme.rs' || true)
if [ -n "$hits" ]; then
  echo "Raw hex colors outside theme.rs:" >&2
  echo "$hits" >&2
  exit 1
fi
echo "token check ok: no raw hex outside theme.rs"
