#!/usr/bin/env bash
# Screenshot size ratchet (issue #82, audit 2026-12-29): the
# directory was ~24 MB at audit time; unreferenced shots were
# deleted under issue #82 (now ~16 MB / 112 PNGs) and every clone
# still pays for what remains.
# Total and per-file caps only move down — replace a stale shot
# (same filename) instead of adding another. See
# docs/screenshots/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."

total_cap_bytes=16500000
file_cap_bytes=307200

fail=0
total=0
while IFS= read -r file; do
  size=$(stat -c%s "$file")
  total=$((total + size))
  if [ "$size" -gt "$file_cap_bytes" ]; then
    echo "$file: $size bytes exceeds the $file_cap_bytes-byte per-screenshot cap" >&2
    fail=1
  fi
done <<EOF2
$(find docs/screenshots -type f -name '*.png' | sort)
EOF2

if [ "$total" -gt "$total_cap_bytes" ]; then
  echo "docs/screenshots: $total bytes of PNGs exceeds the $total_cap_bytes-byte cap — replace or delete stale shots" >&2
  fail=1
fi
if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "screenshot check ok: $total bytes of PNGs within caps"
# Reference guard (issue #82): every shot referenced by a doc.
python3 scripts/check-screenshots.py
