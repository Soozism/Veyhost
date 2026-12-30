#!/usr/bin/env bash
# Binary-size gate (audit section 2.9): fail when a built binary grows
# past the budget so silent growth (39MB -> 45MB in the audit) is caught.
# Usage: check-binary-size.sh <binary> [budget-bytes]
# Default budget: 48 MiB for the desktop app (audit measured 45MB;
# headroom for tunnels/fleet features, tighten as dist profile lands).
set -euo pipefail
bin="${1:?usage: check-binary-size.sh <binary> [budget-bytes]}"
budget="${2:-50331648}"
size=$(stat -c%s "$bin" 2>/dev/null || stat -f%z "$bin")
echo "$bin: $size bytes (budget $budget)"
if [ "$size" -gt "$budget" ]; then
  echo "::error::binary size $size exceeds budget $budget" >&2
  exit 1
fi
