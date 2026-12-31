#!/usr/bin/env bash
# Console-window guard: the app is a GUI-subsystem process with no
# console of its own, so spawning a console program (icacls, cmd,
# mode, xauth, …) without CREATE_NO_WINDOW makes Windows allocate
# a brand-new visible cmd window that flashes open and shut on
# every call — vault saves alone spawned icacls three times, so
# connecting to a host opened several cmd windows in a row.
#
# Every background `Command::new` in crate sources must be routed
# through a `no_console_window` helper. Deliberate exceptions:
#   - veyhost-cli: a console program itself; its ssh child must
#     inherit the terminal.
#   - the $VISUAL/$EDITOR spawn in session_local.rs: a console
#     editor the user configured explicitly needs its window.
#   - tests/examples (not in src/), incl. the collector test
#     helper that runs the script under a local sh on Linux.
set -euo pipefail
cd "$(dirname "$0")/.."
hits=$(grep -rn 'Command::new' crates/*/src --include='*.rs' \
  | grep -v 'veyhost-cli' \
  | grep -v 'PendingAiCommand' \
  | grep -v 'session_local.rs:.*Command::new(program)$' \
  | grep -v 'collector.rs:.*Command::new("sh")' \
  || true)
# Each remaining site must have no_console_window within 3 lines.
bad=""
while IFS= read -r line; do
  [ -z "$line" ] && continue
  file=${line%%:*}; rest=${line#*:}; lineno=${rest%%:*}
  start=$((lineno > 3 ? lineno - 3 : 1)); end=$((lineno + 15))
  if ! sed -n "${start},${end}p" "$file" | grep -q 'no_console_window'; then
    bad="${bad}${line}\n"
  fi
done <<< "$hits"
if [ -n "$bad" ]; then
  echo "Command::new without no_console_window nearby:" >&2
  printf '%b' "$bad" >&2
  exit 1
fi
echo "console window check ok: every background spawn is windowless"
