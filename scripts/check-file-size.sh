#!/usr/bin/env bash
# God-object guard (issue #79, audit 2026-12-29 low/debt).
#
# The audit found shell.rs at ~7.5k lines and five more files near
# or above 3k. Splitting them all at once would be a behaviour-risk
# rewrite, so they shrink in slices (first: shell_types.rs out of
# shell.rs). This guard makes the debt one-directional: every file
# already over the 2,000-line budget is listed with a cap a little
# above its size when listed, and any unlisted file crossing the
# budget fails. To add code past a cap, extract a cohesive module
# first and lower the cap — do not raise caps to fit new code.
# When a file drops under the budget, delete its line.
#
# Merge note (#79-#83 into dev): the caps were set from the branch
# point, but dev had legitimately grown shell.rs (#70-#78) and
# veyhost-server/src/lib.rs (#84 PostgreSQL) before the merge, so
# those two caps were rebased once to a little above the merged
# sizes (shell.rs still shrank by the shell_types extraction).
# From here they only ratchet down again.
#
# Audit 2026-12-30: dev had grown nine files past their caps
# (forms/ssh over budget; ops/session/shell/sync_ui/server and
# store data/sync over cap). Each shrank by extraction instead
# of a cap raise — form_fields, x11, drafts, sync_adopt,
# session_transfer, team_ui, ops_actions, shell_render and
# server auth modules — and the shell/sync_ui caps below
# ratchet down to a little above their new sizes.
set -euo pipefail
cd "$(dirname "$0")/.."

budget=2000
# path:cap — caps ratchet down as slices move out.
caps="
crates/veyhost-app/src/shell.rs:6200
crates/veyhost-app/src/files.rs:3450
crates/veyhost-app/src/session.rs:3450
crates/veyhost-app/src/sync_ui.rs:2200
crates/veyhost-server/src/lib.rs:3440
crates/veyhost-store/src/sync.rs:2900
crates/veyhost-app/src/docker.rs:2890
crates/veyhost-docker/src/lib.rs:2420
crates/veyhost-app/src/docker_resources.rs:2400
crates/veyhost-store/src/team.rs:2300
crates/veyhost-app/src/ops.rs:2230
crates/veyhost-app/src/terminal_workspace.rs:2270
crates/veyhost-store/src/data.rs:2150
"

fail=0
while IFS= read -r file; do
  lines=$(wc -l < "$file")
  cap=$(printf '%s\n' "$caps" | awk -F: -v f="$file" '$1 == f { print $2 }')
  if [ -n "$cap" ]; then
    if [ "$lines" -gt "$cap" ]; then
      echo "$file: $lines lines exceeds cap $cap — extract a module instead of growing it (issue #79)" >&2
      fail=1
    fi
  elif [ "$lines" -gt "$budget" ]; then
    echo "$file: $lines lines exceeds the $budget-line budget for new god objects (issue #79)" >&2
    fail=1
  fi
done <<EOF
$(find crates -name '*.rs' -not -path '*/tests/*' | sort)
EOF

# A listed file that no longer exists means the debt moved; the cap
# list must move with it, not silently guard nothing.
for entry in $caps; do
  file=${entry%:*}
  if [ ! -f "$file" ]; then
    echo "$file: listed in check-file-size.sh but missing — update the cap list" >&2
    fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "file size check ok: no god object grew past its cap"
