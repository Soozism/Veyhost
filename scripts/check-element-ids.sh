#!/usr/bin/env bash
# Accessibility-id guard: element ids must be unique per rendered
# instance and never derived from the label alone.
#
# GPUI derives the AccessKit node id from the element-id path, and
# most ancestors carry no id — so two same-labelled controls in one
# frame (sidebar + empty state + dialog all saying "Add host")
# collide, and debug builds panic with "Duplicate a11y node id"
# (the first Windows run crashed exactly there; Linux screenshot
# runs never saw it because no assistive technology was connected
# to activate the a11y tree). Component builders therefore take an
# explicit instance id; this script fails if a label-derived id
# pattern creeps back in.
set -euo pipefail
cd "$(dirname "$0")/.."
hits=$(grep -rnE '\.id\(label\)|format!\("[a-z-]*\{label\}"\)|id\(SharedString::from\(format!\("[^"]*\{label\}' \
    crates/veyhost-app/src --include='*.rs' || true)
if [ -n "$hits" ]; then
  echo "Label-derived element ids (must name the instance, not the label):" >&2
  echo "$hits" >&2
  exit 1
fi
echo "element id check ok: no label-derived ids"
