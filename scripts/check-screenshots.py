#!/usr/bin/env python3
"""Screenshot reference guard (issue #82).

docs/screenshots/README.md policy: every shot must be referenced
from a doc (README or docs/*.md) by exact name or by the glob /
brace patterns the docs already use (`stage-c-*.png`,
`ui-no-right-rail-{dark,light}.png`). Unreferenced shots are
deleted — every clone pays for them. The audit doc itself does
not count as a reference (it describes the problem, not the UI),
and neither does the screenshots README (the policy, not a user
of the shots). Size caps live in check-screenshots.sh.
"""
import fnmatch
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Docs that describe the problem/policy rather than using shots.
EXCLUDED = {"audit-2026-12-29.md"}


def expand(pattern):
    match = re.search(r"\{([^}]*)\}", pattern)
    if not match:
        return [pattern]
    return [
        pattern[: match.start()] + option + pattern[match.end() :]
        for option in match.group(1).split(",")
    ]


def referenced_names(blob):
    patterns = []
    for pattern in re.findall(r"screenshots/([A-Za-z0-9_.*{},-]+)", blob):
        patterns.extend(expand(pattern))
    return patterns


def unreferenced(shots, blob):
    patterns = referenced_names(blob)
    return [
        name
        for name in shots
        if name not in blob
        and not any(fnmatch.fnmatch(name, pattern) for pattern in patterns)
    ]


def main():
    docs = [ROOT / "README.md"] + [
        path
        for path in sorted((ROOT / "docs").glob("*.md"))
        if path.name not in EXCLUDED
    ]
    blob = "\n".join(path.read_text(encoding="utf-8", errors="ignore") for path in docs)
    shots = sorted(p.name for p in (ROOT / "docs/screenshots").glob("*.png"))
    missing = unreferenced(shots, blob)
    if missing:
        for name in missing:
            print(
                f"::error::docs/screenshots/{name} is not referenced by any doc; "
                "reference it or delete it (docs/screenshots/README.md)",
                file=sys.stderr,
            )
        return 1
    print(f"screenshot references ok: all {len(shots)} shots referenced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
