#!/usr/bin/env python3
"""Duplicate-dependency guard (issue #91).

sha2/hkdf/hmac/digest each shipped in two versions until the
vault pins caught up; every duplicate is dead weight in the
binary. Fail if any watched crate resolves to more than one
version in Cargo.lock. Not watched, because only upstream can
fix them: rand (workspace/russh/postgres on 0.10, gpui pins
0.9, zed-scap pins 0.8), ring's getrandom, x25519-dalek's
rand_core.
"""

import sys
import tomllib
from collections import defaultdict
from pathlib import Path

WATCHED = ("sha2", "hkdf", "hmac", "digest")


def duplicates(lock_text: str) -> dict[str, list[str]]:
    versions: dict[str, set[str]] = defaultdict(set)
    for package in tomllib.loads(lock_text).get("package", []):
        if package["name"] in WATCHED:
            versions[package["name"]].add(package["version"])
    return {name: sorted(v) for name, v in versions.items() if len(v) > 1}


def main() -> int:
    lock = Path(__file__).resolve().parent.parent / "Cargo.lock"
    dupes = duplicates(lock.read_text())
    if dupes:
        for name, versions in sorted(dupes.items()):
            print(
                f"::error::{name} resolves to {len(versions)} versions "
                f"({', '.join(versions)}); unify the pins (issue #91)",
                file=sys.stderr,
            )
        return 1
    print(f"duplicate-dep check ok: {', '.join(WATCHED)} each resolve once")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
