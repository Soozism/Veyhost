#!/usr/bin/env python3
"""Tests for check-duplicate-deps.py (issue #91)."""

import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location(
    "check_duplicate_deps",
    pathlib.Path(__file__).with_name("check-duplicate-deps.py"),
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def lock(*packages: tuple[str, str]) -> str:
    return "".join(
        f'[[package]]\nname = "{name}"\nversion = "{version}"\n\n'
        for name, version in packages
    )


class DuplicatesTest(unittest.TestCase):
    def test_unified_passes(self):
        text = lock(("sha2", "0.11.3"), ("hkdf", "0.13.0"), ("libc", "0.2.1"))
        self.assertEqual(mod.duplicates(text), {})

    def test_split_sha2_fails(self):
        text = lock(("sha2", "0.10.9"), ("sha2", "0.11.3"))
        self.assertEqual(mod.duplicates(text), {"sha2": ["0.10.9", "0.11.3"]})

    def test_unwatched_duplicates_ignored(self):
        text = lock(("getrandom", "0.2.17"), ("getrandom", "0.4.4"))
        self.assertEqual(mod.duplicates(text), {})


if __name__ == "__main__":
    unittest.main()
