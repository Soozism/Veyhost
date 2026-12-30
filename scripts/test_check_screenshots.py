#!/usr/bin/env python3
"""Tests for check-screenshots.py (issue #82)."""
import importlib.util
import os
import unittest

_spec = importlib.util.spec_from_file_location(
    "check_screenshots",
    os.path.join(os.path.dirname(__file__), "check-screenshots.py"),
)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


class UnreferencedTest(unittest.TestCase):
    def test_exact_glob_and_brace_references(self):
        blob = (
            "docs/screenshots/stage-c-*.png "
            "docs/screenshots/ui-{dark,light}.png "
            "docs/screenshots/exact.png"
        )
        shots = ["stage-c-monitor.png", "ui-dark.png", "ui-light.png", "exact.png"]
        self.assertEqual(check.unreferenced(shots, blob), [])

    def test_unreferenced_is_reported(self):
        blob = "docs/screenshots/stage-c-*.png"
        self.assertEqual(
            check.unreferenced(["stage-c-a.png", "orphan.png"], blob),
            ["orphan.png"],
        )

    def test_brace_expansion(self):
        self.assertEqual(
            check.expand("a-{dark,light}.png"), ["a-dark.png", "a-light.png"]
        )
        self.assertEqual(check.expand("plain.png"), ["plain.png"])


if __name__ == "__main__":
    unittest.main()
