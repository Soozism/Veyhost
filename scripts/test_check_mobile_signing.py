#!/usr/bin/env python3
"""Tests for check-mobile-signing.py (issue #67).

Run: python3 -m unittest scripts.test_check_mobile_signing
     (or python3 scripts/test_check_mobile_signing.py)
"""
import importlib.util
import os
import unittest

_spec = importlib.util.spec_from_file_location(
    "check_mobile_signing",
    os.path.join(os.path.dirname(__file__), "check-mobile-signing.py"),
)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


def present(**overrides):
    base = {name: False for names in check.GROUPS.values() for name in names}
    base.update(overrides)
    return base


def full(group):
    return {name: True for name in check.GROUPS[group]}


class EvaluateTest(unittest.TestCase):
    def test_nothing_configured_is_missing_not_an_error(self):
        status, problems = check.evaluate(present())
        self.assertEqual(
            status,
            {"android": "missing", "ios": "missing", "appstore": "missing"},
        )
        self.assertEqual(problems, [])

    def test_full_android_and_ios(self):
        status, problems = check.evaluate(
            present(**full("android"), **full("ios"))
        )
        self.assertEqual(status["android"], "configured")
        self.assertEqual(status["ios"], "configured")
        self.assertEqual(problems, [])

    def test_partial_android_names_the_missing_variables(self):
        status, problems = check.evaluate(
            present(ANDROID_KEYSTORE_BASE64=True)
        )
        self.assertEqual(status["android"], "partial")
        self.assertEqual(len(problems), 1)
        self.assertIn("ANDROID_KEY_PASSWORD", problems[0])
        # Names only: a problem string must never carry a value.
        self.assertNotIn("=", problems[0].split("missing:")[0].split(":")[-1])

    def test_partial_ios_is_an_error(self):
        status, problems = check.evaluate(
            present(IOS_TEAM_ID=True, IOS_CERTIFICATE_P12_BASE64=True)
        )
        self.assertEqual(status["ios"], "partial")
        self.assertTrue(any("IOS_PROVISIONING_PROFILE_BASE64" in p for p in problems))

    def test_appstore_without_ios_signing_is_an_error(self):
        status, problems = check.evaluate(present(**full("appstore")))
        self.assertEqual(status["appstore"], "configured")
        self.assertTrue(any("no signed IPA" in p for p in problems))

    def test_appstore_with_ios_signing_is_fine(self):
        status, problems = check.evaluate(
            present(**full("ios"), **full("appstore"))
        )
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
