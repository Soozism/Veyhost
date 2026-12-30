#!/usr/bin/env python3
"""Mobile release-signing configuration check (issue #67).

Signing material itself is external (an Android keystore, an Apple
distribution certificate + provisioning profile, optionally an App
Store Connect API key) and must live only in GitHub Actions secrets
— never in this repo and never in chat. What the workflows can and
must enforce without seeing any secret value is *completeness*: each
group is either fully configured or fully absent. A half-configured
group used to fall through to a debug-signed APK / unsigned iOS
build that looked like a signing success; it now fails the run
before anything is built, naming the missing variables (names only,
never values).

Usage (CI): pass presence booleans, not secret values:

  HAS_ANDROID_KEYSTORE_BASE64=true ... \
    python3 scripts/check-mobile-signing.py --github-output

Prints one `group=configured|missing` line per group (and appends
the same to $GITHUB_OUTPUT with --github-output) so later steps can
branch on it. Exit 1 when any group is partially configured, or
when App Store Connect upload is configured without iOS signing.
"""
import argparse
import os
import sys

GROUPS = {
    "android": [
        "ANDROID_KEYSTORE_BASE64",
        "ANDROID_KEYSTORE_PASSWORD",
        "ANDROID_KEY_ALIAS",
        "ANDROID_KEY_PASSWORD",
    ],
    "ios": [
        "IOS_CERTIFICATE_P12_BASE64",
        "IOS_CERTIFICATE_PASSWORD",
        "IOS_PROVISIONING_PROFILE_BASE64",
        "IOS_TEAM_ID",
    ],
    "appstore": [
        "APP_STORE_CONNECT_API_KEY_ID",
        "APP_STORE_CONNECT_API_ISSUER_ID",
        "APP_STORE_CONNECT_API_KEY_P8_BASE64",
    ],
}


def evaluate(present):
    """present: {variable name: bool} -> (status dict, problems list)."""
    status = {}
    problems = []
    for group, names in GROUPS.items():
        have = [name for name in names if present.get(name)]
        if not have:
            status[group] = "missing"
        elif len(have) == len(names):
            status[group] = "configured"
        else:
            status[group] = "partial"
            missing = [name for name in names if not present.get(name)]
            problems.append(
                f"{group} signing is partially configured: set all of "
                f"{', '.join(names)} or none of them "
                f"(missing: {', '.join(missing)})"
            )
    if status["appstore"] == "configured" and status["ios"] != "configured":
        problems.append(
            "App Store Connect upload is configured but iOS signing is "
            "not: there would be no signed IPA to upload "
            f"(set all of {', '.join(GROUPS['ios'])})"
        )
    return status, problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--github-output",
        action="store_true",
        help="also append group=status lines to $GITHUB_OUTPUT",
    )
    args = parser.parse_args()

    # Presence booleans only: HAS_<NAME>=true/false. Secret values
    # are never passed to this script.
    present = {}
    for names in GROUPS.values():
        for name in names:
            present[name] = os.environ.get(f"HAS_{name}", "").lower() == "true"

    status, problems = evaluate(present)
    lines = [f"{group}={status[group]}" for group in GROUPS]
    for line in lines:
        print(line)
    if args.github_output:
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
