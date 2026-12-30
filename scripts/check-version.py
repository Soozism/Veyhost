#!/usr/bin/env python3
"""Single-source version check (issue #66).

The workspace version in the root Cargo.toml is the one source of
truth for every artifact: desktop installers, portable builds,
the update manifest, the Android APK and iOS. This script fails
when any other copy drifts:

  - mobile/pubspec.yaml `version: X.Y.Z+N` — name part must equal
    Cargo.toml (build number N is mobile-only, bump it per store
    upload; it is not compared)
  - mobile iOS: Info.plist must use $(FLUTTER_BUILD_NAME) /
    $(FLUTTER_BUILD_NUMBER) (i.e. the pubspec values), and no
    MARKETING_VERSION/CURRENT_PROJECT_VERSION literal may override
    them in project.pbxproj
  - CHANGELOG.md must have a section for the version (or an
    Unreleased section while it is still in development)

Prerelease versions (0.2.0-beta.1) are valid semver here; the
packaging scripts derive the numeric-only forms Windows MSI/NSIS
and macOS bundle versions require, and the Debian `~` form.
Run in CI (packaging checks) and before tagging a release.
"""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


def read(relpath):
    with open(os.path.join(ROOT, relpath), encoding="utf-8") as fh:
        return fh.read()


def main():
    problems = []

    cargo = read("Cargo.toml")
    match = re.search(r'^version = "([^"]+)"', cargo, re.M)
    if not match:
        print("::error::no workspace version in Cargo.toml", file=sys.stderr)
        return 1
    version = match.group(1)
    if not SEMVER.match(version):
        problems.append(f"Cargo.toml version {version!r} is not semver")

    pubspec = read("mobile/pubspec.yaml")
    match = re.search(r"^version:\s*([0-9A-Za-z.+-]+)", pubspec, re.M)
    if not match:
        problems.append("mobile/pubspec.yaml has no version")
    else:
        mobile = match.group(1)
        name, _, build = mobile.partition("+")
        if name != version:
            problems.append(
                f"mobile/pubspec.yaml version {mobile!r} != Cargo.toml "
                f"{version!r} (name part must match; +build is mobile-only)")
        if not build.isdigit():
            problems.append(
                f"mobile/pubspec.yaml version {mobile!r} needs a numeric "
                "+build number (Android versionCode / iOS build)")

    plist = read("mobile/ios/Runner/Info.plist")
    for key, var in (("CFBundleShortVersionString", "$(FLUTTER_BUILD_NAME)"),
                     ("CFBundleVersion", "$(FLUTTER_BUILD_NUMBER)")):
        if not re.search(re.escape(key) + r"</key>\s*<string>"
                         + re.escape(var) + r"</string>", plist):
            problems.append(
                f"mobile iOS Info.plist {key} must be {var} "
                "(derived from pubspec, never a literal)")

    pbxproj = read("mobile/ios/Runner.xcodeproj/project.pbxproj")
    for setting, var in (("MARKETING_VERSION", "$(FLUTTER_BUILD_NAME)"),
                         ("CURRENT_PROJECT_VERSION", "$(FLUTTER_BUILD_NUMBER)")):
        for value in re.findall(setting + r"\s*=\s*\"?([^\";]+)\"?;", pbxproj):
            if value != var:
                problems.append(
                    f"project.pbxproj {setting} = {value!r} overrides "
                    f"the pubspec-derived {var}")

    changelog = read("CHANGELOG.md")
    if (f"## [{version}]" not in changelog
            and "## [Unreleased]" not in changelog):
        problems.append(
            f"CHANGELOG.md has neither a [{version}] nor an "
            "[Unreleased] section")

    if problems:
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        return 1
    numeric = version.split("-")[0].split("+")[0]
    deb = version.replace("-", "~", 1).split("+")[0]
    print(f"version ok: {version} (numeric {numeric}, deb {deb}) "
          "across Cargo.toml, pubspec, iOS and CHANGELOG")
    return 0


if __name__ == "__main__":
    sys.exit(main())
