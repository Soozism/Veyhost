#!/usr/bin/env python3
"""Release asset allowlist + single checksum file (issue #63).

The release workflow used to publish whatever landed in dist/:
.wixpdb debug files, four per-platform SHA256SUMS, raw binaries and
installers side by side with no guidance (~20 files). This script is
the single definition of what may be published:

  check       fail unless a directory contains EXACTLY the expected
              assets (non-empty regular files, nothing else — no
              .wixpdb, no stray directories like Veyhost.app, no
              per-platform checksum files)
  checksums   write one SHA256SUMS.txt covering every file in the
              directory except itself

Raw `-portable` / `-portable.exe` binaries stay published on
purpose: they are the portable self-update artifacts named in the
signed update manifest (packaging/make-manifest.py), and the
release notes explain that. Everything else unlisted is refused.

Usage:
  release-assets.py check --version 0.2.0 --platform linux-x86_64 dist
  release-assets.py check --version 0.2.0 \
      --platforms linux-x86_64,windows-x86_64,macos-aarch64,macos-x86_64 \
      --allow manifest.json,SHA256SUMS.txt dist
  release-assets.py checksums dist
"""
import argparse
import hashlib
import os
import sys


def platform_assets(version):
    """platform name -> exact published file names for that platform."""
    v = version
    assets = {}
    for arch, deb_arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
        assets[f"linux-{arch}"] = [
            f"veyhost-{v}-linux-{arch}.tar.gz",
            f"veyhost_{v}_{deb_arch}.deb",
            f"Veyhost-{v}-{arch}.AppImage",
            f"veyhost-{v}-linux-{arch}-portable.zip",
            # Raw binary: portable self-update artifact (manifest).
            f"veyhost-{v}-linux-{arch}-portable",
        ]
    for arch in ("x86_64", "aarch64"):
        assets[f"windows-{arch}"] = [
            f"veyhost-{v}-windows-{arch}.msi",
            f"veyhost-{v}-windows-{arch}-setup.exe",
            f"veyhost-{v}-windows-{arch}-portable.zip",
            # Raw binary: portable self-update artifact (manifest).
            f"veyhost-{v}-windows-{arch}-portable.exe",
        ]
    for arch in ("aarch64", "x86_64"):
        assets[f"macos-{arch}"] = [
            f"Veyhost-{v}-macos-{arch}.dmg",
            f"veyhost-{v}-macos-{arch}-portable.zip",
            # Raw binary: portable self-update artifact (manifest).
            f"veyhost-{v}-macos-{arch}-portable",
        ]
    # Android joins the release in issue #67, split per ABI in
    # issue #91; iOS has no installable artifact until store
    # signing exists, so it is not allowlisted.
    assets["android"] = [
        f"veyhost-{v}-android-{abi}.apk"
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64")
    ]
    return assets


def check(args):
    known = platform_assets(args.version)
    platforms = []
    if args.platform:
        platforms.append(args.platform)
    if args.platforms:
        platforms.extend(p for p in args.platforms.split(",") if p)
    if not platforms:
        print("check: pass --platform or --platforms", file=sys.stderr)
        return 2
    expected = set()
    for platform in platforms:
        if platform not in known:
            print(f"check: unknown platform {platform!r} "
                  f"(known: {', '.join(sorted(known))})", file=sys.stderr)
            return 2
        expected.update(known[platform])
    if args.allow:
        expected.update(a for a in args.allow.split(",") if a)

    if not os.path.isdir(args.directory):
        print(f"check: not a directory: {args.directory}", file=sys.stderr)
        return 1
    actual = set(os.listdir(args.directory))
    problems = []
    for name in sorted(expected - actual):
        problems.append(f"missing expected asset: {name}")
    for name in sorted(actual - expected):
        problems.append(f"unexpected file (not on the allowlist): {name}")
    for name in sorted(expected & actual):
        path = os.path.join(args.directory, name)
        if not os.path.isfile(path):
            problems.append(f"expected asset is not a regular file: {name}")
        elif os.path.getsize(path) == 0:
            problems.append(f"expected asset is empty: {name}")
    if problems:
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        return 1
    print(f"release assets ok: {len(expected)} files "
          f"({', '.join(platforms)}) in {args.directory}")
    return 0


def checksums(args):
    names = sorted(
        name for name in os.listdir(args.directory)
        if name != "SHA256SUMS.txt"
        and os.path.isfile(os.path.join(args.directory, name))
    )
    if not names:
        print(f"checksums: no files in {args.directory}", file=sys.stderr)
        return 1
    lines = []
    for name in names:
        digest = hashlib.sha256()
        with open(os.path.join(args.directory, name), "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {name}")
    out = os.path.join(args.directory, "SHA256SUMS.txt")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {out} ({len(lines)} files)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="enforce the asset allowlist")
    p_check.add_argument("--version", required=True)
    p_check.add_argument("--platform", help="single platform, e.g. linux-x86_64")
    p_check.add_argument("--platforms", help="comma-separated platform list")
    p_check.add_argument("--allow", help="comma-separated extra file names "
                                         "(manifest.json,SHA256SUMS.txt)")
    p_check.add_argument("directory")
    p_check.set_defaults(func=check)

    p_sums = sub.add_parser("checksums", help="write one SHA256SUMS.txt")
    p_sums.add_argument("directory")
    p_sums.set_defaults(func=checksums)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
