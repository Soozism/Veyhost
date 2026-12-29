#!/usr/bin/env python3
"""Build an unsigned update manifest from release artifacts.

The release workflow runs this over the collected artifacts, then
signs the result with `veyhost-manifest sign` (key from CI secrets).
Self-hosted channels run exactly the same two steps on any static
HTTPS host. See docs/packaging.md for the format.

Usage:
  make-manifest.py --version 0.2.0 --channel stable \
      --base-url https://github.com/OWNER/veyhost/releases/download/v0.2.0 \
      --out manifest.unsigned.json dist/*
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

# filename suffix -> (platform key, kind). Bare platform key is the
# default artifact for that platform; ":kind" keys are variants the
# client prefers for portable/AppImage installs.
RULES = [
    # Portable *update* artifacts are the raw binary (the client
    # replaces its own exe); the -portable.zip downloads are for
    # first install and are deliberately not in the manifest.
    ("-windows-x86_64.msi", "windows-x86_64", "installer"),
    ("-windows-x86_64-setup.exe", "windows-x86_64:nsis", "installer"),
    ("-windows-x86_64-portable.exe", "windows-x86_64:portable", "binary"),
    ("-windows-aarch64.msi", "windows-aarch64", "installer"),
    ("-windows-aarch64-setup.exe", "windows-aarch64:nsis", "installer"),
    ("-windows-aarch64-portable.exe", "windows-aarch64:portable", "binary"),
    ("-macos-aarch64.dmg", "macos-aarch64", "installer"),
    ("-macos-aarch64-portable", "macos-aarch64:portable", "binary"),
    ("-macos-x86_64.dmg", "macos-x86_64", "installer"),
    ("-macos-x86_64-portable", "macos-x86_64:portable", "binary"),
    # Linux default is the AppImage (self-updating single file);
    # tarball/deb are hand-off artifacts, never exe replacements.
    ("-x86_64.AppImage", "linux-x86_64", "appimage"),
    ("-aarch64.AppImage", "linux-aarch64", "appimage"),
    ("-linux-x86_64.tar.gz", "linux-x86_64:tarball", "installer"),
    ("-linux-aarch64.tar.gz", "linux-aarch64:tarball", "installer"),
    ("-linux-x86_64-portable", "linux-x86_64:portable", "binary"),
    ("-linux-aarch64-portable", "linux-aarch64:portable", "binary"),
    ("_amd64.deb", "linux-x86_64:deb", "installer"),
    ("_arm64.deb", "linux-aarch64:deb", "installer"),
]


def classify(name):
    for suffix, platform, kind in RULES:
        if name.endswith(suffix):
            return platform, kind
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", default="stable")
    parser.add_argument("--base-url", required=True,
                        help="URL prefix the artifacts are served from")
    parser.add_argument("--notes-url", default=None)
    parser.add_argument("--out", required=True)
    parser.add_argument("artifacts", nargs="+")
    args = parser.parse_args()

    artifacts = {}
    for path in args.artifacts:
        name = os.path.basename(path)
        found = classify(name)
        if found is None:
            print(f"skipping unrecognized artifact: {name}", file=sys.stderr)
            continue
        platform, kind = found
        if platform in artifacts:
            print(f"duplicate artifact for {platform}: {name}", file=sys.stderr)
            return 1
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        artifacts[platform] = {
            "url": f"{args.base_url.rstrip('/')}/{name}",
            "sha256": digest.hexdigest(),
            "size": os.path.getsize(path),
            "kind": kind,
            "file_name": name,
        }
        print(f"{platform}: {name} ({artifacts[platform]['size']} bytes)")

    if not artifacts:
        print("no recognized artifacts", file=sys.stderr)
        return 1

    manifest = {
        "format": "veyhost-update",
        "schema": 1,
        "version": args.version,
        "channel": args.channel,
        "released_at": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "artifacts": dict(sorted(artifacts.items())),
    }
    if args.notes_url:
        manifest["notes_url"] = args.notes_url
    with open(args.out, "w") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
