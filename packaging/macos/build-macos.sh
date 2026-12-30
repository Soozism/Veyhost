#!/usr/bin/env bash
# Build the macOS release artifacts from a compiled veyhost-app binary:
#   Veyhost-<version>-macos-<arch>.dmg             (drag-to-Applications)
#   veyhost-<version>-macos-<arch>-portable.zip    (portable, data beside exe)
# The .app bundle is also left in the out dir for inspection.
#
# Usage: packaging/macos/build-macos.sh [path-to-veyhost-app] [out-dir]
# Env:   VERSION, ARCH (arm64|x86_64; default uname -m),
#        SIGN_IDENTITY ("Developer ID Application: …") to codesign
#        with hardened runtime, NOTARY_PROFILE (notarytool keychain
#        profile) to notarize + staple the DMG. Without them the
#        build is ad-hoc signed and Gatekeeper will warn/block on
#        other machines — see docs/packaging.md.
# Must run on macOS (hdiutil/codesign); fails clearly elsewhere.
set -euo pipefail
umask 022  # artifacts must be world-readable regardless of builder umask

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Binary icons may be absent from a fresh checkout (text-only push
# paths drop them); regenerate placeholders instead of failing.
if [ ! -f "$ROOT/packaging/icons/veyhost.png" ]; then
  python3 "$ROOT/packaging/icons/generate-icons.py" || \
    echo "WARNING: icon generation failed; packaging without icons" >&2
fi
BIN="${1:-$ROOT/target/release/veyhost-app}"
OUT="${2:-$ROOT/dist}"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)}"
ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
  arm64) MANIFEST_ARCH=aarch64 ;;
  x86_64) MANIFEST_ARCH=x86_64 ;;
  *) MANIFEST_ARCH="$ARCH" ;;
esac

[ "$(uname -s)" = "Darwin" ] || { echo "build-macos.sh must run on macOS (hdiutil/codesign)" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binary not found/executable: $BIN (build: cargo build --release -p veyhost-app)" >&2; exit 1; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
echo "== Veyhost $VERSION macos-$MANIFEST_ARCH from $BIN"

# ---- .app bundle ------------------------------------------------------
APP="$OUT/Veyhost.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
install -m 0755 "$BIN" "$APP/Contents/MacOS/veyhost"
# CFBundleShortVersionString/CFBundleVersion must be numeric
# (issue #66): 0.2.0-beta.1 -> 0.2.0 in the bundle, full semver
# stays in the DMG/portable file names.
NUMERIC_VERSION="${VERSION%%-*}"
NUMERIC_VERSION="${NUMERIC_VERSION%%+*}"
sed "s/@NUMERIC_VERSION@/$NUMERIC_VERSION/g; s/@VERSION@/$VERSION/g" \
  "$ROOT/packaging/macos/Info.plist.in" > "$APP/Contents/Info.plist"
[ -f "$ROOT/packaging/icons/veyhost.icns" ] && install -m 0644 "$ROOT/packaging/icons/veyhost.icns" "$APP/Contents/Resources/veyhost.icns" || true
printf 'APPL????' > "$APP/Contents/PkgInfo"

if [ -n "${SIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp \
    --entitlements "$ROOT/packaging/macos/entitlements.plist" \
    --sign "$SIGN_IDENTITY" "$APP"
  echo "signed:   $SIGN_IDENTITY (hardened runtime)"
else
  # Ad-hoc signature so the bundle at least runs locally on Apple
  # Silicon; other machines' Gatekeeper will still block it.
  codesign --force --sign - "$APP"
  echo "WARNING: ad-hoc signed only (set SIGN_IDENTITY for Developer ID); Gatekeeper will block this on other Macs" >&2
fi
codesign --verify --strict "$APP" && echo "codesign verify: ok"

# ---- DMG ----------------------------------------------------------------
DMG="$OUT/Veyhost-$VERSION-macos-$MANIFEST_ARCH.dmg"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
hdiutil create -volname "Veyhost $VERSION" -srcfolder "$STAGE" \
  -ov -format UDZO "$DMG" >/dev/null
if [ -n "${SIGN_IDENTITY:-}" ]; then
  codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG"
fi
if [ -n "${NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG"
  echo "notarized + stapled"
else
  echo "WARNING: not notarized (set NOTARY_PROFILE); Gatekeeper will warn on download" >&2
fi
echo "dmg:      $DMG"

# ---- portable zip ---------------------------------------------------------
# The portable build is the bare binary + marker: data/ beside the
# executable. (Inside a .app bundle the exe dir is Contents/MacOS,
# so portable mode is a folder build, not the bundle.)
PORT="$STAGE/veyhost-$VERSION-macos-$MANIFEST_ARCH-portable"
mkdir -p "$PORT/data"
install -m 0755 "$BIN" "$PORT/veyhost"
touch "$PORT/veyhost.portable"
install -m 0644 "$ROOT/packaging/README-portable.txt" "$PORT/README.txt"
[ -f "$ROOT/packaging/icons/veyhost.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost.png" "$PORT/" || true
(cd "$STAGE" && zip -qr "$OUT/veyhost-$VERSION-macos-$MANIFEST_ARCH-portable.zip" \
  "veyhost-$VERSION-macos-$MANIFEST_ARCH-portable")
echo "portable: $OUT/veyhost-$VERSION-macos-$MANIFEST_ARCH-portable.zip"
install -m 0755 "$BIN" "$OUT/veyhost-$VERSION-macos-$MANIFEST_ARCH-portable"
echo "portable-bin: $OUT/veyhost-$VERSION-macos-$MANIFEST_ARCH-portable"
