#!/usr/bin/env bash
# Build the Linux release artifacts from a compiled veyhost-app binary:
#   veyhost-<version>-linux-<arch>.tar.gz          (tarball)
#   veyhost_<version>_<deb-arch>.deb               (Debian package)
#   Veyhost-<version>-<arch>.AppImage              (AppImage, self-updating)
#   veyhost-<version>-linux-<arch>-portable.zip    (portable, data beside exe)
#
# Usage: packaging/linux/build-linux.sh [path-to-veyhost-app] [out-dir]
# Env:   VERSION (default: workspace Cargo.toml), ARCH (default: uname -m),
#        APPIMAGETOOL (path; downloaded to ~/.cache/veyhost if missing),
#        SKIP_APPIMAGE=1 to skip the AppImage.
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
# Debian version form (issue #66): prerelease 0.2.0-beta.1 becomes
# 0.2.0~beta.1 so it sorts before 0.2.0; build metadata is dropped.
DEB_VERSION="${VERSION%%+*}"
DEB_VERSION="${DEB_VERSION/-/'~'}"
case "$ARCH" in
  x86_64) DEB_ARCH=amd64 ;;
  aarch64) DEB_ARCH=arm64 ;;
  *) DEB_ARCH="$ARCH" ;;
esac

[ -x "$BIN" ] || { echo "binary not found/executable: $BIN (build: cargo build --release -p veyhost-app)" >&2; exit 1; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== Veyhost $VERSION linux-$ARCH from $BIN"

# ---- tarball -------------------------------------------------------
STAGE="$WORK/veyhost-$VERSION-linux-$ARCH"
mkdir -p "$STAGE"
install -m 0755 "$BIN" "$STAGE/veyhost"
install -m 0644 "$ROOT/packaging/linux/veyhost.desktop" "$STAGE/"
[ -f "$ROOT/packaging/icons/veyhost.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost.png" "$STAGE/" || true
install -m 0644 "$ROOT/README.md" "$STAGE/"
cat > "$STAGE/INSTALL.txt" <<'EOF'
Run ./veyhost directly, or install system-wide:
  sudo install -m0755 veyhost /usr/local/bin/
  sudo install -m0644 veyhost.desktop /usr/local/share/applications/
  sudo install -m0644 veyhost.png /usr/local/share/icons/hicolor/512x512/apps/
Data lives in ~/.local/share/veyhost (or $XDG_DATA_HOME/veyhost).
For a portable install use the -portable.zip instead.
EOF
tar -C "$WORK" -czf "$OUT/veyhost-$VERSION-linux-$ARCH.tar.gz" "veyhost-$VERSION-linux-$ARCH"
echo "tarball:  $OUT/veyhost-$VERSION-linux-$ARCH.tar.gz"

# ---- .deb ----------------------------------------------------------
DEB="$WORK/deb"
mkdir -p "$DEB/DEBIAN" "$DEB/usr/bin" \
  "$DEB/usr/share/applications" \
  "$DEB/usr/share/icons/hicolor/512x512/apps" \
  "$DEB/usr/share/icons/hicolor/256x256/apps" \
  "$DEB/usr/share/doc/veyhost" "$DEB/usr/share/metainfo"
install -m 0755 "$BIN" "$DEB/usr/bin/veyhost"
install -m 0644 "$ROOT/packaging/linux/veyhost.desktop" "$DEB/usr/share/applications/"
[ -f "$ROOT/packaging/icons/veyhost-512.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost-512.png" "$DEB/usr/share/icons/hicolor/512x512/apps/veyhost.png" || true
[ -f "$ROOT/packaging/icons/veyhost-256.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost-256.png" "$DEB/usr/share/icons/hicolor/256x256/apps/veyhost.png" || true
install -m 0644 "$ROOT/README.md" "$DEB/usr/share/doc/veyhost/"
install -m 0644 "$ROOT/packaging/linux/veyhost.appdata.xml" "$DEB/usr/share/metainfo/"
INSTALLED_KB="$(du -sk "$DEB/usr" | cut -f1)"
cat > "$DEB/DEBIAN/control" <<EOF
Package: veyhost
Version: $DEB_VERSION
Section: net
Priority: optional
Architecture: $DEB_ARCH
Depends: libc6, libgcc-s1, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1, libwayland-client0, libwayland-cursor0
Installed-Size: $INSTALLED_KB
Maintainer: Veyhost maintainers
Description: SSH client with agentless server operations
 Native Rust desktop app: SSH terminal with splits/broadcast,
 agentless monitoring, Docker/Podman management, dual-pane SFTP,
 systemd/logs/network ops, and zero-knowledge E2E-encrypted sync.
EOF
# chmod 0755 alone preserves a setgid bit inherited from a
# setgid parent (dpkg-deb rejects 2755); clear it explicitly.
find "$DEB" -type d -exec chmod 0755 {} + -exec chmod g-s {} +
dpkg-deb --root-owner-group --build "$DEB" "$OUT/veyhost_${VERSION}_${DEB_ARCH}.deb" >/dev/null
echo "deb:      $OUT/veyhost_${VERSION}_${DEB_ARCH}.deb"

# ---- portable zip ---------------------------------------------------
PORT="$WORK/veyhost-$VERSION-linux-$ARCH-portable"
mkdir -p "$PORT/data"
install -m 0755 "$BIN" "$PORT/veyhost"
touch "$PORT/veyhost.portable"
install -m 0644 "$ROOT/packaging/README-portable.txt" "$PORT/README.txt"
[ -f "$ROOT/packaging/icons/veyhost.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost.png" "$PORT/" || true
(cd "$WORK" && zip -qr "$OUT/veyhost-$VERSION-linux-$ARCH-portable.zip" "veyhost-$VERSION-linux-$ARCH-portable")
echo "portable: $OUT/veyhost-$VERSION-linux-$ARCH-portable.zip"
# Raw binary: the portable self-update artifact in the manifest.
install -m 0755 "$BIN" "$OUT/veyhost-$VERSION-linux-$ARCH-portable"
echo "portable-bin: $OUT/veyhost-$VERSION-linux-$ARCH-portable"

# ---- AppImage --------------------------------------------------------
if [ "${SKIP_APPIMAGE:-0}" = "1" ]; then
  echo "appimage: skipped (SKIP_APPIMAGE=1)"
  exit 0
fi
APPDIR="$WORK/Veyhost.AppDir"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/512x512/apps" \
  "$APPDIR/usr/share/metainfo"
install -m 0644 "$ROOT/packaging/linux/veyhost.appdata.xml" "$APPDIR/usr/share/metainfo/"
install -m 0755 "$BIN" "$APPDIR/usr/bin/veyhost"
install -m 0644 "$ROOT/packaging/linux/veyhost.desktop" "$APPDIR/usr/share/applications/"
install -m 0644 "$ROOT/packaging/linux/veyhost.desktop" "$APPDIR/veyhost.desktop"
[ -f "$ROOT/packaging/icons/veyhost-512.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost-512.png" "$APPDIR/usr/share/icons/hicolor/512x512/apps/veyhost.png" || true
[ -f "$ROOT/packaging/icons/veyhost-512.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost-512.png" "$APPDIR/veyhost.png" || true
ln -sf veyhost.png "$APPDIR/.DirIcon"
cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
# AppImage entry point. APPIMAGE is set by the runtime; the update
# client replaces that file in place for self-updates.
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/veyhost" "$@"
EOF
chmod +x "$APPDIR/AppRun"

APPIMAGETOOL="${APPIMAGETOOL:-$(command -v appimagetool || true)}"
if [ -z "$APPIMAGETOOL" ]; then
  # Pinned appimagetool (issue #65): exact release + SHA-256,
  # verified on download and on every reuse of the cache. Never
  # the floating `continuous` channel. Bump version and both
  # hashes together, deliberately.
  APPIMAGETOOL_VERSION="1.9.1"
  case "$ARCH" in
    x86_64)  APPIMAGETOOL_SHA256="ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0" ;;
    aarch64) APPIMAGETOOL_SHA256="f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158" ;;
    *) echo "no pinned appimagetool for arch $ARCH (set APPIMAGETOOL= or SKIP_APPIMAGE=1)" >&2; exit 1 ;;
  esac
  CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/veyhost"
  mkdir -p "$CACHE"
  APPIMAGETOOL="$CACHE/appimagetool-$APPIMAGETOOL_VERSION-$ARCH.AppImage"
  if [ ! -x "$APPIMAGETOOL" ]; then
    echo "downloading appimagetool $APPIMAGETOOL_VERSION to $APPIMAGETOOL"
    curl -fL --retry 3 -o "$APPIMAGETOOL.tmp" \
      "https://github.com/AppImage/appimagetool/releases/download/$APPIMAGETOOL_VERSION/appimagetool-$ARCH.AppImage"
    echo "$APPIMAGETOOL_SHA256  $APPIMAGETOOL.tmp" | sha256sum -c - >/dev/null || {
      echo "appimagetool checksum mismatch; refusing to run it" >&2
      rm -f "$APPIMAGETOOL.tmp"; exit 1; }
    chmod +x "$APPIMAGETOOL.tmp"
    mv "$APPIMAGETOOL.tmp" "$APPIMAGETOOL"
  else
    echo "$APPIMAGETOOL_SHA256  $APPIMAGETOOL" | sha256sum -c - >/dev/null || {
      echo "cached appimagetool checksum mismatch: $APPIMAGETOOL" >&2; exit 1; }
  fi
fi
# Pinned type2 runtime (issue #65): appimagetool 1.9.1 otherwise
# downloads the floating `continuous` runtime at packaging time
# and embeds it unverified. Fetch the exact release, verify its
# SHA-256, and pass it explicitly. APPIMAGE_RUNTIME overrides.
if [ -z "${APPIMAGE_RUNTIME:-}" ]; then
  RUNTIME_VERSION="20251108"
  case "$ARCH" in
    x86_64)  RUNTIME_SHA256="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d" ;;
    aarch64) RUNTIME_SHA256="00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444" ;;
    *) echo "no pinned AppImage runtime for arch $ARCH (set APPIMAGE_RUNTIME= or SKIP_APPIMAGE=1)" >&2; exit 1 ;;
  esac
  CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/veyhost"
  mkdir -p "$CACHE"
  APPIMAGE_RUNTIME="$CACHE/runtime-$RUNTIME_VERSION-$ARCH"
  if [ ! -f "$APPIMAGE_RUNTIME" ]; then
    echo "downloading AppImage runtime $RUNTIME_VERSION to $APPIMAGE_RUNTIME"
    curl -fL --retry 3 -o "$APPIMAGE_RUNTIME.tmp" \
      "https://github.com/AppImage/type2-runtime/releases/download/$RUNTIME_VERSION/runtime-$ARCH"
    echo "$RUNTIME_SHA256  $APPIMAGE_RUNTIME.tmp" | sha256sum -c - >/dev/null || {
      echo "AppImage runtime checksum mismatch; refusing to embed it" >&2
      rm -f "$APPIMAGE_RUNTIME.tmp"; exit 1; }
    mv "$APPIMAGE_RUNTIME.tmp" "$APPIMAGE_RUNTIME"
  else
    echo "$RUNTIME_SHA256  $APPIMAGE_RUNTIME" | sha256sum -c - >/dev/null || {
      echo "cached AppImage runtime checksum mismatch: $APPIMAGE_RUNTIME" >&2; exit 1; }
  fi
fi
find "$APPDIR" -type d -exec chmod 0755 {} + -exec chmod g-s {} +
ARCH="$ARCH" "$APPIMAGETOOL" --appimage-extract-and-run \
  --runtime-file "$APPIMAGE_RUNTIME" "$APPDIR" \
  "$OUT/Veyhost-$VERSION-$ARCH.AppImage" >/dev/null
echo "appimage: $OUT/Veyhost-$VERSION-$ARCH.AppImage"
