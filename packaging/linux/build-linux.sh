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
  "$DEB/usr/share/doc/veyhost"
install -m 0755 "$BIN" "$DEB/usr/bin/veyhost"
install -m 0644 "$ROOT/packaging/linux/veyhost.desktop" "$DEB/usr/share/applications/"
[ -f "$ROOT/packaging/icons/veyhost-512.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost-512.png" "$DEB/usr/share/icons/hicolor/512x512/apps/veyhost.png" || true
[ -f "$ROOT/packaging/icons/veyhost-256.png" ] && install -m 0644 "$ROOT/packaging/icons/veyhost-256.png" "$DEB/usr/share/icons/hicolor/256x256/apps/veyhost.png" || true
install -m 0644 "$ROOT/README.md" "$DEB/usr/share/doc/veyhost/"
INSTALLED_KB="$(du -sk "$DEB/usr" | cut -f1)"
cat > "$DEB/DEBIAN/control" <<EOF
Package: veyhost
Version: $VERSION
Section: net
Priority: optional
Architecture: $DEB_ARCH
Depends: libc6, libgcc-s1, libxcb1, libxkbcommon0, libxkbcommon-x11-0
Installed-Size: $INSTALLED_KB
Maintainer: Veyhost maintainers
Description: SSH client with agentless server operations
 Native Rust desktop app: SSH terminal with splits/broadcast,
 agentless monitoring, Docker/Podman management, dual-pane SFTP,
 systemd/logs/network ops, and zero-knowledge E2E-encrypted sync.
EOF
find "$DEB" -type d -exec chmod 0755 {} +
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
  "$APPDIR/usr/share/icons/hicolor/512x512/apps"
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
  CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/veyhost"
  mkdir -p "$CACHE"
  APPIMAGETOOL="$CACHE/appimagetool-$ARCH.AppImage"
  if [ ! -x "$APPIMAGETOOL" ]; then
    echo "downloading appimagetool to $APPIMAGETOOL"
    curl -fL --retry 3 -o "$APPIMAGETOOL.tmp" \
      "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$ARCH.AppImage"
    chmod +x "$APPIMAGETOOL.tmp"
    mv "$APPIMAGETOOL.tmp" "$APPIMAGETOOL"
  fi
fi
find "$APPDIR" -type d -exec chmod 0755 {} +
ARCH="$ARCH" "$APPIMAGETOOL" --appimage-extract-and-run "$APPDIR" \
  "$OUT/Veyhost-$VERSION-$ARCH.AppImage" >/dev/null
echo "appimage: $OUT/Veyhost-$VERSION-$ARCH.AppImage"
