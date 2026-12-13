#!/usr/bin/env bash
# Builds dist/asus-log-sentinel_<version>_arm64.deb for Raspberry Pi OS 64-bit.
# Bundles aarch64 wheels for Python 3.11 (Pi OS Bookworm) and 3.13 (Pi OS Trixie),
# so the Pi installs without internet. Runs on any Linux/macOS machine with pip + dpkg-deb.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(grep -oP 'VERSION = "\K[^"]+' app/main.py)
PKG=asus-log-sentinel
BUILD=$(mktemp -d)
ROOT="$BUILD/${PKG}_${VERSION}_arm64"
trap 'rm -rf "$BUILD"' EXIT

mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/$PKG/wheels" "$ROOT/etc/$PKG" \
         "$ROOT/usr/lib/systemd/system" "$ROOT/usr/share/doc/$PKG"

for PY in 3.11 3.13; do
  pip download --quiet --dest "$ROOT/opt/$PKG/wheels" -r requirements.txt \
    --only-binary=:all: --implementation cp --python-version "$PY" \
    --platform manylinux_2_28_aarch64 --platform manylinux_2_17_aarch64 --platform manylinux2014_aarch64
done

cp -r app requirements.txt "$ROOT/opt/$PKG/"
find "$ROOT/opt/$PKG/app" -name __pycache__ -prune -exec rm -rf {} +
install -m 644 packaging/asus-log-sentinel.service "$ROOT/usr/lib/systemd/system/"
install -m 640 packaging/asus-log-sentinel.env "$ROOT/etc/$PKG/"
install -m 644 README.md LICENSE "$ROOT/usr/share/doc/$PKG/"
install -m 755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm "$ROOT/DEBIAN/"
install -m 644 packaging/debian/conffiles "$ROOT/DEBIAN/"
SIZE=$(du -sk "$ROOT" | cut -f1)
sed -e "s/@VERSION@/$VERSION/" -e "s/@SIZE@/$SIZE/" packaging/debian/control.in > "$ROOT/DEBIAN/control"

mkdir -p dist
dpkg-deb --root-owner-group --build "$ROOT" "dist/${PKG}_${VERSION}_arm64.deb" >/dev/null
echo "Built dist/${PKG}_${VERSION}_arm64.deb ($(du -h "dist/${PKG}_${VERSION}_arm64.deb" | cut -f1))"
