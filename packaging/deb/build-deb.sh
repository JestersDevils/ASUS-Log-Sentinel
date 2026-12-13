#!/usr/bin/env bash
# Shared Debian package builder for ASUS Log Sentinel.
#
#   packaging/deb/build-deb.sh <arch> <edition> <readme>
#     arch     arm64 (Raspberry Pi OS 64-bit) | amd64 (Debian/Ubuntu on 64-bit Intel/AMD)
#     edition  pi | debian   (sets ASL_EDITION in the systemd unit)
#     readme   README shipped in /usr/share/doc
#
# Bundles wheels for Python 3.11 (Debian 12), 3.12 (Ubuntu 24.04) and 3.13 (Debian 13)
# so the target installs without internet. Runs on any Linux machine with pip + dpkg-deb.
# Output: dist/asus-log-sentinel_<version>_<arch>.deb
set -euo pipefail
ARCH="${1:?arch: arm64 or amd64}"
EDITION="${2:?edition: pi or debian}"
README="${3:?path to README}"
cd "$(dirname "$0")/../.."   # repository root
HERE=packaging/deb

case "$ARCH" in
  arm64) MACHINE=aarch64; TARGET="Built for Raspberry Pi OS (64-bit) on Raspberry Pi 5/4." ;;
  amd64) MACHINE=x86_64;  TARGET="Built for Debian 12/13 (and Ubuntu 24.04) on 64-bit Intel/AMD PCs." ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac

VERSION=$(grep -oP 'VERSION = "\K[^"]+' app/main.py)
PKG=asus-log-sentinel
BUILD=$(mktemp -d)
ROOT="$BUILD/${PKG}_${VERSION}_${ARCH}"
trap 'rm -rf "$BUILD"' EXIT

mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/$PKG/wheels" "$ROOT/etc/$PKG" \
         "$ROOT/usr/lib/systemd/system" "$ROOT/usr/share/doc/$PKG" "$ROOT/usr/bin"

for PY in 3.11 3.12 3.13; do
  pip download --quiet --dest "$ROOT/opt/$PKG/wheels" -r requirements.txt \
    --only-binary=:all: --implementation cp --python-version "$PY" \
    --platform "manylinux_2_28_${MACHINE}" --platform "manylinux_2_17_${MACHINE}" --platform "manylinux2014_${MACHINE}"
done

cp -r app requirements.txt "$ROOT/opt/$PKG/"
find "$ROOT/opt/$PKG/app" -name __pycache__ -prune -exec rm -rf {} +
sed "s/@EDITION@/$EDITION/" "$HERE/asus-log-sentinel.service" > "$ROOT/usr/lib/systemd/system/asus-log-sentinel.service"
chmod 644 "$ROOT/usr/lib/systemd/system/asus-log-sentinel.service"
install -m 640 "$HERE/asus-log-sentinel.env" "$ROOT/etc/$PKG/"
install -m 755 "$HERE/asus-log-sentinel-cli" "$ROOT/usr/bin/asus-log-sentinel"
install -m 644 "$README" "$ROOT/usr/share/doc/$PKG/README.md"
install -m 644 LICENSE "$ROOT/usr/share/doc/$PKG/"
install -m 755 "$HERE/debian/postinst" "$HERE/debian/prerm" "$HERE/debian/postrm" "$ROOT/DEBIAN/"
install -m 644 "$HERE/debian/conffiles" "$ROOT/DEBIAN/"
SIZE=$(du -sk "$ROOT" | cut -f1)
sed -e "s/@VERSION@/$VERSION/" -e "s/@SIZE@/$SIZE/" -e "s/@ARCH@/$ARCH/" -e "s#@TARGET@#$TARGET#" \
    "$HERE/debian/control.in" > "$ROOT/DEBIAN/control"

mkdir -p dist
OUT="dist/${PKG}_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT" >/dev/null
echo "Built $OUT ($(du -h "$OUT" | cut -f1))"
