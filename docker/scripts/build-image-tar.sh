#!/usr/bin/env bash
# Builds the image and saves it as a .tar.gz that UGOS Pro's Docker app can import.
# Usage: scripts/build-image-tar.sh [amd64|arm64]
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH="${1:-amd64}"
VERSION=$(grep -oP 'VERSION = "\K[^"]+' app/main.py)
mkdir -p dist
docker buildx build --platform "linux/${ARCH}" --load -t asus-log-sentinel:latest .
docker save asus-log-sentinel:latest | gzip > "dist/asus-log-sentinel-${VERSION}-${ARCH}.tar.gz"
echo "Wrote dist/asus-log-sentinel-${VERSION}-${ARCH}.tar.gz"
