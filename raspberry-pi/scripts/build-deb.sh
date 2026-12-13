#!/usr/bin/env bash
# Builds dist/asus-log-sentinel_<version>_arm64.deb for Raspberry Pi OS 64-bit.
# Packaging is shared with the Debian x86-64 edition: see packaging/deb/.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec packaging/deb/build-deb.sh arm64 pi raspberry-pi/README.md
