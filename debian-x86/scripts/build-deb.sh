#!/usr/bin/env bash
# Builds dist/asus-log-sentinel_<version>_amd64.deb for Debian 12/13 (and Ubuntu 24.04)
# on 64-bit Intel/AMD PCs. Packaging is shared with the Raspberry Pi edition: see packaging/deb/.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec packaging/deb/build-deb.sh amd64 debian debian-x86/README.md
