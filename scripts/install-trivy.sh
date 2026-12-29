#!/usr/bin/env bash
# Installs Trivy without a third-party action (air-gap bundle, local use on Linux)
# The download is verified against the SHA256 stored here, not against the checksums.txt of
#   $1                    target directory (default: ~/.local/bin)
#   TRIVY_DOWNLOAD_BASE   alternative source, e.g. https://artifactory.internal/trivy in an air gap
set -euo pipefail

VERSION="0.77.0"
SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" # Linux-64bit.tar.gz

DEST="${1:-$HOME/.local/bin}"
TARBALL="trivy_${VERSION}_Linux-64bit.tar.gz"
BASE="${TRIVY_DOWNLOAD_BASE:-https://github.com/aquasecurity/trivy/releases/download/v${VERSION}}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/$TARBALL" "$BASE/$TARBALL"
echo "$SHA256  $tmp/$TARBALL" | sha256sum -c -

mkdir -p "$DEST"
tar -xzf "$tmp/$TARBALL" -C "$DEST" trivy
"$DEST/trivy" --version
