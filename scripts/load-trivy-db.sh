#!/usr/bin/env bash
# Downloads everything Trivy needs for offline scans into a cache directory ($1).
set -euo pipefail
cache="${1:?Usage: load-trivy-db.sh <cache-dir>}"

trivy image --cache-dir "$cache" --download-db-only
trivy image --cache-dir "$cache" --download-java-db-only
# no "download-only" option for the misconfiguration
# a config scan of an empty directory downloads the bundle.
trivy config --cache-dir "$cache" "$(mktemp -d)" > /dev/null

for f in db/trivy.db java-db/trivy-java.db policy/metadata.json; do
  [ -s "$cache/$f" ] || { echo "ERROR: $cache/$f is missing" >&2; exit 1; }
done
