#!/usr/bin/env bash
# One scan with offline databases plus report. Result: reports/<name>.json and .csv
#
#   Usage:   scan.sh <fs|repo|image> <target> <name>
#   Example: scan.sh fs ./juice-shop juice-shop
#
# The databases must already be downloaded (load-trivy-db.sh). Trivy looks for them in
# TRIVY_CACHE_DIR, or in ~/.cache/trivy if the variable is not set.
set -euo pipefail
kind="$1"
target="$2"
name="$3"

case "$kind" in
  fs|repo) options=(--scanners vuln,secret,misconfig) ;;
  image)   options=(--scanners vuln,secret --image-src remote) ;;
  *)       echo "ERROR: unknown kind '$kind', allowed: fs, repo, image" >&2; exit 2 ;;
esac

mkdir -p reports
trivy "$kind" "${options[@]}" \
  --skip-db-update --skip-java-db-update --skip-check-update --offline-scan \
  --timeout 30m --format json --output "reports/$name.json" \
  -- "$target"

bash "$(dirname "$0")/report.sh" "$name"
