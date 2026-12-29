#!/usr/bin/env bash
# Fails if the vulnerability DB is too old. Otherwise new vulnerabilities would be missed silently.
# Usage: check-db-age.sh <cache-dir> [max-days]   (default: 3 days)
set -euo pipefail
cache="${1:?Usage: check-db-age.sh <cache-dir> [max-days]}"
max_days="${2:-3}"
[[ "$max_days" =~ ^[0-9]+$ ]] || { echo "ERROR: maximum age '$max_days' is not an integer" >&2; exit 2; }

# Read the time of the last update from metadata.json
updated=$(sed -n 's/.*"UpdatedAt":"\([^"]*\)".*/\1/p' "$cache/db/metadata.json")
[ -n "$updated" ] || { echo "ERROR: UpdatedAt is missing in metadata.json" >&2; exit 2; }

age_seconds=$(( $(date +%s) - $(date -d "$updated" +%s) ))
max_seconds=$(( max_days * 24 * 3600 ))
echo "DB updated at: $updated (age: $((age_seconds / 3600)) h, allowed: $((max_days * 24)) h)"

if [ "$age_seconds" -gt "$max_seconds" ]; then
  echo "ERROR: vulnerability DB is too old, download a new version" >&2
  exit 1
fi
