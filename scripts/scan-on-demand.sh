#!/usr/bin/env bash
# Scans your own target.
#   scan-on-demand.sh <url>   Git repository or ZIP file (URL ends with .zip)
#   scan-on-demand.sh         all ZIP files in uploads/
set -euo pipefail
url="${1:-}"
scripts=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT # clean up on exit

#special characters become _
report_name() { # <path or url> <extension>
  basename "$1" "$2" | tr -c 'A-Za-z0-9._\n-' '_'
}

scan_zip() { # <zip file> <name>
  local folder="$tmp/$2"
  mkdir "$folder"
  unzip -q "$1" -d "$folder"
  if [ -n "$(find "$folder" -type f -name '*.[jwe]ar')" ]; then
    echo "::warning::$2 contains JAR/WAR/EAR files. A source code scan does not analyze them, scan the container image instead."
  fi
  bash "$scripts/scan.sh" fs "$folder" "$2"
}

# Case 1: no URL, so scan all ZIPs in uploads/
if [ -z "$url" ]; then
  shopt -s nullglob # no match gives an empty list instead of "uploads/*.zip"
  zips=(uploads/*.zip)
  [ ${#zips[@]} -gt 0 ] || { echo "ERROR: no ZIP file in uploads/" >&2; exit 1; }
  for zip in "${zips[@]}"; do
    scan_zip "$zip" "$(report_name "$zip" .zip)"
  done
  exit
fi

# Only allow https://server/path. Do not print the URL: it could contain credentials.
if [[ ! "$url" =~ ^https://[^/@?#[:space:]]+/[^@?#[:space:]]+$ ]]; then
  echo "ERROR: only https URLs without credentials (@) and without parameters (?) are allowed" >&2
  exit 2
fi

# Case 2: URL of a ZIP file
if [[ "$url" == *.zip ]]; then
  # shortcut: max. 500 MB download, raise the limit for larger projects
  curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 500M --retry 3 -o "$tmp/download.zip" "$url"
  scan_zip "$tmp/download.zip" "$(report_name "$url" .zip)"
  exit
fi

# Case 3: URL of a Git repository
bash "$scripts/scan.sh" repo "$url" "$(report_name "$url" .git)"
