#!/usr/bin/env bash
# Creates the report for one scan
# report.sh <name> 
set -euo pipefail
name="${1:?Usage: report.sh <name>}"

# 1. Print HIGH and CRITICAL findings as a table to the log
trivy convert --format table --scanners vuln,secret,misconfig --severity HIGH,CRITICAL "reports/$name.json"

# 2. Write all findings to a CSV and print an overview to the log and the GitHub run page
python=python3
python3 -c "" 2> /dev/null || python=py # on Windows python3 is often just a link to the Store
"$python" "$(dirname "$0")/trivy_summary.py" --csv "reports/$name.csv" "reports/$name.json" \
  | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
