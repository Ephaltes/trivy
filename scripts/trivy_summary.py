#!/usr/bin/env python3
"""Turns Trivy JSON reports into a CSV and an overview

Usage: trivy_summary.py --csv all.csv [--critical-csv critical.csv] report1.json report2.json
"""
import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
COLUMNS = ["repo", "type", "severity", "id", "target", "package", "installed", "fixed", "title"]


def read_findings(report, repo):
    """Returns every finding of a report as a row for the CSV"""
    rows = []
    for result in report.get("Results") or []:
        file = result.get("Target", "")

        for vuln in result.get("Vulnerabilities") or []:
            rows.append({
                "repo": repo,
                "type": "vuln",
                "severity": get_severity(vuln),
                "id": vuln.get("VulnerabilityID", ""),
                "target": file,
                "package": vuln.get("PkgName", ""),
                "installed": vuln.get("InstalledVersion", ""),
                "fixed": vuln.get("FixedVersion", ""),
                "title": vuln.get("Title", ""),
            })

        for secret in result.get("Secrets") or []:
            rows.append({
                "repo": repo,
                "type": "secret",
                "severity": get_severity(secret),
                "id": secret.get("RuleID", ""),
                "target": f"{file}:{secret.get('StartLine', '')}",
                "title": secret.get("Title", ""),
            })

        for misconfig in result.get("Misconfigurations") or []:
            if misconfig.get("Status") != "FAIL":
                continue
            rows.append({
                "repo": repo,
                "type": "misconfig",
                "severity": get_severity(misconfig),
                "id": misconfig.get("ID", ""),
                "target": file,
                "title": misconfig.get("Title", ""),
            })
    return rows


def get_severity(finding):
    severity = finding.get("Severity")
    return severity if severity in SEVERITIES else "UNKNOWN"


def sort_key(row):
    """Most critical findings first, then alphabetical"""
    return SEVERITIES.index(row["severity"]), row["repo"], row["type"], row["id"]


def make_overview(rows):
    """Markdown table number of findings per repo, type and severity"""
    counts = Counter((row["repo"], row["type"], row["severity"]) for row in rows)
    repos_and_types = sorted({(row["repo"], row["type"]) for row in rows})

    lines = ["| Repo | Type | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for repo, kind in repos_and_types:
        numbers = [str(counts[repo, kind, severity]) for severity in SEVERITIES]
        lines.append(f"| {repo} | {kind} | {' | '.join(numbers)} |")
    return "\n".join(lines)


def excel_safe(text):
    """Prevents Excel from running text from third-party repos as a formula"""
    text = re.sub(r"[\t\r\n]+", " ", text)
    text = text.replace('"', "'")
    # Put an apostrophe before = + - @: at the start and after ; or , (Excel may split columns there)
    return re.sub(r"(^|[;,])(\s*)(?=[=+\-@])", r"\1\2'", text)


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=COLUMNS, delimiter=";")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: excel_safe(text) for column, text in row.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("reports", nargs="*", type=Path)
    parser.add_argument("--csv", help="file for all findings")
    parser.add_argument("--critical-csv", help="file for CRITICAL findings only")
    args = parser.parse_args()
    if not args.reports:
        parser.error("no reports given (did all scans fail?)")

    rows = []
    for path in args.reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        rows += read_findings(report, repo=path.stem)
    rows.sort(key=sort_key)

    if args.csv:
        write_csv(args.csv, rows)
    if args.critical_csv:
        write_csv(args.critical_csv, [row for row in rows if row["severity"] == "CRITICAL"])

    print(f"## Trivy results\n\n{make_overview(rows)}\n\nTotal: {len(rows)} findings\n")


if __name__ == "__main__":
    main()
