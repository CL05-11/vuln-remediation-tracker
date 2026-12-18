#!/usr/bin/env python3
"""Vulnerability Remediation Tracker.

Reads pinned Python dependencies (requirements.txt format), checks each one
against the OSV.dev vulnerability database, assigns a severity-based
remediation deadline and an owner, and writes a tracking report.

Usage:
    python tracker.py sample_requirements.txt
    python tracker.py requirements.txt --owners owners.json --out report.csv
    SLACK_WEBHOOK_URL=... python tracker.py requirements.txt --slack
"""
import argparse
import csv
import json
import os
import re
import sys
from collections import Counter
from datetime import date, timedelta

import requests

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
ECOSYSTEM = "PyPI"

# Remediation deadlines (days from report date), by severity.
SLA_DAYS = {"CRITICAL": 7, "HIGH": 30, "MODERATE": 90, "LOW": 180, "UNKNOWN": 30}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"]
CSV_FIELDS = [
    "package", "version", "vuln_id", "cve", "severity", "summary",
    "fixed_in", "owner", "due_date", "status",
]


def parse_requirements(path):
    """Return a list of (name, version) for pinned lines like 'name==1.2.3'.

    Comments, blank lines and unpinned requirements are skipped; skipped
    requirement lines are returned separately so the user can see them.
    """
    packages, skipped = [], []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)$", line)
            if match:
                packages.append((match.group(1).lower(), match.group(2)))
            else:
                skipped.append(line)
    return packages, skipped


def query_osv(name, version, session=None, timeout=30):
    """Return the list of OSV vulnerability records for one package version."""
    http = session or requests
    vulns, page_token = [], None
    while True:
        body = {"package": {"name": name, "ecosystem": ECOSYSTEM}, "version": version}
        if page_token:
            body["page_token"] = page_token
        resp = http.post(OSV_QUERY_URL, json=body, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        vulns.extend(data.get("vulns", []))
        page_token = data.get("next_page_token")
        if not page_token:
            return vulns


def get_severity(vuln):
    """Map an OSV record to CRITICAL/HIGH/MODERATE/LOW/UNKNOWN.

    Uses the advisory's own severity label when present. Records without a
    label are marked UNKNOWN so a person triages them, not guessed.
    """
    label = (vuln.get("database_specific") or {}).get("severity", "")
    label = str(label).upper()
    if label == "MEDIUM":
        label = "MODERATE"
    return label if label in SLA_DAYS else "UNKNOWN"


def get_cve(vuln):
    ids = [vuln.get("id", "")] + list(vuln.get("aliases", []))
    cves = [i for i in ids if i.startswith("CVE-")]
    return cves[0] if cves else ""


def get_fixed_versions(vuln):
    fixed = []
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return ", ".join(fixed)


def build_rows(packages, owners, today, session=None):
    rows, errors = [], []
    for name, version in packages:
        try:
            vulns = query_osv(name, version, session=session)
        except requests.RequestException as exc:
            errors.append(f"{name}=={version}: {exc}")
            continue
        for vuln in vulns:
            severity = get_severity(vuln)
            rows.append({
                "package": name,
                "version": version,
                "vuln_id": vuln.get("id", ""),
                "cve": get_cve(vuln),
                "severity": severity,
                "summary": (vuln.get("summary") or "").strip(),
                "fixed_in": get_fixed_versions(vuln),
                "owner": owners.get(name, owners.get("default", "unassigned")),
                "due_date": (today + timedelta(days=SLA_DAYS[severity])).isoformat(),
                "status": "Open",
            })
    rows.sort(key=lambda r: (SEVERITY_ORDER.index(r["severity"]), r["package"], r["vuln_id"]))
    return rows, errors


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def summarize(rows, num_packages, today):
    counts = Counter(r["severity"] for r in rows)
    lines = [
        f"Vulnerability report for {today.isoformat()}",
        f"Packages checked: {num_packages} | Open findings: {len(rows)}",
    ]
    for sev in SEVERITY_ORDER:
        if counts[sev]:
            lines.append(f"  {sev}: {counts[sev]} (fix within {SLA_DAYS[sev]} days)")
    urgent = [r for r in rows if r["severity"] in ("CRITICAL", "HIGH")][:10]
    if urgent:
        lines.append("Most urgent:")
        for r in urgent:
            fix = f"upgrade to {r['fixed_in']}" if r["fixed_in"] else "no fix listed"
            lines.append(f"  - {r['package']} {r['version']}: {r['vuln_id']} ({r['severity']}), "
                         f"owner {r['owner']}, due {r['due_date']}, {fix}")
    return "\n".join(lines)


def post_slack(text, webhook):
    requests.post(webhook, json={"text": text}, timeout=30).raise_for_status()


def load_owners(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Track vulnerabilities in pinned Python dependencies.")
    parser.add_argument("requirements", help="path to a requirements.txt with pinned versions (name==version)")
    parser.add_argument("--owners", help="JSON file mapping package name (or 'default') to an owner/team")
    parser.add_argument("--out", default="vulnerability_report.csv", help="CSV report path")
    parser.add_argument("--slack", action="store_true", help="post the summary to Slack (needs SLACK_WEBHOOK_URL)")
    args = parser.parse_args(argv)

    packages, skipped = parse_requirements(args.requirements)
    if not packages:
        print("No pinned packages (name==version) found.", file=sys.stderr)
        return 1
    for line in skipped:
        print(f"Skipped (not pinned with ==): {line}", file=sys.stderr)

    today = date.today()
    rows, errors = build_rows(packages, load_owners(args.owners), today)
    write_csv(rows, args.out)
    summary = summarize(rows, len(packages), today)
    print(summary)
    print(f"\nFull report written to {args.out}")
    for err in errors:
        print(f"Lookup failed: {err}", file=sys.stderr)

    if args.slack:
        webhook = os.environ.get("SLACK_WEBHOOK_URL")
        if not webhook:
            print("SLACK_WEBHOOK_URL is not set; skipping Slack.", file=sys.stderr)
        else:
            post_slack(summary, webhook)
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
