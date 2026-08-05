#!/usr/bin/env python3
"""Convert GitHub Advanced Security (GHAS) code scanning alerts to Coverity Connect import format.

Usage:
    python ghas_to_coverity.py openSSL_GHAS.json -o coverity_import.json --source-root /path/to/repo

Then import with:
    cov-import-results --dir idir --cpp coverity_import.json
    cov-commit-defects --dir idir --host <host> --user <user> --port 8080 --stream <stream>
"""

import json
import argparse
import sys
import re
from pathlib import Path


SEVERITY_TO_IMPACT = {
    "critical": "High",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "error": "High",
    "warning": "Medium",
    "note": "Low",
    "recommendation": "Low",
}


def map_impact(alert):
    rule = alert.get("rule", {})
    level = rule.get("security_severity_level", "").lower()
    if level in SEVERITY_TO_IMPACT:
        return SEVERITY_TO_IMPACT[level]
    severity = rule.get("severity", "").lower()
    return SEVERITY_TO_IMPACT.get(severity, "Medium")


def extract_cwe(tags):
    for tag in tags:
        m = re.match(r"external/cwe/cwe-(\d+)", tag, re.IGNORECASE)
        if m:
            return int(m.group(1))
    return None


def determine_issue_kind(tags):
    has_security = "security" in tags
    has_quality = any(t in tags for t in ("correctness", "reliability", "maintainability", "readability"))
    if has_security and has_quality:
        return "QUALITY,SECURITY"
    if has_security:
        return "SECURITY"
    return "QUALITY"


def determine_category(rule_id, tags):
    if "security" in tags:
        return "Security"
    if "correctness" in tags:
        return "Program Correctness"
    if "reliability" in tags:
        return "Program Reliability"
    return "Code Quality"


def safe_first_line(text, fallback=""):
    if not text:
        return fallback
    return text.split("\n")[0].strip() or fallback


def convert(ghas_alerts, source_root="", states=None):
    if states is None:
        states = {"open"}
    else:
        states = set(states)

    sources_seen = set()
    issues = []
    skipped = 0

    for alert in ghas_alerts:
        if alert.get("state") not in states:
            skipped += 1
            continue

        instance = alert.get("most_recent_instance") or {}
        location = instance.get("location") or {}
        rule = alert.get("rule") or {}

        rel_path = location.get("path", "")
        if not rel_path:
            skipped += 1
            continue

        abs_path = str(Path(source_root) / rel_path) if source_root else rel_path
        start_line = location.get("start_line") or 1

        sources_seen.add(abs_path)

        checker = rule.get("id") or "UNKNOWN_CHECKER"
        tags = rule.get("tags") or []
        description = rule.get("description") or checker
        full_desc = rule.get("full_description") or description
        message_text = (instance.get("message") or {}).get("text") or description
        event_desc = safe_first_line(message_text, description)
        alert_number = alert.get("number", 0)

        properties = {
            "type": description,
            "category": determine_category(checker, tags),
            "impact": map_impact(alert),
            "longDescription": full_desc,
            "localEffect": event_desc,
            "issueKind": determine_issue_kind(tags),
        }
        cwe = extract_cwe(tags)
        if cwe is not None:
            properties["cwe"] = cwe

        # checker name must be 3-256 chars; tag must not contain slashes
        event_tag = re.sub(r"[^A-Za-z0-9_]", "_", checker)[:256]

        issue = {
            "checker": checker[:256],
            "extra": str(alert_number),
            "file": abs_path,
            "subcategory": description[:256],
            "properties": properties,
            "events": [
                {
                    "tag": event_tag,
                    "description": event_desc,
                    "linkUrl": alert.get("html_url", ""),
                    "linkText": f"GHAS Alert #{alert_number} on GitHub",
                    "line": start_line,
                    "main": True,
                }
            ],
        }

        issues.append(issue)

    sources = [{"file": f} for f in sorted(sources_seen)]

    return (
        {
            "header": {"version": 1, "format": "cov-import-results input"},
            "sources": sources,
            "issues": issues,
        },
        skipped,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Convert GHAS code scanning alerts JSON to Coverity Connect import format.",
        epilog=(
            "After conversion, import with:\n"
            "  cov-import-results --dir idir --cpp output.json\n"
            "  cov-commit-defects --dir idir --host HOST --user USER --port PORT --stream STREAM"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", help="GHAS code scanning alerts JSON file")
    parser.add_argument("-o", "--output", default="-", help="Output file (default: stdout)")
    parser.add_argument(
        "--source-root",
        default="",
        metavar="PATH",
        help="Absolute path to the repository root; prepended to all file paths",
    )
    parser.add_argument(
        "--states",
        default="open",
        metavar="STATES",
        help="Comma-separated alert states to include: open,fixed,dismissed (default: open)",
    )

    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as f:
        ghas_alerts = json.load(f)

    if not isinstance(ghas_alerts, list):
        print("ERROR: Input JSON must be a list of GHAS code scanning alerts.", file=sys.stderr)
        sys.exit(1)

    states = [s.strip() for s in args.states.split(",") if s.strip()]
    result, skipped = convert(ghas_alerts, args.source_root, states)

    output_json = json.dumps(result, indent=2, ensure_ascii=False)

    if args.output == "-":
        print(output_json)
    else:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output_json)

    print(
        f"Converted {len(result['issues'])} issues "
        f"({len(result['sources'])} source files, {skipped} skipped by state filter)",
        file=sys.stderr,
    )

    if not args.source_root:
        print(
            "WARNING: --source-root not set; file paths are relative. "
            "Coverity requires absolute paths. Pass --source-root /path/to/repo",
            file=sys.stderr,
        )


if __name__ == "__main__":
    main()
