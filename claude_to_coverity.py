#!/usr/bin/env python3
"""
Convert Claude OpenSSL SARIF security report to Coverity cov-import-results JSON format.

Reads the SARIF rules array to extract fullDescription, helpUri, and security-severity,
then merges that metadata with each result's location and message to produce the
cov-import-results JSON expected by the Coverity Third Party Integration Toolkit.

Usage:
    python3 claude_to_coverity.py report.sarif -o output.json --source-root /path/to/openssl

After conversion, import with:
    cov-import-results --dir <idir> --cpp output.json [--append]
    cov-commit-defects --dir <idir> --host <host> --user <user> --port <port> --stream <stream>
"""

import json
import argparse
import os
import re
import sys


# Map SARIF level → Coverity impact (fallback when CVSS score unavailable)
LEVEL_TO_IMPACT = {
    "error":   "High",
    "warning": "Medium",
    "note":    "Low",
}

# Capacity limits from the Coverity guide's Third Party Integration Toolkit section
MAX_EVENT_DESC      = 300   # characters per event description
MAX_EVENTS_PER_ISSUE = 25  # events per issue


def cvss_to_impact(score):
    if score is None:
        return None
    try:
        score = float(score)
    except (TypeError, ValueError):
        return None
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def parse_cwe(value):
    """Return CWE as an integer from 'CWE-NNN', a bare int, or None."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    m = re.search(r"(\d+)", str(value))
    return int(m.group(1)) if m else None


def sanitize_checker(name):
    """Produce a valid Coverity checker identifier: alphanumeric + underscore, 3–256 chars."""
    s = re.sub(r"[^a-zA-Z0-9_]", "_", name).strip("_")
    s = re.sub(r"_+", "_", s)
    if len(s) < 3:
        s = s + "_CL"
    return s[:256]


def sanitize_tag(text):
    """Short event tag: alphanumeric/underscore, max 64 chars."""
    s = re.sub(r"[^a-zA-Z0-9_]", "_", text).strip("_")
    s = re.sub(r"_+", "_", s)
    return s[:64] or "event"


def truncate(text, limit):
    return text[:limit] if text else ""


def absolute_path(uri, base_path):
    """Return an absolute POSIX path for a SARIF artifact URI."""
    if os.path.isabs(uri):
        return uri
    if base_path:
        return os.path.join(base_path, uri)
    return "/" + uri


def build_rules_index(run):
    """Build a dict ruleId → rule object from driver.rules for quick lookup."""
    rules = {}
    for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
        rule_id = rule.get("id")
        if rule_id:
            rules[rule_id] = rule
    return rules


def convert(sarif_data, base_path=""):
    output = {
        "header": {
            "version": 1,
            "format": "cov-import-results input",
        },
        "sources": [],
        "issues":  [],
    }

    seen_sources = set()

    def add_source(abs_file):
        if abs_file not in seen_sources:
            seen_sources.add(abs_file)
            output["sources"].append({"file": abs_file, "language": "c"})

    for run in sarif_data.get("runs", []):
        rules_index = build_rules_index(run)

        for result in run.get("results", []):
            rule_id    = result.get("ruleId") or "UNKNOWN"
            rule       = rules_index.get(rule_id, {})
            rule_props = rule.get("properties", {})

            # checker: use the rule's camelCase name for a human-readable identifier
            checker_raw = rule.get("name") or rule_id
            checker     = sanitize_checker(checker_raw)

            # ---- primary location ------------------------------------------------
            locations = result.get("locations", [])
            if not locations:
                continue
            primary  = locations[0]
            phys     = primary.get("physicalLocation", {})
            art_uri  = phys.get("artifactLocation", {}).get("uri", "")
            if not art_uri:
                continue
            abs_file = absolute_path(art_uri, base_path)
            if not os.path.isfile(abs_file):
                continue
            region       = phys.get("region", {})
            primary_line = max(1, region.get("startLine", 1))

            add_source(abs_file)

            # function: from logicalLocations; strongly recommended for stable merge keys
            function_name = ""
            log_locs = primary.get("logicalLocations", [])
            if log_locs:
                function_name = log_locs[0].get("name", "")

            # extra: ruleId + line keeps findings with the same checker distinct
            extra = f"{rule_id}_{primary_line}"

            # ---- impact ----------------------------------------------------------
            # Prefer CVSS security-severity from rule properties; fall back to level
            cvss_score = rule_props.get("security-severity")
            level      = result.get("level", "")
            impact     = cvss_to_impact(cvss_score) or LEVEL_TO_IMPACT.get(level, "Medium")

            # ---- CWE: result properties first, then rule properties --------------
            result_props = result.get("properties", {})
            cwe = parse_cwe(result_props.get("cwe") or rule_props.get("cwe"))

            # ---- CVE reference ---------------------------------------------------
            cve = result_props.get("cve", "") or ""

            # ---- properties strings ----------------------------------------------
            # longDescription: rule's fullDescription explains the vulnerability
            full_desc  = rule.get("fullDescription", {}).get("text", "")
            short_desc = rule.get("shortDescription", {}).get("text", "")
            ld_parts = [full_desc or short_desc]
            if cve:
                ld_parts.append(f"CVE: {cve}")
            if cvss_score is not None:
                ld_parts.append(f"CVSS Score: {cvss_score}")
            long_description = " | ".join(p for p in ld_parts if p)

            # localEffect: result message contains the actionable fix recommendation
            local_effect = result.get("message", {}).get("text", "")

            # category and type capped at 100 chars per format spec
            category = truncate(checker_raw, 100)
            type_str = truncate(checker_raw, 100)

            # All rules in this report are security findings
            issue_kind = "SECURITY"

            # helpUri → linkUrl on the main event so reviewers can navigate to the advisory
            help_uri  = rule.get("helpUri", "")
            link_text = truncate(f"{rule_id}: {short_desc}" if short_desc else rule_id, 100)

            # ---- events ----------------------------------------------------------
            events = []

            # Primary event (main=True): fix recommendation from result.message
            primary_msg = result.get("message", {}).get("text", "") or short_desc or checker_raw
            primary_event = {
                "tag":         sanitize_tag(checker),
                "description": truncate(primary_msg, MAX_EVENT_DESC),
                "line":        primary_line,
                "main":        True,
            }
            if help_uri:
                primary_event["linkUrl"]  = help_uri
                primary_event["linkText"] = link_text
            events.append(primary_event)

            # Related location events: supporting context (e.g. cipher definitions,
            # secondary call sites referenced in the SARIF relatedLocations array)
            for rel_loc in result.get("relatedLocations", []):
                if len(events) >= MAX_EVENTS_PER_ISSUE:
                    break
                rel_phys = rel_loc.get("physicalLocation", {})
                rel_uri  = rel_phys.get("artifactLocation", {}).get("uri", "")
                rel_abs  = absolute_path(rel_uri, base_path) if rel_uri else abs_file
                if not os.path.isfile(rel_abs):
                    rel_abs = abs_file
                rel_reg  = rel_phys.get("region", {})
                rel_line = max(1, rel_reg.get("startLine", primary_line))
                rel_msg  = (rel_loc.get("message", {}).get("text", "")
                            or f"Related location {rel_loc.get('id', len(events))}")
                rel_id   = rel_loc.get("id", len(events))

                add_source(rel_abs)

                rel_event = {
                    "tag":         sanitize_tag(f"related_{rel_id}"),
                    "description": truncate(rel_msg, MAX_EVENT_DESC),
                    "line":        rel_line,
                    "main":        False,
                }
                if rel_abs != abs_file:
                    rel_event["file"] = rel_abs
                events.append(rel_event)

            # ---- assemble issue --------------------------------------------------
            issue = {
                "checker":     checker,
                "extra":       extra,
                "file":        abs_file,
                "subcategory": rule_id,
                "properties": {
                    "category":        category,
                    "impact":          impact,
                    "type":            type_str,
                    "longDescription": long_description,
                    "localEffect":     local_effect,
                    "issueKind":       issue_kind,
                },
                "events": events,
            }
            if function_name:
                issue["function"] = function_name
            if cwe is not None:
                issue["properties"]["cwe"] = cwe

            output["issues"].append(issue)

    return output


def main():
    parser = argparse.ArgumentParser(
        description="Convert Claude OpenSSL SARIF report to Coverity cov-import-results JSON"
    )
    parser.add_argument("input", help="Input SARIF file (e.g. claude_openssl_report.sarif)")
    parser.add_argument(
        "-o", "--output",
        required=True,
        metavar="FILE",
        help="Output JSON file for cov-import-results",
    )
    parser.add_argument(
        "--source-root",
        default="",
        metavar="DIR",
        help="Absolute path prepended to relative file URIs in the SARIF "
             "(e.g. /home/user/src/openssl-1.0.1). Required for cov-import-results "
             "to locate source files on disk.",
    )
    args = parser.parse_args()

    if args.source_root and not os.path.isabs(args.source_root):
        parser.error("--source-root must be an absolute path")

    with open(args.input, "r", encoding="utf-8") as f:
        sarif_data = json.load(f)

    result = convert(sarif_data, base_path=args.source_root)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    n_issues  = len(result["issues"])
    n_sources = len(result["sources"])
    print(f"Wrote {n_issues} issues across {n_sources} source files to {args.output}")
    if not args.source_root:
        print(
            "WARNING: --source-root was not set. File paths are relative URIs prefixed "
            "with '/'. Pass --source-root /absolute/path/to/source for correct paths.",
            file=sys.stderr,
        )


if __name__ == "__main__":
    main()
