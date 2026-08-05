#!/usr/bin/env python3
"""
Convert Black Duck Signal SARIF results to Coverity cov-import-results JSON format.

Usage:
    python3 sarif_to_coverity.py results.sarif -o output.json --source-root /absolute/path/to/source

After conversion, import with:
    cov-import-results --dir <idir> --cpp output.json
    cov-commit-defects --dir <idir> --host <host> --user <user> --port <port> --stream <stream>
"""

import json
import argparse
import os
import re
import sys
from collections import defaultdict


# Map SARIF level to Coverity impact
LEVEL_TO_IMPACT = {
    "error":   "High",
    "warning": "Medium",
    "note":    "Low",
}


def cvss_to_impact(score):
    if score is None:
        return "Medium"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def sanitize_checker(name):
    """Convert a human-readable rule name to a valid Coverity checker identifier (3-256 chars)."""
    s = re.sub(r"[^a-zA-Z0-9_]", "_", name).strip("_")
    s = re.sub(r"_+", "_", s)
    # Enforce length bounds
    if len(s) < 3:
        s = s + "_BD"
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
    # Fallback: prepend a placeholder so Coverity sees an absolute path
    return "/" + uri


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
            output["sources"].append({"file": abs_file})

    for run in sarif_data.get("runs", []):
        for result in run.get("results", []):
            rule_id = result.get("ruleId") or "UNKNOWN_CHECKER"
            checker  = sanitize_checker(rule_id)

            props       = result.get("properties", {})
            cwe         = props.get("cwe")          # int or None
            cve         = props.get("cve", "")
            cvss_score  = props.get("cvssv3BaseScore")
            cvss_vector = props.get("cvssv3BaseVector", "")
            confidence  = props.get("confidence", "")

            # ---- Primary location ----------------------------------------
            locations = result.get("locations", [])
            if not locations:
                continue
            primary = locations[0]
            phys    = primary.get("physicalLocation", {})
            art_uri = phys.get("artifactLocation", {}).get("uri", "")
            if not art_uri:
                continue
            abs_file = absolute_path(art_uri, base_path)
            if not os.path.isfile(abs_file):
                continue
            region   = phys.get("region", {})
            primary_line = max(1, region.get("startLine", 1))

            add_source(abs_file)

            # ---- extra: stable sub-identifier for merge key ---------------
            # Combines CWE (or rule name) with primary line so that different
            # findings of the same checker type in the same file remain distinct.
            cwe_tag = f"CWE-{cwe}" if cwe else sanitize_checker(rule_id)
            extra = f"{cwe_tag}_{primary_line}"

            # ---- impact ---------------------------------------------------
            level  = result.get("level", "")
            impact = LEVEL_TO_IMPACT.get(level) or cvss_to_impact(cvss_score)

            # ---- properties strings ---------------------------------------
            # longDescription: main message + security metadata
            ld_parts = [result.get("message", {}).get("text", "")]
            if cve:
                ld_parts.append(f"CVE: {cve}")
            if cvss_score is not None:
                ld_parts.append(f"CVSS v3 Base Score: {cvss_score} ({cvss_vector})")
            if confidence:
                ld_parts.append(f"Confidence: {confidence}")
            long_desc = " | ".join(p for p in ld_parts if p)

            # localEffect: fix recommendation (first fix description)
            local_effect = ""
            fixes = result.get("fixes", [])
            if fixes:
                local_effect = fixes[0].get("description", {}).get("text", "")

            # category and type are capped at 100 chars by the format
            category = truncate(rule_id, 100)
            type_str = truncate(rule_id, 100)

            # ---- events ---------------------------------------------------
            events = []

            code_flows = result.get("codeFlows", [])
            flow_locs  = []
            if code_flows:
                for tf in code_flows[0].get("threadFlows", []):
                    flow_locs.extend(tf.get("locations", []))

            if flow_locs:
                total = len(flow_locs)
                for i, fl in enumerate(flow_locs):
                    loc      = fl.get("location", {})
                    fl_phys  = loc.get("physicalLocation", {})
                    fl_uri   = fl_phys.get("artifactLocation", {}).get("uri", "")
                    fl_abs   = absolute_path(fl_uri, base_path) if fl_uri else abs_file
                    if not os.path.isfile(fl_abs):
                        fl_abs = abs_file
                    fl_reg   = fl_phys.get("region", {})
                    fl_line  = max(1, fl_reg.get("startLine", primary_line))
                    fl_msg   = loc.get("message", {}).get("text", "") or f"Step {i + 1}"
                    is_main  = (i == total - 1)

                    add_source(fl_abs)

                    event = {
                        "tag":         sanitize_tag(f"step_{i + 1}"),
                        "description": fl_msg,
                        "line":        fl_line,
                        "main":        is_main,
                    }
                    # Only emit file if it differs from the issue file to keep output compact;
                    # the format spec says "default is the filename of the issue"
                    if fl_abs != abs_file:
                        event["file"] = fl_abs
                    events.append(event)
            else:
                # No data-flow: single event at the primary location
                loc_msg = primary.get("message", {}).get("text", "") or result.get("message", {}).get("text", "")
                events.append({
                    "tag":         sanitize_tag(checker),
                    "description": loc_msg,
                    "line":        primary_line,
                    "main":        True,
                })

            # ---- assemble issue -------------------------------------------
            issue = {
                "checker":     checker,
                "extra":       extra,
                "file":        abs_file,
                "subcategory": rule_id,
                "properties": {
                    "category":        category,
                    "impact":          impact,
                    "type":            type_str,
                    "longDescription": long_desc,
                    "localEffect":     local_effect,
                    "issueKind":       "SECURITY",
                },
                "events": events,
            }
            if cwe is not None:
                issue["properties"]["cwe"] = cwe

            output["issues"].append(issue)

    return output


def main():
    parser = argparse.ArgumentParser(
        description="Convert Black Duck Signal SARIF to Coverity cov-import-results JSON"
    )
    parser.add_argument("input",  help="Input SARIF file (e.g. results.sarif)")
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
             "(e.g. /home/user/src/openssl). Required for cov-import-results "
             "to locate source files.",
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
