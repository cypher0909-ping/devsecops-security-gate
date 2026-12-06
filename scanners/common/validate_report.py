#!/usr/bin/env python3
"""
validate_report.py — Check that a normalized report conforms to findings.schema.json.

This is the guardrail on the scanner/policy-engine contract. If the scanner
workstream ever changes its output and breaks the shape the policy engine
expects, this fails loudly in CI instead of silently producing a wrong gate
decision.

USAGE
    python3 validate_report.py reports/consolidated.json
Exit code 0 = valid, 1 = invalid.
"""

import json
import os
import sys
from collections import Counter

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "findings.schema.json")


def main():
    if len(sys.argv) != 2:
        print("usage: validate_report.py <report.json>", file=sys.stderr)
        return 2

    try:
        import jsonschema
    except ImportError:
        # Minimal fallback so this still works without the jsonschema package.
        try:
            report = _read_json(sys.argv[1])
            ok = _minimal_check(report)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[validate] INVALID — {exc}", file=sys.stderr)
            return 1
        print(f"[validate] jsonschema not installed; ran minimal checks: {'OK' if ok else 'FAILED'}")
        return 0 if ok else 1

    try:
        report = _read_json(sys.argv[1])
        schema = _read_json(SCHEMA_PATH)
        jsonschema.validate(instance=report, schema=schema)
        _validate_report_semantics(report)
        print(f"[validate] OK — {sys.argv[1]} conforms to schema {report.get('schema_version')}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, jsonschema.ValidationError) as exc:
        print(f"[validate] INVALID — {exc}", file=sys.stderr)
        return 1


def _read_json(path):
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def _validate_report_semantics(report):
    findings = report["findings"]
    finding_ids = [finding["id"] for finding in findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise ValueError("finding ids must be unique")

    summary = report["summary"]
    if summary["total"] != len(findings):
        raise ValueError("summary.total disagrees with findings")
    expected_severity = {
        severity: 0 for severity in ("critical", "high", "medium", "low", "info")
    }
    expected_severity.update(Counter(
        finding["severity"] for finding in findings
    ))
    if summary["by_severity"] != expected_severity:
        raise ValueError("summary.by_severity disagrees with findings")
    if summary["by_scanner"] != dict(Counter(
        finding["scanner"] for finding in findings
    )):
        raise ValueError("summary.by_scanner disagrees with findings")


def _minimal_check(report):
    required_top = {"schema_version", "pipeline", "summary", "findings"}
    if not isinstance(report, dict):
        print("report must be a JSON object", file=sys.stderr)
        return False
    if not required_top.issubset(report):
        print("missing top-level keys", file=sys.stderr)
        return False
    if not isinstance(report["findings"], list) or not isinstance(report["summary"], dict):
        print("findings and summary must have the expected types", file=sys.stderr)
        return False
    valid_sev = {"critical", "high", "medium", "low", "info"}
    for f in report["findings"]:
        if not {"id", "scanner", "category", "rule_id", "title", "severity", "location"}.issubset(f):
            print(f"finding missing keys: {f.get('id')}", file=sys.stderr)
            return False
        if f["severity"] not in valid_sev:
            print(f"bad severity: {f['severity']}", file=sys.stderr)
            return False
        if "file" not in f["location"]:
            print("location missing file", file=sys.stderr)
            return False
    try:
        _validate_report_semantics(report)
    except (KeyError, TypeError, ValueError) as exc:
        print(f"report summary invalid: {exc}", file=sys.stderr)
        return False
    return True


if __name__ == "__main__":
    sys.exit(main())
