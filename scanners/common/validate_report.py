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

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "findings.schema.json")


def main():
    if len(sys.argv) != 2:
        print("usage: validate_report.py <report.json>", file=sys.stderr)
        return 2

    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        report = json.load(fh)
    with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
        schema = json.load(fh)

    try:
        import jsonschema
        jsonschema.validate(instance=report, schema=schema)
        print(f"[validate] OK — {sys.argv[1]} conforms to schema {report.get('schema_version')}")
        return 0
    except ImportError:
        # Minimal fallback so this still works without the jsonschema package.
        ok = _minimal_check(report)
        print(f"[validate] jsonschema not installed; ran minimal checks: {'OK' if ok else 'FAILED'}")
        return 0 if ok else 1
    except Exception as exc:  # jsonschema.ValidationError
        print(f"[validate] INVALID — {exc}", file=sys.stderr)
        return 1


def _minimal_check(report):
    required_top = {"schema_version", "pipeline", "summary", "findings"}
    if not required_top.issubset(report):
        print("missing top-level keys", file=sys.stderr)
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
    return True


if __name__ == "__main__":
    sys.exit(main())
