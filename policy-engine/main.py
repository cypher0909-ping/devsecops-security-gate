'''Evaluate the normalized scanner artifact and publish a gate report'''

import argparse
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-triage"))
from remediation import DEFAULT_MODEL, advise

SCHEMA = ROOT / "scanners/common/findings.schema.json"
POLICY = ROOT / "policy-engine/policy.json"
LEVELS = ("critical", "high", "medium", "low", "info")
LEVEL_SCHEMA = {"enum": list(LEVELS)}
POLICY_SCHEMA = {
    "type": "object", "required": ["block_at", "severity_floors"],
    "additionalProperties": False,
    "properties": {
        "block_at": LEVEL_SCHEMA,
        "severity_floors": {
            "type": "object",
            "propertyNames": {"enum": ["semgrep", "gitleaks", "trivy", "checkov"]},
            "additionalProperties": {
                "type": "object", "propertyNames": {"minLength": 1},
                "additionalProperties": LEVEL_SCHEMA,
            },
        },
    },
}


def read_json(path):
    def unique_keys(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError(f"duplicate JSON key in {path.name}")
        return values

    def invalid_constant(_):
        raise ValueError(f"non-finite number in {path.name}")

    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys,
                      parse_constant=invalid_constant)


def validate(document, schema, name):
    issue = next(Draft7Validator(schema).iter_errors(document), None)
    if issue:
        raise ValueError(f"{name} fails {issue.validator} validation at {issue.json_path}")


def evaluate(report, policy):
    """Compute the decision entirely from validated scanner data and local policy."""
    validate(report, read_json(SCHEMA), "scanner report")
    validate(policy, POLICY_SCHEMA, "policy")
    summary = report["summary"]
    findings = report["findings"]
    finding_ids = [row["id"] for row in findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise ValueError("scanner report contains duplicate finding ids")
    severity_counts = Counter(row["severity"] for row in findings)
    for severity in LEVELS:
        if summary["by_severity"].get(severity, 0) != severity_counts[severity]:
            raise ValueError("summary.by_severity disagrees with the findings")
    if set(summary["by_severity"]) != set(LEVELS):
        raise ValueError("summary.by_severity disagrees with the findings")
    scanner_counts = Counter(row["scanner"] for row in findings)
    if summary["by_scanner"] != dict(scanner_counts):
        raise ValueError("summary.by_scanner disagrees with the findings")
    if summary["total"] != len(findings):
        raise ValueError("summary.total disagrees with the findings")

    threshold = policy["block_at"]
    rows = []
    for finding in findings:
        severity = finding["severity"]
        rule = finding["rule_id"]
        floor = policy["severity_floors"].get(finding["scanner"], {}).get(rule, severity)
        effective = min((severity, floor), key=LEVELS.index)
        action = "block" if LEVELS.index(effective) <= LEVELS.index(threshold) else "warn"
        reason = f"{effective} severity with a {threshold} blocking threshold"
        if effective != severity:
            reason = f"{rule} raises {severity} to {effective}. {reason}"
        rows.append({**finding, "effective_severity": effective, "action": action, "reason": reason})

    rows.sort(key=lambda row: LEVELS.index(row["effective_severity"]))
    blocked = sum(row["action"] == "block" for row in rows)
    return {
        "report_version": "1.0", "decision": "BLOCK" if blocked else "PASS",
        "pipeline": report["pipeline"], "policy": policy,
        "counts": {"block": blocked, "warn": len(rows) - blocked}, "findings": rows,
    }


def publish(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="User 2's consolidated JSON file")
    parser.add_argument("--policy", type=Path, default=POLICY)
    parser.add_argument("--output", type=Path, default=Path("reports/gate.json"))
    parser.add_argument("--offline", action="store_true", help="use local remediation only")
    args = parser.parse_args()
    if args.output.resolve() in {path.resolve() for path in (args.report, args.policy, SCHEMA)}:
        parser.error("the output must be separate from the inputs")
    try:
        result = evaluate(read_json(args.report), read_json(args.policy))
    except (ValueError, OSError, RecursionError) as exc:
        result = {"report_version": "1.0", "decision": "ERROR", "error": str(exc)}
    else:
        key = None if args.offline else os.environ.get("GEMINI_API_KEY")
        result["triage"] = advise(result["findings"], key, os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL)
    try:
        publish(args.output, result)
    except (OSError, ValueError) as exc:
        print(f"ERROR writing gate report: {exc}", file=sys.stderr)
        return 2
    decision = result["decision"]
    if decision == "ERROR":
        print(f"ERROR: {result['error']}", file=sys.stderr)
        return 2
    counts = result["counts"]
    print(f"{decision} | {counts['block']} blocking, {counts['warn']} warnings | "
          f"triage={result['triage']['status']} | {args.output}")
    return int(decision == "BLOCK")


if __name__ == "__main__":
    sys.exit(main())