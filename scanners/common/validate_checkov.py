#!/usr/bin/env python3
"""Validate Checkov's JSON report and distinguish findings from execution errors."""

import json
import sys
from pathlib import Path


def validate(exit_code, path):
    if exit_code not in (0, 1):
        raise ValueError(f"Checkov execution failed with exit code {exit_code}")
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Checkov did not produce valid JSON: {exc}") from exc

    blocks = report if isinstance(report, list) else [report]
    if not blocks or any(
        not isinstance(block, dict)
        or not isinstance(block.get("results"), dict)
        or not isinstance(block["results"].get("failed_checks"), list)
        for block in blocks
    ):
        raise ValueError("Checkov report is missing results.failed_checks")
    for block in blocks:
        summary = block.get("summary")
        if summary is not None and (
            not isinstance(summary, dict)
            or not isinstance(summary.get("parsing_errors", 0), int)
            or summary.get("parsing_errors", 0) != 0
        ):
            raise ValueError("Checkov report contains Terraform parsing errors")
    failures = sum(len(block["results"]["failed_checks"]) for block in blocks)
    if exit_code == 1 and failures == 0:
        raise ValueError("Checkov exited 1 without reporting failed checks")
    return failures


def main():
    if len(sys.argv) != 3:
        print("usage: validate_checkov.py <exit-code> <report.json>", file=sys.stderr)
        return 2
    try:
        failures = validate(int(sys.argv[1]), sys.argv[2])
    except (ValueError, RecursionError) as exc:
        print(f"[checkov] ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"[checkov] report valid: {failures} failed checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
