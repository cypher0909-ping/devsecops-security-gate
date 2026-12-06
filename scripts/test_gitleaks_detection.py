#!/usr/bin/env python3
"""Verify the installed Gitleaks binary detects a disposable synthetic secret."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "scanners/gitleaks/.gitleaks.toml"
SYNTHETIC_KEY = "AKIA" + "Q2W4E6R8T1Y3U5I7"


def main():
    executable = shutil.which("gitleaks")
    if not executable:
        print("gitleaks is required for this scanner smoke test", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="gitleaks-smoke-") as directory:
        root = Path(directory)
        fixture = root / "fixture"
        fixture.mkdir()
        (fixture / "synthetic.env").write_text(
            f'AWS_ACCESS_KEY_ID="{SYNTHETIC_KEY}"\n', encoding="utf-8"
        )
        report = root / "report.json"
        result = subprocess.run(
            [
                executable,
                "dir",
                str(fixture),
                "--config",
                str(CONFIG),
                "--report-format",
                "json",
                "--report-path",
                str(report),
                "--no-banner",
                "--exit-code",
                "0",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if result.returncode != 0:
            print(f"gitleaks exited with status {result.returncode}", file=sys.stderr)
            return 1
        try:
            findings = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            print("gitleaks did not produce a valid JSON report", file=sys.stderr)
            return 1
        if not isinstance(findings, list) or not any(
            isinstance(finding, dict)
            and finding.get("RuleID") == "aws-access-token"
            for finding in findings
        ):
            print("gitleaks did not detect the synthetic AWS key", file=sys.stderr)
            return 1

    print("Gitleaks synthetic-secret detection passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
