#!/usr/bin/env python3
"""Remove credential-bearing fields before a native Gitleaks report is archived."""

import json
import os
import sys
import tempfile
from pathlib import Path

SENSITIVE_FIELDS = ("Match", "Secret")


def redact(path):
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(document, list) or any(
        not isinstance(row, dict) for row in document
    ):
        raise ValueError("Gitleaks report must be a JSON array of finding objects")

    sanitized = []
    for row in document:
        sanitized.append({
            key: value for key, value in row.items()
            if key not in SENSITIVE_FIELDS
        })

    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            json.dump(sanitized, stream, indent=2, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    if len(sys.argv) != 2:
        print("usage: redact_gitleaks_report.py <report.json>", file=sys.stderr)
        return 2
    try:
        redact(Path(sys.argv[1]))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"cannot redact Gitleaks report: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
