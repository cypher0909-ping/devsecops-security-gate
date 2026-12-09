#!/usr/bin/env python3
"""Fail closed unless an ECS service has positive desired capacity."""

import argparse
import json
import sys
from pathlib import Path


def verify_capacity(document):
    if not isinstance(document, dict):
        raise ValueError("ECS service capacity response must be an object")

    for key in ("desiredCount", "runningCount", "pendingCount"):
        if not isinstance(document.get(key), int) or document[key] < 0:
            raise ValueError(
                f"ECS capacity verification failed: invalid or missing {key}"
            )

    desired = document["desiredCount"]
    if desired == 0:
        raise ValueError(
            "Deployment blocked: ECS desiredCount is zero; "
            "enable capacity before deploying"
        )
    return desired


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capacity_json", type=Path)
    args = parser.parse_args(argv)

    try:
        document = json.loads(args.capacity_json.read_text(encoding="utf-8"))
        desired = verify_capacity(document)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ECS capacity verification failed: {exc}", file=sys.stderr)
        return 2

    print(
        "ECS capacity verified: "
        f"desiredCount={desired} "
        f"runningCount={document['runningCount']} "
        f"pendingCount={document['pendingCount']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
