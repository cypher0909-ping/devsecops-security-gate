#!/usr/bin/env python3
"""Verify that an exported Docker image artifact is tied to the expected commit."""

import hashlib
import json
import re
import sys
from pathlib import Path


def verify(expected_tag, directory):
    artifact_dir = Path(directory)
    archive = artifact_dir / "devsecops-app.tar"
    metadata_path = artifact_dir / "image-metadata.json"
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        hasher = hashlib.sha256()
        with archive.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"image artifact is missing or invalid: {exc}") from exc

    if not isinstance(metadata, dict):
        raise ValueError("image artifact metadata must be an object")
    if metadata.get("image_tag") != expected_tag:
        raise ValueError("image artifact tag does not match the current commit")
    if metadata.get("archive_sha256") != digest:
        raise ValueError("image artifact digest does not match its metadata")
    if not isinstance(metadata.get("image_id"), str) or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", metadata["image_id"]
    ):
        raise ValueError("image artifact metadata has an invalid Docker image ID")
    return digest


def main():
    if len(sys.argv) != 3:
        print("usage: verify_image_artifact.py <commit-sha> <artifact-dir>", file=sys.stderr)
        return 2
    try:
        digest = verify(sys.argv[1], sys.argv[2])
    except (ValueError, RecursionError) as exc:
        print(f"[image-artifact] ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"[image-artifact] verified tag {sys.argv[1]} archive sha256:{digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
