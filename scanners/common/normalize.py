#!/usr/bin/env python3
"""
normalize.py — Scanner output normalizer for the DevSecOps Security Gate.

Owner: Najiyah Dorsey (Security Scanning Lead)
Consumed by: the central policy engine (Security Policy & AI Lead)

WHAT THIS DOES
--------------
Each of the four scanners emits its own, incompatible JSON format:

    Semgrep  -> {"results": [...]}            (SAST)
    Gitleaks -> [ {...}, {...} ]              (secrets)
    Trivy    -> {"Results": [{"Vulnerabilities": [...]}]}  (deps / images)
    Checkov  -> {"results": {"failed_checks": [...]}}      (IaC / Terraform)

This script reads whichever native reports exist and merges them into ONE
consolidated report that follows scanners/common/findings.schema.json. The
policy engine only ever has to understand that single shape.

USAGE
-----
    python3 normalize.py \
        --semgrep  reports/raw/semgrep.json \
        --gitleaks reports/raw/gitleaks.json \
        --trivy    reports/raw/trivy.json \
        --checkov  reports/raw/checkov.json \
        --out      reports/consolidated.json

All four --<scanner> reports are required. A valid scanner report with no
findings is accepted; a missing, malformed, or unexpected native report fails
normalization rather than silently reducing coverage. Pipeline metadata is read
from the environment (GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_REF_NAME,
GITHUB_RUN_ID) when present.
"""

import argparse
import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"

# Normalized severity ladder, most severe first. The policy engine relies on
# this exact vocabulary.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _finding_id(scanner, rule_id, file_, line, extra=""):
    """Stable 16-char fingerprint so the same issue keeps the same id across runs."""
    basis = f"{scanner}|{rule_id}|{file_}|{line}|{extra}"
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


def _as_list(value):
    """Scanners are inconsistent about str-vs-list (e.g. Semgrep cwe). Coerce to list."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _load(path, scanner):
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            text = fh.read().strip()
        if not text:
            raise ValueError("report is empty")
        data = json.loads(text)
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        raise ValueError(f"{scanner} report {path}: {exc}") from exc

    validate_native_report(scanner, data, path)
    return data


def validate_native_report(scanner, data, path):
    """Reject missing scanner output or invalid native structures."""
    valid = False
    if scanner == "semgrep":
        valid = (
            isinstance(data, dict)
            and isinstance(data.get("results"), list)
            and isinstance(data.get("errors", []), list)
            and not data.get("errors", [])
        )
    elif scanner == "gitleaks":
        valid = isinstance(data, list) and all(isinstance(row, dict) for row in data)
    elif scanner == "trivy":
        valid = (
            isinstance(data, dict)
            and (data.get("Results") is None or isinstance(data.get("Results"), list))
            and all(
                isinstance(result, dict)
                and (
                    result.get("Vulnerabilities") is None
                    or isinstance(result.get("Vulnerabilities"), list)
                )
                for result in (data.get("Results") or [])
            )
        )
    elif scanner == "checkov":
        blocks = data if isinstance(data, list) else [data]
        valid = bool(blocks) and all(
            isinstance(block, dict)
            and isinstance(block.get("results"), dict)
            and isinstance(block["results"].get("failed_checks"), list)
            and (
                block.get("summary") is None
                or (
                    isinstance(block.get("summary"), dict)
                    and isinstance(block["summary"].get("parsing_errors", 0), int)
                    and block["summary"].get("parsing_errors", 0) == 0
                )
            )
            for block in blocks
        )
    if not valid:
        raise ValueError(f"{scanner} report {path} has an invalid native format")


# --------------------------------------------------------------------------- #
# Per-scanner parsers  (native format -> list[finding dict])
# --------------------------------------------------------------------------- #
def parse_semgrep(data):
    """Semgrep JSON: ERROR->high, WARNING->medium, INFO->low."""
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    conf_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    findings = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        path = r.get("path", "unknown")
        start = r.get("start") or {}
        end = r.get("end") or {}
        line = start.get("line")
        raw_sev = extra.get("severity", "INFO")
        findings.append({
            "id": _finding_id(
                "semgrep",
                r.get("check_id", ""),
                path,
                line,
                f"columns:{start.get('col')}:{end.get('col')}",
            ),
            "scanner": "semgrep",
            "category": "sast",
            "rule_id": r.get("check_id", "unknown"),
            "title": (meta.get("shortDescription")
                      or (r.get("check_id", "").split(".")[-1])
                      or "SAST finding"),
            "description": extra.get("message", ""),
            "severity": sev_map.get(raw_sev, "low"),
            "confidence": conf_map.get(str(meta.get("confidence", "")).upper(), "unknown"),
            "location": {
                "file": path,
                "start_line": line,
                "end_line": (r.get("end") or {}).get("line"),
                "resource": None,
            },
            "metadata": {
                "cwe": _as_list(meta.get("cwe")),
                "owasp": _as_list(meta.get("owasp")),
                "references": _as_list(meta.get("references")),
            },
            "remediation": (extra.get("fix")
                            or meta.get("fix")
                            or "Review the flagged code and apply the secure pattern."),
            "raw_severity": raw_sev,
        })
    return findings


def parse_gitleaks(data):
    """Gitleaks JSON is a flat list. A committed secret is always treated as critical."""
    findings = []
    for r in (data or []):
        path = r.get("File", "unknown")
        line = r.get("StartLine")
        rule = r.get("RuleID", "secret")
        findings.append({
            "id": _finding_id("gitleaks", rule, path, line, r.get("Fingerprint", "")),
            "scanner": "gitleaks",
            "category": "secret",
            "rule_id": rule,
            "title": r.get("Description", "Hardcoded secret detected"),
            "description": (
                f"A secret matching rule '{rule}' was found in {path}. "
                "Committed credentials must be rotated, not just removed."
            ),
            "severity": "critical",
            "confidence": "high",
            "location": {
                "file": path,
                "start_line": line,
                "end_line": r.get("EndLine"),
                "resource": None,
            },
            "metadata": {
                "entropy": r.get("Entropy"),
                "fingerprint": r.get("Fingerprint"),
                "references": [],
            },
            "remediation": "Remove the secret, rotate the credential at its source, and load it from a secret manager / CI secret instead.",
            "raw_severity": None,
        })
    return findings


def parse_trivy(data):
    """Trivy JSON: Severity maps straight down, UNKNOWN->info. Covers deps and images."""
    sev_map = {
        "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
        "LOW": "low", "UNKNOWN": "info",
    }
    findings = []
    for result in (data or {}).get("Results", []) or []:
        target = result.get("Target", "unknown")
        for v in result.get("Vulnerabilities", []) or []:
            raw_sev = (v.get("Severity") or "UNKNOWN").upper()
            pkg = v.get("PkgName")
            vid = v.get("VulnerabilityID", "CVE-UNKNOWN")
            findings.append({
                "id": _finding_id("trivy", vid, target, pkg),
                "scanner": "trivy",
                "category": "vulnerability",
                "rule_id": vid,
                "title": v.get("Title") or f"{pkg}: {vid}",
                "description": v.get("Description", "")[:600],
                "severity": sev_map.get(raw_sev, "info"),
                "confidence": "high",
                "location": {
                    "file": target,
                    "start_line": None,
                    "end_line": None,
                    "resource": pkg,
                },
                "metadata": {
                    "cve": [vid] if vid.startswith("CVE") else [],
                    "cwe": _as_list(v.get("CweIDs")),
                    "package": pkg,
                    "installed_version": v.get("InstalledVersion"),
                    "fixed_version": v.get("FixedVersion"),
                    "references": _as_list(v.get("PrimaryURL")),
                },
                "remediation": (
                    f"Upgrade {pkg} to {v.get('FixedVersion')}."
                    if v.get("FixedVersion")
                    else f"No fixed version yet for {pkg}; monitor and mitigate."
                ),
                "raw_severity": raw_sev,
            })
    return findings


def parse_checkov(data):
    """Checkov JSON. Community edition leaves severity null -> default to medium.

    Checkov emits a single object for one framework, or a LIST of objects when
    several frameworks run. Handle both.
    """
    sev_map = {
        "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low",
    }
    blocks = data if isinstance(data, list) else [data]
    findings = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        results = block.get("results", {}) or {}
        for c in results.get("failed_checks", []) or []:
            path = c.get("file_path", "unknown")
            line_range = c.get("file_line_range") or [None, None]
            raw_sev = c.get("severity")
            findings.append({
                "id": _finding_id("checkov", c.get("check_id", ""), path, line_range[0],
                                  c.get("resource", "")),
                "scanner": "checkov",
                "category": "iac",
                "rule_id": c.get("check_id", "unknown"),
                "title": c.get("check_name", "IaC misconfiguration"),
                "description": (
                    f"Terraform resource '{c.get('resource', '?')}' failed check "
                    f"{c.get('check_id', '?')}."
                ),
                # Community Checkov has no severity; default medium and let the
                # policy engine / AI-triage elevate specific CKV ids if needed.
                "severity": sev_map.get(str(raw_sev).upper(), "medium"),
                "confidence": "high",
                "location": {
                    "file": path,
                    "start_line": line_range[0],
                    "end_line": line_range[1],
                    "resource": c.get("resource"),
                },
                "metadata": {
                    "framework": block.get("check_type"),
                    "references": _as_list(c.get("guideline")),
                },
                "remediation": c.get("guideline") or "Apply the secure Terraform configuration for this resource.",
                "raw_severity": raw_sev,
            })
    return findings


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #
def deduplicate_findings(findings):
    """Collapse identical stable IDs without hiding conflicting evidence."""
    unique = {}
    occurrences = {}
    for finding in findings:
        finding_id = finding["id"]
        if finding_id not in unique:
            unique[finding_id] = copy.deepcopy(finding)
            occurrences[finding_id] = 1
            continue

        existing = copy.deepcopy(unique[finding_id])
        existing_metadata = existing.get("metadata")
        if isinstance(existing_metadata, dict):
            existing_metadata.pop("duplicate_count", None)
        if existing != finding:
            raise ValueError(
                f"conflicting evidence for duplicate finding id {finding_id}"
            )
        occurrences[finding_id] += 1

    for finding_id, count in occurrences.items():
        if count > 1:
            metadata = unique[finding_id].setdefault("metadata", {})
            if not isinstance(metadata, dict):
                raise ValueError(f"invalid metadata for finding id {finding_id}")
            metadata["duplicate_count"] = count
    return list(unique.values())


def build_report(findings):
    findings = deduplicate_findings(findings)
    by_sev = {s: 0 for s in SEVERITY_ORDER}
    by_scanner = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_scanner[f["scanner"]] = by_scanner.get(f["scanner"], 0) + 1

    # Sort most-severe first so a human (and the AI-triage) sees the worst first.
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))

    return {
        "schema_version": SCHEMA_VERSION,
        "pipeline": {
            "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
            "commit": os.environ.get("GITHUB_SHA", "local"),
            "branch": os.environ.get("GITHUB_REF_NAME", "local"),
            "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "summary": {
            "total": len(findings),
            "by_severity": by_sev,
            "by_scanner": by_scanner,
        },
        "findings": findings,
    }


def main():
    ap = argparse.ArgumentParser(description="Normalize scanner outputs into the common findings schema.")
    ap.add_argument("--semgrep", required=True)
    ap.add_argument("--gitleaks", required=True)
    ap.add_argument("--trivy", required=True)
    ap.add_argument("--checkov", required=True)
    ap.add_argument("--out", default="consolidated.json")
    args = ap.parse_args()

    try:
        semgrep = _load(args.semgrep, "semgrep")
        gitleaks = _load(args.gitleaks, "gitleaks")
        trivy = _load(args.trivy, "trivy")
        checkov = _load(args.checkov, "checkov")
    except ValueError as exc:
        print(f"[normalize] ERROR: {exc}", file=sys.stderr)
        return 2

    findings = []
    findings += parse_semgrep(semgrep)
    findings += parse_gitleaks(gitleaks)
    findings += parse_trivy(trivy)
    findings += parse_checkov(checkov)

    try:
        report = build_report(findings)
    except ValueError as exc:
        print(f"[normalize] ERROR: {exc}", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    s = report["summary"]
    print(f"[normalize] {s['total']} findings -> {args.out}")
    print(f"[normalize] by severity: {s['by_severity']}")
    print(f"[normalize] by scanner:  {s['by_scanner']}")


if __name__ == "__main__":
    sys.exit(main())
