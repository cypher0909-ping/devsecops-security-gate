#!/usr/bin/env bash
#
# run_all.sh — run all four scanners against a target and produce the one
# consolidated report the policy engine consumes. This is the exact sequence
# the GitHub Actions `security-scans` job runs; you can also run it locally.
#
# Usage:
#   scanners/run_all.sh [TARGET_DIR]
# TARGET_DIR defaults to the repo root (".").
#
# Outputs:
#   reports/raw/{semgrep,gitleaks,trivy,checkov}.json   (native)
#   reports/consolidated.json                           (normalized, for the gate)
#
# NOTE: this never fails the build itself. Each scanner is run in "report" mode
# and the deploy decision is made later by the policy engine from
# reports/consolidated.json.

set -u
TARGET="${1:-.}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"   # repo root
cd "$HERE"
mkdir -p reports/raw

echo ">> [1/4] Semgrep (SAST)"
semgrep --config scanners/semgrep/semgrep.yml "$TARGET" \
  --json --quiet --output reports/raw/semgrep.json || true

echo ">> [2/4] Gitleaks (secrets)"
gitleaks dir "$TARGET" \
  --config scanners/gitleaks/.gitleaks.toml \
  --report-format json --report-path reports/raw/gitleaks.json \
  --no-banner --exit-code 0 || true

echo ">> [3/4] Trivy (dependencies + images)"
trivy fs "$TARGET" --config scanners/trivy/trivy.yaml \
  --output reports/raw/trivy.json || true

echo ">> [4/4] Checkov (IaC / Terraform)"
checkov -d "$TARGET" --framework terraform -o json --compact --quiet \
  > reports/raw/checkov.json 2>/dev/null || true

echo ">> Normalizing into reports/consolidated.json"
python3 scanners/common/normalize.py \
  --semgrep  reports/raw/semgrep.json \
  --gitleaks reports/raw/gitleaks.json \
  --trivy    reports/raw/trivy.json \
  --checkov  reports/raw/checkov.json \
  --out      reports/consolidated.json

echo ">> Validating report against the schema"
python3 scanners/common/validate_report.py reports/consolidated.json

echo ">> Done. The policy engine reads reports/consolidated.json."
