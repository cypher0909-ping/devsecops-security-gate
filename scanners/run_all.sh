#!/usr/bin/env bash
#
# run_all.sh — run all four scanners and produce the one consolidated report
# the policy engine consumes.
#
# Usage:
#   scanners/run_all.sh [TARGET_DIR]
# TARGET_DIR defaults to the repo root (".").
#
# Outputs:
#   reports/raw/{semgrep,gitleaks,trivy,checkov}.json   (native)
#   reports/consolidated.json                           (normalized, for the gate)
#
# Scanner execution or report-format errors fail this script. Findings are
# reported for the central policy engine, which owns the pass/block decision.

set -euo pipefail
TARGET="${1:-.}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"   # repo root
cd "$HERE"
mkdir -p reports/raw

echo ">> [1/4] Semgrep (SAST)"
semgrep --config scanners/semgrep/semgrep.yml "$TARGET" \
  --json --quiet --no-error --output reports/raw/semgrep.json

echo ">> [2/4] Gitleaks (secrets)"
gitleaks dir . \
  --config scanners/gitleaks/.gitleaks.toml \
  --report-format json --report-path reports/raw/gitleaks.json \
  --no-banner --exit-code 0

echo ">> [3/4] Build application image for Trivy"
docker build --tag devsecops-sample-app:scan ./app

echo ">> [4/4] Trivy (application image)"
trivy image devsecops-sample-app:scan \
  --config scanners/trivy/trivy.yaml \
  --format json --output reports/raw/trivy.json

echo ">> Checkov (IaC / Terraform)"
set +e
checkov -d "$TARGET" --framework terraform -o json --compact \
  > reports/raw/checkov.json
checkov_status=$?
set -e
python3 scanners/common/validate_checkov.py \
  "$checkov_status" reports/raw/checkov.json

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
