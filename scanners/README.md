# Security Scanning Workstream

Owner: Najiyah Dorsey (Security Scanning Lead)

This directory implements the four security scanners for the DevSecOps Security
Gate and normalizes their output into a single report the policy engine reads.

## What each scanner covers

| Scanner  | Catches | Scans | Native format |
|----------|---------|-------|---------------|
| **Semgrep**  | Insecure code patterns (SAST) — command injection, eval, unsafe deserialization, weak crypto, Flask debug | `app/` source, any Python | `{"results":[...]}` |
| **Gitleaks** | Hardcoded secrets — AWS keys, tokens, passwords, DB strings | repository working tree; documented fake demo secrets are allowlisted | JSON array |
| **Trivy**    | Known CVEs in dependencies and container images | built application image | `{"Results":[{"Vulnerabilities":[...]}]}` |
| **Checkov**  | Infrastructure misconfigurations (IaC) — public S3, open security groups, unencrypted volumes | `*.tf` Terraform | `{"results":{"failed_checks":[...]}}` |

The four tools together cover the four places a vulnerability enters this
pipeline: the code, the secrets, the dependencies/images, and the cloud
infrastructure.

The CI pipeline builds and health-tests the application image once, exports it
with its commit tag, archive digest, and Docker image ID, then passes that same
artifact to Trivy and the post-policy deployment job. Neither scanning nor
deployment rebuilds the image.

## The key idea: one normalized report

Every scanner emits a different JSON shape. Instead of making the policy engine
understand all four, this workstream converts them into **one** schema
([`common/findings.schema.json`](./common/findings.schema.json)) and writes a
single file, `reports/consolidated.json`. The policy engine reads only that
file. See [`common/CONTRACT.md`](./common/CONTRACT.md) — that is the interface to
agree on with the policy-engine owner (Yihui).

```
semgrep.json  ─┐
gitleaks.json ─┤
trivy.json    ─┼─▶ normalize.py ─▶ reports/consolidated.json ─▶ policy engine
checkov.json  ─┘        (adds summary counts + stable ids + normalized severity)
```

## Layout

```
scanners/
  common/
    findings.schema.json   # the normalized schema (source of truth)
    normalize.py           # converts all four native outputs -> schema
    validate_report.py     # checks a report against the schema
    CONTRACT.md            # interface doc for the policy engine
  semgrep/semgrep.yml      # local SAST ruleset (no registry dependency)
  gitleaks/.gitleaks.toml  # secret rules + fixture allowlist
  trivy/trivy.yaml         # dependency/image scan config
  checkov/.checkov.yaml    # Terraform scan config
  run_all.sh               # run all four + normalize (same steps as CI)
```

## How to run

Everything at once (local):

```bash
scanners/run_all.sh .                    # scan the repo
# -> reports/consolidated.json
```

Each scanner on its own:

```bash
# Semgrep (SAST)
semgrep --config scanners/semgrep/semgrep.yml app/ --json --output reports/raw/semgrep.json

# Gitleaks (secrets)
gitleaks dir . --config scanners/gitleaks/.gitleaks.toml \
  --report-format json --report-path reports/raw/gitleaks.json --exit-code 0

# Trivy (built application image, as in CI)
docker build -t devsecops-sample-app:scan ./app
trivy image devsecops-sample-app:scan --config scanners/trivy/trivy.yaml \
  --format json --output reports/raw/trivy.json

# Checkov (Terraform)
checkov -d infrastructure/ --framework terraform -o json > reports/raw/checkov.json
```

Scanner execution errors fail the scan job; findings are passed to the central
policy gate. Checkov's finding exit is accepted only when its JSON report
contains failed checks. Normalization requires all four native JSON files,
rejects malformed or unexpected structures, and accepts valid empty results
(such as `[]` for Gitleaks or empty `results` arrays).

The consolidated report uses stable finding fingerprints. Exact duplicate IDs
are collapsed and their occurrence count is retained; conflicting records with
the same ID fail normalization. CI archives the native scanner reports as
evidence, but removes Gitleaks `Match` and `Secret` values first. The normalized
Gitleaks record retains rule, file, line, and fingerprint without storing the
credential itself.

CI also runs `python3 scripts/test_gitleaks_detection.py`, which writes a
disposable synthetic AWS key outside the repository and verifies the installed
Gitleaks binary detects it. The fixture is deleted after the test.

Then normalize and validate:

```bash
python3 scanners/common/normalize.py \
  --semgrep reports/raw/semgrep.json --gitleaks reports/raw/gitleaks.json \
  --trivy reports/raw/trivy.json --checkov reports/raw/checkov.json \
  --out reports/consolidated.json
python3 scanners/common/validate_report.py reports/consolidated.json
```

## Installing the tools

```bash
pip install semgrep checkov jsonschema
# Trivy:
curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
# Gitleaks:
curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz | tar -xz -C /usr/local/bin gitleaks
```

On Apple Silicon (local dev), use the `arm64` Gitleaks asset and `brew install
trivy gitleaks`. In CI everything runs on `ubuntu-latest` (x86), so the commands
above are what the pipeline uses.

## How this maps to the demo scenarios

| Demo test | Fixture | Scanner that fires | Result |
|-----------|---------|--------------------|--------|
| 1 — Clean deployment | `tests/clean/` | fixture reports / policy tests | PASS |
| 2 — Hardcoded AWS key | disposable synthetic key | Gitleaks real-binary smoke test | Detection verified |
| 3 — Remediated | `tests/clean/` | clean scanner sample / policy tests | PASS |
| Extra — Vulnerable dependencies | `tests/vulnerable/deps/` | pre-generated Trivy sample | BLOCK |
| Extra — Terraform misconfig | `tests/vulnerable/terraform/main.tf` | Checkov fixture / policy sample | BLOCK |

Pre-generated outputs for all of these are in
[`reports/samples/`](../reports/samples/) — see
[`docs/SCANNER-FINDINGS.md`](../docs/SCANNER-FINDINGS.md) for the full findings
and severity breakdown. `run_all.sh` scans the full repository for secrets and
the built application image with Trivy; its target argument only selects the
Semgrep and Checkov directory. The vulnerable fixture secrets are allowlisted
in the repository scan and should not be used to claim live Gitleaks findings.

## Note on the sample Trivy report

The Semgrep, Gitleaks, and Checkov sample reports are real tool output. The Trivy
sample (`reports/samples/trivy.native.json`) was produced offline in Trivy's
exact JSON schema using real published CVEs for the pinned versions in
`tests/vulnerable/deps/requirements.txt`, because the build environment blocked
Trivy's binary and vulnerability database. The GitHub Actions run produces live
Trivy output; the normalizer parses both identically.
