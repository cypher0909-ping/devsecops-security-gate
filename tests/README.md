# Test Fixtures

Intentionally vulnerable examples and their clean counterparts, used to prove the
scanners detect what they should (and stay quiet when they should).

> The files under `vulnerable/` contain deliberate flaws and FAKE credentials.
> They exist only to be scanned. Do not deploy or reuse them.

## vulnerable/

| Path | Triggers | Demonstrates |
|------|----------|--------------|
| `app/vuln_app.py` | Semgrep | Command injection, `eval`, unsafe deserialization, weak hash, Flask debug |
| `secrets/config.py` | Gitleaks | Hardcoded AWS key, Slack token, DB password (demo Test 2) |
| `deps/requirements.txt` | Trivy | Old packages with known CVEs |
| `deps/Dockerfile` | Trivy | Outdated base image, runs as root |
| `terraform/main.tf` | Checkov | Public-read S3 bucket, open security group, unencrypted EBS |

## clean/

Secure versions of the same files — the "clean deployment" (Test 1) and
"remediated deployment" (Test 3) scenarios. Scanners should report no
critical/high findings here.

| Path | Secure version of |
|------|-------------------|
| `app/clean_app.py` | `vulnerable/app/vuln_app.py` |
| `deps/requirements.txt` | `vulnerable/deps/requirements.txt` |
| `terraform/main.tf` | `vulnerable/terraform/main.tf` |

## How detection is demonstrated

```bash
scanners/run_all.sh tests/vulnerable   # BLOCK: source/IaC findings
scanners/run_all.sh tests/clean        # evaluates current app image and clean source/IaC
python3 scripts/test_gitleaks_detection.py  # real scanner detection of a disposable synthetic key
```

The vulnerable secret fixture is allowlisted during the full-repository scan,
and `run_all.sh` scans the built application image rather than the vulnerable
dependency fixture. The disposable-key smoke test proves the installed
Gitleaks binary detects a secret without checking any credential into the
repository. Pre-generated vulnerable and clean policy inputs are in
`reports/samples/`.
