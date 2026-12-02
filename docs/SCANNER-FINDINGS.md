# Scanner Findings and Severity Levels

Owner: Najiyah Dorsey (Security Scanning Lead)

This documents what each scanner detects, how severities are assigned, and the
findings produced against the test fixtures. The numbers below are from real
runs of Semgrep, Gitleaks, and Checkov, plus a schema-accurate Trivy sample (see
note at the end).

## Severity levels

The gate uses five normalized levels. Every scanner's native rating is mapped to
one of these so the policy engine has a single vocabulary to threshold against.

| Level | Meaning | Typical examples |
|-------|---------|------------------|
| **critical** | Direct, exploitable compromise. Should block deployment. | Leaked AWS credentials, RCE-class CVE, arbitrary code execution |
| **high** | Serious weakness, likely exploitable. Should block. | Command injection, `eval`, sandbox escape, credential-leaking CVE |
| **medium** | Real weakness, harder to exploit or lower impact. Warn, usually don't block. | Weak hashing, ReDoS, IaC best-practice gaps |
| **low** | Minor or defense-in-depth. | Informational hardening |
| **info** | No direct security impact / unknown. | Unrated CVEs |

### How each scanner maps to these levels

| Scanner | Native rating | Normalized to |
|---------|---------------|---------------|
| Semgrep | `ERROR` / `WARNING` / `INFO` | high / medium / low |
| Gitleaks | (none — secrets have no rating) | **critical** (any committed secret) |
| Trivy | `CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN` | same, lowercased; `UNKNOWN` → info |
| Checkov | (null in the community edition) | **medium** by default |

Two deliberate choices worth being able to explain in the presentation:

- **Secrets are always critical.** A committed credential is an immediate
  compromise regardless of the tool's own confidence, so Gitleaks findings are
  pinned to critical. This is what makes demo Test 2 (hardcoded AWS key) block.
- **Checkov defaults to medium.** The community edition of Checkov does not emit
  a severity, so findings default to medium. The policy engine can elevate
  specific checks (for example, treat `CKV_AWS_20`, public-read S3, as high) by
  `rule_id` — the scanner output stays truthful about what the tool reported, and
  enforcement stays the policy engine's job.

## Findings against the vulnerable fixtures

Totals from `reports/samples/consolidated.vulnerable.json`: **38 findings — 7
critical, 10 high, 21 medium.**

### Semgrep — 7 findings (4 high, 3 medium)
Target: `tests/vulnerable/app/vuln_app.py`

| Rule | Issue | Severity |
|------|-------|----------|
| `python-os-system-injection` | `os.system()` on user input (command injection) | high |
| `python-subprocess-shell-true` | `subprocess` with `shell=True` | high |
| `python-eval-exec` | `eval()` on user input | high |
| `python-insecure-deserialization` | `pickle.loads()` on untrusted data | high |
| `python-yaml-unsafe-load` | `yaml.load()` without `SafeLoader` | medium |
| `python-weak-hash-md5` | MD5 used for password hashing | medium |
| `python-flask-debug-true` | Flask `debug=True` | medium |

### Gitleaks — 4 findings (all critical)
Target: `tests/vulnerable/secrets/config.py`

| Rule | Secret | Severity |
|------|--------|----------|
| `aws-access-token` | Hardcoded AWS access key | critical |
| `generic-api-key` | AWS secret access key | critical |
| `generic-db-connection-string` | Postgres URL with inline password | critical |
| `slack-bot-token` | Slack bot token | critical |

### Trivy — 11 findings (3 critical, 6 high, 2 medium)
Target: `tests/vulnerable/deps/requirements.txt`

| CVE | Package | Severity | Fixed in |
|-----|---------|----------|----------|
| CVE-2020-14343 | PyYAML 3.13 | critical | 5.4 |
| CVE-2020-1747 | PyYAML 3.13 | critical | 5.3.1 |
| CVE-2020-36242 | cryptography 2.3 | critical | 3.3.2 |
| CVE-2018-18074 | requests 2.19.1 | high | 2.20.0 |
| CVE-2021-33503 | urllib3 1.24.1 | high | 1.26.5 |
| CVE-2019-11324 | urllib3 1.24.1 | high | 1.24.2 |
| CVE-2019-10906 | Jinja2 2.10 | high | 2.10.1 |
| CVE-2023-25577 | Werkzeug 0.14.1 | high | 2.2.3 |
| CVE-2018-1000656 | Flask 0.12.2 | high | 0.12.3 |
| CVE-2019-11236 | urllib3 1.24.1 | medium | 1.24.3 |
| CVE-2020-28493 | Jinja2 2.10 | medium | 2.11.3 |

### Checkov — 16 findings (all medium)
Target: `tests/vulnerable/terraform/main.tf`. Selected checks:

| Check | Resource | Issue |
|-------|----------|-------|
| `CKV_AWS_20` | `aws_s3_bucket.public` | S3 ACL allows public READ |
| `CKV_AWS_24` | `aws_security_group.wide_open` | Ingress from `0.0.0.0/0` |
| `CKV_AWS_260` | `aws_security_group.wide_open` | Ingress from `0.0.0.0/0` on port 80/all |
| `CKV_AWS_3` | `aws_ebs_volume.data` | EBS volume not encrypted |
| `CKV2_AWS_6` | `aws_s3_bucket.public` | No public-access block |
| `CKV_AWS_18` | `aws_s3_bucket.public` | No access logging |
| …plus 10 more S3/SG/EBS hardening checks | | |

## Findings against the clean fixtures

Totals from `reports/samples/consolidated.clean.json`: **6 findings — 0 critical,
0 high, 6 medium.** Semgrep, Gitleaks, and Trivy report nothing; Checkov reports
6 low-value best-practice items (access logging, lifecycle, cross-region
replication, event notifications, CMK-vs-SSE, SG attachment).

This is the point to make in the demo: **"clean" means no critical or high
findings, not literally zero.** With the gate set to block on critical/high (and
any secret), the clean scenario passes while the vulnerable scenario blocks.

## Gate decision preview

Using a simple rule — block on any critical, any high, or any secret:

| Scenario | critical | high | medium | secrets | Decision |
|----------|---------:|-----:|-------:|--------:|:--------:|
| Vulnerable | 7 | 10 | 21 | 4 | **BLOCK** |
| Clean | 0 | 0 | 6 | 0 | **PASS** |

The final thresholds are the policy engine's to set; this shows the scanner
output supports a clean pass/fail split.

## Note on the Trivy numbers

Semgrep, Gitleaks, and Checkov findings above are from live tool runs. The Trivy
findings use real published CVEs for the pinned package versions, rendered in
Trivy's exact JSON schema, because the build environment blocked Trivy's binary
and CVE database. Exact counts can shift slightly when the live GitHub Actions
run queries the current Trivy database (new CVEs get added over time); the
normalization and severity mapping are unaffected.
