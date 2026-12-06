# Security policy gate and remediation

The gate reads the scanner team's consolidated JSON for one build. It returns a process exit code for GitHub Actions and writes an explainable decision for developers. Run the command once per build. The sample Flask app currently serves its root and health endpoints; it does not load or expose gate artifacts.

```mermaid
flowchart TD
    A[Semgrep, Gitleaks, Trivy, Checkov] --> B[Normalized scanner report]
    B --> C{Schema and counts valid?}
    C -->|No| D[ERROR - stop deployment]
    C -->|Yes| E[Apply severity floors and threshold]
    E --> F{Any blocking findings?}
    F -->|Yes| G[BLOCK - stop deployment]
    F -->|No| H[PASS - eligible for deployment]
    E --> I[Prioritized findings]
    I --> J[Local guidance or optional Gemini advice]
    G --> K[Gate report]
    H --> K
    J --> K
    K --> L[Actions artifact]
```

## Run from the repository root

Use Python 3.12, matching the scanner workflow. Run these commands in an activated virtual environment.

```sh
python -m pip install -r policy-engine/requirements.txt
python policy-engine/main.py reports/samples/consolidated.clean.json --offline
python -m unittest discover -s tests/policy-tests -v
```

For a live scanner artifact, run `python policy-engine/main.py reports/consolidated.json`. The default output is `reports/gate.json`. Use `--output PATH` to retain separate runs and `--policy PATH` to evaluate a different policy.

| Exit | Decision | Meaning for the pipeline |
|---|---|---|
| 0 | PASS | No finding reaches the blocking threshold. Deployment can proceed. |
| 1 | BLOCK | At least one finding reaches the threshold. Retain the report and skip deployment. |
| 2 | ERROR | Input, policy, or output failed. Stop deployment and inspect the diagnostic. |

Only exit 0 authorizes the next job. An input or policy error produces a fresh error report if the output is writable. An output failure is reported on stderr. Use the current process exit status and a run-specific artifact to avoid relying on a report from a previous invocation.

## Policy and report contract

The default `block_at` in [policy.json](policy.json) is `high`. Critical and high block. Medium, low, and info produce nonblocking warnings. Checkov rules `CKV_AWS_20` and `CKV_AWS_57` have a severity floor of high for public-read and public-write S3 ACLs. A missing public-access-block configuration alone retains its scanner severity. The gate applies the floor only to the named rule and scanner, preserves any higher rating, and checks the summary counts against the findings. [Scanner severity guide](../docs/SCANNER-FINDINGS.md) · [Checkov Terraform index](https://www.checkov.io/5.Policy%20Index/terraform.html)

| Field in `gate.json` | Consumer |
|---|---|
| `report_version`, `decision` | Contract version `1.0` and the enforcement result |
| `pipeline`, `policy` | Source run metadata and the exact policy used |
| `counts.block`, `counts.warn` | Number of blocking and nonblocking findings |
| `findings[]` | Scanner fields including ID, rule, location and original severity, plus `effective_severity`, `action`, and `reason`. Sorted by effective severity. |
| `triage.recommendations[]` | Advice joined to findings by zero-based `index` within this report. Includes `finding_id`, `urgency`, `guidance`, and `source`. |
| `error` | Diagnostic on ERROR. Only version, decision, and error are present in that case. |

Input uses the existing [scanner contract](../scanners/common/CONTRACT.md) and [JSON Schema](../scanners/common/findings.schema.json). The included clean sample passes with six medium warnings. The vulnerable sample blocks with 18 blockers and 20 warnings, including a public-read S3 finding raised from medium to high.

## Gemini and offline operation

The decision is computed before the advisory module runs. Without `GEMINI_API_KEY`, or with `--offline`, every finding receives scanner guidance or a category-specific local suggestion. With a key, one HTTPS request covers up to the first 12 findings in effective-severity order. Additional findings keep local guidance. Gemini receives row numbers, scanner names, categories, effective severities and recognized CVE or Checkov IDs. File paths, source snippets, raw scanner output and free-text findings stay local.

`triage.status` is `offline` when no request was needed, `gemini` when valid guidance was accepted, or `fallback` when the API, model selection or response failed. Each accepted suggestion contains urgency and a proposed fix for developer review. The default model is `gemini-3.5-flash-lite`. Set `GEMINI_MODEL` to change it. [Gemini model catalog](https://ai.google.dev/gemini-api/docs/models) · [Gemini REST API](https://ai.google.dev/api/generate-content)

## GitHub Actions integration

The current workflow builds and health-checks the image once, exports it as a
commit-tagged artifact, and scans that exact artifact. The scanner job validates
all native reports, normalizes and schema-checks the consolidated report, then
redacts `Match` and `Secret` fields from the archived Gitleaks JSON while
retaining rule, location, and fingerprint evidence. Identical finding IDs are
collapsed with an occurrence count; conflicting records sharing an ID fail
normalization.

Python unit tests and Terraform `fmt`/`validate` run as required prerequisites
of policy evaluation. Workflow concurrency is serialized by PR or branch and
does not cancel active deployments. A separate OIDC-protected job can deploy
only on a push to `main` after policy PASS. CI does not apply Terraform.

The output is a CI artifact, not an endpoint in the sample Flask app. No AWS
deployment is performed by local tests; an authorized owner must verify the
configured account, OIDC trust, and effective IAM permissions before a main
push is allowed to deploy.
