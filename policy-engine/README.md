# Security policy gate and remediation

The gate reads the scanner team's consolidated JSON for one build. It returns a process exit code for GitHub Actions and writes an explainable decision for developers. Run the command once per build. Flask can read the resulting JSON without installing the gate or calling Gemini.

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
    K --> L[Actions artifact and Flask summary]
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

## GitHub Actions handoff for Aaditya

Add the following jobs under `jobs` in the main workflow when wiring the pipeline. The existing reusable scanning workflow uploads the artifact `security-report`. Downloading it to `reports` restores `reports/consolidated.json`. Give the deploy job `needs: policy-gate` and use its normal success condition. The upload step runs after both PASS and BLOCK. Keep the gate step's exit code intact.

```yaml
  security-scans:
    needs: build-and-test
    uses: ./.github/workflows/security-scans.yml

  policy-gate:
    runs-on: ubuntu-latest
    needs: security-scans
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - uses: actions/download-artifact@v4
        with:
          name: security-report
          path: reports
      - run: python -m pip install -r policy-engine/requirements.txt
      - name: Evaluate policy
        env:
          GEMINI_API_KEY: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' && secrets.GEMINI_API_KEY || '' }}
        run: python policy-engine/main.py reports/consolidated.json
      - uses: actions/upload-artifact@v4
        if: ${{ !cancelled() && hashFiles('reports/gate.json') != '' }}
        with:
          name: policy-gate-report
          path: reports/gate.json
```

**Scanner handoff to resolve before enabling deployment.** The supplied workflow suppresses scanner failures with `|| true`, and the normalizer accepts absent or unreadable raw files as empty inputs. Schema v1.0 carries no scanner-completion status. A PASS establishes that the supplied findings meet policy. We should make operational failures stop the scanner job, distinguish a tool's findings exit code from its execution errors, and check each raw report before normalization. The workflow references `scanners/gitleaks/.gitleaks.toml`. The supplied file is at `scanners/gitleaks/scanners/gitleaks/scanners/gitleaks/.gitleaks.toml`.

## Flask handoff for Aaditya

For a report view, supply the chosen run's artifact to the Flask process as a read-only file and set `GATE_REPORT_PATH` to its absolute path inside the container. A GitHub runner's filesystem is separate from the Flask container. Aaditya can register a summary route such as this on the existing Flask app. It returns counts and commit metadata without exposing file paths or remediation text.

```python
import json
import os
from pathlib import Path
from flask import jsonify

@app.get("/security-gate")
def security_gate():
    try:
        report = json.loads(Path(os.environ["GATE_REPORT_PATH"]).read_text(encoding="utf-8"))
        decision = report["decision"]
        if report["report_version"] != "1.0" or decision not in ("PASS", "BLOCK"):
            return jsonify(status="unavailable"), 503
        return jsonify(decision=decision, counts=report["counts"],
                       commit=report["pipeline"].get("commit"))
    except (OSError, ValueError, KeyError, TypeError):
        return jsonify(status="unavailable"), 503
```
