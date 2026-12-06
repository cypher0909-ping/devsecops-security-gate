# DevSecOps Security Gate

A complete CI security gate that combines application and infrastructure
scanning, normalized findings, policy evaluation, AI-assisted remediation,
and a Docker health check.

## Repository layout

- `app/` — Flask application and container build definition.
- `scanners/` — Semgrep, Trivy, Gitleaks, Checkov, normalization and validation.
- `policy-engine/` — block/warn policy evaluation and gate report generation.
- `ai-triage/` — local remediation and optional Gemini advisory triage.
- `infrastructure/` — Terraform for AWS networking, ECR, ECS, IAM, OIDC and observability.
- `reports/` — generated security reports.
- `.github/workflows/security-pipeline.yml` — build, scan and policy gate pipeline.
- `tests/` — vulnerable and clean examples, plus policy tests.

## Pipeline behavior

The main workflow builds the application, runs a container health check, invokes
the reusable scanner workflow, and evaluates `reports/consolidated.json`.
The policy blocks critical or high findings and blocks enforced IaC secrets
according to `policy-engine/policy.json`. A blocked gate prevents downstream
deployment jobs. The repository does not contain an authorized ECS deployment
step and does not deploy or modify AWS resources.

```mermaid
flowchart LR
    A[Push or Pull Request] --> B[Validate Files]
    B --> C[Build and Health Test]
    C --> D[Semgrep, Gitleaks, Trivy, Checkov]
    D --> E[Normalize and Validate Report]
    E --> F{Policy Gate}
    F -->|PASS| G[Gate Report; no AWS change]
    F -->|BLOCK| H[Stop before deployment]
```

## Local demonstration

```bash
docker build -t devsecops-sample-app:local ./app
docker run --rm -d -p 8080:8080 --name devsecops-app devsecops-sample-app:local
curl --fail http://localhost:8080/health
docker rm -f devsecops-app

python3 -m unittest discover -s tests/policy-tests -p 'test_*.py' -v

# Vulnerable fixture: scanner report then policy result (run after tools are installed)
scanners/run_all.sh tests/vulnerable
python3 policy-engine/main.py reports/consolidated.json --offline

# Clean fixture: should pass
scanners/run_all.sh tests/clean
python3 policy-engine/main.py reports/consolidated.json --offline
```

For scanner installation and fixture details, see
[`scanners/README.md`](scanners/README.md),
[`tests/README.md`](tests/README.md), and
[`docs/SCANNER-FINDINGS.md`](docs/SCANNER-FINDINGS.md).

