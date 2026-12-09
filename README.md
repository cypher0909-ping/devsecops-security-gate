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
Python tests and Terraform format/validation checks must also pass before the
policy job can complete. The policy blocks critical or high findings and applies
the configured IaC severity floors in `policy-engine/policy.json`. A blocked or
failed prerequisite prevents deployment. The OIDC-protected ECS deployment job
is eligible only for a `push` to `main` after policy PASS when the repository
variable `ENABLE_ECS_DEPLOY` is set to the exact string `true`. Pull request and
feature-branch runs do not deploy.

The current repository variable value is `true`; it must be changed to `false`
or unset until live deployment is authorized by the repository owner. Enabling
deployment requires separate authorization and review of the role permissions
and ECS service capacity.

The latest complete main validation is run
[47687953432](https://github.com/cypher0909-ping/devsecops-security-gate/actions/runs/47687953432)
on commit `24040604544f9cd0c36f178540313b24b623322d`. All validation, build,
security-scan, and policy jobs succeeded; Policy Gate reported PASS with 0
blockers and 7 warnings. Deploy to ECS was skipped, so this run does not
validate a live AWS deployment. The earlier main run
[47687566875](https://github.com/cypher0909-ping/devsecops-security-gate/actions/runs/47687566875)
was canceled by the repository owner at the cancellation request noted in the
conversation; it was not a successful validation. An earlier complete run
after switching from Debian slim to Alpine ([run 47681561021](https://github.com/cypher0909-ping/devsecops-security-gate/actions/runs/47681561021))
also passed policy with 0 blockers and 7 warnings. The earlier Debian-based
image run ([run 47681253918](https://github.com/cypher0909-ping/devsecops-security-gate/actions/runs/47681253918))
was blocked by 86 Trivy OS-package findings (2 critical, 84 high); the Alpine
run resolved those blocking findings without changing policy. AWS account,
role trust, and live permissions must be verified by an authorized owner
before enabling deployment.

```mermaid
flowchart LR
    A[Push or Pull Request] --> B[Validate Files]
    B --> C[Build and Health Test]
    C --> D[Semgrep, Gitleaks, Trivy, Checkov]
    D --> E[Normalize and Validate Report]
    E --> F{Policy Gate}
    B --> U[Python Unit Tests]
    B --> T[Terraform Format and Validate]
    U --> F
    T --> F
    F -->|PASS on opted-in main push| G[OIDC-gated ECS deployment]
    F -->|PASS on PR or feature branch| I[Gate Report]
    F -->|BLOCK| H[Stop before deployment]
```

Workflow runs are serialized per pull request or branch without cancelling an
active deployment. The application container runs Gunicorn as a non-root user
and serves its health endpoint at `/health` on port 8080.
The ECS service's Terraform default desired count is zero to avoid running
Fargate task charges. Before publishing the image to ECR or updating the ECS
service, deployment checks the service's desired capacity and fails closed if
it is zero. CI does not change the desired count. Positive desired capacity is
required to proceed with deployment and to perform ECS task health
verification.

## Local demonstration

```bash
docker build -t devsecops-sample-app:local ./app
docker run --rm -d -p 8080:8080 --name devsecops-app devsecops-sample-app:local
curl --fail http://localhost:8080/health
docker rm -f devsecops-app

python3 -m pip install -r policy-engine/requirements.txt -r app/src/requirements.txt
python3 -m unittest discover -s tests/policy-tests -p 'test_*.py' -v

# CI also runs a real Gitleaks synthetic-secret smoke test after installing it.
python3 scripts/test_gitleaks_detection.py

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

