# DevSecOps Security Gate

A DevSecOps security gate that integrates application and infrastructure security scanning, normalized security findings, policy evaluation, AI-assisted remediation guidance, and container health validation into a CI/CD pipeline.

The project is designed to identify security vulnerabilities before deployment and prevent applications from progressing when configured security policies are not satisfied.

## Project Overview

The DevSecOps Security Gate automates security validation through GitHub Actions. It combines multiple security scanners, standardizes their findings, evaluates results against a configurable policy, and controls deployment eligibility.

The pipeline integrates:

- Semgrep for static application security testing (SAST).
- Gitleaks for secret detection.
- Trivy for container and dependency vulnerability scanning.
- Checkov for Infrastructure-as-Code security scanning.
- A policy engine for security gate decisions.
- Docker-based application build and health testing.
- Terraform validation for AWS infrastructure.
- GitHub Actions CI/CD.
- AWS OIDC-based deployment integration.
- Optional AI-assisted remediation guidance.

## Repository Structure

| Directory / File | Description |
|---|---|
| `app/` | Flask application and Docker build configuration |
| `scanners/` | Security scanners, finding normalization, and validation |
| `policy-engine/` | Security policy evaluation and gate report generation |
| `ai-triage/` | Remediation guidance and optional Gemini advisory triage |
| `infrastructure/` | Terraform configuration for AWS networking, ECR, ECS, IAM, OIDC, and monitoring |
| `reports/` | Security scan reports and sample consolidated findings |
| `.github/workflows/security-pipeline.yml` | Main CI/CD security pipeline |
| `tests/` | Unit tests, vulnerable fixtures, and clean fixtures |
| `docs/` | Security scanner documentation and findings |

## CI/CD Pipeline

The main GitHub Actions workflow performs the following stages:

1. Validate project files and configuration.
2. Run Python unit tests.
3. Validate Terraform formatting and configuration.
4. Build the application container.
5. Execute the application health check.
6. Run integrated security scanners.
7. Normalize and validate scanner reports.
8. Evaluate the consolidated findings against the security policy.
9. Determine whether deployment is eligible.

The policy engine blocks critical or high severity findings and applies the configured Infrastructure-as-Code severity thresholds.

A failed prerequisite or blocked policy decision prevents deployment.

### Deployment Controls

The AWS ECS deployment job is restricted to an authorized push to the `main` branch after successful validation and a passing policy gate.

Deployment requires the repository variable `ENABLE_ECS_DEPLOY` to be explicitly set to `true`.

The deployment also fails closed unless the ECS service already has positive desired capacity; the workflow never scales the service up. Verify the repository variable and current service capacity with the infrastructure owner before any push or merge to `main`, because an eligible push can publish an image and update ECS.

The deployment workflow uses GitHub Actions OIDC authentication rather than permanent AWS access keys.

The ECS service is configured with a desired task count of zero by default to minimize AWS compute costs. The workflow does not automatically increase ECS service capacity.

A live AWS deployment requires an approved container image, appropriate ECS service capacity, successful AWS authorization, and coordinated deployment testing. The current Terraform security group has no inbound rules and the configuration has no load balancer, so a running task does not provide a public application URL. Public access requires a separately reviewed ingress design and its associated cost/security approval.

## Pipeline Architecture

```mermaid
flowchart TD
    A[Push or Pull Request] --> B[Validate Project]
    B --> C[Python Unit Tests]
    B --> D[Terraform Format and Validate]
    B --> E[Build and Health Test Application]

    E --> F[Semgrep]
    E --> G[Gitleaks]
    E --> H[Trivy]
    E --> I[Checkov]

    F --> J[Normalize and Validate Reports]
    G --> J
    H --> J
    I --> J

    C --> K{Security Policy Gate}
    D --> K
    J --> K

    K -->|PASS| L[Deployment Eligibility Check]
    K -->|BLOCK| M[Stop Deployment]

    L -->|Authorized Main Push| N[AWS OIDC Authentication]
    N --> O[Amazon ECR]
    O --> P[Amazon ECS Deployment]

    L -->|PR or Deployment Disabled| Q[Validation Complete]
```

## Security Scanners

### Semgrep

Performs static application security testing to identify insecure coding patterns and potential application vulnerabilities.

### Gitleaks

Detects hardcoded credentials, API keys, tokens, and other sensitive information in source code.

### Trivy

Scans application dependencies and container images for known vulnerabilities.

### Checkov

Evaluates Terraform and Infrastructure-as-Code configurations against security best practices.

### Finding Normalization

Scanner findings are normalized into a consistent schema so that the policy engine can evaluate severity levels and security conditions uniformly.

## Security Policy Gate

The policy engine evaluates consolidated scanner reports and determines whether the project passes or is blocked.

The normalized severity levels are:

- Critical
- High
- Medium
- Low
- Info

The configured policy blocks critical and high findings and applies Infrastructure-as-Code severity floors.

The project includes vulnerable and clean fixtures to demonstrate the expected behavior:

| Scenario | Expected Result |
|---|---|
| Vulnerable application and infrastructure fixtures | BLOCK |
| Clean application and infrastructure fixtures | PASS |
| Critical or high severity findings | BLOCK |
| Invalid or malformed scanner reports | Fail closed |
| Missing required validation prerequisites | Prevent deployment |

A clean policy result does not necessarily mean that every scanner reports zero findings. It means that the findings satisfy the configured policy thresholds.

## Local Demonstration

### Build and Test the Application

```bash
docker build -t devsecops-sample-app:local ./app

docker run --rm -d \
  -p 8080:8080 \
  --name devsecops-app \
  devsecops-sample-app:local

curl --fail http://localhost:8080/health

docker rm -f devsecops-app
```

The application health endpoint is `/health` and listens on port 8080.

### Install Python Dependencies

```bash
python3 -m pip install \
  -r policy-engine/requirements.txt \
  -r app/src/requirements.txt
```

### Run Unit Tests

```bash
python3 -m unittest discover \
  -s tests/policy-tests \
  -p 'test_*.py' \
  -v
```

### Run the Gitleaks Detection Test

```bash
python3 scripts/test_gitleaks_detection.py
```

### Demonstrate the Vulnerable Fixture

Run the scanners against the vulnerable test fixture and evaluate the report:

```bash
scanners/run_all.sh tests/vulnerable

python3 policy-engine/main.py \
  reports/consolidated.json \
  --offline
```

The vulnerable scenario is expected to produce a blocking policy decision.

### Demonstrate the Clean Fixture

```bash
scanners/run_all.sh tests/clean

python3 policy-engine/main.py \
  reports/consolidated.json \
  --offline
```

The clean scenario is expected to pass the configured security policy.

For additional scanner installation and fixture information, refer to:

- [`scanners/README.md`](scanners/README.md)
- [`tests/README.md`](tests/README.md)
- [`docs/SCANNER-FINDINGS.md`](docs/SCANNER-FINDINGS.md)

## AWS Infrastructure

Terraform is used to manage the AWS deployment infrastructure.

The infrastructure includes:

- Amazon VPC and networking.
- Amazon ECR container registry.
- Amazon ECS Fargate.
- AWS IAM roles and permissions.
- GitHub Actions OIDC integration.
- Amazon CloudWatch logging and monitoring.
- KMS encryption.
- VPC Flow Logs.

The initial ECS desired task count is zero to reduce recurring compute costs.

The infrastructure implementation and security validation are documented in [`infrastructure/README.md`](infrastructure/README.md).

### AWS Deployment Status

Earlier project documentation reports that AWS infrastructure was provisioned. That state and the current GitHub repository variable were not re-verified during this release preparation.

The CI/CD workflow is integrated and its latest main-branch validation run passed. The ECS deployment job was skipped, so no live deployment is claimed.

The following end-to-end runtime validations remain separate from CI validation and must be confirmed by the infrastructure team:

- GitHub Actions OIDC authentication against AWS.
- Container image availability in ECR.
- ECS task execution.
- Runtime application health verification.
- CloudWatch log delivery.
- End-to-end ECS deployment and rollback behavior.

Live AWS deployment is not claimed as completed in this README.

## Latest CI/CD Validation

Main commit `3a6d9adf62de4f4ebea71d2bd5623c039fd94355` passed [GitHub Actions run 48375836389](https://github.com/cypher0909-ping/devsecops-security-gate/actions/runs/48375836389). Project validation, Python tests, Terraform format/validation, container build and health check, security scans, and the policy gate all succeeded. The policy result was `PASS` with 0 blockers and 7 warnings. The ECS deployment job was skipped.

This validates the CI pipeline only. It does not verify current AWS account configuration, OIDC authorization, ECS capacity, image availability, runtime health, or public reachability.

## Security and Cost Considerations

The project incorporates several security and cost-conscious controls:

- Security policy enforcement before deployment.
- OIDC-based AWS authentication.
- Restricted IAM deployment permissions.
- Container image scanning.
- Infrastructure security scanning.
- Container health checks.
- ECS deployment circuit breaker and rollback configuration.
- Zero initial ECS desired task count.
- Avoidance of unnecessary continuously running compute resources.

AWS services including KMS, CloudWatch, ECR storage, public IPv4 addresses, and running Fargate tasks may incur charges.

Live deployment and infrastructure cleanup should be coordinated with the infrastructure owner.

## Conclusion

The DevSecOps Security Gate demonstrates an automated approach to integrating application security, infrastructure security, policy enforcement, and deployment controls into a CI/CD workflow.

The automated pipeline is implemented and its latest main-branch validation runs are successful. The project is designed to prevent deployment when security policy requirements are not met.

Final end-to-end AWS deployment validation and project demonstration remain subject to team coordination and authorization.

