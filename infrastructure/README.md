# AWS Infrastructure & Deployment

## Overview

The AWS infrastructure component of the DevSecOps Security Gate project provides a cloud environment for deploying containerized applications following successful security validation through a CI/CD pipeline.

Terraform is used to provision infrastructure in a reproducible, consistent, and security-conscious manner. The implementation integrates container services, identity management, network security, encryption, and centralized monitoring.

## Infrastructure Architecture

The intended deployment workflow is:

```mermaid
flowchart TD
    A[GitHub Repository] --> B[GitHub Actions CI/CD]
    B --> C[Security Scanners]
    C --> D{Security Policy Gate}
    D -->|Fail| E[Block Deployment]
    D -->|Pass| F[AWS OIDC Authentication]
    F --> G[Amazon ECR]
    G --> H[Amazon ECS Fargate]
    H --> I[Amazon CloudWatch]
```

| AWS Service | Purpose |
|---|---|
| Amazon VPC | Dedicated network environment |
| Amazon ECR | Container image storage |
| Amazon ECS Fargate | Serverless container execution |
| AWS IAM | Identity and access management |
| AWS KMS | Encryption key management |
| Amazon CloudWatch | Application logging and monitoring |
| VPC Flow Logs | Network traffic visibility |
| GitHub Actions OIDC | Federated deployment authentication |
| Internet Gateway | Outbound network connectivity |

## Terraform File Structure

| File | Description |
|---|---|
| `main.tf` | Terraform and AWS provider configuration |
| `variables.tf` | Infrastructure configuration parameters |
| `outputs.tf` | Deployment resource outputs |
| `networking.tf` | VPC, subnets, routing, and security groups |
| `ecr.tf` | Container registry and lifecycle policy |
| `ecs.tf` | ECS cluster, task definition, and service |
| `iam.tf` | ECS execution and application IAM roles |
| `oidc.tf` | GitHub Actions identity provider and role |
| `github_permissions.tf` | CI/CD deployment permissions |
| `cloudwatch.tf` | Application logging configuration |
| `kms.tf` | Encryption key and access policy |
| `flow_logs.tf` | VPC flow logging and IAM permissions |
| `.gitignore` | Exclusion of sensitive and generated files |
| `.terraform.lock.hcl` | Provider dependency lock file |

## Infrastructure Configuration

| Parameter | Value |
|---|---|
| AWS Region | us-east-1 |
| VPC CIDR | 10.0.0.0/16 |
| Subnet 1 | 10.0.1.0/24 |
| Subnet 2 | 10.0.2.0/24 |
| ECR Repository | devsecops-app |
| ECS Cluster | devsecops-cluster |
| ECS Service | devsecops-service |
| ECS Task Definition Family | devsecops-task |
| Container Name | devsecops-app |
| Container Port | 8080 |
| Task CPU | 256 CPU units |
| Task Memory | 512 MiB |
| Launch Type | Fargate |
| Initial Desired Task Count | 0 |
| CloudWatch Log Group | /ecs/devsecops-app |
| Log Retention | 365 days |

The initial ECS desired task count is set to zero to minimize compute costs before deployment testing.

## Security Controls

### Identity and Access Management

- Separate IAM roles for ECS execution, application permissions, GitHub Actions deployment, and VPC flow logging.
- Resource-scoped deployment permissions where supported by AWS.
- Restricted IAM PassRole permissions.
- Repository- and branch-specific OIDC trust policy.
- Temporary AWS credentials instead of permanent access keys in GitHub Actions.

### Container Registry Security

- KMS encryption at rest.
- Automatic image scanning on push.
- Immutable image tags.
- Lifecycle policy retaining the latest 10 images.

### Network Security

- Dedicated VPC across two Availability Zones.
- No inbound connections permitted by the application security group.
- Outbound traffic restricted to HTTPS.
- Restricted default VPC security group.
- VPC flow logging for accepted and rejected traffic.

### Encryption and Monitoring

- Customer-managed KMS encryption for CloudWatch application and VPC flow logs.
- Automatic KMS key rotation.
- CloudWatch log retention of 365 days.
- ECS Container Insights enabled.
- Restricted CloudWatch access to the designated encryption key.

## Infrastructure Security Validation

Checkov was used to identify security misconfigurations in the Terraform infrastructure.

### Scan Command

```bash
python -m checkov.main -d . --framework terraform --compact
```

### Scan Results

| Metric | Initial Scan | Final Scan |
|---|---:|---:|
| Passed | 49 | 69 |
| Failed | 7 | 0 |
| Skipped | 0 | 1 |

Six of the seven original security findings were remediated. Additional security resources increased the total number of evaluated checks.

### Security Findings

| Check ID | Security Control | Status |
|---|---|---|
| CKV_AWS_158 | CloudWatch KMS encryption | Remediated |
| CKV_AWS_338 | CloudWatch log retention | Remediated |
| CKV_AWS_136 | ECR KMS encryption | Remediated |
| CKV_AWS_394 | Availability Zone identification | Remediated |
| CKV2_AWS_11 | VPC flow logging | Remediated |
| CKV2_AWS_12 | Default security group restrictions | Remediated |
| CKV_AWS_333 | ECS public IP assignment | Documented exception |

## Documented Security Exception

**Control:** CKV_AWS_333

**Affected Resource:** Amazon ECS Fargate service

**Finding:** ECS tasks are configured to receive public IP addresses.

**Justification:** Deploying ECS tasks in private subnets requires additional outbound connectivity infrastructure, such as a NAT Gateway or appropriate VPC endpoints. These resources introduce recurring costs that are not currently justified for the temporary academic environment.

**Security Implications:** Public IP assignment introduces potential network exposure compared with private subnet deployment. Residual risk remains despite restrictive security group rules.

**Compensating Controls:**

- No inbound traffic permitted.
- Outbound traffic restricted to HTTPS.
- Restricted default security group.
- VPC flow logging enabled.
- Centralized monitoring.
- Restricted IAM permissions.

**Recommended Production Remediation:** Deploy ECS tasks in private subnets, disable public IP assignment, and provide required connectivity through NAT Gateways or appropriately configured VPC endpoints.

**Exception Scope:** Temporary academic environment, subject to project requirements and team approval. Reevaluate before any production deployment.

This exception represents a documented security and cost trade-off rather than full compliance with all Checkov controls.

## Deployment Instructions

### Prerequisites

- Terraform
- AWS CLI
- Authorized AWS account access
- Appropriate IAM permissions
- Python and Checkov

Run the following commands from the `infrastructure` directory.

### 1. Verify AWS Authentication

```bash
aws sts get-caller-identity
```

### 2. Initialize Terraform

```bash
terraform init
```

### 3. Format and Validate

```bash
terraform fmt
terraform validate
```

### 4. Run Security Scan

```bash
python -m checkov.main -d . --framework terraform --compact
```

### 5. Review Infrastructure Changes

```bash
terraform plan
```

### 6. Provision Infrastructure

```bash
terraform apply
```

### 7. Retrieve Deployment Outputs

```bash
terraform output
```

These commands are provided for authorized infrastructure management. Existing resources must be managed using their associated Terraform state to avoid duplicate provisioning.

## CI/CD Integration

The current GitHub Actions workflow runs Terraform formatting and validation
without configuring an AWS backend or calling AWS. It runs `terraform fmt
-check`, initializes with `-backend=false`, and runs `terraform validate`; it
does not apply infrastructure changes.

The separate deployment job is eligible only for a push to `main` after the
application build and health check, Python tests, Terraform checks, scanner
report validation, and policy PASS. OIDC permission is scoped to that job:

```yaml
permissions:
  id-token: write
  contents: read
```

The configured deployment process is:

1. Build the containerized application.
2. Execute security scanners.
3. Evaluate the security policy gate.
4. Authenticate to AWS through OIDC.
5. Push the approved image to Amazon ECR.
6. Register an updated ECS task definition.
7. Update the ECS service.
8. Verify deployment stability and application logging.

Unique image tags must be used because ECR tag immutability is enabled.

The ECS desired task count must be increased for deployment testing. Terraform and CI/CD changes must be coordinated to prevent unintended changes to application image versions or service scaling.

## Cost Management

The infrastructure incorporates the following cost-conscious decisions:

- Serverless ECS Fargate without dedicated EC2 instances.
- Initial ECS desired task count of zero.
- ECR image lifecycle management.
- Shared KMS key for application and network logs.
- Avoidance of continuously running NAT Gateways.
- Infrastructure cleanup after project completion.

KMS, CloudWatch, ECR storage, public IPv4 addresses, and running Fargate tasks may incur AWS charges.

## Infrastructure Cleanup

After the project demonstration and evidence collection are complete, review the destruction plan:

```bash
terraform plan -destroy
```

Following team approval:

```bash
terraform destroy
```

Remaining container images may need to be removed before ECR repository deletion.

Terraform state files must be retained securely until infrastructure cleanup is complete. State files and AWS credentials must not be committed to GitHub.

## Implementation Status

| Component | Status |
|---|---|
| Terraform infrastructure configuration | Present; CI validates without AWS |
| VPC and network configuration | Defined in Terraform; live state unverified |
| ECR repository | Defined in Terraform; live state unverified |
| ECS cluster and service | Defined in Terraform; live state unverified |
| IAM roles and policies | Defined in Terraform; effective permissions unverified |
| GitHub Actions OIDC | Trust configuration defined; live role unverified |
| KMS encryption | Defined in Terraform; live state unverified |
| CloudWatch logging | Defined in Terraform; live state unverified |
| VPC flow logging | Defined in Terraform; live state unverified |
| Checkov security validation | Complete with one documented exception |
| CI/CD security gate integration | Implemented |
| Code-only ECS deployment workflow | Implemented; not executed |
| ECS container health check | Implemented for `/health` on port 8080 |
| Local WSGI health validation | Gunicorn routes tested locally; Docker image build unavailable |
| Main workflow deployment opt-in | Disabled unless `ENABLE_ECS_DEPLOY` equals the exact string `true` |
| Latest main run 47687566875 | Explicitly cancelled by owner to prevent deployment; not a completed CI result |
| AWS deployment execution | Not performed; requires separate authorization |
| Running application verification | Not verified in AWS |
| End-to-end ECS deployment testing | Pending authorization |

Terraform configuration has been evaluated through static infrastructure
security scanning. This audit did not verify AWS resources, state, role trust,
or effective permissions. A complete run after the Alpine base-image change
passed policy with zero blockers and seven warnings, but predates the current
Gunicorn startup change. Run 47687566875 was explicitly cancelled by the
repository owner to prevent deployment, so it is not a completed CI result.
End-to-end ECS deployment remains untested and requires explicit authorization.

The workflow does not deploy unless the repository variable
`ENABLE_ECS_DEPLOY` is set to the exact string `true`. The variable is currently
unset; setting it requires explicit AWS authorization after reviewing the
deployment role permissions and ensuring the service has running capacity.

### Deployment IAM permissions requiring owner review

The deployment health-verification step calls `ecs:ListTasks` and
`ecs:DescribeTasks`. These actions are not present in the current
`infrastructure/github_permissions.tf` policy. An authorized IAM owner must
review and grant the required actions to the deployment role in account
`653240455492` before enabling deployment; this repository does not change the
IAM policy for that purpose. The workflow also uses its existing declared ECR
push, ECS task-definition registration, ECS service update, and `iam:PassRole`
permissions. The target role trust and effective permissions have not been
verified against AWS.

The OIDC trust policy is restricted to this repository's `main` ref and
`sts.amazonaws.com`; `id-token: write` is limited to the deployment job. The
workflow checks the assumed account before ECR/ECS calls. ECR image actions are
scoped to the configured repository, and `iam:PassRole` is limited to the two
ECS task roles with `iam:PassedToService = ecs-tasks.amazonaws.com`. ECS task
definition registration and description currently use `Resource = "*"`, and
should be reviewed for family-level scoping before enabling deployment.

The workflow registers task-definition revisions directly with the ECS API,
does not pass through Terraform's default tags, and does not update Terraform
state. A later Terraform apply using the default `image_tag = "initial"` could
restore that image reference. Reconcile CI-created revisions with Terraform
state and tagging before future applies; this audit does not broaden IAM
permissions.

The Terraform default for `desired_count` is zero, and the deployment workflow
does not change service capacity. Before an authorized main-branch deployment,
an owner must ensure the existing service has at least one desired task; with
zero tasks, the post-deployment health check has nothing to verify. This audit
does not alter that cost-sensitive setting.
