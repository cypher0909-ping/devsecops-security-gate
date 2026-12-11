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
| Metric | Initial Scan | After Remediation | Before IAM Update | Latest Scan |
|---|---:|---:|---:|---:|
| Passed | 49 | 69 | 66 | 59 |
| Failed | 7 | 0 | 0 | 0 |
| Skipped | 0 | 1 | 1 | 1 |

Six of the seven original security findings were remediated. The latest scan, performed using Checkov version 3.4.14 across all 12 Terraform files, reported 59 passing checks, zero failures, and one documented security exception (CKV_AWS_333).

The reason for the variation in evaluated check counts between scans has not been established. No new failures were reported in the latest scan.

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

Only use the following command after the infrastructure owner confirms that this checkout is connected to the correct, current Terraform state and has approved any proposed changes. Do not run `terraform apply` from an empty or unrelated state: it can create duplicate resources or incur AWS charges.

```bash
terraform apply
```

Provisioning infrastructure is separate from releasing the application image. The CI deployment workflow does not run Terraform.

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

The separate deployment job is eligible only for a push to `main` when the repository variable `ENABLE_ECS_DEPLOY` is set to `true`, following successful application build and health checks, Python tests, Terraform checks, scanner report validation, and a passing security policy gate. OIDC permission is scoped to the deployment job:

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

The job also requires the existing ECS service to have `desiredCount > 0` before it publishes the image. If capacity is zero, it stops without publishing or changing the service. It never scales the service up, and Terraform's default desired count remains zero.

For an authorized application release, first have the infrastructure owner verify the AWS account, OIDC trust and IAM permissions, existing Terraform state, ECR/ECS resources, service capacity, and expected costs. Then verify the repository variable and policy requirements. Only after explicit authorization should a change be pushed or merged to `main`: an eligible main-branch push triggers the deployment automatically. The job publishes the CI-tested image, updates the task definition/service, waits for stability, and checks container health.

The current Terraform configuration has no inbound application security-group rules and no load balancer. A successful ECS health check therefore does not imply a public URL. Exposing the application requires an independently reviewed ingress design (for example, an approved load balancer), corresponding Terraform/IAM/security changes, and cost approval.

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

This is a historical project-status snapshot, not a live AWS inventory. Resource state, repository settings, and runtime behavior were not re-verified during this release preparation; confirm them with the infrastructure owner before deployment.

| Component | Status |
|---|---|
| Terraform infrastructure configuration | Provisioned and applied successfully |
| VPC and network configuration | Provisioned; subnets, security groups, and routing verified |
| ECR repository | Provisioned; encryption, scanning, immutability, and lifecycle policy verified |
| ECS cluster and service | Provisioned; service active with zero desired tasks |
| IAM roles and policies | Provisioned; restricted ECS task verification permissions added successfully through Terraform; effective workflow authorization pending testing |
| GitHub Actions OIDC | Live trust policy verified; workflow authentication pending testing |
| KMS encryption | Provisioned; ECR and CloudWatch encryption configuration verified |
| CloudWatch logging | Log group, retention, encryption, and ECS logging configuration verified |
| VPC flow logging | Provisioned; runtime log delivery not yet verified |
| Checkov security validation | 59 passed, 0 failed, 1 documented exception |
| CI/CD security gate integration | Implemented; passing pipeline reported by CI/CD lead |
| ECS deployment workflow | Implemented; end-to-end AWS execution pending |
| ECS container health check | Configuration verified for `/health` on port 8080; runtime health verification pending |
| ECS task definition | Revision 4 registered successfully |
| Deployment circuit breaker | Enabled |
| Automatic rollback | Enabled; runtime behavior not yet tested |
| Main workflow deployment opt-in | Previously reported as enabled; verify the current repository variable before any main-branch push |
| ECR image availability | Repository empty at latest AWS verification |
| AWS application deployment | Pending coordinated execution |
| Running application verification | Pending |
| End-to-end ECS deployment testing | Pending coordinated testing |

The initial repository audit evaluated Terraform configuration through static infrastructure security scanning. Earlier project notes report AWS CLI verification of the provisioned ECS service, task definition, ECR repository, IAM trust and deployment policies, CloudWatch configuration, subnets, security groups, and routing. Those live resources were not re-verified for this release preparation.

Earlier project notes reported the security pipeline passing and `ENABLE_ECS_DEPLOY` set to `true`. The current repository variable value must be verified before an eligible push to `main`.

Historical workflow run 47687566875 was explicitly cancelled by the repository owner to prevent deployment and does not represent a completed CI result.

End-to-end AWS deployment remains untested. Deployment execution must be coordinated between the infrastructure and CI/CD leads after reviewing outstanding IAM permissions, image availability, and ECS service capacity.


### Deployment IAM Permissions

The GitHub Actions deployment role has been updated to include the read-only permissions required for ECS task verification:

- `ecs:ListTasks`, restricted to the project ECS cluster through an IAM condition.
- `ecs:DescribeTasks`, restricted to task resources within the project ECS cluster.

The IAM policy update was successfully applied through Terraform, with zero resources added, one resource changed, and zero resources destroyed.

Existing ECR permissions, ECS service permissions, IAM PassRole restrictions, and repository-specific OIDC trust remain unchanged.

The live AWS policy verification confirmed the DescribeTasks permission. Final confirmation of ListTasks and effective GitHub Actions authorization remain pending.

The Terraform default for `desired_count` is zero, and the deployment workflow does not automatically change service capacity.

Before coordinated deployment testing, confirm the ECR repository exists and the deployment role can publish to it. The workflow builds, publishes, and registers the CI-tested image; an image does not need to be preloaded or referenced by the prior task definition.

Earlier project notes state the desired count remains zero pending coordinated testing. Verify the live service capacity and coordinate any increase to one with the infrastructure owner; the deployment workflow itself never changes desired capacity.

## Recorded Infrastructure Scan Results

These are historical scan snapshots from separate runs; the differing totals are not directly comparable and should not be treated as a current scan result.

| Result | Count |
|---|---:|
| Passed | 59 |
| Failed | 0 |
| Skipped | 1 |
| Total | 60 |
### ECS Application Configuration

- AWS Region: `us-east-1`
- ECS Cluster: `devsecops-cluster`
- ECS Service: `devsecops-service`
- Task Definition: `devsecops-task:4`
- Container Name: `devsecops-app`
- Launch Type: AWS Fargate
- CPU: 256 CPU units (0.25 vCPU)
- Memory: 512 MiB
- Container Port: 8080
- Network Mode: `awsvpc`
- Initial Desired Task Count: 0

### Container Health Check

The ECS task definition includes a container-level health check using Python's built-in HTTP library, eliminating the need for additional container dependencies.

| Parameter | Configuration |
|---|---|
| Protocol | HTTP |
| Port | 8080 |
| Endpoint | `/health` |
| Expected HTTP Status | 200 OK |
| Interval | 30 seconds |
| Timeout | 5 seconds |
| Retries | 3 |
| Start Period | 60 seconds |

The current application's `/health` endpoint returns `{"status":"OK"}`. The ECS health check verifies the HTTP 200 status; it does not validate the response body.

### Deployment Reliability

The ECS deployment circuit breaker and automatic rollback are enabled. These settings allow ECS to detect unsuccessful deployments and roll back to a previously completed deployment when available.

### Final Infrastructure Security Scan

Terraform infrastructure was evaluated using Checkov version 3.4.14.

| Result | Count |
|---|---:|
| Passed | 66 |
| Failed | 0 |
| Skipped | 1 |
| Total | 67 |

### Deployment Readiness Status

Earlier project notes report that AWS infrastructure was provisioned and that the ECS service referenced task definition revision 4, including port 8080 and the `/health` container health check. These live details have not been independently re-verified during this release preparation.

Earlier project notes state the desired task count remains zero pending coordinated deployment testing, and that infrastructure provisioning and IAM policy updates are complete. These live details have not been independently re-verified. Remaining deployment validation includes effective GitHub Actions authorization, ECS task execution, application health, and CloudWatch log delivery.

Remaining integration validation includes:

- GitHub Actions OIDC authentication.
- Docker image upload to Amazon ECR.
- Registration and deployment of the application task definition.
- Successful ECS Fargate task execution.
- Application health endpoint verification.
- CloudWatch log delivery.
- End-to-end security gate and deployment workflow testing.
