# Terraform Drift Detection & Alerting Platform on AWS

A Go-based Terraform drift detection platform that compares the infrastructure described in Terraform state with live AWS resources. It identifies configuration differences, stores scan reports, and sends notifications when drift is detected.

The platform supports on-demand scans and scheduled scans using Amazon ECS Fargate and EventBridge Scheduler.

## Project Overview

Infrastructure can change outside Terraform through manual console edits, scripts, or other automation. These changes can cause the actual AWS environment to differ from the configuration recorded in Terraform state.

This project helps identify those differences by:

- Reading Terraform state from a local file or Amazon S3.
- Discovering supported resources in AWS.
- Comparing expected and actual resource configurations.
- Detecting missing resources, extra resources, attribute changes, and tag changes.
- Assigning severity levels to detected findings.
- Persisting scan results in SQLite.
- Archiving scan reports in Amazon S3.
- Sending notifications through Amazon SNS.
- Providing best-effort change attribution using AWS CloudTrail.
- Running scheduled scans and low-severity digest notifications.

## Architecture

```mermaid
flowchart TD
    A[Terraform State in S3] --> B[Go Drift Scanner]
    C[AWS Resource APIs] --> B
    B --> D[Drift Comparison Engine]
    D --> E[Drift Report]
    E --> F[SQLite Database]
    E --> G[Amazon S3 Report Archive]
    E --> H[Amazon SNS Alerts]
    I[AWS CloudTrail] --> H
    J[EventBridge Scheduler] --> K[ECS Fargate Task]
    K --> B
    J --> L[Daily Digest Task]
    L --> H
    M[GitHub Actions] --> N[Tests and Docker Build]
    N --> O[Trivy Image Scan]
    O --> P[Amazon ECR]
    P --> K
```

## Technology Stack

| Area | Technology |
|---|---|
| Application language | Go |
| CLI framework | Cobra |
| Infrastructure as Code | Terraform |
| Cloud provider | Amazon Web Services |
| Compute | Amazon ECS Fargate |
| Container registry | Amazon ECR |
| Object storage | Amazon S3 |
| Notifications | Amazon SNS |
| Change attribution | AWS CloudTrail |
| Scheduling | Amazon EventBridge Scheduler |
| Local persistence | SQLite |
| Containerization | Docker |
| CI/CD | GitHub Actions |
| Container security scanning | Trivy |

## Supported AWS Resources

The scanner currently supports discovery and comparison for:

- EC2 instances
- VPCs
- Subnets
- Security groups
- S3 resources

Resource support is actively being expanded. Unsupported Terraform resource types are reported separately rather than being treated as successfully compared.

**Current known limitation:** The project's test environment has seven unsupported resource types, including IAM role-related resources, internet gateways, routes, route tables, and route table associations. A scan reporting zero drift does not mean every resource in the Terraform state was checked.

## Drift Detection

The comparison engine identifies several types of differences:

| Finding type | Description |
|---|---|
| Missing resource | A resource exists in Terraform state but was not discovered in AWS |
| Extra resource | A supported resource is discovered in AWS but is not present in the expected state |
| Attribute change | A supported resource attribute differs |
| Tag change | Resource tags differ from the expected values |

### Severity levels

Findings are assigned severity levels to help prioritize investigation.

- **Critical:** Missing resources.
- **High:** Security group ingress changes that expose access to `0.0.0.0/0`.
- **Warning:** Other attribute changes and extra resources.
- **Low:** Tag changes.

These are the current application rules; they can be extended as additional resource types and security checks are implemented.

## AWS Deployment

The production deployment uses the following AWS components:

- Amazon ECS Fargate to run the scanner as a container task.
- Amazon ECR to store the Docker image.
- Amazon S3 to store Terraform state and archived reports.
- Amazon SNS to deliver email notifications.
- AWS CloudTrail for best-effort event attribution.
- EventBridge Scheduler to launch recurring scan and digest tasks.
- IAM task and execution roles to grant the required permissions.

The scanner is deployed as scheduled ECS tasks rather than a continuously running ECS service.

### Scheduled execution

The configured schedules are:

| Schedule | Frequency |
|---|---|
| Drift scan | Every 12 hours |
| Low-severity digest | Daily at 09:00 Asia/Kolkata |

The digest sends eligible pending low-severity findings that have not already been sent.

### Notifications and attribution

High-priority drift notifications are sent through Amazon SNS when alerting is enabled.

CloudTrail attribution is best-effort. If no matching event is found within the configured lookback period, the notification reports that attribution is pending instead of inventing an actor.

## Repository Structure

```text
terraform-drift-detector/
├── .github/
│   └── workflows/
│       └── ci.yml
├── cmd/
│   ├── drift-server/
│   │   └── main.go
│   └── driftctl/
│       └── main.go
├── configs/
│   └── driftctl.yaml
├── infra/
│   ├── .terraform.lock.hcl
│   ├── ec2.tf
│   ├── iam_ec2.tf
│   ├── main.tf
│   ├── outputs.tf
│   ├── provider.tf
│   ├── security_groups.tf
│   └── variables.tf
├── internal/
│   ├── alerts/
│   │   ├── cloudtrail.go
│   │   ├── manager.go
│   │   ├── manager_test.go
│   │   ├── s3_store.go
│   │   ├── sns.go
│   │   ├── state.go
│   │   └── state_test.go
│   ├── api/
│   │   └── server.go
│   ├── archive/
│   │   └── s3.go
│   ├── config/
│   │   └── config.go
│   ├── drift/
│   │   ├── engine.go
│   │   └── engine_test.go
│   ├── model/
│   │   └── resource.go
│   ├── output/
│   │   └── format.go
│   ├── providers/
│   │   ├── aws/
│   │   │   ├── aws.go
│   │   │   ├── fetch_ec2.go
│   │   │   └── fetch_s3.go
│   │   └── provider.go
│   ├── scan/
│   │   ├── scanner.go
│   │   └── scanner_test.go
│   ├── scheduler/
│   │   └── scheduler.go
│   ├── state/
│   │   ├── extractor.go
│   │   ├── extractor_test.go
│   │   ├── reader.go
│   │   └── s3.go
│   └── store/
│       ├── sqlite.go
│       └── store.go
├── testdata/
│   └── state/
│       └── sample.tfstate
├── web/
│   ├── index.html
│   └── static/
│       ├── app.js
│       └── style.css
├── .dockerignore
├── .gitignore
├── Dockerfile
├── LICENSE
├── Makefile
├── README.md
├── config.example.yaml
├── go.mod
└── go.sum
```
## Prerequisites

For local development:
- Go 1.24 or later
- Git
- Docker Desktop (optional, for container builds)
- Terraform (for the infrastructure examples)
- AWS CLI (for AWS integration)
- An AWS account with appropriately scoped permissions for the resources being scanned

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/Shamee-tech/terraform-drift-detector.git
cd terraform-drift-detector
```

### 2. Prepare the example configuration

Copy the example configuration:

**PowerShell:**

```powershell
Copy-Item .\config.example.yaml .\config.aws.yaml
```

**Linux/macOS:**

```bash
cp config.example.yaml config.aws.yaml
```

Edit `config.aws.yaml` and replace the example S3 bucket and other placeholders with your own settings.

Keep production configuration files out of Git. The repository's `.gitignore` excludes `config.aws.yaml`.

### 3. Build the application

```bash
go build ./...
```

Or use the Makefile:

```bash
make build
```

### 4. Run tests

```bash
go test ./...
```

### 5. Run a local sample scan

The repository includes a sample Terraform state file for local testing.

```bash
go run ./cmd/driftctl scan --state testdata/state/sample.tfstate --provider aws --skip-cloud
```

The `--skip-cloud` option is useful for testing state processing without making live AWS API calls.

## CLI Usage

The CLI provides commands for scanning, viewing reports, managing workspaces, managing schedules, and sending digest notifications.

### Scan a workspace

```powershell
.\driftctl.exe --config .\config.aws.yaml scan --workspace prod --output json
```

### Scan using a local state file

```powershell
.\driftctl.exe scan --state .\path\to\terraform.tfstate --provider aws --skip-cloud
```

### View command help

```powershell
.\driftctl.exe --help
.\driftctl.exe scan --help
.\driftctl.exe report --help
.\driftctl.exe workspace --help
.\driftctl.exe schedule --help
.\driftctl.exe digest --help
```

The CLI returns a non-zero exit code when drift findings are detected. In scheduled ECS tasks, an exit code of `1` can therefore indicate detected drift rather than an application crash. Check the report and CloudWatch logs to distinguish findings from runtime errors.

## Docker

Build the image after preparing `config.aws.yaml`:

```bash
docker build -t drift-detector:local .
```

Check the CLI:

```bash
docker run --rm drift-detector:local --help
```

Inspect the configuration packaged into the image:

```bash
docker run --rm --entrypoint cat drift-detector:local /app/config.aws.yaml
```

Run a configured workspace scan:

```bash
docker run --rm drift-detector:local --config /app/config.aws.yaml scan --workspace prod --output json
```

For live AWS access, provide AWS credentials through an appropriate AWS credential mechanism or run the container in an AWS environment with an IAM task role. Do not place long-lived AWS access keys in the image or configuration file.

## Configuration

The application uses YAML configuration.

A simplified example:

```yaml
database: /tmp/driftctl.db

api:
  addr: ":8080"

workspaces:
  - name: prod
    provider: aws
    state:
      backend: s3
      bucket: YOUR_TERRAFORM_STATE_BUCKET
      key: terraform.tfstate
      region: ap-south-1
    regions:
      - ap-south-1
    compare:
      ignore_tags:
        - driftctl_scan

report_storage:
  backend: s3
  bucket: YOUR_TERRAFORM_STATE_BUCKET
  prefix: scan-reports
  region: ap-south-1

alerting:
  enabled: false
  sns:
    topic_arn: YOUR_SNS_TOPIC_ARN
    region: ap-south-1
  cloudtrail:
    region: ap-south-1
    lookback_minutes: 60
  digest:
    time: "09:00"
    timezone: Asia/Kolkata
```

Use `config.example.yaml` as the starting point. Configure AWS permissions and resource identifiers for your own environment.

## CI/CD Pipeline

GitHub Actions automates the validation and container build process.

The workflow:

1. Checks out the repository.
2. Sets up Go.
3. Runs Go tests.
4. Prepares a production configuration for pushes to `main`, or an example configuration for other builds.
5. Builds the Docker image.
6. Scans the image with Trivy for HIGH and CRITICAL vulnerabilities.
7. Uses GitHub OIDC to authenticate to AWS for pushes to `main`.
8. Pushes the image to Amazon ECR.

The workflow uses GitHub repository configuration for AWS role information and a GitHub Actions secret for production configuration.

**Security note:** Never commit production configuration, AWS credentials, Terraform state files, or local deployment files. Keep the ECR repository private and grant image access only to authorized identities.

The current Trivy step reports HIGH and CRITICAL findings but does not fail the workflow based on them. This can be tightened into a blocking security gate in a future improvement.

## Testing and Validation

Run the unit test suite:

```bash
go test ./...
```

Useful validation steps include:

- Run a local sample scan using `--skip-cloud`.
- Run a live scan against a test AWS environment.
- Introduce a controlled configuration change and verify that it is detected.
- Confirm that scan reports are saved.
- Verify S3 report archiving.
- Verify SNS notifications.
- Verify scheduled ECS task execution and CloudWatch logs.
- Verify digest delivery.

Always use a test environment and review Terraform plans before applying infrastructure changes.

## Current Limitations and Future Improvements

Potential improvements include:

- Expand AWS resource coverage, including IAM and networking resources.
- Add more security-focused drift rules.
- Improve CloudTrail event-to-finding correlation.
- Add configurable severity policies.
- Add additional automated integration tests.
- Improve the dashboard and reporting experience.
- Make HIGH and CRITICAL Trivy findings block production image publishing.
- Expand provider support beyond AWS.

## Security Considerations

- Use IAM roles instead of long-lived AWS access keys wherever possible.
- Keep S3 buckets private and enable encryption and versioning.
- Apply least-privilege IAM policies.
- Protect Terraform state files because they may contain sensitive values.
- Do not commit production configuration or Terraform state.
- Restrict access to ECR images containing environment-specific configuration.
- Review drift findings before making infrastructure changes.

## License

This project is licensed under the Apache License, Version 2.0. See the LICENSE file for details.

---

**Project:** Terraform Drift Detection & Alerting Platform on AWS

**Repository:** https://github.com/Shamee-tech/terraform-drift-detector
