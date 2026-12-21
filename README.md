<div align="center">

<a href="https://github.com/divmora/gitlab-fleet-governor">
  <img src="docs/assets/banner.jpg" alt="GitLab Fleet Governor" width="100%" />
</a>

<br/>

[![Latest Release](https://img.shields.io/github/v/release/divmora/gitlab-fleet-governor?logo=github)](https://github.com/divmora/gitlab-fleet-governor/releases)
[![License: BSL 1.1](https://img.shields.io/badge/License-BSL_1.1-blue.svg)](https://github.com/divmora/.github/blob/main/LICENSING.md)
[![CI/CD](https://github.com/divmora/gitlab-fleet-governor/actions/workflows/ci.yml/badge.svg)](https://github.com/divmora/gitlab-fleet-governor/actions)
[![Go Version](https://img.shields.io/github/go-mod/go-version/divmora/gitlab-fleet-governor)](go.mod)
[![Live Studio](https://img.shields.io/badge/Live%20Studio-GitHub%20Pages-0284c7?style=flat&logo=github)](https://divmora.github.io/gitlab-fleet-governor/)
[![Documentation](https://img.shields.io/badge/docs-GitHub_Pages-brightgreen)](https://divmora.github.io/gitlab-fleet-governor/)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/divmora/gitlab-fleet-governor)
[![Security Policy](https://img.shields.io/badge/Security-Policy-green.svg)](SECURITY.md)

**Production-grade, declarative policy-as-code and governance automation engine in Go for GitLab fleets.**

Try the **[GitLab Fleet Governor Live Studio & Simulator](https://divmora.github.io/gitlab-fleet-governor/)** directly in your browser.

[Live Studio](https://divmora.github.io/gitlab-fleet-governor/) •
[Features](#-key-features) •
[Quickstart](#-quickstart) •
[CLI Usage](#-cli-usage-reference) •
[Policy Reference](#-declarative-policy-reference) •
[Operations Suite](#-governance-operations-suite) •
[Roadmap](ROADMAP.md) •
[AWS Lambda](#-aws-lambda--serverless) •
[CI/CD Integration](#-cicd-pipeline-integration) •
[LLM Docs](https://divmora.github.io/gitlab-fleet-governor/llms.txt) •
[Ask DeepWiki](https://deepwiki.com/divmora/gitlab-fleet-governor)

</div>

---

## 🚀 Overview

Managing security baselines, branch protections, push rules, and compliance standards across thousands of repositories in large GitLab organizations is tedious, error-prone, and prone to configuration drift.

**GitLab Fleet Governor** (`gitlab-fleet-governor`) is a modern policy engine written in Go that treats GitLab organization governance as version-controlled code. It enables platform, security, and DevSecOps teams to:
- **Discover**: Traverse group hierarchies using recursive BFS and match projects using rich multi-filter criteria.
- **Diff ($S_D \ominus S_L$)**: Simulate policy changes and inspect attribute-level drift in dry-run mode before mutating resources.
- **Enforce**: Idempotently apply governance rules with bounded worker concurrency, token-bucket rate limiting, and exponential retry backoff.
- **Deploy Anywhere**: Run as a standalone CLI tool, in CI/CD pipelines (GitLab CI, GitHub Actions), in Docker containers, or serverless in AWS Lambda.

---

## 🌟 Key Features

- 📚 **Compliance Starter Templates**: SOC 2, ISO/IEC 27001, PCI DSS, HIPAA, NIST SP 800-53 and FedRAMP Moderate policies with control mappings, created with `gitlab-fleet-governor init` ([templates](templates/README.md)).
- 📜 **Declarative Policy-as-Code**: Author policies in interchangeable YAML or JSON with `${ENV_VAR:-default}` substitution.
- 🔐 **Secret References (Enterprise)**: Point the GitLab token, licence key, CI/CD variable values, webhook secrets and notification URLs at AWS Secrets Manager, SSM Parameter Store or HashiCorp Vault (`aws-secrets://prod/gitlab#token`, `aws-ssm:///ci/sonar`, `vault://secret/gitlab#token`). Fetched at run time with IRSA, the ECS task role, the Lambda role or a Vault token, Kubernetes or AppRole login, each secret once per run, and masked in logs and diffs ([docs](docs/configuration.md#secret-references)).
- 🌳 **Fleet-Scale Discovery**: Recursive Breadth-First Search (BFS) group hierarchy traversal with cycle detection and project filter pipelines.
- 🛡️ **Governance Reconcilers** (highlights):
  1. **Push Rules**: Author emails, branch regexes, commit message format, file size limits, secret prevention, signed commits, and DCO sign-offs.
  2. **Protected Branches**: Push/merge/unprotect access tiers, force push bans, code owner approvals.
  3. **Branch Merges**: Automated branch promotion via Merge Requests with conflict-aware safety (merges when clean, leaves MR open on conflict).
  4. **Protected Tags**: Tag protections, allowed create tiers, dynamic username/group resolution.
  5. **Protected Environments**: Deployment gates, required approvals, wildcard patterns, pruning.
  6. **MR Approval Rules**: Global approval settings, named multi-approver matrices, username/group resolution.
  7. **Project Settings**: Squash policies, merge methods, discussion resolution gates, artifact retention, visibility, forking, public jobs and CI job token settings.
  8. **Target Branch Rules**: MR branch workflow routing, wildcard pattern matching (*, feat/*), and unmanaged rule pruning.
  9. **Pipeline Retention**: Automated GitLab pipeline history deletion (`retention_days` converted to `ci_delete_pipelines_in_seconds`).
  10. **CI/CD Variables**: Scoped environment variables, masked secrets, protected flags, raw values, drift pruning.
  11. **Runner Governance**: Shared/group runner toggles, tag enforcement, pause/locked controls.
  12. **Compliance Frameworks**: Automated assignment of compliance framework labels (SOC2, PCI-DSS, ISO27001).
  13. **Group Settings**: Group visibility, 2FA enforcement, creation levels, sharing and forking locks, IP and email-domain restrictions, default branch protection.
  14. **CI/CD Job Token Scope**: Limit job token access to an allowlist of projects and groups, with pruning.
  15. **Secret Push Protection**: Fleet-wide secret push protection (GitLab Ultimate).
  16. **Deploy Keys & Tokens**: Managed deploy keys, read-only enforcement, rotation findings, and deploy token scope and expiry rules with optional revocation.
  17. **Webhooks & Integrations**: Organization webhook endpoint provisioning, trigger filters, HMAC secret tokens, SSL verification.
  18. **Members & Access Audit**: Over-privileged user detection, mandatory expiration dates, inherited maintainer deduplication.
  19. **Repository Files**: Declarative cross-repo file synchronization (CODEOWNERS, SECURITY.md).
  20. **Labels**: Standard group labels with consistent colours and descriptions, managed label scopes, and stray or shadowing project labels reported, promoted to the group, or deleted when unused.
- ⚡ **High Resilience & Concurrency**: Bounded worker pool, token-bucket rate limiting, reactive 429 backoff with full jitter, keyset streaming pagination.
- 🔍 **Fleet-Wide Compliance & Security Auditing**: Dedicated non-mutating `audit` command inspecting user access expiration hygiene, protected branch security posture, and protected environment deployment approval gates.
- 🔑 **Credential Audit**: `audit` reports deploy keys, deploy tokens and personal, project and group access tokens with risky scopes, no or distant expiry, upcoming expiry, or no recent use. Personal access tokens need an administrator token and are reported once per instance; without one they are listed as "Not checked".
- 🧭 **Policy Drift Audit**: `audit` compares live settings with every policy section, using the same read-only plan as `run`. It reports each difference (with secrets redacted) and records a `PASS` per project and section as evidence that the control held.
- 📑 **Multi-Sheet Excel (.xlsx) & Headless SMTP Dispatch**: Generates executive workbooks with auto-filtered sheets and frozen headers, a project on every row so sheets sort and filter cleanly (merging is opt-in), and semantic color badges, with optional direct TLS / STARTTLS email delivery.
- ☁️ **Dual Runtime & AWS Lambda**: Auto-detects `AWS_LAMBDA_FUNCTION_NAME` and handles EventBridge cron, S3 Put Object, and direct JSON events.
- 📊 **Multi-Format Summary Reports**: ASCII terminal tables, structured JSON, CSV, and Markdown audit reports, plus SARIF 2.1.0 audit output for GitHub and GitLab code scanning.

---

## ⚡ Quickstart

### Step 1: Install `gitlab-fleet-governor`

```bash
# Via Go 1.27+
go install github.com/divmora/gitlab-fleet-governor/cmd/gitlab-fleet-governor@latest

# Or download pre-built binary from GitHub Releases
curl -sSL "https://github.com/divmora/gitlab-fleet-governor/releases/latest/download/gitlab-fleet-governor_Linux_x86_64.tar.gz" | tar -xz
sudo mv gitlab-fleet-governor /usr/local/bin/
```

### Step 2: Configure Environment Variables

```bash
export GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"
export GITLAB_BASE_URL="https://gitlab.com/api/v4" # Or your self-managed URL
```

### Step 3: Run Validation & Dry-Run Simulation

```bash
# Validate policy syntax
gitlab-fleet-governor validate -c examples/minimal.yaml

# Run dry-run simulation
gitlab-fleet-governor run -c examples/minimal.yaml --dry-run
```

---

## 🛠️ CLI Usage Reference

### Global Flags

| Flag | Short | Default | Description |
|---|---|---|---|
| `--config` | `-c` | `""` | Path to policy file, `-` for stdin, or `s3://bucket/key` |
| `--dry-run` | | `true` | Simulation mode (preview changes without mutating state) |
| `--concurrency` | | `10` | Number of parallel worker goroutines |
| `--log-level` | | `"info"` | Log level (`debug`, `info`, `warn`, `error`) |
| `--log-format` | | `"text"` | Log format (`text` or `json`) |
| `--report-format` | | `"table"` | Report format (`table`, `json`, `csv`, `markdown`) |
| `--output-file` | | `""` | File path to write summary report |
| `--no-color` | | `false` | Disable terminal color output |

### Subcommands

#### `run`
Executes fleet governance reconciliation:
```bash
# Dry-run preview
gitlab-fleet-governor run -c policies/enterprise.yaml

# Apply mutations live
gitlab-fleet-governor run -c policies/enterprise.yaml --dry-run=false

# Output Markdown report to file
gitlab-fleet-governor run -c policies/enterprise.yaml --report-format markdown --output-file report.md
```

#### `merge`
Merges branch X into branch Y in a targeted GitLab project via Merge Request with conflict-aware safety (merges if clean, leaves MR open if conflicts exist):
```bash
# Preview branch merge in dry-run mode (default)
gitlab-fleet-governor merge --project "platform/core" --source "staging" --target "main"

# Live apply branch merge with auto-merge enabled
gitlab-fleet-governor merge --project "platform/core" --source "staging" --target "main" --dry-run=false

# Open MR without auto-merging
gitlab-fleet-governor merge --project "101" --source "staging" --target "main" --auto-merge=false --dry-run=false
```

#### `export`
Reverse-syncs the live configuration of a target group or project hierarchy into a normalized `policy.yaml` baseline:
```bash
# Export live configuration of a group hierarchy (using default archetype strategy)
gitlab-fleet-governor export --group-path "enterprise-fleet" --recursive --output baseline-policy.yaml

# Export using an authoritative "golden template" archetype project
gitlab-fleet-governor export --group-path "enterprise-fleet" --from-project "enterprise-fleet/golden-service" --output baseline.yaml

# Export consensus-only baseline (omits divergent settings so immediate dry-runs report zero drift)
gitlab-fleet-governor export --group-path "enterprise-fleet" --strategy consensus --output consensus-policy.yaml

# Strict export: fail immediately if fleet projects have configuration drift
gitlab-fleet-governor export --group-path "enterprise-fleet" --strategy strict --output baseline.yaml

# Export a single project directly (optimized direct fetch)
gitlab-fleet-governor export --project-id 42 --output project-42-policy.yaml

# Export to stdout (pipe to file)
gitlab-fleet-governor export --group-path "platform/services" --recursive --output -
```

| Flag | Default | Description |
|---|---|---|
| `--group-path` | `""` | Target GitLab group path for hierarchy inspection |
| `--project-id` | `0` | Target single GitLab project ID for direct inspection |
| `--strategy` | `archetype` | Divergence strategy: `archetype` (golden template), `consensus` (zero-drift intersection), or `strict` (fail on drift) |
| `--from-project` | `""` | Authoritative archetype project ID or path for `archetype` strategy |
| `--recursive` | `true` | Recursively traverse subgroup hierarchies |
| `--skip-reconciler` | `""` | Comma-separated reconcilers to exclude (e.g. `variables,webhooks`) |
| `--include-secrets-placeholder` | `true` | Replace masked/sensitive CI/CD variable values with `${VAR:-PLACEHOLDER}` |
| `--concurrency` | `10` | Bounded worker pool concurrency for parallel inspection |
| `-o, --output` | `""` | Destination file path (or `-` for stdout) |


#### `audit`
Executes read-only fleet compliance and security audits with multi-sheet Excel reports and optional email distribution:
```bash
# Terminal summary audit
gitlab-fleet-governor audit -c policies/enterprise.yaml

# Generate an executive multi-sheet Excel workbook (.xlsx)
gitlab-fleet-governor audit -c policies/enterprise.yaml -o fleet-audit.xlsx --concurrency=20

# Run specific modules and export to structured JSON
gitlab-fleet-governor audit -c policies/enterprise.yaml --modules=user_access,protected_branches --format=json -o audit.json

# SARIF 2.1.0 for GitHub code scanning or GitLab's artifacts:reports:sarif (Enterprise / Audit Edition)
gitlab-fleet-governor audit -c policies/enterprise.yaml -o fleet-audit.sarif

# Audit fleet and automatically email the .xlsx report via SMTP
gitlab-fleet-governor audit -c policies/enterprise.yaml -o fleet-audit.xlsx \
  --smtp-host=smtp.mailgun.org --smtp-port=587 \
  --smtp-username=postmaster@example.com --smtp-password=secret \
  --smtp-from=security@example.com --smtp-to=compliance-team@example.com \
  --smtp-cc=ciso@example.com
```

#### `init`
Creates a policy from a compliance starter template (SOC 2, ISO/IEC 27001, PCI DSS, HIPAA, NIST SP 800-53, FedRAMP Moderate), fills in its placeholders and validates it:
```bash
gitlab-fleet-governor init --template pci-dss --group acme/payments --email-domain acme.com --reviewer-group acme/security -o policy.yaml
```
Templates support evidence for the framework's controls and include a control mapping (`--readme`). They are a starting point, not a certification. See [templates/](templates/README.md).

#### `validate`
Validates configuration schema, regular expressions, and permissions without remote API calls:
```bash
gitlab-fleet-governor validate -c policies/enterprise.yaml
# Also fetch every secret reference once to prove access (values are never printed)
gitlab-fleet-governor validate -c policies/enterprise.yaml --resolve-secrets
```

#### Notifications
`run` and `audit` can send a summary to Slack, Microsoft Teams, Google Chat, AWS SNS or any HTTPS webhook (Pro). Keep webhook URLs in the environment:
```bash
export GLFG_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
gitlab-fleet-governor audit -c policies/enterprise.yaml -o fleet-audit.xlsx --notify-min-severity critical
```
See [`settings.notifications`](docs/configuration.md#settingsnotifications).

#### `config render`
Prints the effective policy for each GitLab instance after defaults, inheritance and per-instance overrides, with secrets redacted:
```bash
gitlab-fleet-governor config render -c policies/enterprise.yaml --instance self-managed
```

#### `serve`
Runs the real-time webhook receiver (Enterprise): GitLab system hooks and webhooks for new, transferred or renamed projects, membership changes and new groups trigger a run that reconciles only the affected project or group. See [Real-Time Webhook Receiver](docs/webhooks.md).
```bash
export GLFG_WEBHOOK_SECRET="$(openssl rand -hex 32)"   # also the GitLab hook's secret token
gitlab-fleet-governor serve -c policy.yaml --dry-run=false
```

#### `lambda`
Emulates local AWS Lambda invocation with a JSON event payload:
```bash
gitlab-fleet-governor lambda --event examples/lambda-event.json
```

#### `version`
Displays version, git commit, build date, Go version, and platform info:
```bash
gitlab-fleet-governor version
gitlab-fleet-governor version --json
```

---

## 📋 Declarative Policy Reference

Policies are authored in YAML or JSON:

```yaml
version: "v1"

settings:
  dry_run: true
  concurrency: 12
  log_level: "info"
  report_format: "table"

targets:
  group_selector:
    group_paths_include: ["enterprise-fleet"]
    recursive: true
  project_selector:
    archived: false
    visibility: "private"

policies:
  push_rules:
    author_email_regex: '@enterprise\.com$'
    prevent_secrets: true
    reject_unsigned_commits: true
    max_file_size: 20

  protected_branches:
    - name: "main"
      allowed_to_push:
        - access_level: 0
      allowed_to_merge:
        - access_level: 40
      code_owner_approval_required: true

  pipeline_retention:
    retention_days: 30
```

See [Configuration Reference](https://divmora.github.io/gitlab-fleet-governor/configuration/) for full schema documentation.

---

## 🧩 Governance Operations Suite

```
 1. push_rules           Enforce commit & push policies (author regex, file size, secrets, GPG/DCO)
 2. protected_branches   Branch protection tiers, merge/push access levels, code owners
 3. approval_rules       Merge request approval settings & named reviewer matrices
 4. project_settings     Merge strategies, squash settings, discussion resolution gates
 5. target_branch_rules  MR branch workflow target branch mapping based on branch pattern
 6. pipeline_retention   Automated pipeline history cleanup (retention_days -> ci_delete_pipelines_in_seconds)
 7. variables            Scoped CI/CD variables, masked secrets, protected flags, drift pruning
 8. runners              Shared & group runner controls, maintenance pause/lock status, tags
 9. compliance           Compliance framework labeling (SOC2, PCI-DSS, ISO27001)
10. webhooks             Fleet-wide security and audit webhook integrations
11. members              Access level ceilings, mandatory expiration dates, over-privileged detection
```

---

## 🚀 Cloud-Native Deployments

Ready-to-use deployment manifests and cloud infrastructure templates are available:

- **[Kubernetes CronJobs](./deploy/kubernetes/)**: Automated compliance audit (`cronjob-audit.yaml`) and governance enforcement (`cronjob-enforce.yaml`) CronJobs with non-root security hardening, read-only root filesystem, ConfigMap mounts, and Kustomize integration.
- **[Kubernetes Operator](./docs/operator.md)**: `GitLabFleetPolicy` custom resources (`governor.divmora.com/v1alpha1`) managed by a thin operator in the Helm chart (`operator.enabled=true`). Each policy is validated, scheduled as its own CronJob, and reports projects in scope, drift and license status in `kubectl get gfp`.
- **[Real-Time Webhook Receiver](./docs/webhooks.md)**: `serve` (or the Helm chart's `webhook.enabled=true`) receives GitLab system hooks and webhooks and reconciles the affected project or group within seconds.
- **[AWS Lambda Serverless (CloudFormation)](./deploy/cloudformation/)**: Production CloudFormation template (`lambda.yaml`) for serverless execution triggered by EventBridge cron schedules or S3 policy uploads.
- **[AWS ECS Fargate Scheduled Tasks (CloudFormation)](./deploy/cloudformation/)**: Production CloudFormation template (`ecs-fargate.yaml`) for scheduled container tasks on Fargate for large enterprise fleets (>1,000 repositories) where scans require more than Lambda's 15-minute limit.

---

## ☁️ AWS Lambda & Serverless

GitLab Fleet Governor auto-detects AWS Lambda when `AWS_LAMBDA_FUNCTION_NAME` is set. It natively supports:
- **EventBridge Scheduled Cron**: Run periodic audits every hour.
- **S3 Put Object Triggers**: Reactively enforce policies whenever a policy YAML is uploaded to S3.
- **Direct JSON Invocations**: Execute ad-hoc targeted scans.
- **GitLab System Hooks & Webhooks** (API Gateway, Enterprise): Reconcile the project or group an event touched. See [Real-Time Webhook Receiver](docs/webhooks.md#aws-lambda-api-gateway).

See [AWS Lambda Guide](https://divmora.github.io/gitlab-fleet-governor/lambda/) for deployment details.

### IAM Least-Privilege Policy

When deploying GitLab Fleet Governor on AWS Lambda, attach the following minimal IAM execution policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PolicyBucketAccess",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::<your-governance-bucket>",
        "arn:aws:s3:::<your-governance-bucket>/*"
      ]
    },
    {
      "Sid": "CloudWatchLogs",
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "arn:aws:logs:*:*:*"
    }
  ]
}
```

---

## 🔄 CI/CD Pipeline Integration

Easily integrate into GitLab CI (`.gitlab-ci.yml`) or GitHub Actions:

```yaml
# GitHub Actions Example
- name: Run Fleet Governor Dry-Run
  uses: docker://ghcr.io/divmora/gitlab-fleet-governor:latest
  env:
    GITLAB_TOKEN: ${{ secrets.GITLAB_ADMIN_TOKEN }}
  with:
    args: run -c policies/enterprise.yaml --dry-run
```

See [CI/CD Integration Guide](https://divmora.github.io/gitlab-fleet-governor/ci-cd/) for full workflows.

---

## 💻 Development & Building

### Prerequisites
- **Go**: Version 1.27 or higher
- **Make**: Build automation
- **golangci-lint**: Static code analysis (`v1.60+`)
- **Docker**: For containerized and multi-architecture builds

### Common Build Targets
```bash
# Compile local host binary into bin/gitlab-fleet-governor
make build

# Run unit & integration tests with race detector and coverage
make test

# Format source code
make fmt

# Static analysis and linting
make lint

# Compile AWS Lambda custom runtime bootstrap bundle
make build-lambda

# Build local Docker image
make docker-build
```

---

## 🤝 Community & Contributing

Contributions are welcome!
- **[ROADMAP.md](ROADMAP.md)**: Living product roadmap tracking planned capabilities and architectural initiatives.
- **[CONTRIBUTING.md](CONTRIBUTING.md)**: Local developer setup, make targets, and PR workflow.
- **[Code of Conduct](https://github.com/divmora/.github/blob/main/CODE_OF_CONDUCT.md)**: Community participation standards.
- **[SECURITY.md](SECURITY.md)**: Vulnerability disclosure policy and reporting process.

---

## 📄 License & Commercial Use
 
This project is licensed under the **Business Source License 1.1 (BSL 1.1)**.
 
- **Non-Production Use**: Free of charge for local development, staging, QA, testing, CI/CD automated validation (dry-run linting of policy changes), educational purposes, and proof-of-concept evaluation. Producing audit, compliance or evidence reports from a production GitLab instance, or sending notifications about it, is production use, with or without dry-run.
- **Production Use (Free Fleet Tier)**: Free of charge in production environments governing a cumulative fleet size of up to **twenty-five (25) managed GitLab projects/repositories** at any given time.
- **Enterprise / Fleet Scale**: Any production deployment governing more than twenty-five (25) managed projects/repositories or utilizing Enterprise-gated capabilities requires an active commercial subscription (EULA) from DIVMORA Technologies.
- **Change Date**: Converts automatically to **Apache License 2.0** three (3) years after the release date of the specific version.
 
For commercial inquiries and enterprise licensing, please contact **[licensing@divmora.com](mailto:licensing@divmora.com)** or visit **[divmora.com](https://divmora.com)**. See [LICENSE](LICENSE) and [DIVMORA Licensing Policy](https://github.com/divmora/.github/blob/main/LICENSING.md) for full terms.

### 📊 Subscription Tiers & Licensing Overview

| Tier | Fleet Capacity | Key Capabilities | Commercial Requirement |
|---|---|---|---|
| **Free Community** | Up to 25 Projects | Push rules, protected branches, project settings, CI/CD variables, member audit | **Zero cost (BSL 1.1)** |
| **Pro** | Extended Fleet Quotas | Everything in Community + **MR approval rules**, **MR target branch rules**, runners, webhooks, pipeline retention | Active commercial license |
| **Enterprise** | Unlimited Scale | Everything in Pro + **Compliance & Security Audit Suite** (.xlsx + SMTP dispatch), compliance frameworks, AWS Lambda runtime, real-time webhook receiver, cloud secret references | Active commercial license |

> [!TIP]
> **Simulation Before Mutation**: Previewing changes with `run --dry-run` (or `settings.dry_run: true`) is free across all tiers and fleet sizes without a licence key. `audit` and notifications are production use: they are licensed the same way whether or not dry-run is set, because an audit reads exactly the same data either way. A revoked or invalid licence key always fails.
>
> **Community Zero-Check Bypass**: When policies exercise only Community Tier capabilities, GitLab Fleet Governor bypasses all license verification completely.
>
> 👉 **For the comprehensive feature entitlement matrix, tier philosophy, and enforcement details, see [Subscription Plans & Feature Matrix](docs/plans.md).**

### Commercial License Management with `license-cli`

For inspecting commercial licenses, generating air-gapped node requests, or validating quota cards across multi-product environments, operators and customers can install the official multi-product CLI:

```bash
go install github.com/divmora/license-go/cmd/license-cli@v1.4.3
```

#### Common Operator Commands

- **Inspect License Claims & Scopes**:
  ```bash
  license-cli inspect -license /path/to/license.key
  ```

- **Verify License with Offline Revocation List (CRL)**:
  ```bash
  license-cli verify -license /path/to/license.key -crl /path/to/crl.divcrl
  ```

- **View Live Status Card & Fleet Quota**:
  ```bash
  license-cli status -license /path/to/license.key -usage "max_projects=42"
  ```

- **Generate Air-Gapped Offline License Request (`.divreq`)**:
  ```bash
  license-cli request -product "gitlab-fleet-governor" -customer "Acme Corp" -out ./node.divreq
  ```

- **Native Governor License Commands**:
  ```bash
  # Check active license tier and capacity in the current environment
  gitlab-fleet-governor license status

  # Output structured JSON for monitoring and alerts
  gitlab-fleet-governor license status --json

  # Headless compliance check for automated scripts and CI pipelines (exit code 0 if compliant)
  gitlab-fleet-governor license check

  # Display hardware and cloud environment fingerprint for node-locked licensing
  gitlab-fleet-governor license fingerprint

  # Output only the primary fingerprint ID (useful for license provisioning and scripts)
  gitlab-fleet-governor license fingerprint -q
  ```
