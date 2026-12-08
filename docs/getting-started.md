# Getting Started

This guide walks you through installing `gitlab-fleet-governor`, configuring credentials, and executing your first dry-run policy audit.

---

## Prerequisites

- **GitLab Instance**: GitLab.com (SaaS) or Self-Managed GitLab instance (v15.0+).
- **GitLab API Token**: Personal Access Token, Group Access Token, Project Access Token, or CI Job Token with `api` scope.
- **Go**: 1.27+ (if compiling from source).

---

## Installation

### Option 1: Pre-Built Binary (Recommended)

Download the latest release binary for your operating system and architecture from [GitHub Releases](https://github.com/divmora/gitlab-fleet-governor/releases):

```bash
# Example for Linux AMD64
curl -sSL "https://github.com/divmora/gitlab-fleet-governor/releases/latest/download/gitlab-fleet-governor_Linux_x86_64.tar.gz" | tar -xz
sudo mv gitlab-fleet-governor /usr/local/bin/
gitlab-fleet-governor version
```

### Option 2: Go Install

```bash
go install github.com/divmora/gitlab-fleet-governor/cmd/gitlab-fleet-governor@latest
```

### Option 3: Docker Container

```bash
docker pull ghcr.io/divmora/gitlab-fleet-governor:latest
docker run --rm ghcr.io/divmora/gitlab-fleet-governor:latest version
```

---

## Authentication Setup

Export your GitLab API credentials and target instance URL:

```bash
# Personal Access Token or Group Access Token
export GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"

# For Self-Managed GitLab instances (defaults to https://gitlab.com/api/v4)
export GITLAB_BASE_URL="https://gitlab.example.com/api/v4"
```

Alternatively, `gitlab-fleet-governor` recognizes `PRIVATE_TOKEN`, `CI_JOB_TOKEN`, and `CI_API_V4_URL` automatically.

---

## Exporting Live State to Policy (Reverse-Sync)

If you already have existing GitLab groups or projects, you can instantly export their current live state into a normalized `policy.yaml` configuration baseline instead of authoring one manually:

```bash
# Export state of an entire group hierarchy (using archetype strategy)
gitlab-fleet-governor export --group-path "my-organization/core-team" --output governance.yaml

# Export using an authoritative "golden template" archetype project
gitlab-fleet-governor export --group-path "my-organization/core-team" --from-project "my-organization/core-team/app-template" --output governance.yaml

# Export consensus-only baseline (omits divergent settings to guarantee zero drift upon immediate dry-run)
gitlab-fleet-governor export --group-path "my-organization/core-team" --strategy consensus --output governance.yaml

# Fail immediately if any configuration divergence exists across projects
gitlab-fleet-governor export --group-path "my-organization/core-team" --strategy strict --output governance.yaml

# Export state of a single project (optimized direct fetch)
gitlab-fleet-governor export --project-id 42 --output project-42-policy.yaml
```

---

## Starting From a Compliance Template

Six starter policies ship with the binary: SOC 2, ISO/IEC 27001:2022, PCI DSS v4.0, HIPAA Security Rule, NIST SP 800-53 Rev. 5 and FedRAMP Moderate. Each comes with a control mapping:

```bash
gitlab-fleet-governor init --list
gitlab-fleet-governor init --template soc2 --group acme/platform \
  --email-domain acme.com --reviewer-group acme/security -o governance.yaml
gitlab-fleet-governor init --template soc2 --readme    # control mapping
```

The templates support evidence for each framework's controls; they are a starting point, not a certification. See [templates/README.md](../templates/README.md).

## Creating Your First Policy

Create a file named `governance.yaml`:

```yaml
version: "v1"

settings:
  dry_run: true
  concurrency: 8
  log_level: "info"
  report_format: "table"

targets:
  group_selector:
    group_paths_include:
      - "my-organization/core-team"
    recursive: true
  project_selector:
    archived: false
    visibility: "private"

policies:
  push_rules:
    author_email_regex: '@myorg\.com$'
    branch_name_regex: '^(main|develop|(feature|bugfix|hotfix)\/[a-zA-Z0-9_-]+)$'
    prevent_secrets: true
    reject_unsigned_commits: true
    max_file_size: 10

  protected_branches:
    - name: "main"
      allowed_to_push:
        - access_level: 0 # No one can push directly
      allowed_to_merge:
        - access_level: 40 # Maintainers only
      code_owner_approval_required: true
      allow_force_push: false

  pipeline_retention:
    retention_days: 30
```

---

## Validating Configuration

Check your policy for schema errors, regular expression syntax, and access level correctness without contacting GitLab:

```bash
gitlab-fleet-governor validate -c governance.yaml
```

Output:
```
✔ Configuration 'governance.yaml' is valid! (Schema: v1, Concurrency: 8, DryRun: true)
```

---

## Executing Dry-Run Simulation

Simulate the governance run to preview detected drift across your fleet:

```bash
gitlab-fleet-governor run -c governance.yaml
```

Or explicitly enforce dry-run from the command line:

```bash
gitlab-fleet-governor run -c governance.yaml --dry-run
```

---

## Applying Mutations to the Fleet

Once the diff report is verified, apply the policy by setting `--dry-run=false`:

```bash
gitlab-fleet-governor run -c governance.yaml --dry-run=false
```

---

## Running Fleet Security & Compliance Audits

Before or alongside policy reconciliation, you can execute comprehensive, read-only compliance inspections using the `audit` command. It evaluates member expiration hygiene, protected branch security, and protected environment deployment gates across your targeted groups and projects:

```bash
# Terminal summary table
gitlab-fleet-governor audit -c governance.yaml

# Generate an executive multi-sheet Excel report (.xlsx)
gitlab-fleet-governor audit -c governance.yaml -o fleet-audit.xlsx --concurrency=20

# Run specific audit modules and export to JSON
gitlab-fleet-governor audit -c governance.yaml --modules=user_access,protected_branches --format=json -o audit.json

# Report where live settings have drifted from the policy (read-only)
gitlab-fleet-governor audit -c governance.yaml --modules=policy_drift --format=markdown -o drift.md

# Dispatch report via email to security & compliance teams
gitlab-fleet-governor audit -c governance.yaml -o fleet-audit.xlsx \
  --smtp-host=smtp.example.com --smtp-port=587 \
  --smtp-username=notifier@example.com --smtp-password=secret \
  --smtp-from=governance@example.com --smtp-to=security-audit@example.com \
  --smtp-cc=ciso@example.com
```

---

## Next Steps

- Explore [Configuration Reference](configuration.md) for full YAML/JSON schema details.
- Learn about the [Operations Suite](operations.md) to manage MR approvals, CI/CD variables, runners, and webhooks.
- Set up [AWS Lambda](lambda.md) or [CI/CD Pipelines](ci-cd.md) for automated continuous governance.
