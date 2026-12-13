# GitLab Fleet Governor

[![Latest Release](https://img.shields.io/github/v/release/divmora/gitlab-fleet-governor?logo=github)](https://github.com/divmora/gitlab-fleet-governor/releases)
[![License: BSL 1.1](https://img.shields.io/badge/License-BSL_1.1-blue.svg)](https://github.com/divmora/.github/blob/main/LICENSING.md)
[![CI/CD](https://github.com/divmora/gitlab-fleet-governor/actions/workflows/ci.yml/badge.svg)](https://github.com/divmora/gitlab-fleet-governor/actions)
[![Go Version](https://img.shields.io/github/go-mod/go-version/divmora/gitlab-fleet-governor)](https://go.dev/)
[![Documentation](https://img.shields.io/badge/docs-GitHub_Pages-brightgreen)](https://divmora.github.io/gitlab-fleet-governor/)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/divmora/gitlab-fleet-governor)
[![Security Policy](https://img.shields.io/badge/Security-Policy-green.svg)](https://github.com/divmora/gitlab-fleet-governor/blob/main/SECURITY.md)

**GitLab Fleet Governor** (`gitlab-fleet-governor`) is a production-grade, declarative policy-as-code governance automation engine written in Go. It enables platform engineering, security, and DevSecOps teams to continuously discover, audit, diff, and enforce standardized governance policies across thousands of GitLab projects and subgroups.

---

## Key Features

- **Declarative Policy-as-Code**: Author governance baselines in human-friendly YAML or JSON with full environment variable interpolation (`${VAR:-default}`).
- **Fleet-Scale Discovery**: Recursive Breadth-First Search (BFS) group hierarchy discovery with cycle detection, alongside multi-criteria project filter pipelines (namespaces, regexes, topics, visibility, ID ranges).
- **Comprehensive Governance Suite (11 Reconcilers)**:
  1. **Push Rules**: Author emails, branch naming, commit messages, file size caps, secrets scanning, signed commit requirements, and DCO enforcement.
  2. **Protected Branches**: Branch wildcards, push/merge/unprotect access tiers, force push bans, code owner approvals.
  3. **MR Approval Rules**: General approval settings, named rule matrices, user/group handle resolution, and unmanaged rule pruning.
  4. **Project Settings**: Merge strategies, squash options, discussion resolution gates, pipeline artifact retention.
  5. **Target Branch Rules**: Merge request branch routing, wildcard pattern matching (*, feat/*), and unmanaged rule pruning.
  6. **Pipeline Retention**: Automated GitLab CI pipeline cleanup (`retention_days` converted to `ci_delete_pipelines_in_seconds`).
  7. **CI/CD Variables & Secrets**: Scoped environment variables, masked secrets, protected flags, raw values, and drift pruning.
  8. **Runner Governance**: Shared/group runner controls, tag assertions, maintenance lock/pause status.
  9. **Compliance Frameworks**: Automated assignment and drift remediation for compliance labels (SOC2, PCI-DSS, ISO27001, HIPAA).
  10. **Webhooks & Integrations**: Fleet webhook provisioning, trigger matrix, HMAC secret tokens, SSL verification.
  11. **Member & Access Audit**: Over-privileged user detection, mandatory expiration dates, inherited maintainer cleanup.
- **Resilient API Engine**: Built on `gitlab.com/gitlab-org/api/client-go` with proactive token-bucket rate limiting (RPS/burst), reactive exponential backoff with full jitter for HTTP 429/5xx, and transparent keyset (`id_after`) streaming pagination.
- **Dual Runtime Architecture**: Runs seamlessly as a local/CI CLI binary, a multi-arch container (`ghcr.io/divmora/gitlab-fleet-governor`), or an AWS Lambda function with runtime auto-detection.
- **Safety by Default**: Simulates changes via `--dry-run` (default: `true`), producing granular attribute-level diffs ($S_D \ominus S_L$) before applying mutations.
- **Fleet-Wide Compliance & Security Auditing**: Non-mutating `audit` command inspecting user access expiration hygiene, protected branch security posture, and protected environment deployment gates.
- **Multi-Sheet Excel (.xlsx) & Headless SMTP Dispatch**: Generates executive workbooks with contiguous merged rows and semantic badges, plus automated TLS/STARTTLS email delivery.
- **Fleet State Reverse-Sync (`export`)**: Inspects live group and project configurations and emits normalized declarative `policy.yaml` baselines with multiple divergence reconciliation strategies (`archetype`, `consensus`, `strict`).
- **Rich Multi-Format Reporting**: Outputs colored ASCII terminal tables, structured JSON, CSV, and Markdown audit summaries.

---

## Architecture Overview

```mermaid
flowchart TD
    Config[Declarative Policy<br/>YAML / JSON / S3 / Stdin] --> Loader[Config Engine & Envsubst]
    Loader --> Validator[Strict Schema Validator]
    Validator --> Engine[Execution Engine & Worker Pool]
    
    GitLab[(GitLab REST API v4)] <--> Client[Resilient Client Wrapper<br/>Token Bucket + Exponential Backoff]
    Client <--> Discovery[Fleet Discovery Engine<br/>BFS Traversal & Project Pipeline]
    
    Discovery --> Engine
    Engine --> Reconciler[Governance Suite Registry<br/>11 Ordered Reconcilers]
    
    Reconciler --> Diff[Granular Diff Engine<br/>Plan / Dry-Run Simulation]
    Reconciler --> Mutator[Idempotent Apply Engine]
    
    Diff --> Reporter[Summary Reporter<br/>ASCII Table / JSON / CSV / Markdown]
    Mutator --> Reporter
```

---

## Quick Navigation

- [Getting Started](getting-started.md): Installation, authentication, and running your first simulation.
- [Subscription Plans & Feature Matrix](plans.md): Free Community Tier, Pro, and Enterprise feature entitlements.
- [Configuration Guide](configuration.md): Complete reference for policy YAML/JSON schemas.
- [Operations Guide](operations.md): In-depth mechanics of all 13 governance reconcilers and the Security Audit Suite.
- [Real-Time Webhook Receiver](webhooks.md): Reconcile projects and groups seconds after GitLab system hooks and webhooks report a change.
- [AWS Lambda Deployment](lambda.md): Serverless cron and event-driven automation.
- [CI/CD Integration](ci-cd.md): Automated governance in GitLab CI and GitHub Actions.
- [Network & License Connectivity](network.md): Outbound connections, CRL mirrors, proxies and air-gapped installs.
- [Architecture Details](architecture.md): Internal concurrency, rate limiting, and design principles.
