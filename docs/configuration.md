# Configuration Reference

GitLab Fleet Governor uses a declarative schema supporting interchangeable **YAML** and **JSON** configurations.

---

## Top-Level Schema

```yaml
version: "v1"       # Required. Schema version: "v1"
settings: { ... }   # Global runtime and client parameters
targets: { ... }    # Fleet discovery and target selector rules
instances: [ ... ]  # Optional. Several GitLab instances in one run (Enterprise)
policies: { ... }   # Governance policy declarations
```

---

## Environment Variable Substitution

All string values in YAML/JSON support environment variable substitution:

- `${VAR_NAME}`: Resolves to the environment variable value.
- `${VAR_NAME:-default_value}`: Resolves to the environment variable value or fallback default if unset/empty.

Example:
```yaml
settings:
  gitlab:
    base_url: "${GITLAB_BASE_URL:-https://gitlab.com/api/v4}"
    token: "${GITLAB_TOKEN}"
```

---

## Secret References

A field that holds a credential can name a secret in AWS Secrets Manager, SSM Parameter Store or HashiCorp Vault instead of holding the value. The governor fetches the value at run time, after the policy is loaded and before it talks to GitLab, so the token never sits in the policy file, a ConfigMap, a CI variable or the process environment. This needs an **Enterprise** licence (feature `secrets.external`, see [plans.md](plans.md)).

```yaml
settings:
  gitlab:
    token: "aws-secrets://prod/gitlab-fleet-governor#gitlab_token"
  license:
    key: "aws-ssm:///divmora/gitlab-fleet-governor/license"
policies:
  variables:
    - key: "SONAR_TOKEN"
      value: "aws-secrets://ci/sonar#token"
      masked: true
      protected: true
  webhooks:
    - url: "https://siem.internal.company.com/api/v1/gitlab-events"
      secret_token: "aws-ssm://arn:aws:ssm:eu-west-1:123456789012:parameter/siem/hook-secret"
```

### Syntax

```
<scheme>://<secret>[?option=value][#json-key]
```

The reference must be the **whole** value of the field (surrounding whitespace is ignored). Text that merely contains a reference, such as `Bearer aws-secrets://x`, is sent as it is. `${VAR}` substitution runs first, so `"aws-secrets://${GITLAB_TOKEN_SECRET_ARN}"` works.

| Scheme | Store | Options | Notes |
|---|---|---|---|
| `aws-secrets://<name-or-arn>` | AWS Secrets Manager (`GetSecretValue`) | `?version-stage=AWSPREVIOUS` or `?version-id=<id>` (one of them) | String secrets only; binary secrets are refused. |
| `aws-ssm://<name-or-arn>` | AWS Systems Manager Parameter Store (`GetParameter`, decrypted) | `?version=<n>` or `?label=<label>` (one of them) | Works for `String` and `SecureString`. Write a parameter name with its leading slash: `aws-ssm:///team/token`. Use `?version=`/`?label=`, not a `:3` suffix. |
| `vault://<mount>/<path>#<key>` | HashiCorp Vault KV version 2 (`GET /v1/<mount>/data/<path>`) | `?version=<n>`; `?mount=<mount>` for a mount whose path has slashes (then write only the secret's path: `vault://ci/sonar?mount=kv/team-a#token`) | The first path segment is the KV mount: `vault://secret/gitlab/prod#token` reads key `token` of `secret/data/gitlab/prod`. The `#key` is required. KV version 1 mounts are not supported. See [Vault](#vault). |

`#json-key` picks one top-level key from a secret that holds a JSON object (`{"gitlab_token": "...", "sonar": "..."}`). Strings, numbers and booleans are accepted. Several keys of one secret cost one API call: each secret is fetched once per run and cached in memory for that run only.

### Which fields are resolved

Only these fields are resolved. Any other field that looks like a reference is left alone.

| Field | Notes |
|---|---|
| `settings.gitlab.token`, `instances[].token` | GitLab tokens. With multi-instance policies each instance can point at its own secret. |
| `settings.license.key` | Also `--license-key` / `DIVMORA_LICENSE_KEY`. Resolved first, because the `secrets.external` check needs the licence. |
| `settings.notifications.{slack,teams,google_chat}.webhook_url`, `settings.notifications.webhook.url` | Policy file only. The `--notify-*` flags and `GLFG_*` environment variables take literal URLs. On Lambda, `settings.notifications` is ignored. |
| `policies.variables[].value`, `policies.webhooks[].secret_token` | Including the same lists in `instances[].policies` overrides. |
| `--smtp-username`, `--smtp-password` (`SMTP_USERNAME`, `SMTP_PASSWORD`) | `audit` email delivery. |
| `GLFG_WEBHOOK_SECRET` / `--webhook-secret-file` | `serve` webhook receiver secret. |

`GITLAB_TOKEN`, `PRIVATE_TOKEN` and the other token environment variables are **not** resolved. To keep the GitLab token in a store, set `settings.gitlab.token` (or `instances[].token`) to the reference.

### Licensing, safety and masking

- **Licence check first.** A policy with no references makes no licence check, creates no cloud client and makes no Vault login. With references, the licence key is resolved (if it is a reference), then `secrets.external` is checked, then the other secrets are fetched. There is no dry-run exemption: resolving secrets is an integration, not a preview.
- **Fail closed.** A typo in a known scheme, an unknown option, a missing secret, a missing permission or an empty value stops the command before any GitLab call. Errors name the field, the reference and the missing IAM action or Vault capability, never a value.
- **Masking.** Every resolved value is masked wherever the governor writes it: log records, the old and new values and details of every diff (and so the run reports and notifications built from them). `config render` never fetches, so it shows the references, not the values.
- **Untrusted configs.** Configurations supplied by an event (Lambda invocation payloads and S3 objects named by an event) may not hold references and are rejected if they do. Only the operator's own `CONFIG_*` policy can use them.

### Credentials for the secret stores

#### AWS

The AWS backends use the default AWS credential chain: environment variables, the shared config and profile, **IRSA / EKS Pod Identity** on Kubernetes, the **ECS task role**, the **Lambda execution role** or an EC2 instance profile. No keys go in the policy. The region comes from the ARN when the reference is one, otherwise from `AWS_REGION` / the default config. The identity needs:

| Reference | IAM actions |
|---|---|
| `aws-secrets://` | `secretsmanager:GetSecretValue` on the secret, plus `kms:Decrypt` on its key if it uses a customer managed KMS key |
| `aws-ssm://` | `ssm:GetParameter` on the parameter, plus `kms:Decrypt` on its key for a `SecureString` with a customer managed key |

#### Vault

`settings.secrets.vault` says where Vault is and how to log in. Every field is optional and falls back to the environment variable in brackets, so a pod or job that already has the usual `VAULT_*` variables needs no settings at all.

```yaml
settings:
  gitlab:
    token: "vault://secret/gitlab-fleet-governor#gitlab_token"
  secrets:
    vault:
      address: "https://vault.example.com:8200"   # VAULT_ADDR
      namespace: "admin/platform"                 # VAULT_NAMESPACE (Vault Enterprise / HCP)
      ca_cert: "/etc/vault/ca.pem"                # VAULT_CACERT; empty uses the system roots
      auth:
        method: kubernetes                        # token (default), kubernetes or approle
        role: gitlab-fleet-governor               # Kubernetes auth role
```

| Field | Environment fallback | Notes |
|---|---|---|
| `address` | `VAULT_ADDR` | Required (here or in the environment). `http://` is accepted, but `validate` warns unless the host is loopback. |
| `namespace` | `VAULT_NAMESPACE` | Sent as `X-Vault-Namespace` on the login and every read. |
| `ca_cert` | `VAULT_CACERT` | PEM file. TLS verification cannot be turned off. |
| `auth.method` | `GLFG_VAULT_AUTH_METHOD` | `token` (default), `kubernetes` or `approle`. |
| `auth.mount` | `GLFG_VAULT_AUTH_MOUNT` | Auth mount path; defaults to the method name (`kubernetes`, `approle`). |
| `auth.token_file` | `VAULT_TOKEN`, then `~/.vault-token` | **token**: a file holding the token. |
| `auth.role` | `GLFG_VAULT_AUTH_ROLE` | **kubernetes**: the role to log in as. |
| `auth.jwt_file` | | **kubernetes**: the service account token; defaults to `/var/run/secrets/kubernetes.io/serviceaccount/token`. |
| `auth.role_id` | `VAULT_ROLE_ID` | **approle**: the role ID (an identifier, not a secret). |
| `auth.secret_id_file` | `VAULT_SECRET_ID` | **approle**: a file holding the secret ID. Leave both unset for a role with `bind_secret_id=false`. |

The governor logs in once per run, and only when the policy holds a `vault://` reference. The Vault token, the service account JWT and the AppRole secret ID are masked like resolved values. Secrets are read with the [KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-version); a deleted or destroyed version fails the run. The token's policy needs `read` on each secret's data path:

```hcl
path "secret/data/gitlab-fleet-governor" {
  capabilities = ["read"]
}
```

`settings.secrets` is not allowed in event-supplied configurations, like the references themselves.

See [deployment.md](deployment.md#secret-references) for the Helm, operator, ECS and Lambda wiring.

### Checking references

```bash
# Offline: syntax and options only, lists the references (never fetches)
gitlab-fleet-governor validate -c policy.yaml
gitlab-fleet-governor validate -c policy.yaml --json   # "secret_references": [{field, reference}]

# Fetch every reference once to prove access (Enterprise; values are never printed)
gitlab-fleet-governor validate -c policy.yaml --resolve-secrets
```

---

## Configuration Sources & Precedence

Configurations are resolved in the following priority order:

1. CLI flag: `--config <path>`, `-c <path>`, or `-c -` (standard input).
2. Inline environment content: `CONFIG_CONTENT`, `CONFIG_YAML`, `CONFIG_JSON`.
3. Source reference environment: `CONFIG_SOURCE`, `CONFIG_FILE` (supports file paths or `s3://bucket/key`).
4. Default candidate files in the working directory:
   - `gitlab-fleet-governor.yaml`, `.gitlab-fleet-governor.yaml`
   - `gitlab-fleet-governor.yml`, `.gitlab-fleet-governor.yml`
   - `gitlab-fleet-governor.json`, `.gitlab-fleet-governor.json`
   - `config.yaml`, `config.yml`, `config.json`

---

## `settings` Reference

| Field | Type | Default | Description |
|---|---|---|---|
| `dry_run` | bool | `true` | When true, previews changes without mutating GitLab state. |
| `concurrency` | int | `10` | Number of concurrent worker goroutines. |
| `log_level` | string | `"info"` | Log level: `"debug"`, `"info"`, `"warn"`, `"error"`. |
| `log_format` | string | `"text"` | Log format: `"text"` (colored human-readable) or `"json"`. |
| `report_format`| string | `"table"`| Report output format: `"table"`, `"json"`, `"csv"`, `"markdown"`. |
| `output_file_path` | string | `""` | Optional file path to save the summary report. |
| `service_accounts` | []string | `[]` | Usernames, user IDs, or emails of accounts to classify as service accounts / bots. Email entries only match with an administrator token (see below). Also `--service-accounts` / `FLEET_SERVICE_ACCOUNTS`. |
| `bot_patterns` | []string | `[]` | Wildcard or substring patterns matched against usernames, display names, and emails to classify bots. |
| `audit.format` | string | `""` | Audit report format when `--format` is not given: `xlsx`, `json`, `csv`, `markdown`, `html`, `sarif` or `table`. Empty uses the output file extension. `sarif` needs `audit.export.sarif`. |
| `audit.output_file` | string | `""` | Audit report path when `-o` / `--output-file` is not given. |
| `audit.xlsx.merge_project_cells` | bool | `false` | Merge the project ID, name, state and URL cells across each project's rows in the Excel audit report. By default every row carries its project, so sheets sort and filter cleanly. Also `--xlsx-merge-project-cells`. |
| `audit.protected_environments.exclude_stopped` | bool | `false` | Leave environments GitLab reports as stopped out of the `protected_environments` audit. Also `--exclude-stopped-environments`. |
| `audit.protected_environments.exclude_patterns` | []string | `[]` | Leave environments whose name matches a pattern out of the `protected_environments` audit. `*` matches any characters, `/` included, so `review/*` matches every review app. Also `--exclude-environments`. |
| `gitlab.base_url` | string | `"https://gitlab.com/api/v4"` | GitLab REST API v4 base URL. |
| `gitlab.token` | string | `""` | Authentication token (`GITLAB_TOKEN` / `PRIVATE_TOKEN`), or a [secret reference](#secret-references). |
| `gitlab.token_type` | string | `"private_token"` | Auth token type: `"private_token"`, `"oauth"`, `"job_token"`. |
| `gitlab.timeout_seconds` | int | `30` | HTTP request timeout in seconds. |
| `gitlab.rate_limit_rps` | float | `30.0` | Client-side proactive token-bucket request rate limit. |
| `gitlab.rate_limit_burst` | int | `50` | Client-side token-bucket burst capacity. |
| `gitlab.max_retries` | int | `3` | Maximum retry attempts for HTTP 429 and 5xx errors. |
| `gitlab.retry_base_delay_ms`| int | `500` | Base exponential backoff delay in milliseconds. |
| `gitlab.retry_max_delay_ms` | int | `30000` | Cap for exponential backoff delay in milliseconds. |
| `license.key` | string | `""` | Commercial enterprise license key token string, or a [secret reference](#secret-references). |
| `license.file` | string | `""` | Path to commercial enterprise license key file. |
| `secrets.vault` | object | unset | Vault address, namespace, CA and login for `vault://` references (Enterprise). See [Vault](#vault). |

> [!WARNING]
> GitLab returns a member's `email` only to administrators, or for the token owner's own account. With a non-admin token, `service_accounts` email entries never match, so those accounts are counted as humans and get human severity and remediation. List them by username or user ID instead. `validate` warns about email entries, the audit warns at start when the token is not an administrator, and at the end of a run it lists any `service_accounts` entries that matched no user (typos, accounts outside the audited projects, or hidden emails).

> [!TIP]
> For full details on subscription plans, feature entitlements (Free Community Tier, Pro Plan, Enterprise Plan), and the Community zero-check guarantee, see the **[Subscription Plans & Feature Matrix](plans.md)**.

### `settings.notifications`

Sends a summary after `run`, `audit` and each Lambda run to Slack, Microsoft Teams, Google Chat, AWS SNS or any HTTPS endpoint (Pro, features `notify.slack`, `notify.teams`, `notify.google_chat`, `notify.sns`, `notify.webhook`).

```yaml
settings:
  notifications:
    slack:
      webhook_url: "${SLACK_WEBHOOK_URL}"   # incoming webhook
      channel: "#security-alerts"           # optional
      min_severity: warning                 # info | warning (default) | critical
    teams:
      webhook_url: "${TEAMS_WEBHOOK_URL}"   # Teams Workflows webhook (Adaptive Card)
      min_severity: critical
    google_chat:
      webhook_url: "${GOOGLE_CHAT_WEBHOOK_URL}"  # space webhook (cardsV2 card)
      thread_key: "fleet-governor"          # optional: reply in one thread
      min_severity: warning
    sns:
      topic_arn: "arn:aws:sns:us-east-1:123456789012:governance-alerts"
    webhook:
      url: "${ALERT_WEBHOOK_URL}"           # receives the JSON summary
```

| Result | Severity |
|---|---|
| `run`: failed operation or run error | `critical` |
| `run`: drift found by a plan | `warning` |
| `run`: change applied successfully | `changed` (shown as a success) |
| `audit`: CRITICAL or HIGH finding | `critical` |
| `audit`: MEDIUM or LOW finding | `warning` |
| `audit`: the report email could not be sent | `critical`, listed first with the SMTP error |
| Nothing to report | `info` |

A channel is notified when the overall severity reaches its `min_severity`, so `info` means every run. `changed` is not an issue, but it is delivered like a `warning`: with the default `min_severity: warning` every apply run that changed something is reported, and `critical` limits a channel to failures. Slack, Teams and Google Chat render the same layout, top to bottom:

1. Title: an icon (🔴 critical, 🟠 warning, ✅ changes applied, 🟢 nothing to report) and the headline, e.g. `🟠 GitLab Fleet Governor: governance plan found 1 issue(s) (0 critical, 1 warning)` or `✅ GitLab Fleet Governor: governance run applied changes to 9 project(s)`.
2. `Severity: WARNING`, or `Result: CHANGES APPLIED` / `Result: NO ISSUES` when there are no issues.
3. Counts: Critical, Warning, Scanned, then Changed (apply runs) or Violations (audits), then Mode.
4. **Findings**: the five most severe items at or above the threshold, issues first, then applied changes (`CHANGED`, in green), each as `SEVERITY source · target: message`, then `…and N more`.
5. Footer: `Command run | Mode plan | Instances: … | Report: … | Version 0.25.0 | 2026-12-11 05:30 UTC`.

SNS and `webhook` receive the full JSON summary (`command`, `mode`, `severity`, `counts`, `items`, ...); `severity` and item severities can be `changed`, and `counts` has a `changed` key.

**Google Chat.** Create the webhook in the space under *Apps & integrations > Webhooks*; the URL must be `https://chat.googleapis.com/v1/spaces/...` and holds the space's `key` and `token`. Each summary is a card in the layout above; mobile notifications show the headline. With `thread_key`, every summary is posted as a reply in the thread with that key (`messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD`), and a new thread is started if it no longer exists. Without it, each summary starts a new thread.

**Flags and environment.** `run` and `audit` also take `--notify-slack-webhook`, `--notify-slack-channel`, `--notify-teams-webhook`, `--notify-google-chat-webhook`, `--notify-google-chat-thread-key`, `--notify-sns-topic-arn`, `--notify-webhook-url` and `--notify-min-severity`. Precedence is flag, then policy, then environment. The environment variables are `GLFG_SLACK_WEBHOOK_URL`, `GLFG_SLACK_CHANNEL`, `GLFG_TEAMS_WEBHOOK_URL`, `GLFG_GOOGLE_CHAT_WEBHOOK_URL`, `GLFG_GOOGLE_CHAT_THREAD_KEY`, `GLFG_SNS_TOPIC_ARN`, `GLFG_NOTIFY_WEBHOOK_URL` and `GLFG_NOTIFY_MIN_SEVERITY`. A `--notify-min-severity` flag applies to every channel.

> [!IMPORTANT]
> Webhook URLs are credentials. Keep them in the environment or in `${VAR}` references, not in the policy file or on the command line, where they end up in shell history and process listings.
> - The policy's webhook URLs can also be [secret references](#secret-references) (Enterprise).
> - Only `https://` URLs are accepted, redirects are not followed, and URLs are never logged or echoed in errors. `config render` shows them as `<redacted>`.
> - Each request times out after 5 seconds. A failed notification is logged as a warning and never changes the command's exit code.
> - For `run` and `audit`, the licence is checked against the GitLab host the command talks to: `settings.gitlab.base_url`, or `GITLAB_BASE_URL` / `CI_API_V4_URL` when the policy doesn't set one.
> - For SNS, the AWS credentials need `sns:Publish` on the topic. The region is taken from the ARN.
> - On Lambda, notification targets come only from the function's `GLFG_*` environment variables. `settings.notifications` in any config is ignored there, and an event-supplied config that sets it is rejected (see [lambda.md](lambda.md)).

---

## `targets` Reference

### `group_selector`

Controls group hierarchy discovery:

```yaml
targets:
  group_selector:
    group_ids_include: [101, 102]
    group_ids_exclude: [999]
    group_paths_include:
      - "engineering"
      - "platform/infrastructure"
    group_paths_exclude:
      - "engineering/archived"
    recursive: true # BFS traversal of all child subgroups (default: true)
```

### `project_selector`

Filters projects within discovered groups:

```yaml
targets:
  project_selector:
    namespaces_include:
      - "engineering/services"
    namespaces_exclude:
      - "engineering/services/deprecated"
    project_name_regex_include: '.*-service$'
    project_name_regex_exclude: '^temp-.*'
    topics_include: ["tier-1", "backend"]
    topics_exclude: ["experimental"]
    visibility: "private" # "public", "internal", "private", or "any"
    archived: false       # false (active only), true (archived only), omit (any)
    exclude_marked_for_deletion: true # true (exclude pending deletion), false (include), omit (defaults to true if archived is false)
    id_range:
      min: 1
      max: 50000
```

---

## `instances` Reference

A policy can govern several GitLab instances in one run, for example gitlab.com and a self-managed instance. Governing more than one instance requires an **Enterprise** licence (feature `platform.multi_instance`); without one, a dry-run `run` still works and prints a warning, and `apply` is refused. `audit` always needs the licence for more than one instance, whatever the dry-run setting, because an audit is production use.

```yaml
version: "v1"
settings:
  gitlab:
    timeout_seconds: 60      # shared defaults for every instance
targets:                     # used by instances without their own targets
  group_selector:
    group_paths_include: ["platform"]
instances:
  - name: saas
    base_url: "https://gitlab.com/api/v4"
    token: "${GITLAB_SAAS_TOKEN}"
    targets:
      group_selector:
        group_paths_include: ["enterprise-fleet"]
  - name: self-managed
    base_url: "https://gitlab.internal.example.com/api/v4"
    token: "${GITLAB_SELF_MANAGED_TOKEN}"
    rate_limit_rps: 20
    policies:                # merged over the top-level policies
      push_rules:
        max_file_size: 50    # prevent_secrets: true is kept
      protected_branches:    # matched by name
        - name: main         # only this rule changes
          allowed_to_merge:
            - access_level: 40
        - name: develop      # not protected on this instance
          $remove: true
        - name: hotfix/*     # added on this instance
policies:                    # apply to every instance
  push_rules:
    prevent_secrets: true
    max_file_size: 10
  protected_branches:
    - name: main
      allowed_to_merge:
        - access_level: 30
    - name: develop
```

| Field | Description |
|---|---|
| `name` | Required. Lowercase letters, digits, `-` and `_`, up to 63 characters; unique. Shown in reports and logs. |
| `base_url` | The instance's REST API URL. Defaults to `https://gitlab.com/api/v4`. |
| `token` | Required. The instance's own token, usually `${VAR}`. |
| `token_type`, `timeout_seconds`, `rate_limit_rps`, `rate_limit_burst`, `max_retries`, `retry_base_delay_ms`, `retry_max_delay_ms` | As in `settings.gitlab`. Unset values inherit `settings.gitlab`, then the built-in defaults. Each instance has its own rate limiter and retries. |
| `targets` | Group and project selectors for this instance. When unset, the top-level `targets` apply. |
| `policies` | Overrides for this instance, merged over the top-level `policies` (see below). When unset, the top-level policies apply unchanged. |

Behaviour:

- **No environment fallbacks.** An instance's client uses only its own `base_url` and `token`. `GITLAB_BASE_URL`, `CI_API_V4_URL`, `GITLAB_TOKEN` and the other token variables are ignored, so one instance's credential is never sent to another. `settings.gitlab.token` can't be combined with `instances`, and `settings.gitlab.base_url` is not used.
- **One instance at a time.** Instances run in the order listed. If one fails, the rest still run, and the command exits with an error naming each failed instance.
- **One fleet for licensing.** Projects on every instance count towards the licence's project limit together, and the licence's host scope must cover each instance.
- **Reports.** Table and Markdown reports list each instance and show paths as `instance:path`. CSV gains a leading `instance` column, and JSON adds `instance` to each target and an `instances` summary. Single-instance reports are unchanged.
- **Policy overrides.** An instance's `policies` is merged over the top-level `policies` before the run. Use [`config render`](#checking-the-effective-policy) to see the result.
- **Other commands.** `audit` covers every instance in one report (see below). `export` and `merge` work on one instance at a time: pass `--instance <name>`.

#### Auditing several instances

`audit` audits each instance with its own client and writes one report:

- Every finding and user carries its instance. JSON adds an `instance` field and an `instances` summary, with each instance's URL, audit identity, project count, violation count and any error.
- CSV gains a leading `Instance` column, and the XLSX workbook adds an `Instance` column to each sheet plus a **GitLab Instances** sheet.
- Table, Markdown and HTML reports list the instances and show paths as `instance:path`.
- Projects are counted per instance, so project 42 on two instances is two projects, and the licence attestation covers the whole fleet.
- If an instance fails, the others are still audited and the report is still written, with the failure recorded. The command then exits with an error naming the failed instances.

### How overrides merge

| Override value | Effect |
|---|---|
| A mapping (e.g. `push_rules: {max_file_size: 50}`) | Merged field by field; fields the override doesn't mention are kept. |
| A list with a natural key (table below) | Merged item by item. An item whose key matches a top-level item is merged into it, an item with a new key is added, and an item with `$remove: true` drops the matching top-level item. |
| `{$replace: [...]}` on such a list | Replaces the top-level list as a whole. |
| Any other list or value | Replaces the top-level value. Lists inside a matched item, such as `allowed_to_merge`, replace too. |
| `null` | Removes the section or field on this instance, so it is no longer managed there. Nothing is deleted from GitLab. |

| List | Items matched by |
|---|---|
| `protected_branches` | `name` |
| `protected_tags` (or `protected_tags.rules`), `protected_environments` (or `.rules`) | `name` |
| `approval_rules.rules`, `target_branch_rules.rules` | `name` |
| `variables` | `key` and `environment_scope` (unset means `*`) |
| `webhooks` | `url` |
| `repository_files` | `path` |
| `branch_merges` | `source_branch` and `target_branch` |
| `runners.runners` | `id` |
| `members.allowed_members` | `username` |

The merged result is checked like the top-level policies. Unknown fields, invalid values, an item without its key, a duplicate key, a `$remove` that matches nothing, and a marker used anywhere else all fail at load with an `instances[N].policies…` error. Licence features are worked out from each instance's merged policies.

### Checking the effective policy

`config render` prints the policy each instance is governed with, after inheritance and overrides, without calling any API:

```bash
gitlab-fleet-governor config render -c policy.yaml
gitlab-fleet-governor config render -c policy.yaml --instance self-managed --format json
```

GitLab tokens, the licence key, webhook `secret_token` values and the values of masked variables are printed as `<redacted>`.

---

## `policies` Reference

### 1. `push_rules`

```yaml
policies:
  push_rules:
    author_email_regex: '@company\.com$'
    branch_name_regex: '^(main|release\/.*|feat\/.*)$'
    commit_message_regex: '^(feat|fix|docs|chore)(\(.*\))?: .+'
    commit_message_negative_regex: '(?i)wip|do not merge'
    file_name_regex: '(id_rsa|\.pem|\.pfx|\.key)$'
    max_file_size: 20 # Megabytes (MB)
    commit_committer_check: true
    member_check: true
    prevent_secrets: true
    deny_delete_tag: true
    reject_unsigned_commits: true
    reject_non_dco_commits: true
```

### 2. `protected_branches`

```yaml
policies:
  protected_branches:
    - name: "main"
      allowed_to_push:
        - access_level: 0 # 0=No Access, 30=Developer, 40=Maintainer, 60=Admin
      allowed_to_merge:
        - access_level: 40
      allowed_to_unprotect:
        - access_level: 40
      allow_force_push: false
      code_owner_approval_required: true

    - name: "release/*"
      allowed_to_push:
        - access_level: 40
      allowed_to_merge:
        - access_level: 40
      allow_force_push: false
      code_owner_approval_required: true
```

### 3. `protected_environments`

Declaratively govern deployment access tiers, required approval counts, and approver rules across fleet environments. Supports pruning unmanaged environments, wildcard pattern expansion (`dr-*`, `prod-*`), and automatic username and group path resolution:

```yaml
policies:
  protected_environments:
    prune: true # Optional: unprotect environments not declared in policy or matching wildcards
    rules:
      - name: "production"
        required_approval_count: 2
        deploy_access_levels:
          - access_level: 40 # 30=Developer, 40=Maintainer, 60=Admin
        approval_rules:
          - access_level: 40
            required_approvals: 2
            group_path: "security/appsec" # Resolves group path to group ID
      - name: "staging"
        required_approval_count: 1
        deploy_access_levels:
          - access_level: 30
      - name: "dr-*" # Wildcard expansion against project environments
        required_approval_count: 1
        deploy_access_levels:
          - access_level: 30
            username: "deploy-service-bot" # Resolves username to user ID
```

> [!TIP]
> **Backward Compatibility**: `protected_environments` also accepts a direct list of environment rules without the `prune` wrapper (e.g. `protected_environments: [{ name: "production", ... }]`).

### 4. `protected_tags`

Declaratively govern tag creation rules on release tags and Git version patterns across the fleet. Supports wildcard matching (`v*`, `release-*`), granular `allowed_to_create` tiers (No Access: 0, Developer: 30, Maintainer: 40, Owner: 50, Admin: 60), automatic username and group path resolution, and pruning unmanaged protected tags:

```yaml
policies:
  protected_tags:
    prune: true # Optional: unprotect tags not declared in policy
    rules:
      - name: "v*"
        allowed_to_create:
          - access_level: 40 # 40=Maintainer
      - name: "release-*"
        allowed_to_create:
          - access_level: 40
          - group_path: "release-managers" # Resolves group path to group ID
      - name: "*-hotfix"
        allowed_to_create:
          - access_level: 40
          - username: "release-bot" # Resolves username to user ID
```

> [!TIP]
> **Backward Compatibility**: `protected_tags` also accepts a direct list of tag rules without the `prune` wrapper (e.g. `protected_tags: [{ name: "v*", allowed_to_create: [{ access_level: 40 }] }]`).

### 5. `approval_rules`

```yaml
policies:
  approval_rules:
    settings:
      allow_author_approval: false
      allow_committer_approval: false
      allow_overrides_to_approver_list_per_merge_request: false
      retain_approvals_on_push: true
      selective_code_owner_removals: true
      require_password_to_approve: false
    rules:
      - name: "Security Gate"
        approvals_required: 2
        user_usernames: ["sec_lead", "appsec_bot"]
        group_paths: ["security/appsec-reviewers"]
        protected_branch_names: ["main", "release/*"]
        rule_type: "regular"
      - name: "Review Bot"
        approvals_required: 1
        user_usernames: ["review-bot"]
        default_branch_only: true # main in one project, master in another
    prune: true # Deletes unmanaged named approval rules
```

#### Limiting a rule to branches

| Field | The rule applies to merge requests that target |
|---|---|
| none of these | every branch |
| `protected_branch_names` | the named protected branches |
| `protected_branch_ids` | the protected branches with these IDs. IDs differ in every project, so use names in a fleet policy |
| `default_branch_only: true` | the project's default branch, or `project_settings.default_branch` if the policy sets it |
| `applies_to_all_protected_branches: true` | every protected branch, including ones protected later |

`protected_branch_names` and `protected_branch_ids` can be combined. The other fields can't be combined with them or with each other.

- **Names match exactly.** `release/*` matches a protected branch entry called `release/*`, not one called `release/1.0`. A default branch that is protected only by a wildcard entry such as `*` doesn't match either, because using that entry would make the rule wider than you asked for. Add the branch to `protected_branches` to fix this. Branches that the same policy protects count as protected in a dry run.
- **A branch that isn't protected never widens the rule.** The run reports it with an `AUDIT` entry. If some of the names match, the rule covers those. If none match, the rule is skipped for that project: it isn't created, and an existing rule with that name isn't changed or pruned.
- **The policy is the source of truth.** If a rule has none of these fields, a run clears any branches set on that rule in GitLab, and it then applies to every branch.

> [!IMPORTANT]
> Earlier versions accepted `protected_branch_names` but ignored it, so those rules apply to every branch. The first run after upgrading narrows them. It also clears branches that were set by hand in GitLab on rules whose policy names none. Check a dry run first.

### 5. `project_settings` & `pipeline_retention`

```yaml
policies:
  project_settings:
    default_branch: "main"
    squash_option: "always" # "never", "always", "default_on", "default_off"
    merge_method: "rebase_merge" # "merge", "rebase_merge", "ff"
    only_allow_merge_if_pipeline_succeeds: true
    allow_merge_on_skipped_pipeline: false
    only_allow_merge_if_all_discussions_are_resolved: true
    remove_source_branch_after_merge: true
    keep_latest_artifact: true
    printing_merge_request_link_enabled: true
    auto_cancel_pending_pipelines: "enabled"
    auto_devops_enabled: false
    container_expiration_policy:
      cadence: "7d"
      enabled: true
      keep_n: 10
      older_than: "30d"
    # Security settings
    visibility: "private"                     # "private", "internal", "public"
    public_jobs: false                        # hide job logs/artifacts from non-members
    request_access_enabled: false
    forking_access_level: "private"           # "disabled", "private", "enabled"
    ci_forward_deployment_enabled: true       # skip outdated deployment jobs
    ci_push_repository_for_job_token_allowed: false
    ci_pipeline_variables_minimum_override_role: "maintainer"  # "no_one_allowed", "developer", "maintainer", "owner"
    ci_restrict_pipeline_cancellation_role: "maintainer"       # "developer", "maintainer", "no_one" (Premium)

  pipeline_retention:
    retention_days: 30 # Maps to ci_delete_pipelines_in_seconds = 2592000
```

### 6. `variables`

```yaml
policies:
  variables:
    - key: "GLOBAL_REGISTRY_URL"
      value: "registry.company.internal"
      variable_type: "env_var" # "env_var" or "file"
      protected: true
      masked: false
      raw: true
      environment_scope: "*"
      description: "Internal container registry mirror"

    - key: "PROD_DEPLOY_KEY"
      value: "${SECRET_PROD_DEPLOY_KEY}"
      protected: true
      masked: true
      environment_scope: "production"

    - key: "SONAR_TOKEN"
      value: "aws-secrets://ci/sonar#token"   # fetched at run time (Enterprise)
      protected: true
      masked: true
```

A `value` can be a [secret reference](#secret-references). The fetched value is what GitLab receives and is compared with the live variable, and it is masked in every diff and report.

### 7. `runners`

```yaml
policies:
  runners:
    shared_runners_enabled: true
    group_runners_enabled: true
    runners:
      - id: 42
        paused: false
        locked: true
        tag_list: ["linux", "docker", "gpu"]
        run_untagged: false
        access_level: "ref_protected"
```

### 8. `compliance`

```yaml
policies:
  compliance:
    framework_name: "SOC2"
    prune: false
```

### 9. `webhooks`

```yaml
policies:
  webhooks:
    - url: "https://siem.internal.company.com/api/v1/gitlab-events"
      push_events: true
      merge_requests_events: true
      pipeline_events: true
      job_events: false
      enable_ssl_verification: true
      secret_token: "${SIEM_WEBHOOK_SECRET}"   # or a secret reference, e.g. aws-ssm:///siem/hook-secret
```

### 10. `members`

```yaml
policies:
  members:
    max_access_level: 40 # Flags owner roles
    enforce_expires_at: true
    owners_require_expiry: true # user_access audit also flags Owners without an expiry
    max_expiration_days: 90
    denied_members: ["external_contractor_bad"]
    allowed_members:
      - username: "security_auditor"
        access_level: 20 # Reporter
        expires_at: "2026-12-31"

### 11. `target_branch_rules`

Declaratively govern GitLab Merge Request Branch Workflow default targets based on source branch naming patterns:

```yaml
policies:
  target_branch_rules:
    prune: true # Deletes unmanaged target branch rules
    rules:
      - name: "feature/*"
        target_branch: "develop"
      - name: "hotfix/*"
        target_branch: "main"
      - name: "release/*"
        target_branch: "production"
      - name: "*"
        target_branch: "main" # Universal catch-all must be placed at the end
```

#### Deterministic Evaluation Order & Shadowing Guardrails
- **Evaluation Order**: GitLab evaluates target branch rules top-down on a first-match basis. The declared sequence in YAML (`rules[0]`, `rules[1]`, ...) defines the exact evaluation priority (`rules[0]` matches first).
- **Universal Catch-All (`*`)**: Always place universal catch-alls or general fallback patterns at the very end of the `rules` array. Defining `*` before specific patterns triggers a validator lint warning because earlier catch-alls shadow all subsequent rules.
- **Order Drift Remediation**: GitLab stores target branch rules in reverse creation order (`ORDER BY created_at DESC, id DESC`). Fleet Governor detects order drift (`target_branch_rules:evaluation_order`) and automatically resequences existing rules by destroying and recreating them in reverse sequence (`rules[N-1]` down to `rules[0]`), ensuring `rules[0]` appears top-most in GitLab UI.


### 12. `repository_files`

Declaratively enforce and synchronize standardized files across fleet repositories (e.g. `CODEOWNERS`, `SECURITY.md`, `.editorconfig`, baseline `.gitlab-ci.yml` includes):

```yaml
policies:
  repository_files:
    - path: "CODEOWNERS"
      content: |
        # Enterprise CODEOWNERS policy
        # Auto-managed by gitlab-fleet-governor — do not edit manually
        *                              @platform/security-reviewers
        /src/                          @platform/backend-leads
      target_branch: "main" # Optional. Dynamically falls back to project default branch (e.g. main/master)
      enforcement: "merge_request" # direct_commit | merge_request | audit_only
      mr_title: "chore: sync CODEOWNERS to enterprise policy"
      mr_labels: ["automated", "governance", "CODEOWNERS"]
      auto_merge: false

    - path: "SECURITY.md"
      content_file: "templates/SECURITY.md.tmpl" # Local path or s3:// URI
      target_branch: "main"
      enforcement: "merge_request"

    - path: ".gitlab-ci.yml"
      ensure_contains:
        - "include:"
        - "project: 'platform/ci-templates'"
      # target_branch omitted: dynamically defaults to project.default_branch
      enforcement: "direct_commit"
```

> [!NOTE]
> - `target_branch` is optional. When omitted, it dynamically resolves to the target project's `default_branch` (falling back to `"main"` if unset).
> - Line endings (`\r\n` vs `\n`) and leading/trailing whitespace are automatically normalized during drift evaluation to prevent false-positive changes across platforms.
> - When using `direct_commit` on branches with push restrictions (`allowed_to_push: 0`), GitLab Fleet Governor catches the HTTP 403 Forbidden and advises switching to `merge_request` enforcement.


### 13. `group_settings`

Group-level security and membership settings, applied to every targeted group (Pro, feature `governance.group_settings`). Unset fields are left as they are, and only settings that differ from the policy are sent to GitLab.

```yaml
policies:
  group_settings:
    visibility: private                       # private | internal | public
    require_two_factor_authentication: true
    two_factor_grace_period: 48               # hours
    project_creation_level: maintainer        # noone | owner | maintainer | developer | administrator
    subgroup_creation_level: owner            # owner | maintainer
    share_with_group_lock: true
    membership_lock: true                     # Premium
    prevent_forking_outside_group: true       # Premium
    request_access_enabled: false
    emails_enabled: true
    mentions_disabled: false
    ip_restriction_ranges: ["10.0.0.0/8"]     # Premium; [] removes the restriction
    allowed_email_domains: ["example.com"]    # Premium; [] removes the restriction
    default_branch_protection:                # applied to new projects' default branch
      allowed_to_push: [40]                   # 0 no one, 30 developer, 40 maintainer, 60 admin
      allowed_to_merge: [40]
      allow_force_push: false
      developer_can_initial_push: false
      code_owner_approval_required: true      # Premium
```

> [!NOTE]
> - `ip_restriction_ranges` and `allowed_email_domains` are compared without regard to order or case.
> - GitLab refuses to make a group more restricted than its projects or subgroups, for example `visibility: private` on a group that has a public project. The run reports that group as failed with GitLab's error.
> - Premium-only settings fail with GitLab's error on Free instances.
> - Group settings are applied to every group the targets select, including subgroups when `recursive` is on.


### 14. `job_token_scope`

Which projects and groups may use their CI/CD job tokens to access each targeted project (Pro, feature `governance.job_token_scope`).

```yaml
policies:
  job_token_scope:
    limit_access: true                        # "Limit access to this project"
    allowed_projects: ["platform/deployer", "4242"]   # full path or numeric ID
    allowed_groups: ["platform/release"]
    prune: true                               # remove entries that aren't listed
```

> [!NOTE]
> - Unset `allowed_projects` or `allowed_groups` leaves that list unmanaged. Without `prune`, listed entries are added and nothing is removed.
> - The project itself is always on its own allowlist and is never removed.
> - Entries are added before `limit_access` is turned on, so a project the policy keeps is never locked out in between.
> - An entry that can't be resolved fails the project with `cannot resolve project "…"`.

### 15. `secret_push_protection`

Turns GitLab secret push protection on or off for each targeted project (Pro, feature `governance.secret_push_protection`; requires GitLab Ultimate).

```yaml
policies:
  secret_push_protection:
    enabled: true
```


### 16. `deploy_keys`

Deploy keys enabled on each targeted project (Pro, feature `governance.deploy_keys`).

```yaml
policies:
  deploy_keys:
    keys:
      - title: "release-bot"
        key: "ssh-ed25519 AAAAC3Nz... release-bot"   # needed to add the key where it's missing
        can_push: true
      - title: "ci-reader"
        fingerprint: "SHA256:3+l2zztZvcsCJ5rYMz9NXMsm1cv9mJooUXy6v1qjPY0"   # match without the key
    deny_push: true        # keys not listed become read-only
    max_age_days: 90       # report keys older than this for rotation
    prune: false           # true removes keys not listed from the project
```

| Situation | Effect |
|---|---|
| Listed key missing, `key` given | Added with `can_push` (default `false`) |
| Listed key missing, no `key` | Reported (`AUDIT`); add the public key to have it added |
| Listed key present with a different `can_push` | Updated |
| Key not listed, `prune: true` | Removed from the project |
| Key not listed, `deny_push: true` and it can push | Made read-only |
| Key older than `max_age_days` | Reported for rotation |

Keys are matched by SHA256 fingerprint when `key` or `fingerprint` is set (as shown by `ssh-keygen -lf`), otherwise by title (case-insensitive). Removing a deploy key only disables it for that project; keys shared with other projects stay there.

### 17. `deploy_tokens`

Rules every project and group deploy token must meet (Pro, feature `governance.deploy_tokens`). Tokens are never created: GitLab shows a token's secret only once.

```yaml
policies:
  deploy_tokens:
    allowed_scopes: ["read_repository", "read_registry"]
    require_expires_at: true
    max_expiration_days: 365
    revoke_expired: true         # otherwise expired tokens are only reported
    revoke_noncompliant: false   # true revokes tokens that break the rules above
    expiring_within_days: 14     # audit only: report tokens that expire within 14 days (LOW)
```

Without the `revoke_*` options, every finding is reported as `AUDIT` and nothing is changed. Valid scopes: `read_repository`, `read_registry`, `write_registry`, `read_package_registry`, `write_package_registry`, `read_virtual_registry`, `write_virtual_registry`.

`expiring_within_days` is read only by the `deploy_tokens` audit module, so tokens can be replaced before they expire. It is off unless set, and `run` never revokes a token for it.

### 18. `access_tokens`

Rules for personal, project and group access tokens, checked by the read-only `access_tokens` audit module (see [Audit Modules](operations.md#8b-access-tokens-access_tokens)). `run` ignores this section: tokens are never created, rotated or revoked. The module also runs without this section, with the defaults below.

```yaml
policies:
  access_tokens:
    allowed_scopes: [read_api, read_repository]  # any other scope is HIGH
    require_expires_at: true     # default true: tokens without an expiry date are MEDIUM
    max_expiration_days: 365     # expiry further ahead is LOW (off unless set)
    max_unused_days: 90          # default 90: unused for longer, or never used and older, is MEDIUM; 0 turns it off
    expiring_within_days: 14     # default 14: expiry within this many days is LOW; 0 turns it off
```

Valid scopes: `api`, `read_api`, `read_user`, `read_repository`, `write_repository`, `read_registry`, `write_registry`, `read_virtual_registry`, `write_virtual_registry`, `create_runner`, `manage_runner`, `k8s_proxy`, `ai_features`, `self_rotate`, `read_service_ping`, `sudo`, `admin_mode`.

### 19. `instance_users`

Settings for the read-only `instance_users` audit module, which lists the instance's administrators, external users and active users without two-factor authentication. `run` ignores this section. The module needs an administrator token on a self-managed or Dedicated instance; on GitLab.com or with any other token it is reported as "Not checked". See [Instance Users](operations.md#11-instance-users-instance_users).

```yaml
policies:
  instance_users:
    allowed_admins: [alice, bob]   # usernames or user IDs; any other administrator is HIGH
    require_two_factor: true       # default; false where an identity provider enforces 2FA
```

Without this section the module still runs, with the 2FA check on and no `allowed_admins` check.

### 20. `labels`

Keeps the same group labels, with the same colours and descriptions, in every group a policy matches, and finds labels that drift from that set (Pro, feature `governance.labels`).

```yaml
policies:
  labels:
    groups:
      - match: ["platform", "apps/*"]        # group full paths or path patterns
        ensure:                               # created or updated at group level
          - name: "type::bug"
            color: "#CC0000"
            description: "Something that worked is broken"
          - name: "type::feature"
            color: "#1F75CB"
            description: "New behaviour for users"
        managed_scopes: ["type", "bug", "maintenance", "priority"]
        project_labels: report               # report | promote | prune
        prune_unmanaged: false
```

- **`match`:** a group's full path, or a pattern such as `apps/*` (`*` stays within one path segment). Labels are created in each matched group; its subgroups and projects inherit them. A group or project is governed by its nearest matched group (itself or an ancestor), using the first entry that matches it.
- **`ensure`:** missing labels are created and colour and description drift is fixed. Labels are never renamed. Colours are hex codes. Leave out `description` to keep the live one; an empty string clears it. A label that a matched ancestor group already has is inherited and not created again.
- **`managed_scopes`:** in these scopes (the part of a scoped label before the last `::`), only the labels listed in `ensure` may exist. Scopes compare without regard to case. Anything else is a finding:
  - a group label in a managed scope that isn't listed, such as `type::chore`;
  - a project label in a managed scope, such as `bug::perf` next to the group's `bug::performance`;
  - a label that differs from a listed one only in case;
  - a project or subgroup label with the same name as a listed label (a shadow of the group label).
- **`project_labels`:** what to do with those project labels.
  - `report` (default) lists them with how many issues and merge requests use them.
  - `promote` uses GitLab's promote-to-group label for shadows, which moves issues, merge requests and boards to the group label and removes the copies in the group's other projects. It only does this when the project's own group is the matched group that keeps the label; promoting from a subgroup would create a second copy there, so those are reported instead. Labels that aren't shadows are reported.
  - `prune` deletes a project label only when no issue or merge request uses it, and otherwise reports the counts.
- **`prune_unmanaged`:** deletes unlisted group labels in a managed scope, and subgroup copies of listed labels, when nothing uses them. Off by default: they are only reported.

Deleting a label removes it from every issue and merge request that has it and cannot be undone. Nothing is deleted unless `project_labels: prune` or `prune_unmanaged: true` is set, and never a label that is in use. Usage is counted with the issues and merge requests APIs filtered by the label (all states), so the token must be able to see confidential issues. A label whose name the filter can't express (one with a comma, or named `None` or `Any`) is treated as in use. A label in a project with issues or merge requests turned off is never deleted either, because GitLab hides the items that may still have it. Epics and other work items that are not issues are not counted, so prune group labels with care where epics use them.

To adopt the policy from what a fleet already has, run `export`: it writes the own labels of each exported top-level group as an `ensure` entry, with every scope in use listed in `managed_scopes` (skip it with `--skip-reconcilers labels`).

A relabel option (move issues from `bug::perf` to `bug::performance`, then delete) is not part of this policy yet; the usage counts in the dry run show what to move by hand.

---

## Commercial License Resolution

GitLab Fleet Governor is licensed under the Business Source License 1.1 (BSL 1.1):
- **Free Community Tier**: Governs up to 25 production projects/repositories with zero license key required. Unlimited in local development, staging and test environments, and for `run --dry-run` previews. `audit` and notifications are production use in every mode.
- **Commercial Enterprise Tier**: Required when actively governing >25 production repositories.

### Token Resolution

License tokens are resolved in the following priority order:

1. **CLI Flag**: `--license-key="<token>"`
2. **CLI File Flag**: `--license-file="/path/to/token"`
3. **Policy Setting**: `settings.license.key` or `settings.license.file` in policy YAML/JSON
4. **Environment Variable**: `DIVMORA_LICENSE_KEY`
5. **Environment File**: `DIVMORA_LICENSE_FILE`
6. **Default System Path**: `/etc/divmora/license.key`

### Token Formats & Multi-Product Licensing

DIVMORA commercial licenses can be provided as either:
- **Canonical Compact Token**: `DIV1.<payload>.<signature>`
- **Armored PEM Block**: `-----BEGIN DIVMORA LICENSE KEY----- ... -----END DIVMORA LICENSE KEY-----`

Tokens can be scoped to specific products:
- `gitlab-fleet-governor`: Scoped strictly to GitLab Fleet Governor.
- `*` or `divmora-suite`: Enterprise master token valid across all DIVMORA products.

A single unified environment variable (`DIVMORA_LICENSE_KEY`) or system file (`/etc/divmora/license.key`) can be deployed across your infrastructure, and each tool cryptographically verifies that the token's product claim allows execution.

### Certificate Revocation List (CRL) Resolution

GitLab Fleet Governor supports offline Certificate Revocation Lists (`.divcrl`) as well as dynamic HTTPS CRL synchronization signed by the DIVMORA root key to immediately invalidate compromised, refunded, or superseded commercial licenses:

1. **CLI Flags**:
   - `--license-crl="<crl-token-or-pem>"`: Inline compact token or PEM block.
   - `--license-crl-file="/path/to/crl.divcrl"`: Offline filesystem path.
   - `--license-crl-url="https://crl.divmora.com/..."`: Remote HTTPS distribution point with ETag caching.
2. **Policy Settings**: `settings.license.crl`, `settings.license.crl_file`, or `settings.license.crl_url` in policy YAML/JSON
3. **Environment Variables**: `DIVMORA_CRL`, `DIVMORA_CRL_FILE`, or `DIVMORA_CRL_URL`
4. **Default System Path**: `/etc/divmora/crl.divcrl`

When an active commercial license matches an entry in the resolved CRL, operations halt with an actionable `COMMERCIAL LICENSE REVOKED` error identifying the revoked license ID, revocation timestamp, reason, and CRL ID.

> [!TIP]
> For what the CRL request sends, egress proxies, internal mirrors, persistent caching and air-gapped installs, see [Network & License Connectivity](network.md).

### Managing Commercial Licenses (`license-cli`)

DIVMORA provides the centralized `license-cli` utility from `github.com/divmora/license-go` for operators, platform teams, and enterprise administrators.

#### Installation

Install the official multi-product CLI via Go:

```bash
go install github.com/divmora/license-go/cmd/license-cli@v1.4.3
```

#### Operator Workflows

- **Inspecting Licenses**:
  Decode and verify cryptographic claims, expiry dates, authorized accounts, and product scopes:
  ```bash
  license-cli inspect -license /path/to/license.key
  ```

- **Viewing Live Status Card & Fleet Quota**:
  Display the standardized status banner and evaluate current fleet metrics against token limits:
  ```bash
  license-cli status -license /path/to/license.key -usage "max_projects=42"
  ```

- **Air-Gapped Offline License Requests (`.divreq`)**:
  Generate cryptographically bound air-gapped license requests for secure nodes or VPCs without direct outbound access:
  ```bash
  license-cli request -product "gitlab-fleet-governor" -customer "Acme Corp" -out ./node.divreq
  ```

- **Native CLI Commands**:
  GitLab Fleet Governor also provides built-in inspection commands:
  ```bash
  # Display formatted terminal status card
  gitlab-fleet-governor license status

  # Output structured JSON for monitoring and alerts
  gitlab-fleet-governor license status --json

  # Headless compliance check for automated scripts and CI/CD pipelines
  gitlab-fleet-governor license check

  # Resolve machine and environment fingerprint for node-locked licensing
  gitlab-fleet-governor license fingerprint

  # Output only the primary fingerprint ID (useful for license provisioning and scripts)
  gitlab-fleet-governor license fingerprint -q
  ```



