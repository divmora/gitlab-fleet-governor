# Operations Suite

GitLab Fleet Governor implements an ordered suite of declarative governance reconcilers. Each reconciler inspects the live resource state ($S_L$), compares it against the desired policy declaration ($S_D$), produces an attribute diff ($S_D \ominus S_L$), and idempotently applies mutations when dry-run is disabled.

---

## Reconciler Execution Order

Operations execute sequentially per targeted project/group in the following deterministic order:

| Order | Operation Identifier | Scope | Mutating API Endpoints |
|---|---|---|---|
| 7 | `labels` | Group & Project | `GET/POST/PUT/DELETE /groups/:id/labels`, `GET/DELETE /projects/:id/labels`, `PUT /projects/:id/labels/:id/promote`, `GET /projects/:id/issues`, `/merge_requests` (usage counts) |
| 10 | `push_rules` | Project & Group | `GET/POST/PUT /projects/:id/push_rule`, `GET/POST/PUT /groups/:id/push_rule` |
| 15 | `repository_files` | Project | `GET/POST/PUT /projects/:id/repository/files/:file_path`, `POST /projects/:id/merge_requests` |
| 20 | `protected_branches` | Project | `GET/POST/PATCH/DELETE /projects/:id/protected_branches/:name` |
| 22 | `protected_tags` | Project | `GET/POST/DELETE /projects/:id/protected_tags/:name` |
| 24 | `branch_merges` | Project | `POST/GET/PUT /projects/:id/merge_requests`, `PUT /projects/:id/merge_requests/:mr_iid/merge` |
| 25 | `protected_environments` | Project | `GET/POST/PUT/DELETE /projects/:id/protected_environments/:name` |
| 30 | `approval_rules` | Project | `GET/PUT /projects/:id/approvals`, `GET/POST/PUT/DELETE /projects/:id/approval_rules`, `GET /projects/:id/protected_branches` |
| 40 | `project_settings` | Project | `GET/PUT /projects/:id` |
| 45 | `target_branch_rules` | Project | `POST /api/graphql` (`projectTargetBranchRuleCreate`, `projectTargetBranchRuleDestroy`) |
| 50 | `pipeline_retention` | Project | `GET/PUT /projects/:id` (`ci_delete_pipelines_in_seconds`) |
| 60 | `variables` | Project & Group | `GET/POST/PUT/DELETE /projects/:id/variables`, `/groups/:id/variables` |
| 70 | `runners` | Project | `GET/PUT /projects/:id`, `GET/PUT /runners/:id` |
| 80 | `compliance` | Project | `GET/PUT /projects/:id` (`compliance_framework_setting`) |
| 90 | `webhooks` | Project & Group | `GET/POST/PUT/DELETE /projects/:id/hooks`, `/groups/:id/hooks` |
| 100 | `members` | Project & Group | `GET/POST/PUT/DELETE /projects/:id/members`, `/groups/:id/members` |

---

## Reconciler Deep Dives

### 1. Push Rules Reconciler (`push_rules`)
- **GitLab API Quirks Handled**: GitLab returns HTTP 404 when querying push rules for a project/group that has never had push rules configured. The reconciler catches HTTP 404 and transitions cleanly from `PUT` (update) to `POST` (create).
- **Attribute Diffing**: Checks regular expressions, file size thresholds, commit committer checks, member checks, secret prevention, and signed commit requirements.

### 2. Repository Files Reconciler (`repository_files`)
- **Declarative Synchronization**: Synchronizes files across fleet repositories (e.g. `CODEOWNERS`, `SECURITY.md`, `.editorconfig`, baseline `.gitlab-ci.yml` includes).
- **Enforcement Modes**:
  - `direct_commit`: Direct commit to target branch (or dynamic fallback to project default branch). Catches HTTP 403 Forbidden on protected branches where pushing is disallowed and provides actionable guidance.
  - `merge_request`: Checks for existing open merge requests and branch state to maintain idempotency, commits updates without duplicate MRs, and creates MRs when needed.
  - `audit_only`: Detects drift without performing mutations.
- **Normalization & Remediation**: Normalizes CRLF and LF line endings to eliminate false-positive drift, strips leading slashes on paths, and supports `ensure_contains` substring checks.

### 3. Protected Branches Reconciler (`protected_branches`)
- **Upsert Mechanics**: If the branch protection does not exist, it issues `POST /projects/:id/protected_branches`. If it exists but drift is detected in access levels or force push settings, it executes `PATCH` or recreates the protection atomically.
- **Access Level Normalization**: Translates role names (`No Access`, `Developer`, `Maintainer`, `Admin`) into integer access levels (`0`, `30`, `40`, `60`).

### 4. Protected Tags Reconciler (`protected_tags`)
- **Tag Protection Baselines**: Enforces tag creation constraints on release versions and Git tag patterns (`v*`, `release-*`).
- **Update Semantics via Atomic Re-creation**: Because GitLab's Protected Tags REST API does not provide a `PUT` or `PATCH` endpoint, updates to existing protections are applied atomically by invoking `DELETE /projects/:id/protected_tags/:name` followed by `POST /projects/:id/protected_tags`.
- **Dynamic Identity Resolution**: Automatically resolves human usernames (`username: "release-bot"`) and group paths (`group_path: "release-managers"`) to numeric IDs with in-memory memoization.
- **Unmanaged Tag Protection Pruning**: When `prune: true` is configured, detects unmanaged protected tags present in GitLab that are omitted from desired configuration and deletes them via `DELETE /projects/:id/protected_tags/:name`.
- **Access Level Normalization**: Supports access level integers (`0` No Access, `30` Developer, `40` Maintainer, `50` Owner, `60` Admin) as well as explicit user/group permissions.

### 5. Branch Merges Reconciler (`branch_merges`)
- **Automated Fleet Branch Promotion**: Merges branch X (source) into branch Y (target) via GitLab Merge Requests across targeted projects.
- **Conflict-Aware Safety Guarantee**: Inspects merge conflict indicators (`has_conflicts: true`, `detailed_merge_status: "conflict"`, or `merge_status: "cannot_be_merged"`). If conflicts exist, creates or maintains the Merge Request and leaves it open for human maintainer resolution without failing the fleet scan.
- **Automated Acceptance**: When no conflicts exist and `auto_merge: true` (default), calls `PUT /projects/:id/merge_requests/:mr_iid/merge` to accept the MR with optional `merge_when_pipeline_succeeds`, `remove_source_branch`, and `squash` flags. The policy's `merge_when_pipeline_succeeds` value (default `true`) is sent as both GitLab's `auto_merge` parameter and the legacy `merge_when_pipeline_succeeds` parameter, so newer GitLab versions and older self-managed versions that predate `auto_merge` both wait for the pipeline instead of merging immediately.
- **Duplicate Prevention**: Queries existing open Merge Requests between source and target branches to guarantee idempotency across repeated runs.

### 6. Protected Environments Reconciler (`protected_environments`)
- **Deployment Gates & Approvals**: Declaratively configures protected environments (`name`, `required_approval_count`, `deploy_access_levels`, `approval_rules`, `approval_groups`, `approval_users`).
- **Dynamic Username & Group Path Resolution**: Automatically resolves usernames (`username: "alice"`) and group paths (`group_path: "security/appsec"`) to GitLab IDs with in-memory memoization to avoid redundant API queries.
- **Wildcard Environment Expansion**: Supports glob pattern matching (e.g. `dr-*`, `prod-*`). Queries the project's actual environments via `GET /projects/:id/environments` and expands concrete protected environment configurations for each matching environment.
- **Pruning Unmanaged Environments**: When `prune: true` is configured, identifies and removes unmanaged protected environments (environments protected in GitLab that do not match any configured rule or wildcard pattern) via `DELETE /projects/:id/protected_environments/:name`.
- **Atomic Upsert & Re-protection**: If the environment protection does not exist, issues `POST /projects/:id/protected_environments`. If configuration drift is detected, unprotects and reprotects the environment atomically (`DELETE` followed by `POST`) to guarantee full convergence of nested access levels and approval rules.
- **Access Level Normalization**: Supports role-based access tiers (Developer: 30, Maintainer: 40, Admin: 60) as well as explicit user and group IDs.


### 6. MR Approval Rules Reconciler (`approval_rules`)
- **General Settings**: Reconciles author approval bans, committer approval bans, approver list overrides, and approval retention on new commits.
- **Named Rule Resolution**: Automatically resolves approver usernames (`@alice`, `@bob`) to numeric GitLab user IDs and group paths (`security/appsec`) to group IDs with an in-memory cache to prevent redundant API queries.
- **Target Branches**: Resolves `protected_branch_names`, `protected_branch_ids` and `default_branch_only` to the project's protected branches, and compares them by name with the live rule. It runs after `protected_branches`, so it restores the scope of a rule when that reconciler protects a branch again with a new ID.
- **Unresolved Branches**: GitLab applies a rule without branches to every branch. If a named branch has no protected branch entry, it is reported as `AUDIT` and left out. If none of the rule's branches resolve, the rule is skipped and the live rule stays as it is. `policy_drift` reports these as "Review by hand".
- **Minimal Writes**: Only the settings and rules that differ from the policy are sent.
- **Pruning**: When `prune: true` is configured, removes unmanaged legacy approval rules while preserving protected rules.

### 7. Project Settings Reconciler (`project_settings`)
- **Workflow Standardization**: Enforces squash options (`always`, `never`, `default_on`, `default_off`), merge strategies (`merge`, `rebase_merge`, `ff`), discussion resolution requirements, and artifact expiration overrides.
- **Container Expiration Policies**: Configures automated container registry cleanup cadence, retention counts, and regex preservation rules.

### 8. Target Branch Rules Reconciler (`target_branch_rules`)
- **GraphQL ID Specification**: GitLab's Target Branch Rules API is exclusively exposed via GraphQL. Mutations target `ProjectID!` (`gid://gitlab/Project/:id`) using `projectTargetBranchRuleCreate` and `projectTargetBranchRuleDestroy`.
- **Merge Request Workflow Routing**: Maps wildcard branch prefixes (e.g., `feat/*`, `hotfix/*`, `*`) to designated target branches (e.g., `staging`, `main`), ensuring consistent promotion paths across repositories.
- **Deterministic Evaluation Order & Resequencing**: GitLab evaluates target branch rules top-down on a first-match basis, but exposes/orders them internally in reverse creation order (`ORDER BY created_at DESC, id DESC`). The reconciler detects order drift (`target_branch_rules:evaluation_order`) during `Plan` and performs atomic resequencing during `Apply` by destroying existing managed rules and recreating them in reverse sequence (`rules[N-1]` down to `rules[0]`), ensuring `rules[0]` is top-most in GitLab UI.
- **Catch-All Shadowing Prevention**: Universal wildcards (`*`) must appear at the end of rule lists. Offline policy validation emits warnings if catch-all rules precede specific patterns to prevent lower-priority rules from shadowing higher-priority ones.
- **Conflict Prevention & Invariant Checks**: Enforces that `source_branch_pattern` is unique per project and rejects self-targeting definitions (`source_branch_pattern == target_branch_name`).
- **Pruning**: When `prune: true` is configured, automatically removes out-of-policy unmanaged branch rules.

### 9. Pipeline Retention Reconciler (`pipeline_retention`)
- **Unit Conversion**: Translates human-friendly `retention_days` into GitLab's native `ci_delete_pipelines_in_seconds` (`days * 86400`).
- **Idempotency**: Avoids updating project settings if the retention seconds already match the target duration.

### 10. CI/CD Variables Reconciler (`variables`)
- **Composite Key Identification**: Uses the composite key `(key, environment_scope)` to accurately track scoped variables.
- **Secret Protection**: Compares values, masked flags, protected flags, and raw expansion flags. Automatically prunes untracked managed variables when drift deletion is enabled.

### 11. Runners Reconciler (`runners`)
- **Fleet Governance**: Governs shared runners enabled/disabled, group runner inheritance, maintenance pause states, locked status, and runner tag lists.

### 12. Compliance Framework Reconciler (`compliance`)
- **Framework Labeling**: Resolves compliance framework names (e.g. `SOC2`, `PCI-DSS`) to framework IDs and associates them with targeted repositories.

### 13. Webhooks Reconciler (`webhooks`)
- **URL Matching**: Identifies existing webhooks by URL endpoint.
- **Event Trigger Matrix**: Updates trigger flags (`push_events`, `merge_requests_events`, `pipeline_events`), SSL verification, and secret HMAC tokens.

### 14. Members Audit Reconciler (`members`)
- **Over-Privileged Detection**: Identifies and reports users whose role exceeds `max_access_level` (e.g. unexpected Maintainer/Owner grants).
- **Expiration Date Enforcement**: Verifies that every direct project member has an `expires_at` date configured within `max_expiration_days`.
- **Inherited Maintainer Deduplication**: Identifies redundant direct project permissions where group inheritance already provides sufficient access.

### 15. Labels Reconciler (`labels`)
- **Runs at order 7**, right after `group_settings`. Groups run before projects, so a standard label exists before projects are checked against it.
- **Governing policy**: the first `policies.labels.groups` entry that matches the group or project's nearest matched group (itself or an ancestor).
- **Group, matched**: lists the group's own labels (`only_group_labels`, no ancestors or descendants). Missing `ensure` labels are created unless an ancestor group already has one with that name; colour (compared as normalised hex) and description drift is updated. Labels are never renamed.
- **Group or subgroup, any**: own labels in a managed scope that aren't listed, labels that differ from a listed one only in case, and subgroup copies of listed labels are findings. With `prune_unmanaged` they are deleted when unused; otherwise `AUDIT` with usage counts.
- **Project**: own project labels (`is_project_label: true`; the group labels GitLab lists alongside them are ignored) that shadow a listed label or sit in a managed scope are findings, handled by `project_labels` (`report`, `promote`, `prune`). Promote only runs when the project's own group is the matched group, because GitLab promotes into the project's direct parent group.
- **Usage counts**: `GET .../issues` and `GET .../merge_requests` with `labels=<name>&state=all&scope=all&per_page=1`, read from `X-Total`. A missing total with a next page counts as at least two. Names the filter can't express (commas, `None`, `Any`) count as in use. A project count is reported as unknown when issues or merge requests are disabled in the project, or GitLab answers 403. A label is deleted only when both counts are known to be zero.
- **Audit**: the `policy_drift` module checks `labels` on projects and groups (`LOW`).

---

## Fleet Compliance & Security Audit Suite

In addition to its policy reconcilers, GitLab Fleet Governor provides a dedicated, non-mutating compliance auditing framework accessible via the `audit` command:

```bash
gitlab-fleet-governor audit -c governance.yaml -o fleet-audit.xlsx
```

### Audit Modules

The audit framework executes read-only inspections in parallel across all targeted groups and projects, classifying findings into standardized severity levels: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `PASS`.

#### 1. User Access Expiration Hygiene (`user_access`)
- **Inactive Accounts Retaining Access** (`INACTIVE_ACCOUNT_RETAINS_ACCESS`): members whose GitLab account state is `blocked`, `deactivated`, `ldap_blocked` or `banned` but who still hold a project or inherited group role, at any level including Owner. `CRITICAL` for Maintainers and Owners, `HIGH` for lower roles. This check runs before the expiry rules, so an expiry date does not make such a member pass. The account state is reported in the `user_state` field.
- **Indefinite Expiration Anomaly Detection**: Audits direct project members to ensure access expiration dates (`expires_at`) are strictly enforced.
  - **Maintainers / Admins** without expiration: `CRITICAL` finding.
  - **Developers / Reporters** without expiration: `HIGH` finding.
  - **Guests** without expiration: `MEDIUM` finding.
  - **Owners** without expiration: `PASS` by default. Set `policies.members.owners_require_expiry: true` to report them as `INDEFINITE_OWNER_ACCESS` (`CRITICAL`).
  - Members with configured expiration: `PASS`.
- **Where to fix inherited access**: for members who get their role from a group above the project, the auditor finds the group that grants it by walking up from the project's group and checking each group's direct members (one `GET /groups/:id` and `GET /groups/:id/members` per group, cached for the run). The finding names that group in `source_group_id` and `source_group_path` (and in the spreadsheet's Membership Type column), and its remediation points to `PUT /groups/:id/members/:user_id` (or `DELETE` for inactive accounts) on that group. Direct members keep the Project Members API (`/projects/:id/members/:user_id`). If the group cannot be found, for example when access comes from a group the project is shared with or the token cannot list a group's members, the remediation says to change the parent group membership instead.

#### 2. Protected Branch Security Posture (`protected_branches`)
- **Branch Protection Gaps**: Evaluates default branches and all branch protection rules:
  - **Unprotected Default Branch**: `CRITICAL` finding if the project's default branch has no branch protection configured.
  - **Force Push Allowed**: `CRITICAL` finding if branch protection permits force pushes (`allow_force_push: true`).
  - **Code Owner Review Disabled**: `HIGH` finding if `code_owner_approval_required` is `false` and the branch has a CODEOWNERS file (`CODEOWNERS`, `docs/CODEOWNERS` or `.gitlab/CODEOWNERS`). Without one the setting has no effect, so the finding is `INFO` ("No CODEOWNERS file; code owner approval has no effect") and does not count as a violation. Wildcard rules are checked against the default branch's CODEOWNERS file. The finding's `codeowners_file_present` field records the result. The policy can override this: a `policies.protected_branches` rule matching the branch with `code_owner_approval_required: true` keeps the finding `HIGH` even without a CODEOWNERS file, and `code_owner_approval_required: false` turns the check off for that branch. An exact rule name wins over a wildcard. If the CODEOWNERS lookup fails (for example, the token cannot read the repository), the finding stays `HIGH`.
  - **Direct User Push Grants**: `HIGH` finding if individual users are granted direct push access instead of role-based group tiers.

#### 3. Protected Environments Deployment Gates (`protected_environments`)
- **Production Environment Hardening**: Inspects protected environments (matching `*prod*` / `production`):
  - **Zero Approval Gate**: `CRITICAL` finding if a production environment has `required_approval_count: 0`.
  - **Direct User Deploy Grants**: `MEDIUM` finding if individual users are granted direct deploy access without role-based access tiers.

#### 4. Repository Files Compliance (`repository_files`)
- **Standardized File Integrity**: Inspects repository files against declared `repository_files` policy requirements:
  - **Missing Policy File**: `CRITICAL` finding when required files (`CODEOWNERS`, security policies) are absent.
  - **Content Drift or Missing Segments**: `HIGH` finding when content differs from policy or missing required substrings from `ensure_contains`.
  - **Compliant File**: `PASS` finding when existing file content matches policy after line ending normalization.

#### 6. Protected Tags Posture (`protected_tags`)
- **Release Protection Baselines**: Inspects protected tags across projects; flags missing protections on standard release patterns (`v*`, `release-*`). Projects with zero protected tags receive a `CRITICAL` finding.
- **Permissive Access**: Projects allowing all Developers (`access_level: 30`) to create release tags receive a `MEDIUM` finding.
- **Direct User Grants**: Direct individual user tag creation permissions bypass group/role tiers and are flagged as `HIGH` findings.
- **Wildcard Shadowing**: Broad catch-all wildcards (`*`) covering all tags are flagged as `LOW` findings with guidance to replace with targeted patterns.

#### 7. Deploy Keys (`deploy_keys`)
- **Write access**: keys that can push are `MEDIUM`, unless the policy lists the key with `can_push: true`.
- **Age**: keys older than `deploy_keys.max_age_days` (365 days when unset) are `LOW`, or `MEDIUM` beyond twice the limit.
- **Expired keys** still enabled are `MEDIUM`.
- **Unmanaged keys**: when the policy lists `deploy_keys.keys`, a key that isn't listed is `LOW`. Keys are matched by fingerprint, like the `deploy_keys` reconciler.

#### 8. Deploy Tokens (`deploy_tokens`)
Covers project tokens and the tokens of every targeted group. Revoked tokens are ignored.
- **Expired** but not revoked: `MEDIUM`.
- **No expiry date**: `MEDIUM`.
- **Write scopes** (`write_registry`, `write_package_registry`, `write_virtual_registry`): `MEDIUM` when the policy sets no `deploy_tokens.allowed_scopes`.
- **Scopes outside `deploy_tokens.allowed_scopes`**: `HIGH`.
- **Expiry beyond `deploy_tokens.max_expiration_days`**: `LOW`.
- **Expires within `deploy_tokens.expiring_within_days`** (off unless set): `LOW`.

#### 8b. Access Tokens (`access_tokens`)
Read-only audit of personal, project and group access tokens. GitLab never returns a token's value, so reports hold only its name, scopes and dates. One finding per active token, with its name, type (`personal`, `project` or `group`), owner, scopes, role, creation, last use and expiry. Revoked and expired tokens are left out.

- **API calls:**
  - `GET /projects/:id/access_tokens?state=active` for every targeted project and `GET /groups/:id/access_tokens?state=active` for every targeted group. These need the same Maintainer or Owner access as `deploy_tokens`.
  - `GET /personal_access_tokens?state=active` once per instance, after the projects and groups, plus `GET /users/:id` once per token owner for the username. This needs an **administrator token**. Without one, GitLab lists only the caller's own tokens, so the check is skipped and reported as **Not checked** (`access_tokens_not_checked` in JSON) instead of passing. A `401` or `403` is treated the same way; any other error is an audit error on the instance.
- **Each personal token is reported once per instance**, not once per project. Project and group access tokens also appear in GitLab's personal token list (owned by their bot users); the ones already reported for a project or group are left out, and so are the bot tokens of projects and groups outside the audit.
- **Findings** (the worst one sets the token's severity; rules come from `policies.access_tokens`, see [configuration](configuration.md#18-access_tokens)):

  | Finding | Severity |
  |---|---|
  | `sudo` or `admin_mode` scope | `HIGH` |
  | Scope outside `access_tokens.allowed_scopes` | `HIGH` |
  | `api` or write scopes (`write_repository`, `write_registry`, `write_virtual_registry`, `create_runner`, `manage_runner`) when the policy sets no `allowed_scopes` | `MEDIUM` |
  | No expiry date (unless `require_expires_at: false`) | `MEDIUM` |
  | Not used for `max_unused_days` (90), or never used and older than that | `MEDIUM` |
  | Expires within `expiring_within_days` (14) | `LOW` |
  | Expiry beyond `max_expiration_days` | `LOW` |

- Project token findings count towards the project's compliance and are lowered for archived and inactive projects, like the other modules.
- Reports: an **Access Tokens** sheet (Excel), section 9b (Markdown), an Access Tokens table (HTML and terminal), `Access Tokens` rows (CSV), `access_token_findings` (JSON) and the `access_tokens/access_token` rule (SARIF; a not-checked personal check is a tool configuration notification).

> [!IMPORTANT]
> `access_tokens` runs by default, and a `HIGH` token (for example one with `sudo`) makes `audit` exit non-zero. An audit that passed before can fail after upgrading. To leave the module out, list the other modules in `--modules`.

#### 9. Group Settings (`group_settings`)
Audits every targeted group. Groups are only discovered through a `group_selector`, so a `project_selector`-only target audits no groups.
- **Two-factor authentication not required**: `HIGH`.
- **Public group**: `MEDIUM`.
- **Default branch protection allows force push**: `MEDIUM`.
- **Developers can create projects**: `LOW`.
- **Policy drift**: when the policy has `group_settings`, each setting that differs is `MEDIUM`. This uses the same comparison as the `group_settings` reconciler.

> [!IMPORTANT]
> `audit` exits non-zero when it finds `CRITICAL` or `HIGH` findings. Because groups without required 2FA are now `HIGH`, an audit that passed on 0.20.0 can fail after upgrading. To run the previous modules only, use `--modules=user_access,protected_branches,protected_environments,pipeline_retention,repository_files,protected_tags`.

#### 10. Policy Drift (`policy_drift`)
Compares the live settings of every targeted project with each section of the policy, using the same read-only plan as `run`. Audit and enforcement therefore always agree on what drift is. Nothing is changed.

- **One finding per project and policy section.**
  - A section with no drift is `PASS` ("Matches the policy"), which is evidence that the control held when the audit ran.
  - A section with drift lists each difference, such as `only_allow_merge_if_pipeline_succeeds: false -> true`.
  - A section that doesn't apply to the project gives no finding.
- **Severity of drift:**

  | Severity | Sections |
  |---|---|
  | `HIGH` | `approval_rules`, `protected_branches`, `protected_environments`, `secret_push_protection` |
  | `MEDIUM` | `push_rules`, `protected_tags`, `project_settings`, `job_token_scope`, `variables`, `runners`, `webhooks`, `members` |
  | `LOW` | `pipeline_retention`, `target_branch_rules`, `compliance`, `labels` |

  Severity is lowered for archived and inactive projects, as in the other modules.
- **Groups:** `push_rules`, `variables`, `members` and `labels` are also checked on every targeted group.
- **Left out:**
  - `group_settings`, `repository_files`, `deploy_keys` and `deploy_tokens` already compare against the policy in their own modules. `access_tokens` has no reconciler and is checked only by its audit module.
  - `branch_merges` is an automation, not a control.
- **Remediation:** run `gitlab-fleet-governor run` to enforce the section, or change the policy if the live setting is intended. Differences that a reconciler only reports, such as a member above `members.max_access_level`, say "Review by hand".
- **Secrets stay out of reports:**
  - Variable values, tokens, secrets and passwords show as `(redacted)`.
  - URLs keep only their scheme and host, because a webhook URL's path is often the credential.
- **Checks that fail:** when GitLab returns an error, for example because the token can't read the setting or the GitLab tier lacks the feature, the finding is `INFO` with "Could not check". It isn't counted as a violation, but it stays in the report so that the gap in the evidence is visible.
- **Licensing:** sections whose `run` feature isn't in your licence aren't checked. They're listed in the report as "Not checked" and logged as a warning, and the rest of the audit runs normally. For example, `approval_rules` and `webhooks` need Pro, and `compliance` needs Enterprise. The free sections (`push_rules`, `protected_branches`, `project_settings`, `variables`, `members`) are always checked.

Reports show the findings in a **Policy Drift** sheet (Excel), section 12 (Markdown), a Policy Drift table (HTML) and `policy_drift_findings` / `policy_drift_not_checked` (JSON). The terminal table shows drift and failed checks only.

> [!IMPORTANT]
> `policy_drift` runs by default, and drift in a `HIGH` section makes `audit` exit non-zero. An audit that passed before can fail after upgrading if live settings have drifted from the policy. To leave the module out, list the other modules in `--modules`.

#### 11. Instance Users (`instance_users`)
Answers three access review questions about the GitLab instance itself: who is an administrator, which users are external, and which active users have no two-factor authentication. It runs once per instance (once per entry in a multi-instance policy), whatever the targets, and changes nothing.

- **API:** `GET /users?active=true&exclude_internal=true` with `admins=true`, `external=true` and `two_factor=disabled`. All three filters need an administrator token.
- **Findings,** one per user, listing every check that applies:

  | Finding | Severity |
  |---|---|
  | Administrator without 2FA | `CRITICAL` |
  | Administrator not listed in `allowed_admins` (when the policy sets it) | `HIGH` |
  | Active user without 2FA | `HIGH` |
  | External user | `INFO`, listed for review |
  | Administrator with no other finding | `INFO`, listed for review |

- **Bots and service accounts** (GitLab bot users, plus `settings.service_accounts` and `settings.bot_patterns`) are left out of the 2FA check. Blocked, deactivated and internal users are left out of the module.
- **Policy** (optional):

  ```yaml
  policies:
    instance_users:
      allowed_admins: [alice, bob]   # usernames or user IDs; others are HIGH
      require_two_factor: true       # default
  ```

- **Single sign-on:** where people sign in through an identity provider that enforces 2FA, GitLab shows `two_factor_enabled: false` for everyone. Set `require_two_factor: false` to turn the 2FA check off. Administrators and external users are still listed, and the 2FA column shows "Not checked".
- **Not checked, never a pass:** on GitLab.com, with a token that is not an administrator's, or when GitLab ignores the administrator-only filters (with Admin Mode on, the token needs the `admin_mode` scope), the module is reported as "Not checked" with the reason and logged as a warning. A GitLab error while listing users is an audit error, like a failed check on a project.
- **Reports:** an **Instance Users** sheet (Excel), section 13 (Markdown), an Instance Users table (HTML and terminal), rows with the category `Instance Users` (CSV), and `instance_user_findings` / `modules_not_checked` (JSON). The summary counts `instance_user_violations`, `instance_admins_count`, `external_users_count` and `users_without_two_factor_count`.

> [!IMPORTANT]
> `instance_users` runs by default. With an administrator token, an active user without 2FA is `HIGH`, so an audit that passed before can exit non-zero after upgrading. Set `require_two_factor: false` behind SSO, or leave the module out with `--modules`.

#### Checks that fail (incomplete audits)
A module can fail on a project or group, for example after a timeout, a `5xx` that outlasts the retries, or a `403` because the token can't read a setting. The module's findings for that resource are then missing, so the audit is incomplete there. The other modules still report on the resource.

- **Every failed check is in the report**, with the project or group, the module and the GitLab error:
  - JSON: `audit_errors`, plus `summary.audit_error_count`, `summary.incomplete_projects_count` and `summary.incomplete_groups_count`.
  - Excel: an **Audit Errors** sheet next to the Executive Summary (left out when every check finished), and the incomplete count in the Executive Summary.
  - Markdown and HTML: an **Audit Errors** section at the top. CSV: rows with the category `Audit Error`. Terminal table and email: an `INCOMPLETE` line.
  - Notifications: one warning per failed check, and `failed` counts the incomplete projects and groups. The operator copies that count into `status.lastRun.failed`.
- **Compliance counts:** a project with a failed check isn't counted as fully compliant. It's non-compliant only if another module found a violation.
- **Exit code:** `audit` prints a warning on stderr and keeps its usual exit code. Add `--fail-on-audit-error` (or `GOVERNOR_FAIL_ON_AUDIT_ERROR=true`) to exit non-zero when any check failed, so a CronJob or CI job shows an incomplete run as failed.
- **Not applicable is not an error:** projects with CI/CD disabled have no pipelines, and GitLab answers `403` on their pipeline endpoints. `pipeline_retention` reports them as `INFO` "Not Applicable" (`not_applicable: true`) without calling those endpoints.

---

## Executive Report Generation & Distribution

### Multi-Sheet Excel Workbooks (`.xlsx`)
When exported to `.xlsx` (default when `-o file.xlsx` is specified), GitLab Fleet Governor uses `excelize` to produce an executive workbook containing dedicated sheets:
1. **Executive Summary**: KPI metrics cards (Projects Scanned, Total Findings, Critical, High, Medium, Low, Passing Counts), overall compliance health score badge, and module breakdown tables.
2. **User Access**: Detailed direct membership audit with Project ID, Project Name, Project URL, Username, Role, Expiration Status, and Severity Badges. Every row carries its project, with clickable GitLab hyperlinks.
3. **Bots & Service Accounts**: Audit of automated bot, service account, and project access tokens across repositories.
4. **Protected Branch Access**: Branch names, push access levels, merge access levels, force push status, code owner requirement, and severity findings.
5. **Protected Environments Access**: Environment names, deploy access tiers, approval thresholds, direct user deploy permissions, and findings.
6. **Pipeline Retention**: Pipeline cleanup policy status, stale pipeline accumulation counts, oldest pipeline age, and severity findings.
7. **Repository Files**: File paths, target branches, drift status, missing line segments, and severity findings.
8. **Protected Tags**: Tag patterns, protection status, create access levels, direct user/group create grants, and severity findings.
9. **Deploy Keys**: Key titles, fingerprints, write access, age, expiry, and severity findings.
10. **Deploy Tokens**: Project and group tokens with scopes, expiry, and severity findings.
11. **Access Tokens**: Personal, project and group access tokens with owner, scopes, role, last use, expiry, and severity findings, followed by a "Not checked" row when the personal token check could not run.
12. **Group Settings**: Visibility, 2FA enforcement, creation levels, and severity findings per group.
13. **User Directory**: Fleet-wide directory of discovered user identities, access counts, and account types.

When some checks failed, an **Audit Errors** sheet follows the Executive Summary. See [Checks that fail](#checks-that-fail-incomplete-audits).

#### Working with the workbook
- **Sort and filter:** every findings sheet has an autofilter on its header row, and the header row is frozen. Each row carries its project ID, name, state and URL, so rows keep their project after a sort or filter. To merge those cells across a project's rows instead, as earlier releases did, set `settings.audit.xlsx.merge_project_cells: true` or pass `--xlsx-merge-project-cells`. Merged cells break sorting and filtering.
- **Empty sheets:** a sheet with no findings has one line saying why, for example that no project in scope has deploy tokens, or that `repository_files` found no missing or drifted files. When a module didn't run (it was left out of `--modules`), its sheet says so and is hidden.
- **Lowered severity:** findings on archived, pending-deletion and inactive (no activity for 180 days) projects are lowered: archived or pending deletion `CRITICAL` → `MEDIUM`, `HIGH`/`MEDIUM` → `LOW`; inactive `CRITICAL` → `HIGH`, `HIGH` → `MEDIUM`. The **Severity Adjustment** column says what the severity was and why it changed, for example "Lowered from CRITICAL because the project is archived". JSON has the same in `original_severity`.

#### Leaving out environments
`protected_environments` reports every environment, including dynamic review apps and stopped environments. On fleets with many review apps these can be most of the sheet. To leave them out:

```yaml
settings:
  audit:
    protected_environments:
      exclude_stopped: true          # environments GitLab reports as stopped
      exclude_patterns: ["review/*"] # '*' matches any characters, '/' included
```

The same from the command line: `--exclude-stopped-environments` and `--exclude-environments 'review/*,preview/*'`. Flags add to the policy's settings. Excluded environments are not reported at all, so leave out only environments that don't need deployment controls.

### Multi-Format Exporters
Reports can be exported to multiple formats via `--format` or file extension detection:
- `--format xlsx`: Formatted workbook with auto-filter headers, frozen header rows, and column auto-sizing.
- `--format json`: Machine-parseable JSON containing all findings and summary metrics.
- `--format csv`: Tabular CSV output for spreadsheets and SIEM pipelines.
- `--format markdown`: GitHub-flavored Markdown table with severity badges.
- `--format html`: Standalone HTML report with responsive styling and metric cards.
- `--format sarif`: SARIF 2.1.0 for GitHub code scanning and GitLab security reports (`audit.export.sarif`). See below.
- `--format table`: Colored terminal table.

The format can also come from `settings.audit.format`, and the path from `settings.audit.output_file`; flags win. A file ending in `.sarif` or `.sarif.json` is written as SARIF.

### SARIF Output
`--format sarif` (or `-o audit.sarif`) writes one SARIF 2.1.0 run. It needs the `audit.export.sarif` feature, which the Enterprise plan and any licence granting `audit.*` (the Audit Edition) include.

- **Rules:** one rule per check, with the id `<module>/<finding type>`, for example `user_access/indefinite_maintainer_access`, `repository_files/missing_file` or `policy_drift/push_rules`. Modules whose findings list several problems (protected branches, environments and tags, deploy keys and tokens, group settings) have one rule each, such as `protected_branches/branch_protection`. `instance_users` has one rule per check (`instance_users/admin_without_2fa`, `unapproved_admin`, `user_without_2fa`, `external_user`, `administrator`), named after the user's most severe finding, and its location is the username. Each rule has a description, help text and a `security-severity` set from the most severe result of that rule.
- **Results:** one result per finding, without `PASS` findings and checks that don't apply (CI/CD disabled). `CRITICAL` and `HIGH` map to `error`, `MEDIUM` to `warning`, `LOW` and `INFO` to `note`. `rank` keeps the exact severity (95 critical, 80 high, 55 medium, 25 low, 5 info), which GitLab reads first. The message ends with the remediation. `properties` holds the severity, `original_severity` and `severity_adjustment` when the severity was lowered for an archived or inactive project, the web URL and finding details.
- **Locations:** findings are about projects and groups, not lines of code, so the location is a path under the GitLab instance: the project or group path, then the entity, for example `fintech/payments-api/members/bob` or `fintech/payments-api/protected_branches/release%2F%2A`. The uri is relative to `uriBaseId` `GITLAB` (`GITLAB_<INSTANCE>` in a multi-instance audit), which `originalUriBaseIds` resolves to the instance web root. Every result has a line-1 region and a `partialFingerprints.primaryLocationLineHash`, so code scanning tracks the same finding across runs.
- **Incomplete audits:** each entry in `audit_errors` becomes an `error` tool execution notification, and `executionSuccessful` is false. Policy sections that `policy_drift` did not check, and modules reported as "Not checked" (such as `instance_users` without an administrator token), become configuration notifications.

Upload to GitHub with `github/codeql-action/upload-sarif`, or to GitLab (Ultimate) as `artifacts: reports: sarif:`. GitLab ingests the report only when the job succeeds, and `audit` exits non-zero when it finds critical or high violations, so end the script with `|| true` or keep the exit code in a variable:

```yaml
fleet-audit:
  script:
    - gitlab-fleet-governor audit -c policy.yaml -o gl-fleet-audit.sarif || echo "audit found violations"
  artifacts:
    reports:
      sarif: gl-fleet-audit.sarif
```

GitHub and GitLab show the paths as files even though they are not in the repository, so the results open in the alert list rather than in a source file.

### Headless SMTP Email Dispatcher
Audit reports can be dispatched automatically to compliance officers, auditors, or distribution lists:
- **Transport Security**: Direct TLS (port 465) or STARTTLS (port 587/25) with automatic fallback.
- **Authentication**: Supports standard `PLAIN` and `LOGIN` authentication mechanisms.
- **Attachment Packaging**: Generates and attaches the formatted `.xlsx` workbook to a rich multipart MIME message (HTML body + plain text alternative).
- **Automation CLI**: Configurable via flags (`--smtp-host`, `--smtp-to`, `--smtp-cc`, `--smtp-bcc`, etc.) or standard environment variables (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TO`, `SMTP_CC`, `SMTP_BCC`).
- **Delivery failures**: If the email can't be sent, `audit` still writes the report and sends the configured [notifications](configuration.md#settingsnotifications) with the SMTP error as their first item, then exits non-zero.

