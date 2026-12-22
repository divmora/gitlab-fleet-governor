/**
 * A credential field may hold a secret reference instead of the value:
 * "aws-secrets://<name-or-arn>[?version-stage=|?version-id=][#json-key]" or
 * "aws-ssm://<name-or-arn>[?version=|?label=][#json-key]" or
 * "vault://<mount>/<path>[?version=][?mount=]#<key>". The reference must
 * be the whole value. Fetched at run time (Enterprise, secrets.external).
 */
export type SecretValue = string;

export interface GitLabSettings {
  base_url?: string;
  /** Literal token, ${VAR}, or a secret reference. */
  token?: SecretValue;
  rate_limit_rps?: number;
  rate_limit_burst?: number;
  max_retries?: number;
  retry_base_delay_ms?: number;
}

export type AuditFormat = 'xlsx' | 'json' | 'csv' | 'markdown' | 'html' | 'sarif' | 'table';

export interface AuditSettings {
  format?: AuditFormat;
  output_file?: string;
  xlsx?: {
    merge_project_cells?: boolean;
  };
  protected_environments?: {
    exclude_stopped?: boolean;
    exclude_patterns?: string[];
  };
}

export interface LicenseSettings {
  /** Licence token, ${VAR}, or a secret reference. */
  key?: SecretValue;
  file?: string;
}

/** HashiCorp Vault for vault:// references; empty fields use VAULT_* env vars. */
export interface VaultSettings {
  address?: string;
  namespace?: string;
  ca_cert?: string;
  auth?: {
    method?: 'token' | 'kubernetes' | 'approle';
    mount?: string;
    role?: string;
    token_file?: string;
    jwt_file?: string;
    role_id?: string;
    secret_id_file?: string;
  };
}

export interface SecretsSettings {
  vault?: VaultSettings;
}

export interface SettingsConfig {
  dry_run?: boolean;
  concurrency?: number;
  log_level?: 'debug' | 'info' | 'warn' | 'error';
  log_format?: 'text' | 'json';
  report_format?: 'table' | 'summary' | 'json' | 'csv' | 'markdown';
  gitlab?: GitLabSettings;
  license?: LicenseSettings;
  secrets?: SecretsSettings;
  audit?: AuditSettings;
}

export interface GroupSelector {
  group_ids_include?: number[];
  group_ids_exclude?: number[];
  group_paths_include?: string[];
  group_paths_exclude?: string[];
  recursive?: boolean;
}

export interface ProjectSelector {
  namespaces_include?: string[];
  namespaces_exclude?: string[];
  project_name_regex_include?: string;
  project_name_regex_exclude?: string;
  visibility?: 'public' | 'internal' | 'private' | 'any';
  archived?: boolean;
  id_range?: {
    min?: number;
    max?: number;
  };
}

export interface TargetSelectors {
  group_selector?: GroupSelector;
  project_selector?: ProjectSelector;
}

export interface PushRulesConfig {
  author_email_regex?: string;
  branch_name_regex?: string;
  commit_message_regex?: string;
  file_name_regex?: string;
  max_file_size?: number;
  prevent_secrets?: boolean;
  reject_unsigned_commits?: boolean;
  commit_committer_check?: boolean;
  member_check?: boolean;
  deny_delete_tag?: boolean;
}

export interface AccessRule {
  access_level: number;
}

export interface ProtectedBranchConfig {
  name: string;
  allowed_to_push?: AccessRule[];
  allowed_to_merge?: AccessRule[];
  allowed_to_unprotect?: AccessRule[];
  allow_force_push?: boolean;
  code_owner_approval_required?: boolean;
}

export interface EnvironmentAccessRule {
  access_level?: number;
  user_id?: number;
  group_id?: number;
  username?: string;
  group_path?: string;
}

export interface EnvironmentApprovalRule {
  access_level?: number;
  user_id?: number;
  group_id?: number;
  username?: string;
  group_path?: string;
  required_approvals?: number;
  group_inheritance_type?: number;
}

export interface EnvironmentApprovalGroup {
  group_id?: number;
  group_path?: string;
  required_approvals?: number;
}

export interface EnvironmentApprovalUser {
  user_id?: number;
  username?: string;
}

export interface ProtectedEnvironmentConfig {
  name: string;
  deploy_access_levels?: EnvironmentAccessRule[];
  required_approval_count?: number;
  approval_rules?: EnvironmentApprovalRule[];
  approval_groups?: EnvironmentApprovalGroup[];
  approval_users?: EnvironmentApprovalUser[];
}

export interface ProtectedEnvironmentsWrapper {
  prune?: boolean;
  rules: ProtectedEnvironmentConfig[];
}

export interface TagAccessRule {
  access_level?: number;
  user_id?: number;
  group_id?: number;
  username?: string;
  group_path?: string;
}

export interface ProtectedTagConfig {
  name: string;
  allowed_to_create: TagAccessRule[];
}

export interface ProtectedTagsWrapper {
  prune?: boolean;
  rules: ProtectedTagConfig[];
}

export interface ApprovalRuleItem {
  name: string;
  approvals_required: number;
  user_usernames?: string[];
  protected_branch_names?: string[];
  protected_branch_ids?: number[];
  default_branch_only?: boolean;
  applies_to_all_protected_branches?: boolean;
}

export interface ApprovalSettingsConfig {
  allow_author_approval?: boolean;
  allow_committer_approval?: boolean;
  allow_overrides_to_approver_list_per_merge_request?: boolean;
  retain_approvals_on_push?: boolean;
}

export interface ApprovalRulesConfig {
  settings?: ApprovalSettingsConfig;
  rules?: ApprovalRuleItem[];
}

export interface ProjectSettingsConfig {
  default_branch?: string;
  squash_option?: 'always' | 'never' | 'default_on' | 'default_off';
  merge_method?: 'merge' | 'rebase_merge' | 'ff';
  only_allow_merge_if_pipeline_succeeds?: boolean;
  only_allow_merge_if_all_discussions_are_resolved?: boolean;
  keep_latest_artifact?: boolean;
  printing_merge_request_link_enabled?: boolean;
}

export interface PipelineRetentionConfig {
  retention_days: number;
}

export interface VariableItem {
  key: string;
  /** Literal value, ${VAR}, or a secret reference. */
  value: SecretValue;
  variable_type?: 'env_var' | 'file';
  protected?: boolean;
  masked?: boolean;
  raw?: boolean;
  environment_scope?: string;
}

export interface RunnerItem {
  id: number;
  paused?: boolean;
  locked?: boolean;
  tag_list?: string[];
  access_level?: 'not_protected' | 'ref_protected';
}

export interface ComplianceConfig {
  framework_name: string;
  prune?: boolean;
}

export interface WebhookItem {
  url: string;
  push_events?: boolean;
  merge_requests_events?: boolean;
  enable_ssl_verification?: boolean;
  /** Literal token, ${VAR}, or a secret reference. */
  secret_token?: SecretValue;
}

export interface MemberItem {
  username: string;
  access_level: number;
}

export interface MembersConfig {
  max_access_level?: number;
  enforce_expires_at?: boolean;
  owners_require_expiry?: boolean;
  max_expiration_days?: number;
  denied_members?: string[];
  allowed_members?: MemberItem[];
}

export interface TargetBranchRuleItem {
  source_branch_pattern: string;
  target_branch_name: string;
}

export interface TargetBranchRulesConfig {
  prune_unmanaged?: boolean;
  rules?: TargetBranchRuleItem[];
}

export interface RepositoryFileItem {
  path: string;
  content?: string;
  content_file?: string;
  ensure_contains?: string[];
  target_branch?: string;
  enforcement?: 'direct_commit' | 'merge_request' | 'audit_only' | string;
  mr_title?: string;
  mr_labels?: string[];
  auto_merge?: boolean;
}

export interface BranchMergeRuleConfig {
  source_branch: string;
  target_branch: string;
  title?: string;
  description?: string;
  labels?: string[];
  auto_merge?: boolean;
  remove_source_branch?: boolean;
  squash?: boolean;
  merge_when_pipeline_succeeds?: boolean;
}

/** Rules for the read-only access_tokens audit module. `run` ignores them. */
export interface AccessTokensConfig {
  allowed_scopes?: string[];
  require_expires_at?: boolean;
  max_expiration_days?: number;
  max_unused_days?: number;
  expiring_within_days?: number;
}

export interface LabelItem {
  name: string;
  /** Hex colour, e.g. "#CC0000". */
  color: string;
  /** Omit to leave the live description; an empty string clears it. */
  description?: string;
}

export interface LabelGroupPolicy {
  /** Group full paths or path patterns such as "apps/*". */
  match: string[];
  ensure?: LabelItem[];
  managed_scopes?: string[];
  project_labels?: 'report' | 'promote' | 'prune';
  prune_unmanaged?: boolean;
}

export interface LabelsConfig {
  groups: LabelGroupPolicy[];
}

export interface PolicyModules {
  push_rules?: PushRulesConfig;
  repository_files?: RepositoryFileItem[];
  protected_branches?: ProtectedBranchConfig[];
  branch_merges?: BranchMergeRuleConfig[];
  protected_tags?: ProtectedTagConfig[] | ProtectedTagsWrapper;
  protected_environments?: ProtectedEnvironmentConfig[] | ProtectedEnvironmentsWrapper;
  approval_rules?: ApprovalRulesConfig;
  target_branch_rules?: TargetBranchRulesConfig;
  project_settings?: ProjectSettingsConfig;
  pipeline_retention?: PipelineRetentionConfig;
  variables?: VariableItem[];
  runners?: RunnerItem[];
  compliance?: ComplianceConfig;
  webhooks?: WebhookItem[];
  members?: MembersConfig;
  access_tokens?: AccessTokensConfig;
  labels?: LabelsConfig;
}

export interface PolicyConfig {
  version: string;
  settings: SettingsConfig;
  targets: TargetSelectors;
  policies: PolicyModules;
}
