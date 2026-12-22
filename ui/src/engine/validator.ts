import * as yaml from 'js-yaml';
import { PolicyConfig } from '../types/policy';
import { checkSecretValue, isSecretReference, secretFields } from './secretRefs';

export interface ValidationError {
  path: string;
  message: string;
  severity: 'error' | 'warning' | 'info';
  line?: number;
}

export interface ValidationResult {
  isValid: boolean;
  errors: ValidationError[];
  warnings: ValidationError[];
  parsed?: PolicyConfig;
}

const VALID_ACCESS_LEVELS = [0, 5, 10, 20, 30, 40, 50, 60];

export function validatePolicyContent(raw: string, format: 'yaml' | 'json'): ValidationResult {
  const errors: ValidationError[] = [];
  const warnings: ValidationError[] = [];
  let parsed: any;

  if (!raw.trim()) {
    return {
      isValid: false,
      errors: [{ path: 'root', message: 'Policy configuration content is empty.', severity: 'error' }],
      warnings: [],
    };
  }

  // 1. Parse Syntax
  try {
    if (format === 'yaml') {
      parsed = yaml.load(raw);
    } else {
      parsed = JSON.parse(raw);
    }
  } catch (err: any) {
    return {
      isValid: false,
      errors: [
        {
          path: 'syntax',
          message: `${format.toUpperCase()} Parse Error: ${err.message}`,
          severity: 'error',
          line: err.mark?.line,
        },
      ],
      warnings: [],
    };
  }

  if (!parsed || typeof parsed !== 'object') {
    return {
      isValid: false,
      errors: [{ path: 'root', message: 'Policy configuration must be a valid object.', severity: 'error' }],
      warnings: [],
    };
  }

  // 2. Validate Root Version
  if (!parsed.version) {
    errors.push({ path: 'version', message: "Top-level 'version' is required (e.g. 'v1').", severity: 'error' });
  } else if (parsed.version !== 'v1') {
    warnings.push({ path: 'version', message: `Version '${parsed.version}' is unconventional. Expected 'v1'.`, severity: 'warning' });
  }

  // 3. Validate Settings
  if (parsed.settings) {
    const s = parsed.settings;
    if (s.concurrency !== undefined && (s.concurrency < 1 || s.concurrency > 100)) {
      errors.push({ path: 'settings.concurrency', message: 'Concurrency must be between 1 and 100.', severity: 'error' });
    }
    if (s.log_level && !['debug', 'info', 'warn', 'error'].includes(s.log_level)) {
      errors.push({ path: 'settings.log_level', message: "log_level must be one of: 'debug', 'info', 'warn', 'error'.", severity: 'error' });
    }
    if (s.log_format && !['text', 'json'].includes(s.log_format)) {
      errors.push({ path: 'settings.log_format', message: "log_format must be 'text' or 'json'.", severity: 'error' });
    }
    if (s.report_format && !['table', 'summary', 'json', 'csv', 'markdown'].includes(s.report_format)) {
      errors.push({ path: 'settings.report_format', message: "report_format must be 'table', 'summary', 'json', 'csv', or 'markdown'.", severity: 'error' });
    }
    if (s.gitlab?.rate_limit_rps !== undefined && s.gitlab.rate_limit_rps <= 0) {
      errors.push({ path: 'settings.gitlab.rate_limit_rps', message: 'rate_limit_rps must be greater than 0.', severity: 'error' });
    }
    if (s.audit?.format && !['xlsx', 'json', 'csv', 'markdown', 'html', 'sarif', 'table'].includes(s.audit.format)) {
      errors.push({ path: 'settings.audit.format', message: "audit.format must be 'xlsx', 'json', 'csv', 'markdown', 'html', 'sarif' or 'table'.", severity: 'error' });
    }
    (s.audit?.protected_environments?.exclude_patterns ?? []).forEach((p: unknown, i: number) => {
      if (typeof p !== 'string' || p.trim() === '') {
        errors.push({ path: `settings.audit.protected_environments.exclude_patterns[${i}]`, message: 'exclude pattern must not be empty.', severity: 'error' });
      }
    });
  }

  // 4. Validate Target Selectors
  if (parsed.targets) {
    const t = parsed.targets;
    const gs = t.group_selector;
    const ps = t.project_selector;

    if (!gs && !ps) {
      warnings.push({ path: 'targets', message: 'No group_selector or project_selector specified. Fleet will match 0 targets.', severity: 'warning' });
    }

    if (ps?.project_name_regex_include) {
      try {
        new RegExp(ps.project_name_regex_include);
      } catch (e: any) {
        errors.push({ path: 'targets.project_selector.project_name_regex_include', message: `Invalid RE2 regular expression: ${e.message}`, severity: 'error' });
      }
    }
    if (ps?.project_name_regex_exclude) {
      try {
        new RegExp(ps.project_name_regex_exclude);
      } catch (e: any) {
        errors.push({ path: 'targets.project_selector.project_name_regex_exclude', message: `Invalid RE2 regular expression: ${e.message}`, severity: 'error' });
      }
    }
    if (ps?.visibility && !['public', 'internal', 'private', 'any'].includes(ps.visibility)) {
      errors.push({ path: 'targets.project_selector.visibility', message: "visibility must be 'public', 'internal', 'private', or 'any'.", severity: 'error' });
    }
  }

  // 5. Validate Policies Modules
  if (parsed.policies) {
    const p = parsed.policies;

    // Push Rules
    if (p.push_rules) {
      const pr = p.push_rules;
      if (pr.author_email_regex) {
        try {
          new RegExp(pr.author_email_regex);
        } catch (e: any) {
          errors.push({ path: 'policies.push_rules.author_email_regex', message: `Invalid author_email_regex: ${e.message}`, severity: 'error' });
        }
      }
      if (pr.branch_name_regex) {
        try {
          new RegExp(pr.branch_name_regex);
        } catch (e: any) {
          errors.push({ path: 'policies.push_rules.branch_name_regex', message: `Invalid branch_name_regex: ${e.message}`, severity: 'error' });
        }
      }
      if (pr.max_file_size !== undefined && (pr.max_file_size < 0 || pr.max_file_size > 2048)) {
        errors.push({ path: 'policies.push_rules.max_file_size', message: 'max_file_size must be between 0 and 2048 MB.', severity: 'error' });
      }
    }

    // Repository Files
    if (p.repository_files && Array.isArray(p.repository_files)) {
      p.repository_files.forEach((rf: any, idx: number) => {
        if (!rf.path || !rf.path.trim()) {
          errors.push({ path: `policies.repository_files[${idx}].path`, message: 'Repository file path cannot be empty.', severity: 'error' });
        } else if (rf.path.includes('..')) {
          errors.push({ path: `policies.repository_files[${idx}].path`, message: `Repository file path '${rf.path}' cannot contain directory traversal ('..').`, severity: 'error' });
        }

        const hasContent = Boolean(rf.content);
        const hasContentFile = Boolean(rf.content_file && rf.content_file.trim());
        const hasEnsureContains = Boolean(rf.ensure_contains && Array.isArray(rf.ensure_contains) && rf.ensure_contains.length > 0);

        if (!hasContent && !hasContentFile && !hasEnsureContains) {
          errors.push({ path: `policies.repository_files[${idx}]`, message: "Repository file policy requires at least one of 'content', 'content_file', or 'ensure_contains'.", severity: 'error' });
        }
        if (hasContent && hasContentFile) {
          errors.push({ path: `policies.repository_files[${idx}]`, message: "Repository file policy cannot specify both 'content' and 'content_file'.", severity: 'error' });
        }
        if ((hasContent || hasContentFile) && hasEnsureContains) {
          errors.push({ path: `policies.repository_files[${idx}]`, message: "Repository file policy cannot combine full file content with 'ensure_contains'.", severity: 'error' });
        }
        if (rf.enforcement && !['direct_commit', 'merge_request', 'audit_only'].includes(rf.enforcement.toLowerCase())) {
          errors.push({ path: `policies.repository_files[${idx}].enforcement`, message: `Invalid enforcement mode '${rf.enforcement}' (must be direct_commit, merge_request, or audit_only).`, severity: 'error' });
        }
      });
    }

    // Protected Branches
    if (p.protected_branches && Array.isArray(p.protected_branches)) {
      p.protected_branches.forEach((pb: any, idx: number) => {
        if (!pb.name) {
          errors.push({ path: `policies.protected_branches[${idx}].name`, message: "Protected branch 'name' is required.", severity: 'error' });
        }
        if (pb.allowed_to_push) {
          pb.allowed_to_push.forEach((rule: any, rIdx: number) => {
            if (!VALID_ACCESS_LEVELS.includes(rule.access_level)) {
              errors.push({ path: `policies.protected_branches[${idx}].allowed_to_push[${rIdx}].access_level`, message: `Invalid access_level '${rule.access_level}'. Allowed: 0, 5, 10, 20, 30, 40, 50, 60.`, severity: 'error' });
            }
          });
        }
        if (pb.allowed_to_merge) {
          pb.allowed_to_merge.forEach((rule: any, rIdx: number) => {
            if (!VALID_ACCESS_LEVELS.includes(rule.access_level)) {
              errors.push({ path: `policies.protected_branches[${idx}].allowed_to_merge[${rIdx}].access_level`, message: `Invalid access_level '${rule.access_level}'. Allowed: 0, 5, 10, 20, 30, 40, 50, 60.`, severity: 'error' });
            }
          });
        }
      });
    }

    // Branch Merges
    if (p.branch_merges && Array.isArray(p.branch_merges)) {
      p.branch_merges.forEach((bm: any, idx: number) => {
        const prefix = `policies.branch_merges[${idx}]`;
        const src = bm.source_branch ? bm.source_branch.trim() : '';
        const tgt = bm.target_branch ? bm.target_branch.trim() : '';

        if (!src) {
          errors.push({ path: `${prefix}.source_branch`, message: "'source_branch' is required and cannot be empty.", severity: 'error' });
        }
        if (!tgt) {
          errors.push({ path: `${prefix}.target_branch`, message: "'target_branch' is required and cannot be empty.", severity: 'error' });
        }
        if (src && tgt && src === tgt) {
          errors.push({ path: `${prefix}.target_branch`, message: `'target_branch' cannot be identical to 'source_branch' ('${src}').`, severity: 'error' });
        }
      });
    }

    // Protected Tags
    const ptRules = Array.isArray(p.protected_tags)
      ? p.protected_tags
      : (p.protected_tags && typeof p.protected_tags === 'object' && Array.isArray(p.protected_tags.rules))
        ? p.protected_tags.rules
        : null;

    if (ptRules) {
      ptRules.forEach((pt: any, idx: number) => {
        const prefix = Array.isArray(p.protected_tags)
          ? `policies.protected_tags[${idx}]`
          : `policies.protected_tags.rules[${idx}]`;

        if (!pt.name || !pt.name.trim()) {
          errors.push({ path: `${prefix}.name`, message: "Protected tag 'name' is required.", severity: 'error' });
        }
        if (!pt.allowed_to_create || !Array.isArray(pt.allowed_to_create) || pt.allowed_to_create.length === 0) {
          errors.push({ path: `${prefix}.allowed_to_create`, message: "At least one 'allowed_to_create' entry is required.", severity: 'error' });
        } else {
          pt.allowed_to_create.forEach((rule: any, rIdx: number) => {
            if (rule.access_level !== undefined && !VALID_ACCESS_LEVELS.includes(rule.access_level)) {
              errors.push({ path: `${prefix}.allowed_to_create[${rIdx}].access_level`, message: `Invalid access_level '${rule.access_level}'. Allowed: 0, 5, 10, 20, 30, 40, 50, 60.`, severity: 'error' });
            }
          });
        }
      });
    }

    // Protected Environments
    const peRules = Array.isArray(p.protected_environments)
      ? p.protected_environments
      : (p.protected_environments && typeof p.protected_environments === 'object' && Array.isArray(p.protected_environments.rules))
        ? p.protected_environments.rules
        : null;

    if (peRules) {
      peRules.forEach((pe: any, idx: number) => {
        const prefix = Array.isArray(p.protected_environments)
          ? `policies.protected_environments[${idx}]`
          : `policies.protected_environments.rules[${idx}]`;

        if (!pe.name) {
          errors.push({ path: `${prefix}.name`, message: "Protected environment 'name' is required.", severity: 'error' });
        }
        if (pe.required_approval_count !== undefined && pe.required_approval_count < 0) {
          errors.push({ path: `${prefix}.required_approval_count`, message: 'required_approval_count cannot be negative.', severity: 'error' });
        }
        if (pe.name) {
          const lower = pe.name.toLowerCase();
          if ((lower.includes('prod') || lower.includes('live')) && pe.required_approval_count === 0) {
            warnings.push({ path: `${prefix}.required_approval_count`, message: `Production environment '${pe.name}' requires 0 deployment approvals.`, severity: 'warning' });
          }
        }
        if (pe.deploy_access_levels && Array.isArray(pe.deploy_access_levels)) {
          pe.deploy_access_levels.forEach((rule: any, rIdx: number) => {
            if (rule.access_level !== undefined && !VALID_ACCESS_LEVELS.includes(rule.access_level)) {
              errors.push({ path: `${prefix}.deploy_access_levels[${rIdx}].access_level`, message: `Invalid access_level '${rule.access_level}'. Allowed: 0, 5, 10, 20, 30, 40, 50, 60.`, severity: 'error' });
            }
          });
        }
        if (pe.approval_rules && Array.isArray(pe.approval_rules)) {
          pe.approval_rules.forEach((rule: any, rIdx: number) => {
            if (rule.access_level !== undefined && !VALID_ACCESS_LEVELS.includes(rule.access_level)) {
              errors.push({ path: `${prefix}.approval_rules[${rIdx}].access_level`, message: `Invalid access_level '${rule.access_level}'. Allowed: 0, 5, 10, 20, 30, 40, 50, 60.`, severity: 'error' });
            }
            if (rule.required_approvals !== undefined && rule.required_approvals < 0) {
              errors.push({ path: `${prefix}.approval_rules[${rIdx}].required_approvals`, message: 'required_approvals cannot be negative.', severity: 'error' });
            }
          });
        }
      });
    }

    // Labels
    if (p.labels !== undefined) {
      const groups = p.labels?.groups;
      if (!Array.isArray(groups) || groups.length === 0) {
        errors.push({ path: 'policies.labels.groups', message: 'labels.groups must list at least one labels policy.', severity: 'error' });
      } else {
        groups.forEach((g: any, idx: number) => {
          const prefix = `policies.labels.groups[${idx}]`;
          if (!Array.isArray(g?.match) || g.match.length === 0) {
            errors.push({ path: `${prefix}.match`, message: "'match' must list at least one group path or pattern.", severity: 'error' });
          }
          if (g?.project_labels !== undefined && !['report', 'promote', 'prune'].includes(String(g.project_labels).toLowerCase())) {
            errors.push({ path: `${prefix}.project_labels`, message: "project_labels must be 'report', 'promote' or 'prune'.", severity: 'error' });
          }
          const seen = new Set<string>();
          (Array.isArray(g?.ensure) ? g.ensure : []).forEach((l: any, lIdx: number) => {
            const name = typeof l?.name === 'string' ? l.name : '';
            if (!name.trim()) {
              errors.push({ path: `${prefix}.ensure[${lIdx}].name`, message: 'Label name is required.', severity: 'error' });
            } else if (seen.has(name.toLowerCase())) {
              errors.push({ path: `${prefix}.ensure[${lIdx}].name`, message: `Label '${name}' is listed more than once.`, severity: 'error' });
            }
            seen.add(name.toLowerCase());
            if (typeof l?.color !== 'string' || !/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(l.color.trim())) {
              errors.push({ path: `${prefix}.ensure[${lIdx}].color`, message: "color must be a hex colour such as '#CC0000'.", severity: 'error' });
            }
          });
          (Array.isArray(g?.managed_scopes) ? g.managed_scopes : []).forEach((sc: any, sIdx: number) => {
            const v = typeof sc === 'string' ? sc.trim() : '';
            if (!v || v.startsWith('::') || v.endsWith('::')) {
              errors.push({ path: `${prefix}.managed_scopes[${sIdx}]`, message: "Scope must be a name such as 'type' (without ::).", severity: 'error' });
            }
          });
          if (g?.prune_unmanaged === true || g?.project_labels === 'prune') {
            warnings.push({ path: prefix, message: 'Pruning deletes unused labels permanently. Labels in use are only reported.', severity: 'warning' });
          }
        });
      }
    }

    // Approval Rules
    if (p.approval_rules?.rules && Array.isArray(p.approval_rules.rules)) {
      p.approval_rules.rules.forEach((ar: any, idx: number) => {
        if (!ar.name) {
          errors.push({ path: `policies.approval_rules.rules[${idx}].name`, message: 'Approval rule name is required.', severity: 'error' });
        }
        if (ar.approvals_required !== undefined && ar.approvals_required < 0) {
          errors.push({ path: `policies.approval_rules.rules[${idx}].approvals_required`, message: 'approvals_required must be >= 0.', severity: 'error' });
        }
        const names = Array.isArray(ar.protected_branch_names) ? ar.protected_branch_names : [];
        const ids = Array.isArray(ar.protected_branch_ids) ? ar.protected_branch_ids : [];
        if (names.some((n: any) => !String(n ?? '').trim())) {
          errors.push({ path: `policies.approval_rules.rules[${idx}].protected_branch_names`, message: 'Protected branch name cannot be empty.', severity: 'error' });
        }
        if (ids.some((id: any) => !(Number(id) > 0))) {
          errors.push({ path: `policies.approval_rules.rules[${idx}].protected_branch_ids`, message: 'Protected branch ID must be positive.', severity: 'error' });
        }
        const scopes = [names.length > 0 || ids.length > 0, ar.default_branch_only === true, ar.applies_to_all_protected_branches === true];
        if (scopes.filter(Boolean).length > 1) {
          errors.push({ path: `policies.approval_rules.rules[${idx}]`, message: 'Use only one of protected_branch_names/protected_branch_ids, default_branch_only and applies_to_all_protected_branches.', severity: 'error' });
        }
      });
    }

    // Target Branch Rules
    if (p.target_branch_rules) {
      if (p.target_branch_rules.rules && Array.isArray(p.target_branch_rules.rules)) {
        const seenPatterns = new Set<string>();
        p.target_branch_rules.rules.forEach((tbr: any, idx: number) => {
          if (!tbr.source_branch_pattern || !tbr.source_branch_pattern.trim()) {
            errors.push({ path: `policies.target_branch_rules.rules[${idx}].source_branch_pattern`, message: 'source_branch_pattern is required.', severity: 'error' });
          }
          if (!tbr.target_branch_name || !tbr.target_branch_name.trim()) {
            errors.push({ path: `policies.target_branch_rules.rules[${idx}].target_branch_name`, message: 'target_branch_name is required.', severity: 'error' });
          }
          if (tbr.source_branch_pattern && tbr.target_branch_name && tbr.source_branch_pattern.trim() === tbr.target_branch_name.trim()) {
            errors.push({ path: `policies.target_branch_rules.rules[${idx}]`, message: `Self-targeting rule: source_branch_pattern and target_branch_name cannot both be '${tbr.source_branch_pattern}'.`, severity: 'error' });
          }
          if (tbr.source_branch_pattern) {
            const pat = tbr.source_branch_pattern.trim();
            if (seenPatterns.has(pat)) {
              errors.push({ path: `policies.target_branch_rules.rules[${idx}].source_branch_pattern`, message: `Duplicate source_branch_pattern '${pat}' in target_branch_rules.`, severity: 'error' });
            }
            seenPatterns.add(pat);

            if (pat === '*' && idx < p.target_branch_rules.rules.length - 1) {
              const nextPat = p.target_branch_rules.rules[idx + 1]?.source_branch_pattern || 'subsequent rule';
              warnings.push({
                path: `policies.target_branch_rules.rules[${idx}].source_branch_pattern`,
                message: `Universal catch-all pattern '*' is placed before '${nextPat}'. Target branch rules are evaluated in top-to-bottom order, so this wildcard will shadow subsequent rules.`,
                severity: 'warning',
              });
            }
          }
        });
      }
    }

    // Pipeline Retention
    if (p.pipeline_retention) {
      const days = p.pipeline_retention.retention_days;
      if (days === undefined || days < 1 || days > 3650) {
        errors.push({ path: 'policies.pipeline_retention.retention_days', message: 'retention_days must be between 1 and 3650 days.', severity: 'error' });
      }
    }

    // Project Settings
    if (p.project_settings) {
      const ps = p.project_settings;
      if (ps.squash_option && !['always', 'never', 'default_on', 'default_off'].includes(ps.squash_option)) {
        errors.push({ path: 'policies.project_settings.squash_option', message: "squash_option must be 'always', 'never', 'default_on', or 'default_off'.", severity: 'error' });
      }
      if (ps.merge_method && !['merge', 'rebase_merge', 'ff'].includes(ps.merge_method)) {
        errors.push({ path: 'policies.project_settings.merge_method', message: "merge_method must be 'merge', 'rebase_merge', or 'ff'.", severity: 'error' });
      }
    }

    // Webhooks
    if (p.webhooks && Array.isArray(p.webhooks)) {
      p.webhooks.forEach((wh: any, idx: number) => {
        if (!wh.url || (!wh.url.startsWith('http://') && !wh.url.startsWith('https://'))) {
          errors.push({ path: `policies.webhooks[${idx}].url`, message: 'Webhook URL must start with http:// or https://.', severity: 'error' });
        }
      });
    }

    // Access tokens (audit only)
    if (p.access_tokens) {
      const at = p.access_tokens;
      const scopes = ['api', 'read_api', 'read_user', 'read_repository', 'write_repository', 'read_registry', 'write_registry', 'read_virtual_registry', 'write_virtual_registry', 'create_runner', 'manage_runner', 'k8s_proxy', 'ai_features', 'self_rotate', 'read_service_ping', 'sudo', 'admin_mode'];
      if (Array.isArray(at.allowed_scopes)) {
        at.allowed_scopes.forEach((s: string, idx: number) => {
          if (!scopes.includes(s)) {
            errors.push({ path: `policies.access_tokens.allowed_scopes[${idx}]`, message: `Unknown access token scope '${s}'.`, severity: 'error' });
          }
        });
        if (at.allowed_scopes.includes('sudo') || at.allowed_scopes.includes('admin_mode')) {
          warnings.push({ path: 'policies.access_tokens.allowed_scopes', message: 'Allowing sudo or admin_mode lets tokens act as other users or as an administrator.', severity: 'warning' });
        }
      }
      if (at.max_expiration_days !== undefined && at.max_expiration_days < 1) {
        errors.push({ path: 'policies.access_tokens.max_expiration_days', message: 'max_expiration_days must be at least 1.', severity: 'error' });
      }
      for (const field of ['max_unused_days', 'expiring_within_days'] as const) {
        if (at[field] !== undefined && (at[field] as number) < 0) {
          errors.push({ path: `policies.access_tokens.${field}`, message: `${field} must be 0 or more.`, severity: 'error' });
        }
      }
    }

    // Members
    if (p.members) {
      if (p.members.max_access_level !== undefined && !VALID_ACCESS_LEVELS.includes(p.members.max_access_level)) {
        errors.push({ path: 'policies.members.max_access_level', message: `Invalid max_access_level '${p.members.max_access_level}'. Allowed: 0, 5, 10, 20, 30, 40, 50, 60.`, severity: 'error' });
      }
    }
  }

  // Secret references (aws-secrets://, aws-ssm://, vault://) in credential fields
  const fields = secretFields(parsed);
  fields.forEach((f) => {
    checkSecretValue(f.value).forEach((issue) => {
      const msg = `Secret reference: ${issue.message}`;
      (issue.severity === 'error' ? errors : warnings).push({ path: f.path, message: msg, severity: issue.severity });
    });
  });
  const refCount = fields.filter((f) => isSecretReference(f.value)).length;
  if (refCount > 0) {
    warnings.push({
      path: 'settings',
      message: `${refCount} secret reference(s) are fetched at run time. This needs an Enterprise licence (secrets.external) and read access for the run's AWS identity or Vault login; check it with 'validate --resolve-secrets'.`,
      severity: 'info',
    });
  }

  // settings.secrets.vault (mirrors the CLI validator)
  const vault = parsed.settings?.secrets?.vault;
  if (vault && typeof vault === 'object') {
    const vp = 'settings.secrets.vault';
    const addr = typeof vault.address === 'string' ? vault.address.trim() : '';
    if (addr && !addr.startsWith('${')) {
      let url: URL | undefined;
      try { url = new URL(addr); } catch { url = undefined; }
      if (!url || !['http:', 'https:'].includes(url.protocol) || !url.host) {
        errors.push({ path: `${vp}.address`, message: 'Must be an http(s) URL such as https://vault.example.com:8200.', severity: 'error' });
      } else if (url.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
        warnings.push({ path: `${vp}.address`, message: 'Plain http sends the Vault token and secrets unencrypted; use https.', severity: 'warning' });
      }
    }
    const auth = vault.auth ?? {};
    const method = String(auth.method ?? '').toLowerCase();
    if (method && !['token', 'kubernetes', 'approle'].includes(method)) {
      errors.push({ path: `${vp}.auth.method`, message: `Invalid auth method '${auth.method}'. Allowed: token, kubernetes, approle.`, severity: 'error' });
    }
    if (method === 'kubernetes' && !auth.role) {
      warnings.push({ path: `${vp}.auth.role`, message: 'Kubernetes auth needs a Vault role here or in GLFG_VAULT_AUTH_ROLE.', severity: 'warning' });
    }
    if (method === 'approle' && !auth.role_id) {
      warnings.push({ path: `${vp}.auth.role_id`, message: 'AppRole auth needs a role ID here or in VAULT_ROLE_ID.', severity: 'warning' });
    }
    const only: [string, string][] = [['role', 'kubernetes'], ['jwt_file', 'kubernetes'], ['role_id', 'approle'], ['secret_id_file', 'approle']];
    only.forEach(([k, m]) => {
      if (auth[k] && method !== m) {
        errors.push({ path: `${vp}.auth.${k}`, message: `Only used with auth.method ${m}.`, severity: 'error' });
      }
    });
    if (auth.token_file && method && method !== 'token') {
      errors.push({ path: `${vp}.auth.token_file`, message: 'Only used with auth.method token.', severity: 'error' });
    }
  }
  (parsed.policies?.variables ?? []).forEach((v: any, idx: number) => {
    if (v && v.masked === false && isSecretReference(v.value)) {
      warnings.push({ path: `policies.variables[${idx}].masked`, message: 'This variable takes its value from a secret store but is not masked in GitLab job logs. Set masked: true.', severity: 'warning' });
    }
  });

  return {
    isValid: errors.length === 0,
    errors,
    warnings,
    parsed: errors.length === 0 ? (parsed as PolicyConfig) : undefined,
  };
}
