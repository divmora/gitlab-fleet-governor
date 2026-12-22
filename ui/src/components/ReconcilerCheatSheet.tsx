import React from 'react';
import { Shield } from 'lucide-react';

export const ReconcilerCheatSheet: React.FC = () => {
  const reconcilers = [
    {
      name: 'push_rules',
      scope: 'Project & Group',
      desc: 'Author email regex, branch name regex, commit messages, max file size, prevent secrets, signed commits, and committer checks.',
      yamlSnippet: `push_rules:
  author_email_regex: '@corp\\.com$'
  prevent_secrets: true
  reject_unsigned_commits: true`,
    },
    {
      name: 'repository_files',
      scope: 'Project',
      desc: 'Standardized files & CODEOWNERS sync, direct_commit / merge_request enforcement, line ending normalization.',
      yamlSnippet: `repository_files:
  - path: "CODEOWNERS"
    content: |
      * @security-team
    target_branch: "main"
    enforcement: "merge_request"
    mr_title: "chore: sync CODEOWNERS to enterprise policy"`,
    },
    {
      name: 'protected_branches',
      scope: 'Project',
      desc: 'Branch protections, access tiers (0, 30, 40), force push prevention, code owner approvals.',
      yamlSnippet: `protected_branches:
  - name: "main"
    allowed_to_push: [{ access_level: 0 }]
    allowed_to_merge: [{ access_level: 40 }]`,
    },
    {
      name: 'branch_merges',
      scope: 'Project',
      desc: 'Automated branch merges via MRs with conflict-aware safety (merges if clean, leaves open if conflict).',
      yamlSnippet: `branch_merges:
  - source_branch: "staging"
    target_branch: "main"
    title: "chore: merge staging into main"
    auto_merge: true
    remove_source_branch: false`,
    },
    {
      name: 'protected_tags',
      scope: 'Project',
      desc: 'Tag protections, release/version wildcard matching (v*, release/*), unmanaged tag pruning, and create access tiers (0, 30, 40).',
      yamlSnippet: `protected_tags:
  prune: true
  rules:
    - name: "v*"
      allowed_to_create: [{ access_level: 40 }] # Maintainers only`,
    },
    {
      name: 'protected_environments',
      scope: 'Project',
      desc: 'Environment deployment protections, required approval counts, and approver rules.',
      yamlSnippet: `protected_environments:
  prune: true
  rules:
    - name: "production"
      required_approval_count: 2
      deploy_access_levels:
        - access_level: 40 # Maintainers
      approval_rules:
        - group_path: "security/leads"
          required_approvals: 2
    - name: "dr-*"
      required_approval_count: 1
      deploy_access_levels:
        - username: "deploy-bot"`,
    },
    {
      name: 'approval_rules',
      scope: 'Project',
      desc: 'Merge request approval rules, named reviewer lists, target branch scope, author/committer approval overrides.',
      yamlSnippet: `approval_rules:
  settings:
    allow_author_approval: false
  rules:
    - name: "Security"
      approvals_required: 1
      user_usernames: ["sec-lead"]
      default_branch_only: true`,
    },
    {
      name: 'project_settings',
      scope: 'Project',
      desc: 'Merge method (rebase_merge, merge, ff), squash options, unresolved discussion blocking, artifact retention.',
      yamlSnippet: `project_settings:
  squash_option: "always"
  merge_method: "rebase_merge"
  only_allow_merge_if_pipeline_succeeds: true`,
    },
    {
      name: 'target_branch_rules',
      scope: 'Project',
      desc: 'Merge request target branch workflow routing, wildcard source matching (*, feat/*), and unmanaged rule cleanup.',
      yamlSnippet: `target_branch_rules:
  prune_unmanaged: true
  rules:
    - source_branch_pattern: "feat/*"
      target_branch_name: "staging"
    - source_branch_pattern: "hotfix/*"
      target_branch_name: "main"`,
    },
    {
      name: 'pipeline_retention',
      scope: 'Project',
      desc: 'Native GitLab automated pipeline deletion (retention_days -> ci_delete_pipelines_in_seconds).',
      yamlSnippet: `pipeline_retention:
  retention_days: 30 # 2,592,000s`,
    },
    {
      name: 'variables',
      scope: 'Project & Group',
      desc: 'CI/CD variables, masked tokens, protected flags, raw values, environment scoping.',
      yamlSnippet: `variables:
  - key: "GLOBAL_API"
    value: "https://api.corp.io"
    protected: true`,
    },
    {
      name: 'runners',
      scope: 'Project & Group',
      desc: 'Shared/group runner controls, tag enforcement, pause/lock maintenance status.',
      yamlSnippet: `runners:
  - id: 1
    locked: true
    tag_list: ["docker", "linux-amd64"]`,
    },
    {
      name: 'labels',
      scope: 'Group & Project',
      desc: 'Standard group labels (created, colour and description kept in line, never renamed). Labels in managed scopes that the policy does not list are reported; project labels can be promoted to the group or deleted when unused.',
      yamlSnippet: `labels:
  groups:
    - match: ["platform", "apps/*"]
      ensure:
        - name: "type::bug"
          color: "#CC0000"
          description: "Something that worked is broken"
      managed_scopes: ["type", "priority"]
      project_labels: report   # report | promote | prune
      prune_unmanaged: false`,
    },
    {
      name: 'compliance',
      scope: 'Project',
      desc: 'GraphQL compliance framework labels (SOC2, HIPAA, PCI-DSS, ISO27001).',
      yamlSnippet: `compliance:
  framework_name: "SOC2"`,
    },
    {
      name: 'webhooks',
      scope: 'Project',
      desc: 'Event triggers, HMAC secret tokens, SSL verification.',
      yamlSnippet: `webhooks:
  - url: "https://events.corp.io/audit"
    push_events: true
    secret_token: "\${TOKEN}"`,
    },
    {
      name: 'members',
      scope: 'Project & Group',
      desc: 'Least privilege role audit, mandatory expiration dates, denied member cleanup. owners_require_expiry makes the user_access audit flag Owners without an expiry too.',
      yamlSnippet: `members:
  max_access_level: 40
  enforce_expires_at: true
  owners_require_expiry: true`,
    },
    {
      name: 'secret references',
      scope: 'Enterprise · credentials',
      desc: 'Fetch GitLab tokens, the licence key, CI/CD variable values, webhook secret tokens and notification URLs from AWS Secrets Manager (aws-secrets://) or SSM Parameter Store (aws-ssm://) at run time, with IRSA, the ECS task role or the Lambda role. The reference must be the whole value; #key picks a JSON key. Each secret is fetched once per run and masked in logs and diffs.',
      yamlSnippet: `settings:
  gitlab:
    token: "aws-secrets://prod/gitlab#token"
policies:
  variables:
    - key: SONAR_TOKEN
      value: "aws-ssm:///ci/sonar-token?version=3"
      masked: true
  webhooks:
    - url: "https://siem.example.com/hooks"
      secret_token: "aws-secrets://siem/hook#secret"`,
    },
    {
      name: 'vault secret references',
      scope: 'Enterprise · credentials',
      desc: 'Read credentials from HashiCorp Vault KV v2: vault://<mount>/<path>#<key> (?version= for an older version, ?mount= for a mount with slashes). settings.secrets.vault sets the address, namespace, CA and login (token, Kubernetes service account or AppRole); empty fields fall back to VAULT_ADDR, VAULT_TOKEN and friends. One login per run; the token is masked.',
      yamlSnippet: `settings:
  gitlab:
    token: "vault://secret/gitlab-fleet-governor#gitlab_token"
  secrets:
    vault:
      address: "https://vault.example.com:8200"
      auth:
        method: kubernetes
        role: gitlab-fleet-governor
policies:
  variables:
    - key: SONAR_TOKEN
      value: "vault://ci/sonar?mount=kv/team-a#token"
      masked: true`,
    },
  ];

  return (
    <div className="space-y-8">
      <div className="p-6 rounded-2xl bg-linear-to-r from-slate-900 via-indigo-950/30 to-slate-900 border border-slate-800 shadow-xl">
        <div className="flex items-center gap-2.5 text-base font-bold text-white mb-2">
          <div className="w-8 h-8 rounded-xl bg-indigo-500/20 text-indigo-400 flex items-center justify-center">
            <Shield className="w-5 h-5" />
          </div>
          <h2 className="text-xl font-bold text-white tracking-tight">14 Core Governance Reconcilers</h2>
        </div>
        <p className="text-xs sm:text-sm text-slate-400 max-w-3xl leading-relaxed">
          Detailed specification of all 15 reconcilers implemented by the GitLab Fleet Governor engine.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {reconcilers.map((r) => (
          <div key={r.name} className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2 mb-2">
                <h3 className="text-base font-bold text-white font-mono">{r.name}</h3>
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
                  {r.scope}
                </span>
              </div>
              <p className="text-xs text-slate-300 mb-4 leading-relaxed">{r.desc}</p>
            </div>
            <pre className="p-3.5 rounded-xl bg-slate-950 text-indigo-300 text-xs font-mono border border-slate-800/80 overflow-x-auto">
              {r.yamlSnippet}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
};
