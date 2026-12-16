import { PolicyConfig } from '../types/policy';

export const PRESETS: Record<string, { name: string; icon: string; description: string; config: PolicyConfig }> = {
  soc2: {
    name: 'SOC 2 Type II Baseline',
    icon: '🛡️',
    description: 'Strict security controls: mandatory branch protections, peer reviews, commit signing, and 90-day pipeline retention.',
    config: {
      version: 'v1',
      settings: {
        dry_run: true,
        concurrency: 10,
        log_level: 'info',
        log_format: 'text',
        report_format: 'table',
        gitlab: {
          base_url: '${GITLAB_BASE_URL:-https://gitlab.com}',
          token: '${GITLAB_TOKEN}',
          rate_limit_rps: 30,
          rate_limit_burst: 50,
        },
      },
      targets: {
        group_selector: {
          group_paths_include: ['enterprise-core', 'fintech-division'],
          recursive: true,
        },
        project_selector: {
          archived: false,
          visibility: 'any',
        },
      },
      policies: {
        push_rules: {
          author_email_regex: '@corp-fintech\\.io$',
          branch_name_regex: '^(main|develop|feat/.*)$',
          prevent_secrets: true,
          reject_unsigned_commits: true,
          commit_committer_check: true,
          member_check: true,
          deny_delete_tag: true,
          max_file_size: 25,
        },
        protected_branches: [
          {
            name: 'main',
            allowed_to_push: [{ access_level: 0 }],
            allowed_to_merge: [{ access_level: 40 }],
            allowed_to_unprotect: [{ access_level: 40 }],
            allow_force_push: false,
            code_owner_approval_required: true,
          },
        ],
        protected_tags: {
          prune: true,
          rules: [
            {
              name: 'v*',
              allowed_to_create: [{ access_level: 40 }],
            },
            {
              name: 'release/*',
              allowed_to_create: [{ access_level: 40 }],
            },
          ],
        },
        protected_environments: [
          {
            name: 'production',
            required_approval_count: 2,
            deploy_access_levels: [{ access_level: 40 }],
          },
        ],
        repository_files: [
          {
            path: 'CODEOWNERS',
            content: '* @platform/security-reviewers\n',
            target_branch: 'main',
            enforcement: 'merge_request',
            mr_title: 'chore: sync CODEOWNERS to enterprise policy',
          },
        ],
        approval_rules: {
          settings: {
            allow_author_approval: false,
            allow_committer_approval: false,
            allow_overrides_to_approver_list_per_merge_request: false,
            retain_approvals_on_push: true,
          },
          rules: [
            {
              name: 'AppSec Required Reviewers',
              approvals_required: 2,
              user_usernames: ['security-lead', 'audit-officer'],
              protected_branch_names: ['main'],
            },
          ],
        },
        project_settings: {
          default_branch: 'main',
          squash_option: 'always',
          merge_method: 'rebase_merge',
          only_allow_merge_if_pipeline_succeeds: true,
          only_allow_merge_if_all_discussions_are_resolved: true,
          keep_latest_artifact: true,
        },
        pipeline_retention: {
          retention_days: 90,
        },
        compliance: {
          framework_name: 'SOC2',
        },
      },
    },
  },
  trunk: {
    name: 'Strict Trunk-Based Flow',
    icon: '🚀',
    description: 'Fast-forward rebase merge strategy with single approver, branch wildcard protection, and artifact preservation.',
    config: {
      version: 'v1',
      settings: {
        dry_run: true,
        concurrency: 15,
      },
      targets: {
        group_selector: {
          group_paths_include: ['platform-engineering'],
          recursive: true,
        },
        project_selector: {
          archived: false,
        },
      },
      policies: {
        protected_branches: [
          {
            name: 'main',
            allowed_to_push: [{ access_level: 0 }],
            allowed_to_merge: [{ access_level: 30 }],
            allow_force_push: false,
            code_owner_approval_required: true,
          },
        ],
        project_settings: {
          default_branch: 'main',
          squash_option: 'always',
          merge_method: 'rebase_merge',
          only_allow_merge_if_pipeline_succeeds: true,
          only_allow_merge_if_all_discussions_are_resolved: true,
          keep_latest_artifact: true,
        },
      },
    },
  },
  cleanup: {
    name: 'Pipeline Retention & Storage Cleanup',
    icon: '🧹',
    description: 'Automated 14-day pipeline cleanup across ephemeral and CI runner fleets to reclaim cluster and storage quota.',
    config: {
      version: 'v1',
      settings: {
        dry_run: true,
        concurrency: 25,
      },
      targets: {
        group_selector: {
          group_paths_include: ['ephemeral-ci', 'integration-tests'],
          recursive: true,
        },
        project_selector: {
          archived: false,
        },
      },
      policies: {
        pipeline_retention: {
          retention_days: 14,
        },
        project_settings: {
          keep_latest_artifact: true,
        },
      },
    },
  },
  secrets: {
    name: 'Zero-Env AWS Secret References',
    icon: '🔐',
    description: 'GitLab token, licence key, CI/CD variables and webhook secrets fetched from AWS Secrets Manager and SSM Parameter Store at run time (Enterprise). Nothing secret in the policy or the environment.',
    config: {
      version: 'v1',
      settings: {
        dry_run: true,
        concurrency: 10,
        gitlab: {
          base_url: 'https://gitlab.example.com/api/v4',
          token: 'aws-secrets://prod/gitlab-fleet-governor#gitlab_token',
        },
        license: {
          key: 'aws-ssm:///divmora/gitlab-fleet-governor/license',
        },
      },
      targets: {
        group_selector: {
          group_paths_include: ['platform'],
          recursive: true,
        },
        project_selector: {
          archived: false,
        },
      },
      policies: {
        variables: [
          {
            key: 'SONAR_TOKEN',
            value: 'aws-secrets://ci/sonar#token',
            protected: true,
            masked: true,
            environment_scope: '*',
          },
          {
            key: 'REGISTRY_PASSWORD',
            value: 'aws-ssm:///ci/registry-password?label=current',
            protected: true,
            masked: true,
          },
        ],
        webhooks: [
          {
            url: 'https://siem.example.com/api/v1/gitlab-events',
            push_events: true,
            merge_requests_events: true,
            enable_ssl_verification: true,
            secret_token: 'aws-secrets://siem/gitlab-hook#secret_token',
          },
        ],
      },
    },
  },
  vaultSecrets: {
    name: 'Zero-Env Vault Secret References',
    icon: '🗝️',
    description: 'GitLab token, licence key and CI/CD variables read from HashiCorp Vault KV v2 at run time with Kubernetes auth (Enterprise). The pod\'s service account is the only credential.',
    config: {
      version: 'v1',
      settings: {
        dry_run: true,
        concurrency: 10,
        gitlab: {
          base_url: 'https://gitlab.example.com/api/v4',
          token: 'vault://secret/gitlab-fleet-governor#gitlab_token',
        },
        license: {
          key: 'vault://secret/gitlab-fleet-governor#license_key',
        },
        secrets: {
          vault: {
            address: 'https://vault.example.com:8200',
            auth: {
              method: 'kubernetes',
              role: 'gitlab-fleet-governor',
            },
          },
        },
      },
      targets: {
        group_selector: {
          group_paths_include: ['platform'],
          recursive: true,
        },
        project_selector: {
          archived: false,
        },
      },
      policies: {
        variables: [
          {
            key: 'SONAR_TOKEN',
            value: 'vault://secret/ci/sonar#token',
            protected: true,
            masked: true,
            environment_scope: '*',
          },
        ],
      },
    },
  },
  members: {
    name: 'Member Access & Expiration Audit',
    icon: '👥',
    description: 'Enforce least-privilege role boundaries (max Maintainer) with mandatory 90-day expiration auditing.',
    config: {
      version: 'v1',
      settings: {
        dry_run: true,
        concurrency: 10,
      },
      targets: {
        group_selector: {
          group_paths_include: ['production-access'],
          recursive: true,
        },
      },
      policies: {
        members: {
          max_access_level: 40,
          enforce_expires_at: true,
          max_expiration_days: 90,
          denied_members: ['external-contractor-temp'],
        },
      },
    },
  },
};
