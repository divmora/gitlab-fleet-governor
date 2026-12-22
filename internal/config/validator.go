package config

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

var (
	varKeyRegex    = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	maskedValRegex = regexp.MustCompile(`^[a-zA-Z0-9_+=/@:~.-]+$`)
)

// ValidationError represents an individual configuration validation error.
type ValidationError struct {
	Field   string      `json:"field"`
	Message string      `json:"message"`
	Value   interface{} `json:"value,omitempty"`
}

// ValidationWarning represents an advisory lint warning that does not halt execution.
type ValidationWarning struct {
	Field   string      `json:"field"`
	Message string      `json:"message"`
	Value   interface{} `json:"value,omitempty"`
}

// ValidationErrors is a slice of ValidationError implementing error.
type ValidationErrors []ValidationError

func (v ValidationErrors) Error() string {
	if len(v) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("configuration validation failed with %d error(s):\n", len(v)))
	for i, err := range v {
		if err.Value != nil {
			sb.WriteString(fmt.Sprintf("  [%d] %s: %s (got: %v)\n", i+1, err.Field, err.Message, err.Value))
		} else {
			sb.WriteString(fmt.Sprintf("  [%d] %s: %s\n", i+1, err.Field, err.Message))
		}
	}
	return sb.String()
}

// Errors returns the underlying slice of ValidationError.
func (v ValidationErrors) Errors() []ValidationError {
	return v
}

// ValidateWithWarnings performs comprehensive semantic validation and returns errors and non-fatal warnings.
func ValidateWithWarnings(cfg *PolicyConfig) ([]ValidationWarning, error) {
	if cfg == nil {
		return nil, ValidationErrors{
			{Field: "config", Message: "policy config cannot be nil"},
		}
	}

	var errs ValidationErrors
	var warns []ValidationWarning

	validateSettings(&cfg.Settings, "settings", &errs)
	validateServiceAccounts(&cfg.Settings, "settings", &warns)
	validateTargets(&cfg.Targets, "targets", &errs)
	validateInstances(cfg, &errs, &warns)
	validatePolicies(&cfg.Policies, "policies", &errs, &warns)
	validateSecretReferences(cfg, &errs, &warns)
	validateSecretsSettings(cfg.Settings.Secrets, "settings", &errs, &warns)

	if len(errs) > 0 {
		return warns, errs
	}
	return warns, nil
}

// ValidateWithWarnings invokes ValidateWithWarnings on the receiver PolicyConfig.
func (p *PolicyConfig) ValidateWithWarnings() ([]ValidationWarning, error) {
	return ValidateWithWarnings(p)
}

// Validate performs comprehensive semantic validation on PolicyConfig.
func Validate(cfg *PolicyConfig) error {
	_, err := ValidateWithWarnings(cfg)
	return err
}

// Validate invokes Validate on the receiver PolicyConfig.
func (p *PolicyConfig) Validate() error {
	return Validate(p)
}

// validateServiceAccounts warns about service_accounts entries given as email addresses.
// GitLab returns member emails only to administrators (and for the token owner's own
// account), so with a non-admin token these entries never match and the accounts are
// classified as humans. Validation is offline, so the token's role is checked at audit start.
func validateServiceAccounts(s *SettingsConfig, prefix string, warns *[]ValidationWarning) {
	if s == nil || warns == nil {
		return
	}
	for i, a := range s.ServiceAccounts {
		entry := strings.TrimSpace(a)
		if !strings.Contains(entry, "@") {
			continue
		}
		*warns = append(*warns, ValidationWarning{
			Field:   fmt.Sprintf("%s.service_accounts[%d]", prefix, i),
			Message: "email entries match only when the token belongs to a GitLab administrator, because GitLab hides member emails from other users; prefer the username or user ID",
			Value:   entry,
		})
	}
}

func validateSettings(s *SettingsConfig, prefix string, errs *ValidationErrors) {
	if s == nil {
		return
	}
	validateNotifications(s.Notifications, prefix+".notifications", errs)

	if s.Concurrency < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".concurrency",
			Message: fmt.Sprintf("concurrency must be at least 1 (got %d)", s.Concurrency),
			Value:   s.Concurrency,
		})
	}

	if s.LogLevel != "" {
		switch strings.ToLower(s.LogLevel) {
		case "debug", "info", "warn", "error":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".log_level",
				Message: fmt.Sprintf("invalid log_level '%s' (must be debug, info, warn, or error)", s.LogLevel),
				Value:   s.LogLevel,
			})
		}
	}

	if s.LogFormat != "" {
		switch strings.ToLower(s.LogFormat) {
		case "text", "json":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".log_format",
				Message: fmt.Sprintf("invalid log_format '%s' (must be text or json)", s.LogFormat),
				Value:   s.LogFormat,
			})
		}
	}

	if s.ReportFormat != "" {
		switch strings.ToLower(s.ReportFormat) {
		case "table", "json", "csv", "markdown":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".report_format",
				Message: fmt.Sprintf("invalid report_format '%s' (must be table, json, csv, or markdown)", s.ReportFormat),
				Value:   s.ReportFormat,
			})
		}
	}

	if s.Audit.Format != "" {
		switch strings.ToLower(strings.TrimSpace(s.Audit.Format)) {
		case "xlsx", "json", "csv", "markdown", "html", "sarif", "table":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".audit.format",
				Message: fmt.Sprintf("invalid audit format '%s' (must be xlsx, json, csv, markdown, html, sarif or table)", s.Audit.Format),
				Value:   s.Audit.Format,
			})
		}
	}

	for i, p := range s.Audit.ProtectedEnvironments.ExcludePatterns {
		if strings.TrimSpace(p) == "" {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.audit.protected_environments.exclude_patterns[%d]", prefix, i),
				Message: "exclude pattern must not be empty",
				Value:   p,
			})
		}
	}

	validateGitLabSettings(&s.GitLab, prefix+".gitlab", errs)
}

func validateGitLabSettings(g *GitLabSettingsConfig, prefix string, errs *ValidationErrors) {
	if g == nil {
		return
	}

	if g.TokenType != "" {
		switch strings.ToLower(g.TokenType) {
		case "private_token", "oauth", "job_token":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".token_type",
				Message: fmt.Sprintf("invalid token_type '%s' (must be private_token, oauth, or job_token)", g.TokenType),
				Value:   g.TokenType,
			})
		}
	}

	if g.TimeoutSeconds < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".timeout_seconds",
			Message: "timeout_seconds must be non-negative",
			Value:   g.TimeoutSeconds,
		})
	}

	if g.RateLimitRPS < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".rate_limit_rps",
			Message: "rate_limit_rps must be non-negative",
			Value:   g.RateLimitRPS,
		})
	}

	if g.RateLimitBurst < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".rate_limit_burst",
			Message: "rate_limit_burst must be non-negative",
			Value:   g.RateLimitBurst,
		})
	}

	if g.MaxRetries < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".max_retries",
			Message: "max_retries must be non-negative",
			Value:   g.MaxRetries,
		})
	}

	if g.RetryBaseDelayMs < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".retry_base_delay_ms",
			Message: "retry_base_delay_ms must be non-negative",
			Value:   g.RetryBaseDelayMs,
		})
	}

	if g.RetryMaxDelayMs < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".retry_max_delay_ms",
			Message: "retry_max_delay_ms must be non-negative",
			Value:   g.RetryMaxDelayMs,
		})
	}

	if g.RetryBaseDelayMs > 0 && g.RetryMaxDelayMs > 0 && g.RetryBaseDelayMs > g.RetryMaxDelayMs {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".retry_base_delay_ms",
			Message: fmt.Sprintf("retry_base_delay_ms (%d) cannot be greater than retry_max_delay_ms (%d)", g.RetryBaseDelayMs, g.RetryMaxDelayMs),
		})
	}
}

func validateTargets(t *TargetSelectors, prefix string, errs *ValidationErrors) {
	if t == nil {
		return
	}

	if t.GroupSelector != nil {
		validateGroupSelector(t.GroupSelector, prefix+".group_selector", errs)
	}

	if t.ProjectSelector != nil {
		validateProjectSelector(t.ProjectSelector, prefix+".project_selector", errs)
	}
}

func validateGroupSelector(g *GroupSelector, prefix string, errs *ValidationErrors) {
	for i, id := range g.GroupIDsInclude {
		if id <= 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.group_ids_include[%d]", prefix, i),
				Message: fmt.Sprintf("group ID must be positive (got %d)", id),
				Value:   id,
			})
		}
	}
	for i, id := range g.GroupIDsExclude {
		if id <= 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.group_ids_exclude[%d]", prefix, i),
				Message: fmt.Sprintf("group ID must be positive (got %d)", id),
				Value:   id,
			})
		}
	}
	for i, path := range g.GroupPathsInclude {
		if strings.TrimSpace(path) == "" || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.group_paths_include[%d]", prefix, i),
				Message: fmt.Sprintf("invalid group path '%s' (must be non-empty without leading/trailing slashes)", path),
				Value:   path,
			})
		}
	}
	for i, path := range g.GroupPathsExclude {
		if strings.TrimSpace(path) == "" || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.group_paths_exclude[%d]", prefix, i),
				Message: fmt.Sprintf("invalid group path '%s' (must be non-empty without leading/trailing slashes)", path),
				Value:   path,
			})
		}
	}
}

func validateProjectSelector(p *ProjectSelector, prefix string, errs *ValidationErrors) {
	if p.ProjectNameRegexInclude != "" {
		if _, err := regexp.Compile(p.ProjectNameRegexInclude); err != nil {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".project_name_regex_include",
				Message: fmt.Sprintf("invalid regular expression: %v", err),
				Value:   p.ProjectNameRegexInclude,
			})
		}
	}

	if p.ProjectNameRegexExclude != "" {
		if _, err := regexp.Compile(p.ProjectNameRegexExclude); err != nil {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".project_name_regex_exclude",
				Message: fmt.Sprintf("invalid regular expression: %v", err),
				Value:   p.ProjectNameRegexExclude,
			})
		}
	}

	if p.Visibility != "" {
		switch strings.ToLower(p.Visibility) {
		case "public", "internal", "private", "any":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".visibility",
				Message: fmt.Sprintf("invalid visibility '%s' (must be public, internal, private, or any)", p.Visibility),
				Value:   p.Visibility,
			})
		}
	}

	if p.IDRange != nil {
		if p.IDRange.Min < 0 {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".id_range.min",
				Message: fmt.Sprintf("min must be non-negative (got %d)", p.IDRange.Min),
				Value:   p.IDRange.Min,
			})
		}
		if p.IDRange.Max < 0 {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".id_range.max",
				Message: fmt.Sprintf("max must be non-negative (got %d)", p.IDRange.Max),
				Value:   p.IDRange.Max,
			})
		}
		if p.IDRange.Min > 0 && p.IDRange.Max > 0 && p.IDRange.Min > p.IDRange.Max {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".id_range",
				Message: fmt.Sprintf("min (%d) cannot be greater than max (%d)", p.IDRange.Min, p.IDRange.Max),
			})
		}
	}
}

func validatePolicies(p *PoliciesConfig, prefix string, errs *ValidationErrors, warns *[]ValidationWarning) {
	if p == nil {
		return
	}
	validateGroupSettings(p.GroupSettings, prefix+".group_settings", errs)
	validateLabels(p.Labels, prefix+".labels", errs)
	validateJobTokenScope(p.JobTokenScope, prefix+".job_token_scope", errs)
	validateDeployKeys(p.DeployKeys, prefix+".deploy_keys", errs)
	validateDeployTokens(p.DeployTokens, prefix+".deploy_tokens", errs)
	validateInstanceUsers(p.InstanceUsers, prefix+".instance_users", errs)
	validateAccessTokens(p.AccessTokens, prefix+".access_tokens", errs)
	validateSecretPushProtection(p.SecretPushProtection, prefix+".secret_push_protection", errs)

	if p.PushRules != nil {
		validatePushRules(p.PushRules, prefix+".push_rules", errs)
	}

	for i := range p.ProtectedBranches {
		validateProtectedBranch(&p.ProtectedBranches[i], fmt.Sprintf("%s.protected_branches[%d]", prefix, i), errs)
	}

	if p.ProtectedTags != nil {
		seenTags := make(map[string]bool)
		for i := range p.ProtectedTags.Rules {
			pt := &p.ProtectedTags.Rules[i]
			ptPrefix := fmt.Sprintf("%s.protected_tags[%d]", prefix, i)
			validateProtectedTag(pt, ptPrefix, errs)
			normName := strings.TrimSpace(pt.Name)
			if normName != "" {
				if seenTags[normName] {
					*errs = append(*errs, ValidationError{
						Field:   ptPrefix + ".name",
						Message: fmt.Sprintf("duplicate protected tag rule for pattern '%s'", normName),
						Value:   normName,
					})
				}
				seenTags[normName] = true
			}
		}
	}

	if p.ProtectedEnvironments != nil {
		seenEnvs := make(map[string]bool)
		for i := range p.ProtectedEnvironments.Rules {
			pe := &p.ProtectedEnvironments.Rules[i]
			pePrefix := fmt.Sprintf("%s.protected_environments[%d]", prefix, i)
			validateProtectedEnvironment(pe, pePrefix, errs)
			normName := strings.TrimSpace(pe.Name)
			if normName != "" {
				if seenEnvs[normName] {
					*errs = append(*errs, ValidationError{
						Field:   pePrefix + ".name",
						Message: fmt.Sprintf("duplicate protected environment rule for environment '%s'", normName),
						Value:   normName,
					})
				}
				seenEnvs[normName] = true
			}
		}
	}

	if p.ApprovalRules != nil {
		validateApprovalRules(p.ApprovalRules, prefix+".approval_rules", errs)
	}

	if p.ProjectSettings != nil {
		validateProjectSettings(p.ProjectSettings, prefix+".project_settings", errs)
	}

	if p.PipelineRetention != nil {
		validatePipelineRetention(p.PipelineRetention, prefix+".pipeline_retention", errs)
	}

	validateVariables(p.Variables, prefix+".variables", errs)

	if p.Runners != nil {
		validateRunners(p.Runners, prefix+".runners", errs)
	}

	if p.Compliance != nil {
		validateCompliance(p.Compliance, prefix+".compliance", errs)
	}

	for i := range p.Webhooks {
		validateWebhook(&p.Webhooks[i], fmt.Sprintf("%s.webhooks[%d]", prefix, i), errs)
	}

	if p.Members != nil {
		validateMembers(p.Members, prefix+".members", errs)
	}

	if p.TargetBranchRules != nil {
		validateTargetBranchRules(p.TargetBranchRules, prefix+".target_branch_rules", errs, warns)
	}

	if len(p.RepositoryFiles) > 0 {
		validateRepositoryFiles(p.RepositoryFiles, prefix+".repository_files", errs)
	}

	if len(p.BranchMerges) > 0 {
		validateBranchMerges(p.BranchMerges, prefix+".branch_merges", errs)
	}
}

func validateBranchMerges(merges []BranchMergeRuleConfig, prefix string, errs *ValidationErrors) {
	for i, m := range merges {
		mPrefix := fmt.Sprintf("%s[%d]", prefix, i)
		src := strings.TrimSpace(m.SourceBranch)
		tgt := strings.TrimSpace(m.TargetBranch)

		if src == "" {
			*errs = append(*errs, ValidationError{
				Field:   mPrefix + ".source_branch",
				Message: "source_branch is required and cannot be empty",
			})
		}
		if tgt == "" {
			*errs = append(*errs, ValidationError{
				Field:   mPrefix + ".target_branch",
				Message: "target_branch is required and cannot be empty",
			})
		}
		if src != "" && tgt != "" && src == tgt {
			*errs = append(*errs, ValidationError{
				Field:   mPrefix + ".target_branch",
				Message: fmt.Sprintf("target_branch cannot be identical to source_branch ('%s')", src),
				Value:   tgt,
			})
		}
	}
}

func validateRepositoryFiles(files []RepositoryFileConfig, prefix string, errs *ValidationErrors) {
	for i, f := range files {
		fPrefix := fmt.Sprintf("%s[%d]", prefix, i)
		rawPath := strings.TrimSpace(f.Path)
		if rawPath == "" {
			*errs = append(*errs, ValidationError{
				Field:   fPrefix + ".path",
				Message: "repository file path cannot be empty",
			})
		} else {
			cleanGitPath := path.Clean(strings.ReplaceAll(rawPath, "\\", "/"))
			if strings.HasPrefix(cleanGitPath, "../") || cleanGitPath == ".." {
				*errs = append(*errs, ValidationError{
					Field:   fPrefix + ".path",
					Message: fmt.Sprintf("repository file path '%s' cannot contain directory traversal ('..')", f.Path),
					Value:   f.Path,
				})
			}
		}

		hasContent := f.Content != ""
		hasContentFile := strings.TrimSpace(f.ContentFile) != ""
		hasEnsureContains := len(f.EnsureContains) > 0

		if !hasContent && !hasContentFile && !hasEnsureContains {
			*errs = append(*errs, ValidationError{
				Field:   fPrefix,
				Message: fmt.Sprintf("repository file policy '%s' requires at least one of 'content', 'content_file', or 'ensure_contains'", f.Path),
			})
		}

		if hasContent && hasContentFile {
			*errs = append(*errs, ValidationError{
				Field:   fPrefix,
				Message: fmt.Sprintf("repository file policy '%s' cannot specify both 'content' and 'content_file'", f.Path),
			})
		}

		if (hasContent || hasContentFile) && hasEnsureContains {
			*errs = append(*errs, ValidationError{
				Field:   fPrefix,
				Message: fmt.Sprintf("repository file policy '%s' cannot combine full file content ('content'/'content_file') with 'ensure_contains'", f.Path),
			})
		}

		if f.Enforcement != "" {
			switch strings.ToLower(f.Enforcement) {
			case "direct_commit", "merge_request", "audit_only":
			default:
				*errs = append(*errs, ValidationError{
					Field:   fPrefix + ".enforcement",
					Message: fmt.Sprintf("invalid enforcement mode '%s' (must be direct_commit, merge_request, or audit_only)", f.Enforcement),
					Value:   f.Enforcement,
				})
			}
		}
	}
}

func validateTargetBranchRules(t *TargetBranchRulesConfig, prefix string, errs *ValidationErrors, warns *[]ValidationWarning) {
	seenNames := make(map[string]bool)
	for i, rule := range t.Rules {
		rulePrefix := fmt.Sprintf("%s.rules[%d]", prefix, i)
		name := strings.TrimSpace(rule.Name)
		targetBranch := strings.TrimSpace(rule.TargetBranch)

		if name == "" {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".name",
				Message: "target branch rule name (source pattern) cannot be empty",
			})
		} else {
			if seenNames[name] {
				*errs = append(*errs, ValidationError{
					Field:   rulePrefix + ".name",
					Message: fmt.Sprintf("duplicate target branch rule for source pattern '%s'", name),
					Value:   name,
				})
			}
			seenNames[name] = true

			// Catch-all shadowing check: if universal wildcard '*' is placed before subsequent rules,
			// emit a lint warning because declared order is evaluation order in GitLab.
			if name == "*" && i < len(t.Rules)-1 {
				nextPattern := strings.TrimSpace(t.Rules[i+1].Name)
				if warns != nil {
					*warns = append(*warns, ValidationWarning{
						Field:   rulePrefix + ".name",
						Message: fmt.Sprintf("universal catch-all '*' is placed before subsequent pattern '%s'; target branch rules are evaluated in top-to-bottom order and earlier wildcards will shadow subsequent rules", nextPattern),
						Value:   name,
					})
				}
			}
		}

		if targetBranch == "" {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".target_branch",
				Message: "target branch rule target_branch cannot be empty",
			})
		} else if name != "" && name == targetBranch {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix,
				Message: fmt.Sprintf("target branch rule source pattern '%s' cannot be identical to target branch '%s'", name, targetBranch),
			})
		}
	}
}

func validatePushRules(r *PushRulesConfig, prefix string, errs *ValidationErrors) {
	checkRegex(r.AuthorEmailRegex, prefix+".author_email_regex", errs)
	checkRegex(r.BranchNameRegex, prefix+".branch_name_regex", errs)
	checkRegex(r.CommitMessageRegex, prefix+".commit_message_regex", errs)
	checkRegex(r.CommitMessageNegativeRegex, prefix+".commit_message_negative_regex", errs)
	checkRegex(r.FileNameRegex, prefix+".file_name_regex", errs)

	if r.MaxFileSize != nil && *r.MaxFileSize < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".max_file_size",
			Message: "max_file_size must be non-negative",
			Value:   *r.MaxFileSize,
		})
	}
}

func validateProtectedBranch(b *ProtectedBranchRuleConfig, prefix string, errs *ValidationErrors) {
	if strings.TrimSpace(b.Name) == "" {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".name",
			Message: "protected branch name cannot be empty",
		})
	}

	validateBranchAccessList(b.AllowedToPush, prefix+".allowed_to_push", errs)
	validateBranchAccessList(b.AllowedToMerge, prefix+".allowed_to_merge", errs)
	validateBranchAccessList(b.AllowedToUnprotect, prefix+".allowed_to_unprotect", errs)
}

func validateBranchAccessList(list []BranchAccessDescription, prefix string, errs *ValidationErrors) {
	for i, access := range list {
		if access.AccessLevel != 0 && access.AccessLevel != 30 && access.AccessLevel != 40 && access.AccessLevel != 60 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].access_level", prefix, i),
				Message: fmt.Sprintf("invalid access level %d (must be 0, 30, 40, or 60)", access.AccessLevel),
				Value:   access.AccessLevel,
			})
		}
		if access.UserID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].user_id", prefix, i),
				Message: "user_id must be non-negative",
				Value:   access.UserID,
			})
		}
		if access.GroupID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].group_id", prefix, i),
				Message: "group_id must be non-negative",
				Value:   access.GroupID,
			})
		}
		if access.DeployKeyID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].deploy_key_id", prefix, i),
				Message: "deploy_key_id must be non-negative",
				Value:   access.DeployKeyID,
			})
		}
	}
}

func validateProtectedTag(t *ProtectedTagRuleConfig, prefix string, errs *ValidationErrors) {
	if strings.TrimSpace(t.Name) == "" {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".name",
			Message: "protected tag name cannot be empty",
		})
	}

	if len(t.AllowedToCreate) == 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".allowed_to_create",
			Message: "at least one allowed_to_create entry is required",
		})
	}

	validateTagAccessList(t.AllowedToCreate, prefix+".allowed_to_create", errs)
}

func validateTagAccessList(list []TagAccessDescription, prefix string, errs *ValidationErrors) {
	for i, access := range list {
		if access.AccessLevel < 0 || access.AccessLevel > 60 || (access.AccessLevel != 0 && access.AccessLevel != 30 && access.AccessLevel != 40 && access.AccessLevel != 50 && access.AccessLevel != 60) {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].access_level", prefix, i),
				Message: fmt.Sprintf("invalid access level %d (must be 0, 30, 40, 50, or 60)", access.AccessLevel),
				Value:   access.AccessLevel,
			})
		}
		if access.UserID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].user_id", prefix, i),
				Message: "user_id must be non-negative",
				Value:   access.UserID,
			})
		}
		if access.GroupID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d].group_id", prefix, i),
				Message: "group_id must be non-negative",
				Value:   access.GroupID,
			})
		}
	}
}

func validateProtectedEnvironment(e *ProtectedEnvironmentRuleConfig, prefix string, errs *ValidationErrors) {
	if strings.TrimSpace(e.Name) == "" {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".name",
			Message: "protected environment name cannot be empty",
		})
	}

	if e.RequiredApprovalCount != nil && *e.RequiredApprovalCount < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".required_approval_count",
			Message: fmt.Sprintf("required_approval_count cannot be negative (got %d)", *e.RequiredApprovalCount),
			Value:   *e.RequiredApprovalCount,
		})
	}

	for i, access := range e.DeployAccessLevels {
		accPrefix := fmt.Sprintf("%s.deploy_access_levels[%d]", prefix, i)
		if access.AccessLevel != 0 && access.AccessLevel != 30 && access.AccessLevel != 40 && access.AccessLevel != 60 {
			*errs = append(*errs, ValidationError{
				Field:   accPrefix + ".access_level",
				Message: fmt.Sprintf("invalid access level %d (must be 0, 30, 40, or 60)", access.AccessLevel),
				Value:   access.AccessLevel,
			})
		}
		if access.UserID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   accPrefix + ".user_id",
				Message: "user_id must be non-negative",
				Value:   access.UserID,
			})
		}
		if access.GroupID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   accPrefix + ".group_id",
				Message: "group_id must be non-negative",
				Value:   access.GroupID,
			})
		}
	}

	for i, rule := range e.ApprovalRules {
		rulePrefix := fmt.Sprintf("%s.approval_rules[%d]", prefix, i)
		if rule.AccessLevel != 0 && rule.AccessLevel != 30 && rule.AccessLevel != 40 && rule.AccessLevel != 60 {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".access_level",
				Message: fmt.Sprintf("invalid access level %d (must be 0, 30, 40, or 60)", rule.AccessLevel),
				Value:   rule.AccessLevel,
			})
		}
		if rule.UserID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".user_id",
				Message: "user_id must be non-negative",
				Value:   rule.UserID,
			})
		}
		if rule.GroupID < 0 {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".group_id",
				Message: "group_id must be non-negative",
				Value:   rule.GroupID,
			})
		}
		if rule.RequiredApprovalCount != nil && *rule.RequiredApprovalCount < 0 {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".required_approvals",
				Message: fmt.Sprintf("required_approvals cannot be negative (got %d)", *rule.RequiredApprovalCount),
				Value:   *rule.RequiredApprovalCount,
			})
		}
	}
}

// validateApprovalRuleBranches checks the fields that limit a rule to branches.
func validateApprovalRuleBranches(rule ApprovalRuleConfig, prefix string, errs *ValidationErrors) {
	for i, name := range rule.ProtectedBranchNames {
		if strings.TrimSpace(name) == "" {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.protected_branch_names[%d]", prefix, i),
				Message: "protected branch name cannot be empty",
			})
		}
	}
	for i, id := range rule.ProtectedBranchIDs {
		if id <= 0 {
			*errs = append(*errs, ValidationError{
				Field:   fmt.Sprintf("%s.protected_branch_ids[%d]", prefix, i),
				Message: fmt.Sprintf("protected branch ID must be positive (got %d)", id),
				Value:   id,
			})
		}
	}

	var set []string
	if len(rule.ProtectedBranchNames) > 0 || len(rule.ProtectedBranchIDs) > 0 {
		set = append(set, "protected_branch_names/protected_branch_ids")
	}
	if rule.DefaultBranchOnly != nil && *rule.DefaultBranchOnly {
		set = append(set, "default_branch_only")
	}
	if rule.AppliesToAllProtectedBranches != nil && *rule.AppliesToAllProtectedBranches {
		set = append(set, "applies_to_all_protected_branches")
	}
	if len(set) > 1 {
		*errs = append(*errs, ValidationError{
			Field:   prefix,
			Message: fmt.Sprintf("approval rule '%s' can use only one of %s", rule.Name, strings.Join(set, ", ")),
		})
	}
}

func validateApprovalRules(a *ApprovalRulesConfig, prefix string, errs *ValidationErrors) {
	for i, rule := range a.Rules {
		rulePrefix := fmt.Sprintf("%s.rules[%d]", prefix, i)
		if strings.TrimSpace(rule.Name) == "" {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".name",
				Message: "approval rule name cannot be empty",
			})
		}
		if rule.ApprovalsRequired < 1 {
			*errs = append(*errs, ValidationError{
				Field:   rulePrefix + ".approvals_required",
				Message: fmt.Sprintf("approvals_required must be at least 1 (got %d)", rule.ApprovalsRequired),
				Value:   rule.ApprovalsRequired,
			})
		}
		if rule.RuleType != "" {
			switch rule.RuleType {
			case "regular", "code_owner", "any_approver", "report_approver":
			default:
				*errs = append(*errs, ValidationError{
					Field:   rulePrefix + ".rule_type",
					Message: fmt.Sprintf("invalid rule_type '%s' (must be regular, code_owner, any_approver, or report_approver)", rule.RuleType),
					Value:   rule.RuleType,
				})
			}
		}
		validateApprovalRuleBranches(rule, rulePrefix, errs)
		if rule.RuleType != "any_approver" {
			hasApprovers := len(rule.UserUsernames) > 0 || len(rule.UserIDs) > 0 || len(rule.GroupPaths) > 0 || len(rule.GroupIDs) > 0
			if !hasApprovers {
				*errs = append(*errs, ValidationError{
					Field:   rulePrefix,
					Message: fmt.Sprintf("approval rule '%s' requires at least one user or group approver", rule.Name),
				})
			}
		}
	}
}

func validateProjectSettings(p *ProjectSettingsConfig, prefix string, errs *ValidationErrors) {
	for _, e := range []struct {
		field, value string
		allowed      []string
	}{
		{"visibility", p.Visibility, []string{"private", "internal", "public"}},
		{"forking_access_level", p.ForkingAccessLevel, []string{"disabled", "private", "enabled"}},
		{"ci_pipeline_variables_minimum_override_role", p.CIPipelineVariablesMinimumOverrideRole, []string{"no_one_allowed", "developer", "maintainer", "owner"}},
		{"ci_restrict_pipeline_cancellation_role", p.CIRestrictPipelineCancellationRole, []string{"developer", "maintainer", "no_one"}},
	} {
		if e.value == "" {
			continue
		}
		ok := false
		for _, a := range e.allowed {
			ok = ok || e.value == a
		}
		if !ok {
			*errs = append(*errs, ValidationError{
				Field:   prefix + "." + e.field,
				Message: fmt.Sprintf("invalid %s '%s' (must be %s)", e.field, e.value, strings.Join(e.allowed, ", ")),
				Value:   e.value,
			})
		}
	}

	if p.SquashOption != "" {
		switch p.SquashOption {
		case "never", "always", "default_on", "default_off":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".squash_option",
				Message: fmt.Sprintf("invalid squash_option '%s' (must be never, always, default_on, or default_off)", p.SquashOption),
				Value:   p.SquashOption,
			})
		}
	}

	if p.MergeMethod != "" {
		switch p.MergeMethod {
		case "merge", "rebase_merge", "ff":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".merge_method",
				Message: fmt.Sprintf("invalid merge_method '%s' (must be merge, rebase_merge, or ff)", p.MergeMethod),
				Value:   p.MergeMethod,
			})
		}
	}

	if p.AutoCancelPendingPipelines != "" {
		switch p.AutoCancelPendingPipelines {
		case "enabled", "disabled":
		default:
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".auto_cancel_pending_pipelines",
				Message: fmt.Sprintf("invalid auto_cancel_pending_pipelines '%s' (must be enabled or disabled)", p.AutoCancelPendingPipelines),
				Value:   p.AutoCancelPendingPipelines,
			})
		}
	}

	if p.ContainerExpirationPolicy != nil {
		cPrefix := prefix + ".container_expiration_policy"
		cep := p.ContainerExpirationPolicy

		if cep.Cadence != "" {
			switch cep.Cadence {
			case "1d", "7d", "14d", "30d", "60d", "90d":
			default:
				*errs = append(*errs, ValidationError{
					Field:   cPrefix + ".cadence",
					Message: fmt.Sprintf("invalid cadence '%s' (must be 1d, 7d, 14d, 30d, 60d, or 90d)", cep.Cadence),
					Value:   cep.Cadence,
				})
			}
		}

		if cep.OlderThan != "" {
			switch cep.OlderThan {
			case "7d", "14d", "30d", "60d", "90d":
			default:
				*errs = append(*errs, ValidationError{
					Field:   cPrefix + ".older_than",
					Message: fmt.Sprintf("invalid older_than '%s' (must be 7d, 14d, 30d, 60d, or 90d)", cep.OlderThan),
					Value:   cep.OlderThan,
				})
			}
		}

		if cep.KeepN != nil {
			switch *cep.KeepN {
			case 0, 1, 5, 10, 25, 50, 100:
			default:
				*errs = append(*errs, ValidationError{
					Field:   cPrefix + ".keep_n",
					Message: fmt.Sprintf("invalid keep_n %d (must be 0, 1, 5, 10, 25, 50, or 100)", *cep.KeepN),
					Value:   *cep.KeepN,
				})
			}
		}

		checkRegex(cep.NameRegex, cPrefix+".name_regex", errs)
		checkRegex(cep.NameRegexDelete, cPrefix+".name_regex_delete", errs)
		checkRegex(cep.NameRegexKeep, cPrefix+".name_regex_keep", errs)
	}
}

func validatePipelineRetention(p *PipelineRetentionConfig, prefix string, errs *ValidationErrors) {
	if p.RetentionDays < 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".retention_days",
			Message: fmt.Sprintf("retention_days must be non-negative (got %d)", p.RetentionDays),
			Value:   p.RetentionDays,
		})
	}
}

func validateVariables(vars []VariableConfig, prefix string, errs *ValidationErrors) {
	seenKeys := make(map[string]bool)

	for i, v := range vars {
		varPrefix := fmt.Sprintf("%s[%d]", prefix, i)

		if strings.TrimSpace(v.Key) == "" {
			*errs = append(*errs, ValidationError{
				Field:   varPrefix + ".key",
				Message: "variable key cannot be empty",
			})
		} else if !varKeyRegex.MatchString(v.Key) {
			*errs = append(*errs, ValidationError{
				Field:   varPrefix + ".key",
				Message: fmt.Sprintf("invalid variable key '%s' (must match '^[a-zA-Z0-9_]+$')", v.Key),
				Value:   v.Key,
			})
		}

		if v.VariableType != "" {
			switch v.VariableType {
			case "env_var", "file":
			default:
				*errs = append(*errs, ValidationError{
					Field:   varPrefix + ".variable_type",
					Message: fmt.Sprintf("invalid variable_type '%s' (must be env_var or file)", v.VariableType),
					Value:   v.VariableType,
				})
			}
		}

		if v.Masked != nil && *v.Masked && !secrets.IsReference(v.Value) {
			if len(v.Value) < 8 {
				*errs = append(*errs, ValidationError{
					Field:   varPrefix + ".value",
					Message: fmt.Sprintf("masked CI/CD variable value must be at least 8 characters long (got %d characters)", len(v.Value)),
					Value:   "[REDACTED]",
				})
			} else if !maskedValRegex.MatchString(v.Value) {
				*errs = append(*errs, ValidationError{
					Field:   varPrefix + ".value",
					Message: "masked CI/CD variable value contains invalid characters; must match '^[a-zA-Z0-9_+=/@:~.-]+$' without spaces or newlines",
					Value:   "[REDACTED]",
				})
			}
		}

		compKey := v.CompositeKey()
		if seenKeys[compKey] {
			scope := v.EnvironmentScope
			if scope == "" {
				scope = "*"
			}
			*errs = append(*errs, ValidationError{
				Field:   prefix,
				Message: fmt.Sprintf("duplicate variable key '%s' for environment scope '%s'", v.Key, scope),
			})
		} else {
			seenKeys[compKey] = true
		}
	}
}

func validateRunners(r *RunnersConfig, prefix string, errs *ValidationErrors) {
	for i, runner := range r.Runners {
		rPrefix := fmt.Sprintf("%s.runners[%d]", prefix, i)
		if runner.AccessLevel != "" {
			switch runner.AccessLevel {
			case "ref_protected", "not_protected":
			default:
				*errs = append(*errs, ValidationError{
					Field:   rPrefix + ".access_level",
					Message: fmt.Sprintf("invalid access_level '%s' (must be ref_protected or not_protected)", runner.AccessLevel),
					Value:   runner.AccessLevel,
				})
			}
		}
		if runner.MaximumTimeout != nil && *runner.MaximumTimeout < 0 {
			*errs = append(*errs, ValidationError{
				Field:   rPrefix + ".maximum_timeout",
				Message: "maximum_timeout must be non-negative",
				Value:   *runner.MaximumTimeout,
			})
		}
	}
}

func validateCompliance(c *ComplianceConfig, prefix string, errs *ValidationErrors) {
	if strings.TrimSpace(c.FrameworkName) == "" && c.FrameworkID == nil {
		*errs = append(*errs, ValidationError{
			Field:   prefix,
			Message: "compliance configuration requires either framework_name or framework_id",
		})
	}
}

func validateWebhook(w *WebhookConfig, prefix string, errs *ValidationErrors) {
	if strings.TrimSpace(w.URL) == "" {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".url",
			Message: "webhook url cannot be empty",
		})
		return
	}

	u, err := url.ParseRequestURI(w.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".url",
			Message: fmt.Sprintf("invalid webhook URL '%s' (must be a valid absolute HTTP/HTTPS URL)", w.URL),
			Value:   w.URL,
		})
	}
}

func validateMembers(m *MembersConfig, prefix string, errs *ValidationErrors) {
	if m.MinAccessLevel != nil {
		if !isValidMemberAccessLevel(*m.MinAccessLevel) {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".min_access_level",
				Message: fmt.Sprintf("invalid min_access_level %d (must be 10, 20, 30, 40, or 50)", *m.MinAccessLevel),
				Value:   *m.MinAccessLevel,
			})
		}
	}

	if m.MaxAccessLevel != nil {
		if !isValidMemberAccessLevel(*m.MaxAccessLevel) {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".max_access_level",
				Message: fmt.Sprintf("invalid max_access_level %d (must be 10, 20, 30, 40, or 50)", *m.MaxAccessLevel),
				Value:   *m.MaxAccessLevel,
			})
		}
	}

	if m.MinAccessLevel != nil && m.MaxAccessLevel != nil && *m.MinAccessLevel > *m.MaxAccessLevel {
		*errs = append(*errs, ValidationError{
			Field:   prefix,
			Message: fmt.Sprintf("min_access_level (%d) cannot be greater than max_access_level (%d)", *m.MinAccessLevel, *m.MaxAccessLevel),
		})
	}

	if m.MaxExpirationDays != nil && *m.MaxExpirationDays <= 0 {
		*errs = append(*errs, ValidationError{
			Field:   prefix + ".max_expiration_days",
			Message: fmt.Sprintf("max_expiration_days must be positive (got %d)", *m.MaxExpirationDays),
			Value:   *m.MaxExpirationDays,
		})
	}

	for i, member := range m.AllowedMembers {
		mPrefix := fmt.Sprintf("%s.allowed_members[%d]", prefix, i)
		if strings.TrimSpace(member.Username) == "" {
			*errs = append(*errs, ValidationError{
				Field:   mPrefix + ".username",
				Message: "member username cannot be empty",
			})
		}
		if !isValidMemberAccessLevel(member.AccessLevel) {
			*errs = append(*errs, ValidationError{
				Field:   mPrefix + ".access_level",
				Message: fmt.Sprintf("invalid access level %d (must be 10, 20, 30, 40, or 50)", member.AccessLevel),
				Value:   member.AccessLevel,
			})
		}
		if member.ExpiresAt != "" {
			if _, err := time.Parse("2006-01-02", member.ExpiresAt); err != nil {
				*errs = append(*errs, ValidationError{
					Field:   mPrefix + ".expires_at",
					Message: fmt.Sprintf("invalid expires_at format '%s' (expected YYYY-MM-DD)", member.ExpiresAt),
					Value:   member.ExpiresAt,
				})
			}
		}
	}
}

func isValidMemberAccessLevel(level int) bool {
	return level == 10 || level == 20 || level == 30 || level == 40 || level == 50
}

func checkRegex(pattern, field string, errs *ValidationErrors) {
	if pattern == "" {
		return
	}
	if _, err := regexp.Compile(pattern); err != nil {
		*errs = append(*errs, ValidationError{
			Field:   field,
			Message: fmt.Sprintf("invalid regular expression: %v", err),
			Value:   pattern,
		})
	}
}
