package audit

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Severity classifies the risk impact of an audit violation.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
	SeverityPass     Severity = "PASS"
)

// ModuleName identifies an audit module.
type ModuleName string

const (
	ModuleUserAccess            ModuleName = "user_access"
	ModuleProtectedBranches     ModuleName = "protected_branches"
	ModuleProtectedEnvironments ModuleName = "protected_environments"
	ModulePipelineRetention     ModuleName = "pipeline_retention"
	ModuleRepositoryFiles       ModuleName = "repository_files"
	ModuleProtectedTags         ModuleName = "protected_tags"
	ModuleDeployKeys            ModuleName = "deploy_keys"
	ModuleDeployTokens          ModuleName = "deploy_tokens"
	ModuleAccessTokens          ModuleName = "access_tokens"
	ModuleGroupSettings         ModuleName = "group_settings"
	ModulePolicyDrift           ModuleName = "policy_drift"
	ModuleInstanceUsers         ModuleName = "instance_users"
)

// AllModuleNames returns the canonical list of supported audit modules.
func AllModuleNames() []string {
	return []string{
		string(ModuleUserAccess),
		string(ModuleProtectedBranches),
		string(ModuleProtectedEnvironments),
		string(ModulePipelineRetention),
		string(ModuleRepositoryFiles),
		string(ModuleProtectedTags),
		string(ModuleDeployKeys),
		string(ModuleDeployTokens),
		string(ModuleAccessTokens),
		string(ModuleGroupSettings),
		string(ModulePolicyDrift),
		string(ModuleInstanceUsers),
	}
}

// UserInfo encapsulates metadata for an individual identity discovered across the fleet.
type UserInfo struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance      string   `json:"instance,omitempty"`
	ID            int64    `json:"id"`
	Username      string   `json:"username"`
	Name          string   `json:"name"`
	Email         string   `json:"email,omitempty"`
	State         string   `json:"state,omitempty"`
	WebURL        string   `json:"web_url,omitempty"`
	IsBot         bool     `json:"is_bot"`
	AccountType   string   `json:"account_type"` // "Human" or "Service Account / Bot"
	ProjectsCount int      `json:"projects_count"`
	ProjectPaths  []string `json:"project_paths,omitempty"`
}

// UserAccessFinding captures access-level and expiration audit observations for a member.
type UserAccessFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance       string `json:"instance,omitempty"`
	ProjectID      int64  `json:"project_id"`
	ProjectName    string `json:"project_name"`
	ProjectPath    string `json:"project_path"`
	ProjectWebURL  string `json:"project_web_url"`
	ProjectStatus  string `json:"project_status"` // "Active", "Archived", "Inactive (X days)"
	UserID         int64  `json:"user_id"`
	Username       string `json:"username"`
	Name           string `json:"name"`
	Email          string `json:"email"`
	UserState      string `json:"user_state,omitempty"` // GitLab account state: "active", "blocked", "deactivated", ...
	AccessLevel    int    `json:"access_level"`
	AccessRoleName string `json:"access_role_name"`
	IsDirect       bool   `json:"is_direct"`
	MembershipType string `json:"membership_type"` // "Direct (Project)" or "Inherited (Group)"
	// SourceGroupID and SourceGroupPath name the ancestor group whose
	// membership grants an inherited role. Empty for direct members and when
	// the group cannot be found (for example, access through a shared group).
	SourceGroupID   int64    `json:"source_group_id,omitempty"`
	SourceGroupPath string   `json:"source_group_path,omitempty"`
	IsBot           bool     `json:"is_bot"`
	AccountType     string   `json:"account_type"` // "Human" or "Service Account / Bot"
	ExpiresAt       string   `json:"expires_at,omitempty"`
	HasExpiration   bool     `json:"has_expiration"`
	Severity        Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	ViolationType    string   `json:"violation_type"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// ProtectedBranchFinding captures compliance status for a project branch protection.
type ProtectedBranchFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance                  string `json:"instance,omitempty"`
	ProjectID                 int64  `json:"project_id"`
	ProjectName               string `json:"project_name"`
	ProjectPath               string `json:"project_path"`
	ProjectWebURL             string `json:"project_web_url"`
	ProjectStatus             string `json:"project_status"` // "Active", "Archived", "Inactive (X days)"
	BranchName                string `json:"branch_name"`
	IsDefaultBranch           bool   `json:"is_default_branch"`
	IsProtected               bool   `json:"is_protected"`
	AllowForcePush            bool   `json:"allow_force_push"`
	CodeOwnerApprovalRequired bool   `json:"code_owner_approval_required"`
	// CodeOwnersFilePresent reports whether the branch (the default branch for
	// a wildcard rule) has a CODEOWNERS file. It is set only when code owner
	// approval is off and the check ran; nil means it was not checked or the
	// lookup failed.
	CodeOwnersFilePresent    *bool    `json:"codeowners_file_present,omitempty"`
	PushAccessLevelsSummary  string   `json:"push_access_levels_summary"`
	MergeAccessLevelsSummary string   `json:"merge_access_levels_summary"`
	DirectUserPushGrants     []string `json:"direct_user_push_grants,omitempty"`
	DirectGroupPushGrants    []string `json:"direct_group_push_grants,omitempty"`
	Severity                 Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Violations       []string `json:"violations,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// ProtectedEnvironmentFinding captures compliance status for an environment deployment target.
type ProtectedEnvironmentFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance                  string   `json:"instance,omitempty"`
	ProjectID                 int64    `json:"project_id"`
	ProjectName               string   `json:"project_name"`
	ProjectPath               string   `json:"project_path"`
	ProjectWebURL             string   `json:"project_web_url"`
	ProjectStatus             string   `json:"project_status"` // "Active", "Archived", "Inactive (X days)"
	EnvironmentName           string   `json:"environment_name"`
	IsProduction              bool     `json:"is_production"`
	RequiredApprovalCount     int64    `json:"required_approval_count"`
	DeployAccessLevelsSummary string   `json:"deploy_access_levels_summary"`
	DirectUserDeployGrants    []string `json:"direct_user_deploy_grants,omitempty"`
	DirectGroupDeployGrants   []string `json:"direct_group_deploy_grants,omitempty"`
	Severity                  Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Violations       []string `json:"violations,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// PipelineRetentionFinding captures pipeline retention configurations and stale unpruned pipeline audit observations.
type PipelineRetentionFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance               string   `json:"instance,omitempty"`
	ProjectID              int64    `json:"project_id"`
	ProjectName            string   `json:"project_name"`
	ProjectPath            string   `json:"project_path"`
	ProjectWebURL          string   `json:"project_web_url"`
	ProjectStatus          string   `json:"project_status"` // "Active", "Archived", "Inactive (X days)"
	RetentionSeconds       int      `json:"retention_seconds"`
	RetentionDays          int      `json:"retention_days"`
	HasRetentionConfigured bool     `json:"has_retention_configured"`
	OldestPipelineID       int64    `json:"oldest_pipeline_id,omitempty"`
	OldestPipelineRef      string   `json:"oldest_pipeline_ref,omitempty"`
	OldestPipelineStatus   string   `json:"oldest_pipeline_status,omitempty"`
	OldestPipelineCreated  string   `json:"oldest_pipeline_created,omitempty"`
	OldestPipelineAgeDays  int      `json:"oldest_pipeline_age_days,omitempty"`
	StalePipelinesCount    int      `json:"stale_pipelines_count"`
	Severity               Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	ViolationType    string   `json:"violation_type"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
	// NotApplicable is set when CI/CD is disabled on the project, so there
	// are no pipelines to retain.
	NotApplicable bool `json:"not_applicable,omitempty"`
}

// RepositoryFileFinding captures compliance status for a repository file.
type RepositoryFileFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance      string   `json:"instance,omitempty"`
	ProjectID     int64    `json:"project_id"`
	ProjectName   string   `json:"project_name"`
	ProjectPath   string   `json:"project_path"`
	ProjectWebURL string   `json:"project_web_url"`
	ProjectStatus string   `json:"project_status"` // "Active", "Archived", "Inactive (X days)"
	FilePath      string   `json:"file_path"`
	TargetBranch  string   `json:"target_branch"`
	FileExists    bool     `json:"file_exists"`
	Severity      Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	ViolationType    string   `json:"violation_type"` // "MISSING_FILE", "CONTENT_DRIFT", "MISSING_REQUIRED_STRINGS"
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// ProtectedTagFinding captures compliance status for tag protections on releases and versions.
type ProtectedTagFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance                  string   `json:"instance,omitempty"`
	ProjectID                 int64    `json:"project_id"`
	ProjectName               string   `json:"project_name"`
	ProjectPath               string   `json:"project_path"`
	ProjectWebURL             string   `json:"project_web_url"`
	ProjectStatus             string   `json:"project_status"` // "Active", "Archived", "Inactive (X days)"
	TagNamePattern            string   `json:"tag_name_pattern"`
	IsProtected               bool     `json:"is_protected"`
	CreateAccessLevelsSummary string   `json:"create_access_levels_summary"`
	DirectUserCreateGrants    []string `json:"direct_user_create_grants,omitempty"`
	DirectGroupCreateGrants   []string `json:"direct_group_create_grants,omitempty"`
	Severity                  Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Violations       []string `json:"violations,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// DeployKeyFinding captures the audit of one deploy key enabled on a project.
type DeployKeyFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance      string   `json:"instance,omitempty"`
	ProjectID     int64    `json:"project_id"`
	ProjectName   string   `json:"project_name"`
	ProjectPath   string   `json:"project_path"`
	ProjectWebURL string   `json:"project_web_url"`
	ProjectStatus string   `json:"project_status"`
	KeyTitle      string   `json:"key_title"`
	Fingerprint   string   `json:"fingerprint"`
	CanPush       bool     `json:"can_push"`
	CreatedAt     string   `json:"created_at,omitempty"`
	AgeDays       int      `json:"age_days"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	Severity      Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Violations       []string `json:"violations,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// DeployTokenFinding captures the audit of one project or group deploy token.
type DeployTokenFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance      string   `json:"instance,omitempty"`
	OwnerType     string   `json:"owner_type"` // "project" or "group"
	OwnerID       int64    `json:"owner_id"`
	OwnerPath     string   `json:"owner_path"`
	OwnerWebURL   string   `json:"owner_web_url"`
	ProjectStatus string   `json:"project_status,omitempty"`
	TokenName     string   `json:"token_name"`
	Username      string   `json:"username"`
	Scopes        []string `json:"scopes"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	Expired       bool     `json:"expired"`
	Severity      Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Violations       []string `json:"violations,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// AccessTokenFinding captures the audit of one personal, project or group
// access token. GitLab never returns the token value, so none is stored.
type AccessTokenFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance string `json:"instance,omitempty"`
	// TokenType is "personal", "project" or "group".
	TokenType string `json:"token_type"`
	TokenID   int64  `json:"token_id"`
	TokenName string `json:"token_name"`
	// ResourceID, ResourcePath and ResourceWebURL name the project or group
	// a project or group access token belongs to. Empty for personal tokens.
	ResourceID     int64  `json:"resource_id,omitempty"`
	ResourcePath   string `json:"resource_path,omitempty"`
	ResourceWebURL string `json:"resource_web_url,omitempty"`
	ProjectStatus  string `json:"project_status,omitempty"`
	// UserID is the token's user: the owner of a personal token, or the bot
	// user GitLab created for a project or group access token.
	UserID     int64  `json:"user_id"`
	Username   string `json:"username,omitempty"`
	UserState  string `json:"user_state,omitempty"`
	UserWebURL string `json:"user_web_url,omitempty"`
	// AccessLevel is the role of a project or group access token.
	AccessLevel    int      `json:"access_level,omitempty"`
	AccessRoleName string   `json:"access_role_name,omitempty"`
	Scopes         []string `json:"scopes"`
	CreatedAt      string   `json:"created_at,omitempty"`
	LastUsedAt     string   `json:"last_used_at,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Severity       Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Violations       []string `json:"violations,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation"`
}

// Owner names who holds the token: the user for a personal token, the
// project or group path otherwise.
func (f AccessTokenFinding) Owner() string {
	if f.TokenType == AccessTokenPersonal {
		if f.Username != "" {
			return "@" + f.Username
		}
		return fmt.Sprintf("user %d", f.UserID)
	}
	return f.ResourcePath
}

// AccessTokenSkip records an access token check that the audit could not
// run, such as personal access tokens without an administrator token. It is
// not a pass.
type AccessTokenSkip struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance  string `json:"instance,omitempty"`
	TokenType string `json:"token_type"`
	Reason    string `json:"reason"`
}

// GroupSettingFinding captures the security audit of one group's settings.
type GroupSettingFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance              string   `json:"instance,omitempty"`
	GroupID               int64    `json:"group_id"`
	GroupPath             string   `json:"group_path"`
	GroupWebURL           string   `json:"group_web_url"`
	Visibility            string   `json:"visibility"`
	RequireTwoFactorAuth  bool     `json:"require_two_factor_authentication"`
	ProjectCreationLevel  string   `json:"project_creation_level"`
	SubGroupCreationLevel string   `json:"subgroup_creation_level"`
	Severity              Severity `json:"severity"`
	Violations            []string `json:"violations,omitempty"`
	Details               string   `json:"details"`
	Remediation           string   `json:"remediation"`
}

// PolicyDriftFinding records whether one project or group matches one
// policy section. A PASS finding is evidence that the control held when the
// audit ran.
type PolicyDriftFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance       string   `json:"instance,omitempty"`
	ResourceType   string   `json:"resource_type"` // "project" or "group"
	ResourceID     int64    `json:"resource_id"`
	ResourcePath   string   `json:"resource_path"`
	ResourceWebURL string   `json:"resource_web_url"`
	ProjectStatus  string   `json:"project_status,omitempty"`
	Section        string   `json:"section"`
	Severity       Severity `json:"severity"`
	// OriginalSeverity is the severity before it was lowered because the
	// project is archived, pending deletion or inactive. Empty when unchanged.
	OriginalSeverity Severity `json:"original_severity,omitempty"`
	Changes          []string `json:"changes,omitempty"`
	Details          string   `json:"details"`
	Remediation      string   `json:"remediation,omitempty"`
}

// PolicyDriftSkip records a configured policy section that policy_drift
// did not check.
type PolicyDriftSkip struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance string `json:"instance,omitempty"`
	Section  string `json:"section"`
	Reason   string `json:"reason"`
}

// InstanceUserFinding records one user of the GitLab instance that an
// access review should look at: an administrator, an external user or an
// active user without two-factor authentication. A user who is several of
// these has one finding listing every check that applies.
type InstanceUserFinding struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance    string `json:"instance,omitempty"`
	UserID      int64  `json:"user_id"`
	Username    string `json:"username"`
	Name        string `json:"name"`
	Email       string `json:"email,omitempty"`
	State       string `json:"state,omitempty"`
	WebURL      string `json:"web_url,omitempty"`
	IsAdmin     bool   `json:"is_admin"`
	IsExternal  bool   `json:"is_external"`
	IsBot       bool   `json:"is_bot"`
	AccountType string `json:"account_type"` // "Human" or "Service Account / Bot"
	// TwoFactorEnabled is GitLab's two_factor_enabled. It is only judged
	// when TwoFactorChecked is true (policies.instance_users.require_two_factor
	// is not false and the account is not a bot or service account).
	TwoFactorEnabled bool   `json:"two_factor_enabled"`
	TwoFactorChecked bool   `json:"two_factor_checked"`
	LastActivityOn   string `json:"last_activity_on,omitempty"`
	LastSignInAt     string `json:"last_sign_in_at,omitempty"`
	CreatedAt        string `json:"created_at,omitempty"`
	// ViolationType names the most severe check: admin_without_2fa,
	// unapproved_admin, user_without_2fa, external_user or administrator.
	ViolationType string   `json:"violation_type"`
	Severity      Severity `json:"severity"`
	Violations    []string `json:"violations,omitempty"`
	Details       string   `json:"details"`
	Remediation   string   `json:"remediation,omitempty"`
}

// Roles describes the user's instance roles, such as "Administrator, External".
func (f InstanceUserFinding) Roles() string {
	var roles []string
	if f.IsAdmin {
		roles = append(roles, "Administrator")
	}
	if f.IsExternal {
		roles = append(roles, "External")
	}
	if len(roles) == 0 {
		roles = append(roles, "Regular")
	}
	return strings.Join(roles, ", ")
}

// TwoFactorLabel says "Yes" or "No" for the user's 2FA, or "Not checked"
// when the 2FA check was off for the user.
func (f InstanceUserFinding) TwoFactorLabel() string {
	switch {
	case !f.TwoFactorChecked:
		return "Not checked"
	case f.TwoFactorEnabled:
		return "Yes"
	default:
		return "No"
	}
}

// ModuleSkip records an audit module that was selected but could not check
// anything, for example instance_users without an administrator token. It
// is reported as "Not checked", never as a pass.
type ModuleSkip struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance string `json:"instance,omitempty"`
	Module   string `json:"module"`
	Reason   string `json:"reason"`
}

// SummaryMetrics captures aggregate statistical breakdown of audit findings across the fleet.
type SummaryMetrics struct {
	TotalProjectsScanned         int `json:"total_projects_scanned"`
	ActiveProjectsCount          int `json:"active_projects_count"`
	ArchivedProjectsCount        int `json:"archived_projects_count"`
	PendingDeletionProjectsCount int `json:"pending_deletion_projects_count,omitempty"`
	CompliantProjectsCount       int `json:"compliant_projects_count"`
	NonCompliantProjectsCount    int `json:"non_compliant_projects_count"`
	TotalViolations              int `json:"total_violations"`
	CriticalSeverityCount        int `json:"critical_severity_count"`
	HighSeverityCount            int `json:"high_severity_count"`
	MediumSeverityCount          int `json:"medium_severity_count"`
	LowSeverityCount             int `json:"low_severity_count"`
	HumanUserViolations          int `json:"human_user_violations"`
	BotUserViolations            int `json:"bot_user_violations"`
	UserAccessViolations         int `json:"user_access_violations"`
	ProtectedBranchViolations    int `json:"protected_branch_violations"`
	ProtectedEnvViolations       int `json:"protected_env_violations"`
	PipelineRetentionViolations  int `json:"pipeline_retention_violations"`
	RepositoryFileViolations     int `json:"repository_file_violations"`
	ProtectedTagViolations       int `json:"protected_tag_violations"`
	DeployKeyViolations          int `json:"deploy_key_violations"`
	DeployTokenViolations        int `json:"deploy_token_violations"`
	AccessTokenViolations        int `json:"access_token_violations"`
	GroupSettingViolations       int `json:"group_setting_violations"`
	PolicyDriftViolations        int `json:"policy_drift_violations"`
	InstanceUserViolations       int `json:"instance_user_violations"`
	// InstanceAdminsCount, ExternalUsersCount and UsersWithoutTwoFactorCount
	// count the users the instance_users module listed.
	InstanceAdminsCount        int              `json:"instance_admins_count,omitempty"`
	ExternalUsersCount         int              `json:"external_users_count,omitempty"`
	UsersWithoutTwoFactorCount int              `json:"users_without_two_factor_count,omitempty"`
	TotalGroupsScanned         int              `json:"total_groups_scanned,omitempty"`
	AuditedBy                  string           `json:"audited_by,omitempty"`
	SeverityBreakdown          map[Severity]int `json:"severity_breakdown"`
	ModuleViolations           map[string]int   `json:"module_violations"`
	// IncompleteProjectsCount counts projects where at least one module
	// failed, so their findings for that module are missing. They are
	// counted as neither compliant nor non-compliant unless another module
	// found a violation.
	IncompleteProjectsCount int `json:"incomplete_projects_count"`
	// IncompleteGroupsCount counts groups where a group-level module failed.
	IncompleteGroupsCount int `json:"incomplete_groups_count"`
	// AuditErrorCount counts the failed module checks in AuditErrors.
	AuditErrorCount int `json:"audit_error_count"`
}

// LicenseAttestation captures legal and commercial licensing compliance metadata
// under Business Source License 1.1 (BSL 1.1) and Apache 2.0 terms, providing a legally binding,
// non-repudiable attestation record for enterprise SOC 2 / ISO 27001 compliance audits.
type LicenseAttestation struct {
	GovernorVersion      string `json:"governor_version,omitempty"`
	Status               string `json:"status"`
	LicenseModel         string `json:"license_model"`
	Tier                 string `json:"tier"`
	LicensedTo           string `json:"licensed_to"`
	LicenseID            string `json:"license_id,omitempty"`
	MaxProjects          int    `json:"max_projects"`
	DiscoveredProjects   int    `json:"discovered_projects"`
	ChangeDate           string `json:"change_date,omitempty"`
	AttestationStatement string `json:"attestation_statement"`
}

// AuditReport is the canonical composite audit output model.
type AuditReport struct {
	Title                     string                        `json:"title"`
	GovernorVersion           string                        `json:"governor_version,omitempty"`
	GeneratedAt               time.Time                     `json:"generated_at"`
	Duration                  time.Duration                 `json:"duration"`
	DurationString            string                        `json:"duration_human"`
	AuthenticatedUser         *UserInfo                     `json:"authenticated_user,omitempty"`
	ActiveModules             []string                      `json:"active_modules"`
	Summary                   SummaryMetrics                `json:"summary"`
	LicenseAttestation        *LicenseAttestation           `json:"license_attestation,omitempty"`
	UserAccessFindings        []UserAccessFinding           `json:"user_access_findings,omitempty"`
	BotAccessFindings         []UserAccessFinding           `json:"bot_access_findings,omitempty"`
	ProtectedBranchFindings   []ProtectedBranchFinding      `json:"protected_branch_findings,omitempty"`
	ProtectedEnvFindings      []ProtectedEnvironmentFinding `json:"protected_env_findings,omitempty"`
	PipelineRetentionFindings []PipelineRetentionFinding    `json:"pipeline_retention_findings,omitempty"`
	RepositoryFileFindings    []RepositoryFileFinding       `json:"repository_file_findings,omitempty"`
	ProtectedTagFindings      []ProtectedTagFinding         `json:"protected_tag_findings,omitempty"`
	DeployKeyFindings         []DeployKeyFinding            `json:"deploy_key_findings,omitempty"`
	DeployTokenFindings       []DeployTokenFinding          `json:"deploy_token_findings,omitempty"`
	AccessTokenFindings       []AccessTokenFinding          `json:"access_token_findings,omitempty"`
	AccessTokensNotChecked    []AccessTokenSkip             `json:"access_tokens_not_checked,omitempty"`
	GroupSettingFindings      []GroupSettingFinding         `json:"group_setting_findings,omitempty"`
	PolicyDriftFindings       []PolicyDriftFinding          `json:"policy_drift_findings,omitempty"`
	PolicyDriftNotChecked     []PolicyDriftSkip             `json:"policy_drift_not_checked,omitempty"`
	InstanceUserFindings      []InstanceUserFinding         `json:"instance_user_findings,omitempty"`
	ModulesNotChecked         []ModuleSkip                  `json:"modules_not_checked,omitempty"`
	AuditErrors               []AuditError                  `json:"audit_errors,omitempty"`
	UserDirectory             []*UserInfo                   `json:"user_directory,omitempty"`
	Instances                 []InstanceAudit               `json:"instances,omitempty"`
}

// AuditError records one module that could not finish on a project or
// group, for example after a timeout, a 5xx that outlasted the retries, or a
// 403. The report has no findings from that module for the resource, so the
// audit is incomplete there.
type AuditError struct {
	// Instance names the GitLab instance in a multi-instance audit.
	Instance       string `json:"instance,omitempty"`
	ResourceType   string `json:"resource_type"` // "project", "group" or "instance"
	ResourceID     int64  `json:"resource_id"`
	ResourcePath   string `json:"resource_path"`
	ResourceWebURL string `json:"resource_web_url,omitempty"`
	Module         string `json:"module"`
	Error          string `json:"error"`
}

// IsIncomplete reports whether any module failed on a project or group.
func (r *AuditReport) IsIncomplete() bool {
	return r != nil && len(r.AuditErrors) > 0
}

// InstanceAudit summarises one GitLab instance in a multi-instance audit.
type InstanceAudit struct {
	Name              string    `json:"name"`
	BaseURL           string    `json:"base_url"`
	AuthenticatedUser *UserInfo `json:"authenticated_user,omitempty"`
	ProjectsScanned   int       `json:"projects_scanned"`
	Violations        int       `json:"violations"`
	AuditErrors       int       `json:"audit_errors,omitempty"`
	Error             string    `json:"error,omitempty"`
}

// IsMultiInstance reports whether the report covers several GitLab instances.
func (r *AuditReport) IsMultiInstance() bool {
	return r != nil && len(r.Instances) > 0
}

// Label prefixes s with the instance name ("saas:team/app") in a
// multi-instance report, and returns s unchanged otherwise.
func Label(instance, s string) string {
	if instance == "" {
		return s
	}
	return instance + ":" + s
}

func projectKey(instance string, id int64) string {
	return instance + "\x00" + strconv.FormatInt(id, 10)
}

// ComputeSummary recalculates summary metrics based on findings.
func (r *AuditReport) ComputeSummary() {
	r.Summary.SeverityBreakdown = make(map[Severity]int)
	r.Summary.ModuleViolations = make(map[string]int)

	r.Summary.TotalViolations = 0
	r.Summary.CriticalSeverityCount = 0
	r.Summary.HighSeverityCount = 0
	r.Summary.MediumSeverityCount = 0
	r.Summary.LowSeverityCount = 0
	r.Summary.HumanUserViolations = 0
	r.Summary.BotUserViolations = 0
	r.Summary.UserAccessViolations = 0
	r.Summary.ProtectedBranchViolations = 0
	r.Summary.ProtectedEnvViolations = 0
	r.Summary.PipelineRetentionViolations = 0
	r.Summary.RepositoryFileViolations = 0
	r.Summary.ProtectedTagViolations = 0

	nonCompliantProjects := make(map[string]struct{})

	// Process Human User Access findings
	for _, f := range r.UserAccessFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.UserAccessViolations++
			r.Summary.HumanUserViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Process Bot / Service Account Access findings
	for _, f := range r.BotAccessFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.UserAccessViolations++
			r.Summary.BotUserViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Process Protected Branches findings
	for _, f := range r.ProtectedBranchFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.ProtectedBranchViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Process Protected Environments findings
	for _, f := range r.ProtectedEnvFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.ProtectedEnvViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Process Pipeline Retention findings
	for _, f := range r.PipelineRetentionFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.PipelineRetentionViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Process Repository File findings
	for _, f := range r.RepositoryFileFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.RepositoryFileViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Process Protected Tags findings
	for _, f := range r.ProtectedTagFindings {
		if f.Severity != SeverityPass && f.Severity != SeverityInfo {
			r.Summary.TotalViolations++
			r.Summary.ProtectedTagViolations++
			r.Summary.SeverityBreakdown[f.Severity]++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
			switch f.Severity {
			case SeverityCritical:
				r.Summary.CriticalSeverityCount++
			case SeverityHigh:
				r.Summary.HighSeverityCount++
			case SeverityMedium:
				r.Summary.MediumSeverityCount++
			case SeverityLow:
				r.Summary.LowSeverityCount++
			}
		}
	}

	// Deploy keys, deploy tokens and group settings
	countSeverity := func(sev Severity) bool {
		if sev == SeverityPass || sev == SeverityInfo {
			return false
		}
		r.Summary.TotalViolations++
		r.Summary.SeverityBreakdown[sev]++
		switch sev {
		case SeverityCritical:
			r.Summary.CriticalSeverityCount++
		case SeverityHigh:
			r.Summary.HighSeverityCount++
		case SeverityMedium:
			r.Summary.MediumSeverityCount++
		case SeverityLow:
			r.Summary.LowSeverityCount++
		}
		return true
	}
	r.Summary.DeployKeyViolations = 0
	r.Summary.DeployTokenViolations = 0
	r.Summary.GroupSettingViolations = 0
	for _, f := range r.DeployKeyFindings {
		if countSeverity(f.Severity) {
			r.Summary.DeployKeyViolations++
			nonCompliantProjects[projectKey(f.Instance, f.ProjectID)] = struct{}{}
		}
	}
	for _, f := range r.DeployTokenFindings {
		if countSeverity(f.Severity) {
			r.Summary.DeployTokenViolations++
			if f.OwnerType == "project" {
				nonCompliantProjects[projectKey(f.Instance, f.OwnerID)] = struct{}{}
			}
		}
	}
	for _, f := range r.GroupSettingFindings {
		if countSeverity(f.Severity) {
			r.Summary.GroupSettingViolations++
		}
	}
	r.Summary.ModuleViolations[string(ModuleDeployKeys)] = r.Summary.DeployKeyViolations
	r.Summary.AccessTokenViolations = 0
	for _, f := range r.AccessTokenFindings {
		if countSeverity(f.Severity) {
			r.Summary.AccessTokenViolations++
			if f.TokenType == AccessTokenProject {
				nonCompliantProjects[projectKey(f.Instance, f.ResourceID)] = struct{}{}
			}
		}
	}
	r.Summary.ModuleViolations[string(ModuleDeployTokens)] = r.Summary.DeployTokenViolations
	r.Summary.ModuleViolations[string(ModuleAccessTokens)] = r.Summary.AccessTokenViolations
	r.Summary.PolicyDriftViolations = 0
	for _, f := range r.PolicyDriftFindings {
		if countSeverity(f.Severity) {
			r.Summary.PolicyDriftViolations++
			if f.ResourceType == "project" {
				nonCompliantProjects[projectKey(f.Instance, f.ResourceID)] = struct{}{}
			}
		}
	}
	r.Summary.ModuleViolations[string(ModuleGroupSettings)] = r.Summary.GroupSettingViolations
	r.Summary.InstanceUserViolations = 0
	r.Summary.InstanceAdminsCount = 0
	r.Summary.ExternalUsersCount = 0
	r.Summary.UsersWithoutTwoFactorCount = 0
	for _, f := range r.InstanceUserFindings {
		if countSeverity(f.Severity) {
			r.Summary.InstanceUserViolations++
		}
		if f.IsAdmin {
			r.Summary.InstanceAdminsCount++
		}
		if f.IsExternal {
			r.Summary.ExternalUsersCount++
		}
		if f.TwoFactorChecked && !f.TwoFactorEnabled {
			r.Summary.UsersWithoutTwoFactorCount++
		}
	}
	r.Summary.ModuleViolations[string(ModuleInstanceUsers)] = r.Summary.InstanceUserViolations
	r.Summary.ModuleViolations[string(ModulePolicyDrift)] = r.Summary.PolicyDriftViolations

	r.Summary.ModuleViolations[string(ModuleUserAccess)] = r.Summary.UserAccessViolations
	r.Summary.ModuleViolations[string(ModuleProtectedBranches)] = r.Summary.ProtectedBranchViolations
	r.Summary.ModuleViolations[string(ModuleProtectedEnvironments)] = r.Summary.ProtectedEnvViolations
	r.Summary.ModuleViolations[string(ModulePipelineRetention)] = r.Summary.PipelineRetentionViolations
	r.Summary.ModuleViolations[string(ModuleRepositoryFiles)] = r.Summary.RepositoryFileViolations
	r.Summary.ModuleViolations[string(ModuleProtectedTags)] = r.Summary.ProtectedTagViolations

	// Projects with a failed module are not "fully compliant": part of the
	// audit is missing for them.
	incompleteProjects := make(map[string]struct{})
	incompleteGroups := make(map[string]struct{})
	for _, e := range r.AuditErrors {
		key := projectKey(e.Instance, e.ResourceID)
		switch e.ResourceType {
		case "group":
			incompleteGroups[key] = struct{}{}
		case "instance":
			// Instance-wide checks are not tied to a project or group.
		default:
			incompleteProjects[key] = struct{}{}
		}
	}
	r.Summary.AuditErrorCount = len(r.AuditErrors)
	r.Summary.IncompleteProjectsCount = len(incompleteProjects)
	r.Summary.IncompleteGroupsCount = len(incompleteGroups)
	incompleteOnly := 0
	for k := range incompleteProjects {
		if _, ok := nonCompliantProjects[k]; !ok {
			incompleteOnly++
		}
	}

	r.Summary.NonCompliantProjectsCount = len(nonCompliantProjects)
	compliant := r.Summary.TotalProjectsScanned - r.Summary.NonCompliantProjectsCount - incompleteOnly
	if compliant < 0 {
		compliant = 0
	}
	r.Summary.CompliantProjectsCount = compliant
}

// AccessLevelToName returns human-readable GitLab access role name.
func AccessLevelToName(level int) string {
	switch level {
	case 10:
		return "Guest (10)"
	case 15:
		return "Planner (15)"
	case 20:
		return "Reporter (20)"
	case 30:
		return "Developer (30)"
	case 40:
		return "Maintainer (40)"
	case 50:
		return "Owner (50)"
	case 60:
		return "Admin (60)"
	default:
		return fmt.Sprintf("Level %d", level)
	}
}

// InitiatorDescription returns a descriptive identity string for the user who initiated the audit.
func (r *AuditReport) InitiatorDescription() string {
	if r.AuthenticatedUser != nil {
		desc := fmt.Sprintf("@%s", r.AuthenticatedUser.Username)
		if r.AuthenticatedUser.Name != "" && r.AuthenticatedUser.Name != r.AuthenticatedUser.Username {
			desc += fmt.Sprintf(" (%s)", r.AuthenticatedUser.Name)
		}
		if r.AuthenticatedUser.Email != "" {
			desc += fmt.Sprintf(" <%s>", r.AuthenticatedUser.Email)
		}
		if r.AuthenticatedUser.ID > 0 {
			desc += fmt.Sprintf(" [ID: %d]", r.AuthenticatedUser.ID)
		}
		return desc
	}
	if r.Summary.AuditedBy != "" {
		return r.Summary.AuditedBy
	}
	return "System / Anonymous"
}

// SortFindings orders findings deterministically for report reproducibility.
func (r *AuditReport) SortFindings() {
	sort.SliceStable(r.AuditErrors, func(i, j int) bool {
		a, b := r.AuditErrors[i], r.AuditErrors[j]
		if a.ResourceType != b.ResourceType {
			return a.ResourceType > b.ResourceType // projects before groups
		}
		if a.ResourcePath != b.ResourcePath {
			return a.ResourcePath < b.ResourcePath
		}
		return a.Module < b.Module
	})

	sort.Slice(r.UserAccessFindings, func(i, j int) bool {
		if r.UserAccessFindings[i].ProjectPath != r.UserAccessFindings[j].ProjectPath {
			return r.UserAccessFindings[i].ProjectPath < r.UserAccessFindings[j].ProjectPath
		}
		return strings.ToLower(r.UserAccessFindings[i].Username) < strings.ToLower(r.UserAccessFindings[j].Username)
	})

	sort.Slice(r.BotAccessFindings, func(i, j int) bool {
		if r.BotAccessFindings[i].ProjectPath != r.BotAccessFindings[j].ProjectPath {
			return r.BotAccessFindings[i].ProjectPath < r.BotAccessFindings[j].ProjectPath
		}
		return strings.ToLower(r.BotAccessFindings[i].Username) < strings.ToLower(r.BotAccessFindings[j].Username)
	})

	sort.Slice(r.ProtectedBranchFindings, func(i, j int) bool {
		if r.ProtectedBranchFindings[i].ProjectPath != r.ProtectedBranchFindings[j].ProjectPath {
			return r.ProtectedBranchFindings[i].ProjectPath < r.ProtectedBranchFindings[j].ProjectPath
		}
		return r.ProtectedBranchFindings[i].BranchName < r.ProtectedBranchFindings[j].BranchName
	})

	sort.Slice(r.ProtectedEnvFindings, func(i, j int) bool {
		if r.ProtectedEnvFindings[i].ProjectPath != r.ProtectedEnvFindings[j].ProjectPath {
			return r.ProtectedEnvFindings[i].ProjectPath < r.ProtectedEnvFindings[j].ProjectPath
		}
		return r.ProtectedEnvFindings[i].EnvironmentName < r.ProtectedEnvFindings[j].EnvironmentName
	})

	sort.Slice(r.PipelineRetentionFindings, func(i, j int) bool {
		if r.PipelineRetentionFindings[i].ProjectPath != r.PipelineRetentionFindings[j].ProjectPath {
			return r.PipelineRetentionFindings[i].ProjectPath < r.PipelineRetentionFindings[j].ProjectPath
		}
		return r.PipelineRetentionFindings[i].OldestPipelineID < r.PipelineRetentionFindings[j].OldestPipelineID
	})

	sort.Slice(r.RepositoryFileFindings, func(i, j int) bool {
		if r.RepositoryFileFindings[i].ProjectPath != r.RepositoryFileFindings[j].ProjectPath {
			return r.RepositoryFileFindings[i].ProjectPath < r.RepositoryFileFindings[j].ProjectPath
		}
		return r.RepositoryFileFindings[i].FilePath < r.RepositoryFileFindings[j].FilePath
	})

	sort.Slice(r.ProtectedTagFindings, func(i, j int) bool {
		if r.ProtectedTagFindings[i].ProjectPath != r.ProtectedTagFindings[j].ProjectPath {
			return r.ProtectedTagFindings[i].ProjectPath < r.ProtectedTagFindings[j].ProjectPath
		}
		return r.ProtectedTagFindings[i].TagNamePattern < r.ProtectedTagFindings[j].TagNamePattern
	})

	sort.Slice(r.DeployKeyFindings, func(i, j int) bool {
		a, b := r.DeployKeyFindings[i], r.DeployKeyFindings[j]
		if a.ProjectPath != b.ProjectPath {
			return a.ProjectPath < b.ProjectPath
		}
		return a.KeyTitle < b.KeyTitle
	})
	sort.Slice(r.DeployTokenFindings, func(i, j int) bool {
		a, b := r.DeployTokenFindings[i], r.DeployTokenFindings[j]
		if a.OwnerType != b.OwnerType {
			return a.OwnerType > b.OwnerType // projects first
		}
		if a.OwnerPath != b.OwnerPath {
			return a.OwnerPath < b.OwnerPath
		}
		return a.TokenName < b.TokenName
	})
	sort.Slice(r.AccessTokenFindings, func(i, j int) bool {
		a, b := r.AccessTokenFindings[i], r.AccessTokenFindings[j]
		if a.TokenType != b.TokenType {
			return accessTokenTypeRank(a.TokenType) < accessTokenTypeRank(b.TokenType)
		}
		if a.Owner() != b.Owner() {
			return a.Owner() < b.Owner()
		}
		if a.TokenName != b.TokenName {
			return a.TokenName < b.TokenName
		}
		return a.TokenID < b.TokenID
	})
	sort.Slice(r.GroupSettingFindings, func(i, j int) bool {
		return r.GroupSettingFindings[i].GroupPath < r.GroupSettingFindings[j].GroupPath
	})

	sort.SliceStable(r.PolicyDriftFindings, func(i, j int) bool {
		a, b := r.PolicyDriftFindings[i], r.PolicyDriftFindings[j]
		if a.ResourceType != b.ResourceType {
			return a.ResourceType > b.ResourceType // projects first
		}
		if a.ResourcePath != b.ResourcePath {
			return a.ResourcePath < b.ResourcePath
		}
		return driftSectionRank(a.Section) < driftSectionRank(b.Section)
	})

	sort.SliceStable(r.InstanceUserFindings, func(i, j int) bool {
		a, b := r.InstanceUserFindings[i], r.InstanceUserFindings[j]
		if ra, rb := severityOrder(a.Severity), severityOrder(b.Severity); ra != rb {
			return ra > rb
		}
		return strings.ToLower(a.Username) < strings.ToLower(b.Username)
	})

	sort.Slice(r.UserDirectory, func(i, j int) bool {
		if r.UserDirectory[i].Username == r.UserDirectory[j].Username {
			return r.UserDirectory[i].ID < r.UserDirectory[j].ID
		}
		return strings.ToLower(r.UserDirectory[i].Username) < strings.ToLower(r.UserDirectory[j].Username)
	})
}

// BotClassifier classifies users as bots or service accounts based on explicit list, custom patterns, and GitLab standards.
// It is safe for concurrent use.
type BotClassifier struct {
	explicitAccounts map[string]bool // lowercased usernames, emails, or numeric IDs
	explicitOrder    []string        // explicit entries in configured order, lowercased and de-duplicated
	patterns         []string        // wildcard or substring patterns

	usersSeen atomic.Int64 // users classified so far
	mu        sync.Mutex
	matched   map[string]bool // explicit entries that matched at least one user
}

// NewBotClassifier creates a new BotClassifier.
func NewBotClassifier(serviceAccounts []string, patterns []string) *BotClassifier {
	bc := &BotClassifier{
		explicitAccounts: make(map[string]bool),
		patterns:         patterns,
		matched:          make(map[string]bool),
	}
	for _, a := range serviceAccounts {
		trimmed := strings.ToLower(strings.TrimSpace(a))
		if trimmed != "" && !bc.explicitAccounts[trimmed] {
			bc.explicitAccounts[trimmed] = true
			bc.explicitOrder = append(bc.explicitOrder, trimmed)
		}
	}
	return bc
}

// IsEmailServiceAccount reports whether a service_accounts entry is an email address.
// GitLab returns member emails only to administrators (or for the token owner's own
// account), so such entries cannot match other users under a non-admin token.
func IsEmailServiceAccount(entry string) bool {
	return strings.Contains(strings.TrimSpace(entry), "@")
}

// EmailEntries returns the explicit service account entries that are email addresses.
func (c *BotClassifier) EmailEntries() []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, a := range c.explicitOrder {
		if IsEmailServiceAccount(a) {
			out = append(out, a)
		}
	}
	return out
}

// UsersSeen returns how many users the classifier has been asked about.
func (c *BotClassifier) UsersSeen() int64 {
	if c == nil {
		return 0
	}
	return c.usersSeen.Load()
}

// UnmatchedEntries returns the explicit service account entries that have not matched any
// classified user, in configured order.
func (c *BotClassifier) UnmatchedEntries() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, a := range c.explicitOrder {
		if !c.matched[a] {
			out = append(out, a)
		}
	}
	return out
}

func (c *BotClassifier) markMatched(entry string) {
	c.mu.Lock()
	c.matched[entry] = true
	c.mu.Unlock()
}

// IsBot checks whether a user is a bot or service account using explicit accounts, custom patterns, and standard GitLab formats.
func (c *BotClassifier) IsBot(userID int64, username, name, email string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	n := strings.ToLower(strings.TrimSpace(name))
	e := strings.ToLower(strings.TrimSpace(email))
	idStr := fmt.Sprintf("%d", userID)

	if c != nil {
		c.usersSeen.Add(1)
	}

	// 1. Explicit service accounts match by username, email, or numeric user ID.
	// Every matching key is recorded so that entries that never match can be reported.
	if c != nil && len(c.explicitAccounts) > 0 {
		explicit := false
		for _, key := range []string{u, e, idStr} {
			if key == "" || (key == idStr && userID <= 0) {
				continue
			}
			if c.explicitAccounts[key] {
				c.markMatched(key)
				explicit = true
			}
		}
		if explicit {
			return true
		}
	}

	// 2. Custom patterns match against username, display name, or email
	if c != nil && len(c.patterns) > 0 {
		for _, p := range c.patterns {
			pLower := strings.ToLower(strings.TrimSpace(p))
			if pLower == "" {
				continue
			}
			if matched, _ := filepath.Match(pLower, u); matched {
				return true
			}
			if matched, _ := filepath.Match(pLower, e); matched {
				return true
			}
			if strings.Contains(u, pLower) || strings.Contains(n, pLower) || strings.Contains(e, pLower) {
				return true
			}
		}
	}

	// 3. Universal GitLab Conventions (Zero hardcoded company-specific strings)
	// GitLab-managed Project & Group Access Tokens (project_*_bot_*, group_*_bot_*)
	if strings.HasPrefix(u, "project_") || strings.HasPrefix(u, "group_") {
		return true
	}
	// GitLab Enterprise Service Accounts (e.g., service_account_<hash>, service-account-*)
	if strings.HasPrefix(u, "service_account") || strings.HasPrefix(u, "service-account") {
		return true
	}
	// GitLab Enterprise Service Account emails (e.g., service_account_<hash>@noreply.<domain>)
	if strings.HasPrefix(e, "service_account") || strings.HasPrefix(e, "service-account") {
		return true
	}
	if strings.Contains(e, "service_account") || strings.Contains(e, "serviceaccount") {
		return true
	}
	if strings.Contains(e, "@noreply.") && (strings.Contains(e, "service_account") || strings.Contains(e, "bot") || strings.Contains(e, "project_") || strings.Contains(e, "group_")) {
		return true
	}
	// Common bot suffixes (e.g. dependabot, renovate-bot)
	if strings.HasSuffix(u, "_bot") || strings.HasSuffix(u, "-bot") {
		return true
	}
	// GitLab official built-in platform bots
	if u == "gitlab-bot" || u == "support-bot" || u == "alert-bot" || u == "security-bot" {
		return true
	}
	// Standard service account / bot indicators in username, display name, or email
	if strings.Contains(u, "bot") || strings.Contains(u, "service_account") || strings.Contains(u, "serviceaccount") {
		return true
	}
	if strings.Contains(n, " bot") || strings.Contains(n, "token") || strings.Contains(n, "service account") {
		return true
	}
	if strings.HasPrefix(e, "bot@") || strings.HasPrefix(e, "service@") || strings.HasPrefix(e, "automation@") || strings.HasPrefix(e, "ops-bot@") {
		return true
	}

	return false
}

// IsBotOrServiceAccount identifies machine, automation, bot, and token accounts.
// Maintained for simple checks and backwards compatibility.
func IsBotOrServiceAccount(username, name string) bool {
	var bc *BotClassifier
	return bc.IsBot(0, username, name, "")
}

// EvaluateProjectState checks whether a project is actively maintained, archived, or stale.
func EvaluateProjectState(archived bool, lastActivityAt *time.Time) (state string, isArchived bool, isInactive bool) {
	return EvaluateProjectLifecycle(archived, false, lastActivityAt)
}

// EvaluateProjectLifecycle checks whether a project is actively maintained, archived, pending deletion, or stale.
func EvaluateProjectLifecycle(archived bool, markedForDeletion bool, lastActivityAt *time.Time) (state string, isArchived bool, isInactive bool) {
	if markedForDeletion {
		return "Pending Deletion", true, true
	}
	if archived {
		return "Archived", true, false
	}
	if lastActivityAt != nil && !lastActivityAt.IsZero() {
		days := int(time.Since(*lastActivityAt).Hours() / 24)
		if days > 180 {
			return fmt.Sprintf("Inactive (%dd)", days), false, true
		}
	}
	return "Active", false, false
}

// SeverityBefore returns base when the lifecycle adjustment changed it to
// adjusted, for a finding's OriginalSeverity, and "" otherwise.
func SeverityBefore(base, adjusted Severity) Severity {
	if base == adjusted {
		return ""
	}
	return base
}

// SeverityAdjustmentReason explains why a finding's severity was lowered
// from original, given the project state ("Archived", "Pending Deletion",
// "Inactive (200d)"). It returns "" when original is empty.
func SeverityAdjustmentReason(original Severity, projectStatus string) string {
	if original == "" {
		return ""
	}
	why := "the project is archived, pending deletion or inactive"
	switch {
	case projectStatus == "Pending Deletion":
		why = "the project is pending deletion"
	case projectStatus == "Archived":
		why = "the project is archived"
	case strings.HasPrefix(projectStatus, "Inactive"):
		why = fmt.Sprintf("the project is inactive (%s)", strings.TrimSuffix(strings.TrimPrefix(projectStatus, "Inactive ("), ")"))
		why = strings.Replace(why, "inactive (", "inactive (no activity for ", 1)
	}
	return fmt.Sprintf("Lowered from %s because %s", original, why)
}

// AdjustSeverityForProject de-prioritizes audit severity for archived or inactive repositories.
func AdjustSeverityForProject(base Severity, isArchived, isInactive bool) Severity {
	if !isArchived && !isInactive {
		return base
	}
	if isArchived {
		switch base {
		case SeverityCritical:
			return SeverityMedium
		case SeverityHigh:
			return SeverityLow
		case SeverityMedium:
			return SeverityLow
		default:
			return base
		}
	}
	if isInactive {
		switch base {
		case SeverityCritical:
			return SeverityHigh
		case SeverityHigh:
			return SeverityMedium
		default:
			return base
		}
	}
	return base
}

// accessTokenTypeRank orders access token findings: personal, group, project.
func accessTokenTypeRank(t string) int {
	switch t {
	case AccessTokenPersonal:
		return 0
	case AccessTokenGroup:
		return 1
	default:
		return 2
	}
}
