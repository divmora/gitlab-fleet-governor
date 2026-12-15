package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
)

// SARIF 2.1.0 output (#179).
//
// GitLab findings are about projects and groups, not source lines, so each
// result points at a pseudo artifact under the GitLab instance: the project
// or group path, followed by the entity the finding is about, for example
// "fintech/payments-api/members/bob". The uri is relative to a uriBaseId
// that resolves to the instance's web root. Every result carries a region
// on line 1 and a partialFingerprints entry, which GitHub code scanning
// requires, and a rank, which GitLab uses for per-result severity.

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	sarifToolName  = "GitLab Fleet Governor"
	sarifToolURI   = "https://github.com/divmora/gitlab-fleet-governor"
	sarifBaseID    = "GITLAB"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool                   `json:"tool"`
	Invocations        []sarifInvocation           `json:"invocations"`
	OriginalURIBaseIDs map[string]sarifArtifactLoc `json:"originalUriBaseIds,omitempty"`
	Results            []sarifResult               `json:"results"`
	Properties         map[string]any              `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string               `json:"name"`
	Organization   string               `json:"organization"`
	InformationURI string               `json:"informationUri"`
	Version        string               `json:"version,omitempty"`
	Rules          []sarifReportingDesc `json:"rules"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifReportingDesc struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     *sarifMessage  `json:"shortDescription,omitempty"`
	FullDescription      *sarifMessage  `json:"fullDescription,omitempty"`
	Help                 *sarifMessage  `json:"help,omitempty"`
	DefaultConfiguration *sarifRuleConf `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any `json:"properties,omitempty"`
	maxSeverity          audit.Severity `json:"-"`
}

type sarifRuleConf struct {
	Level string `json:"level"`
}

type sarifArtifactLoc struct {
	URI         string        `json:"uri"`
	URIBaseID   string        `json:"uriBaseId,omitempty"`
	Description *sarifMessage `json:"description,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

type sarifPhysicalLoc struct {
	ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	Region           *sarifRegion     `json:"region,omitempty"`
}

type sarifLogicalLoc struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLoc `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLoc `json:"logicalLocations,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Rank                float64           `json:"rank"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifDescriptorRef struct {
	ID string `json:"id"`
}

type sarifNotification struct {
	Level      string              `json:"level"`
	Message    sarifMessage        `json:"message"`
	Descriptor *sarifDescriptorRef `json:"descriptor,omitempty"`
	Locations  []sarifLocation     `json:"locations,omitempty"`
	Properties map[string]any      `json:"properties,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful            bool                `json:"executionSuccessful"`
	StartTimeUTC                   string              `json:"startTimeUtc,omitempty"`
	EndTimeUTC                     string              `json:"endTimeUtc,omitempty"`
	ToolExecutionNotifications     []sarifNotification `json:"toolExecutionNotifications,omitempty"`
	ToolConfigurationNotifications []sarifNotification `json:"toolConfigurationNotifications,omitempty"`
}

// sarifRuleInfo describes one audit check.
type sarifRuleInfo struct {
	name  string
	short string
	full  string
	help  string
}

// sarifRules documents the known checks. A check missing here still gets a
// rule, with a description built from its module and type.
var sarifRules = map[string]sarifRuleInfo{
	"user_access/indefinite_owner_access": {
		name:  "IndefiniteOwnerAccess",
		short: "Owner access has no expiry date",
		full:  "A member holds the Owner role without an access expiry date, while the members policy requires Owners to expire (members.owners_require_expiry).",
		help:  "Set an access expiry date on the membership, or remove the member if the access is no longer needed.",
	},
	"user_access/indefinite_maintainer_access": {
		name:  "IndefiniteMaintainerAccess",
		short: "Maintainer access has no expiry date",
		full:  "A member holds the Maintainer role without an access expiry date. Standing high-privilege access widens the blast radius of a compromised account.",
		help:  "Set an access expiry date on the membership, or lower the role to the least privilege needed.",
	},
	"user_access/indefinite_non_owner_access": {
		name:  "IndefiniteNonOwnerAccess",
		short: "Member access has no expiry date",
		full:  "A member below Owner holds access without an expiry date.",
		help:  "Set an access expiry date on the membership so access is reviewed periodically.",
	},
	"user_access/inactive_account_retains_access": {
		name:  "InactiveAccountRetainsAccess",
		short: "Blocked or deactivated account still has access",
		full:  "A blocked, deactivated, LDAP-blocked or banned account is still a member. If the account is reactivated it regains this access immediately.",
		help:  "Remove the membership of the inactive account.",
	},
	"pipeline_retention/pipeline_retention_disabled": {
		name:  "PipelineRetentionDisabled",
		short: "Pipeline retention is not configured",
		full:  "The project keeps CI/CD pipelines forever, so old job logs and artifacts, which can contain sensitive data, are never cleaned up.",
		help:  "Configure automatic pipeline cleanup (ci_delete_pipelines_in_seconds), for example with the governance.pipeline_retention policy.",
	},
	"pipeline_retention/retention_cleanup_failure": {
		name:  "RetentionCleanupFailure",
		short: "Pipelines older than the retention period remain",
		full:  "Pipeline retention is configured, but pipelines older than the retention period are still present.",
		help:  "Check that the cleanup worker runs on the GitLab instance and delete the stale pipelines.",
	},
	"repository_files/missing_file": {
		name:  "MissingRequiredFile",
		short: "Required repository file is missing",
		full:  "A file that the repository_files policy requires (for example CODEOWNERS, SECURITY.md or a CI template) is missing from the target branch.",
		help:  "Add the file to the branch, for example with the repository_files policy in direct_commit or merge_request mode.",
	},
	"repository_files/missing_required_strings": {
		name:  "MissingRequiredStrings",
		short: "Repository file lacks required content",
		full:  "A file required by the repository_files policy exists but does not contain all the required strings.",
		help:  "Add the missing content to the file.",
	},
	"repository_files/content_drift": {
		name:  "RepositoryFileContentDrift",
		short: "Repository file differs from the policy",
		full:  "A file managed by the repository_files policy differs from the content in the policy.",
		help:  "Restore the managed content, or update the policy if the change is intended.",
	},
	"protected_branches/branch_protection": {
		name:  "WeakBranchProtection",
		short: "Branch protection is missing or weak",
		full:  "A branch is unprotected or its protection allows force pushes, direct pushes by users or all Developers, or skips code owner approval.",
		help:  "Protect the branch, restrict push and merge to Maintainers, disable force push and require code owner approval where a CODEOWNERS file exists.",
	},
	"protected_environments/environment_protection": {
		name:  "WeakEnvironmentProtection",
		short: "Deployment environment protection is missing or weak",
		full:  "An environment is unprotected, or a production environment needs no deployment approval or lets broad roles or individual users deploy.",
		help:  "Protect the environment, require at least one deployment approval for production and limit who may deploy.",
	},
	"protected_tags/tag_protection": {
		name:  "WeakTagProtection",
		short: "Release tag protection is weak",
		full:  "A protected tag rule is too broad or lets Developers or individual users create release tags.",
		help:  "Restrict tag creation to Maintainers and use specific tag patterns such as v*.",
	},
	"deploy_keys/deploy_key": {
		name:  "DeployKeyRisk",
		short: "Deploy key is risky",
		full:  "A deploy key has write access, is older than the allowed age, has expired but is still enabled, or is not listed in the policy.",
		help:  "Rotate or remove the key, or make it read-only.",
	},
	"deploy_tokens/deploy_token": {
		name:  "DeployTokenRisk",
		short: "Deploy token is risky",
		full:  "A deploy token never expires, expires too far ahead, has expired without being revoked, or has scopes the policy does not allow.",
		help:  "Revoke the token and issue one with an expiry date and only the allowed scopes.",
	},
	"access_tokens/access_token": {
		name:  "AccessTokenRisk",
		short: "Access token is risky",
		full:  "A personal, project or group access token has administrator or write scopes, scopes the policy does not allow, no expiry, an expiry too far ahead or soon, or has not been used for a long time.",
		help:  "Revoke unused tokens, and replace the rest with tokens that expire and have only the scopes they need.",
	},
	"group_settings/group_security": {
		name:  "GroupSecuritySettings",
		short: "Group security settings are weak",
		full:  "A group's settings, such as visibility, two-factor authentication or project and subgroup creation levels, do not meet the security baseline.",
		help:  "Update the group settings, for example with the governance.group_settings policy.",
	},
	"instance_users/admin_without_2fa": {
		name:  "AdministratorWithoutTwoFactor",
		short: "Instance administrator has no two-factor authentication",
		full:  "An active instance administrator has not set up two-factor authentication. A stolen password then gives full control of the GitLab instance.",
		help:  "Have the administrator enable two-factor authentication, or remove administrator access. Where an identity provider enforces 2FA, set policies.instance_users.require_two_factor: false.",
	},
	"instance_users/unapproved_admin": {
		name:  "UnapprovedAdministrator",
		short: "Instance administrator is not in the approved list",
		full:  "An active instance administrator is not listed in policies.instance_users.allowed_admins.",
		help:  "Remove administrator access, or add the user to policies.instance_users.allowed_admins if the access is approved.",
	},
	"instance_users/user_without_2fa": {
		name:  "UserWithoutTwoFactor",
		short: "Active user has no two-factor authentication",
		full:  "An active user of the instance has not set up two-factor authentication.",
		help:  "Have the user enable two-factor authentication, or require it for the instance or the user's groups. Where an identity provider enforces 2FA, set policies.instance_users.require_two_factor: false.",
	},
	"instance_users/external_user": {
		name:  "ExternalUser",
		short: "External user (for review)",
		full:  "The account is an external user. External users are listed so that an access review can confirm each one is still needed.",
		help:  "Confirm the external user still needs access, and block or remove the account if not.",
	},
	"instance_users/administrator": {
		name:  "InstanceAdministrator",
		short: "Instance administrator (for review)",
		full:  "The account is an instance administrator. Administrators are listed so that an access review can confirm each one is still needed.",
		help:  "Confirm the user still needs administrator access, and remove it if not.",
	},
}

// ExportSARIF renders the audit report as SARIF 2.1.0.
func ExportSARIF(rep *audit.AuditReport, out io.Writer) error {
	if rep == nil {
		return fmt.Errorf("audit report cannot be nil")
	}
	run := buildSARIFRun(rep)
	log := sarifLog{Schema: sarifSchemaURI, Version: sarifVersion, Runs: []sarifRun{run}}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}

func buildSARIFRun(rep *audit.AuditReport) sarifRun {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           sarifToolName,
			Organization:   "Divmora",
			InformationURI: sarifToolURI,
			Version:        rep.GovernorVersion,
		}},
		Results: []sarifResult{},
	}
	rules := map[string]*sarifReportingDesc{}
	ruleIndex := map[string]int{}
	bases := sarifBaseURIs(rep)

	// Collect rules first so ruleIndex follows the sorted rule order.
	type pending struct {
		f       sarifFinding
		ruleKey string
	}
	var results []pending
	for _, f := range collectSARIFFindings(rep) {
		if f.severity == audit.SeverityPass || f.severity == "" || f.skip {
			continue
		}
		rule := rules[f.ruleID]
		if rule == nil {
			rule = newSARIFRule(f.ruleID, f.module, f.ruleType)
			rules[f.ruleID] = rule
		}
		if severityRank(f.severity) > severityRank(rule.maxSeverity) {
			rule.maxSeverity = f.severity
		}
		results = append(results, pending{f: f, ruleKey: f.ruleID})
	}

	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		r := rules[id]
		r.DefaultConfiguration = &sarifRuleConf{Level: sarifLevel(r.maxSeverity)}
		if s := securitySeverity(r.maxSeverity); s != "" {
			r.Properties["security-severity"] = s
		}
		ruleIndex[id] = i
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, *r)
	}
	if run.Tool.Driver.Rules == nil {
		run.Tool.Driver.Rules = []sarifReportingDesc{}
	}

	seen := map[string]int{}
	for _, p := range results {
		run.Results = append(run.Results, p.f.toResult(ruleIndex[p.ruleKey], seen))
	}

	usedBases := map[string]bool{}
	for _, p := range results {
		usedBases[p.f.instance] = true
	}
	inv := sarifInvocation{ExecutionSuccessful: !rep.IsIncomplete()}
	if !rep.GeneratedAt.IsZero() {
		start := rep.GeneratedAt.Add(-rep.Duration).UTC()
		inv.StartTimeUTC = start.Format("2006-01-02T15:04:05Z")
		inv.EndTimeUTC = rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	for _, e := range rep.AuditErrors {
		usedBases[e.Instance] = true
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{
			Level: "error",
			Message: sarifMessage{Text: fmt.Sprintf("The %s check failed on %s %s, so the report has no %s findings for it: %s",
				e.Module, e.ResourceType, audit.Label(e.Instance, e.ResourcePath), e.Module, e.Error)},
			Descriptor: &sarifDescriptorRef{ID: e.Module},
			Locations:  []sarifLocation{sarifLoc(e.Instance, e.ResourceType, e.ResourcePath)},
			Properties: compactProps(map[string]any{
				"module":        e.Module,
				"resource_type": e.ResourceType,
				"resource_id":   e.ResourceID,
				"web_url":       e.ResourceWebURL,
				"instance":      e.Instance,
			}),
		})
	}
	for _, s := range rep.PolicyDriftNotChecked {
		inv.ToolConfigurationNotifications = append(inv.ToolConfigurationNotifications, sarifNotification{
			Level:      "note",
			Message:    sarifMessage{Text: fmt.Sprintf("policy_drift did not check the %s policy section: %s", s.Section, s.Reason)},
			Descriptor: &sarifDescriptorRef{ID: "policy_drift/" + sarifSlug(s.Section)},
			Properties: compactProps(map[string]any{"instance": s.Instance}),
		})
	}
	for _, s := range rep.ModulesNotChecked {
		inv.ToolConfigurationNotifications = append(inv.ToolConfigurationNotifications, sarifNotification{
			Level:      "warning",
			Message:    sarifMessage{Text: fmt.Sprintf("%s was not checked: %s", s.Module, s.Reason)},
			Descriptor: &sarifDescriptorRef{ID: s.Module},
			Properties: compactProps(map[string]any{"instance": s.Instance}),
		})
	}
	for _, s := range rep.AccessTokensNotChecked {
		inv.ToolConfigurationNotifications = append(inv.ToolConfigurationNotifications, sarifNotification{
			Level:      "warning",
			Message:    sarifMessage{Text: fmt.Sprintf("access_tokens did not check %s access tokens: %s", s.TokenType, s.Reason)},
			Descriptor: &sarifDescriptorRef{ID: "access_tokens/access_token"},
			Properties: compactProps(map[string]any{"instance": s.Instance, "token_type": s.TokenType}),
		})
	}
	run.Invocations = []sarifInvocation{inv}

	for inst := range usedBases {
		if base, ok := bases[inst]; ok {
			if run.OriginalURIBaseIDs == nil {
				run.OriginalURIBaseIDs = map[string]sarifArtifactLoc{}
			}
			desc := "Web root of the audited GitLab instance."
			if inst != "" {
				desc = fmt.Sprintf("Web root of the audited GitLab instance %q.", inst)
			}
			run.OriginalURIBaseIDs[sarifBaseIDFor(inst)] = sarifArtifactLoc{URI: base, Description: &sarifMessage{Text: desc}}
		}
	}

	props := map[string]any{
		"active_modules":         rep.ActiveModules,
		"total_projects_scanned": rep.Summary.TotalProjectsScanned,
		"total_violations":       rep.Summary.TotalViolations,
	}
	if rep.Title != "" {
		props["title"] = rep.Title
	}
	if rep.IsIncomplete() {
		props["audit_error_count"] = len(rep.AuditErrors)
	}
	run.Properties = props
	return run
}

// sarifFinding is the format-neutral view of one finding.
type sarifFinding struct {
	instance     string
	module       string
	ruleType     string
	ruleID       string
	resourceType string // "project", "group", "user" or "instance"
	resourcePath string
	entity       []string // path segments after the resource path
	webURL       string
	status       string
	severity     audit.Severity
	original     audit.Severity
	details      string
	violations   []string
	remediation  string
	extra        map[string]any
	skip         bool
}

func collectSARIFFindings(rep *audit.AuditReport) []sarifFinding {
	var out []sarifFinding
	add := func(f sarifFinding) {
		if f.ruleType == "" {
			f.ruleType = f.module
		}
		f.ruleID = f.module + "/" + sarifSlug(f.ruleType)
		out = append(out, f)
	}
	userAccess := func(f audit.UserAccessFinding) {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleUserAccess), ruleType: f.ViolationType,
			resourceType: "project", resourcePath: f.ProjectPath, entity: []string{"members", f.Username},
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, remediation: f.Remediation,
			extra: map[string]any{
				"username": f.Username, "access_role": f.AccessRoleName, "membership_type": f.MembershipType,
				"account_type": f.AccountType, "user_state": f.UserState, "expires_at": f.ExpiresAt,
				"source_group_path": f.SourceGroupPath,
			},
		})
	}
	for _, f := range rep.UserAccessFindings {
		userAccess(f)
	}
	for _, f := range rep.BotAccessFindings {
		userAccess(f)
	}
	for _, f := range rep.ProtectedBranchFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleProtectedBranches), ruleType: "branch_protection",
			resourceType: "project", resourcePath: f.ProjectPath, entity: []string{"protected_branches", f.BranchName},
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"branch": f.BranchName, "is_default_branch": f.IsDefaultBranch, "is_protected": f.IsProtected},
		})
	}
	for _, f := range rep.ProtectedEnvFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleProtectedEnvironments), ruleType: "environment_protection",
			resourceType: "project", resourcePath: f.ProjectPath, entity: []string{"environments", f.EnvironmentName},
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"environment": f.EnvironmentName, "is_production": f.IsProduction},
		})
	}
	for _, f := range rep.PipelineRetentionFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModulePipelineRetention), ruleType: f.ViolationType,
			resourceType: "project", resourcePath: f.ProjectPath,
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, remediation: f.Remediation, skip: f.NotApplicable,
			extra: map[string]any{"retention_days": f.RetentionDays, "stale_pipelines_count": f.StalePipelinesCount},
		})
	}
	for _, f := range rep.RepositoryFileFindings {
		entity := []string{}
		for _, seg := range strings.Split(strings.Trim(f.FilePath, "/"), "/") {
			if seg != "" {
				entity = append(entity, seg)
			}
		}
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleRepositoryFiles), ruleType: f.ViolationType,
			resourceType: "project", resourcePath: f.ProjectPath, entity: entity,
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, remediation: f.Remediation,
			extra: map[string]any{"file_path": f.FilePath, "branch": f.TargetBranch},
		})
	}
	for _, f := range rep.ProtectedTagFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleProtectedTags), ruleType: "tag_protection",
			resourceType: "project", resourcePath: f.ProjectPath, entity: []string{"protected_tags", f.TagNamePattern},
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"tag_pattern": f.TagNamePattern},
		})
	}
	for _, f := range rep.DeployKeyFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleDeployKeys), ruleType: "deploy_key",
			resourceType: "project", resourcePath: f.ProjectPath, entity: []string{"deploy_keys", f.Fingerprint},
			webURL: f.ProjectWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"key_title": f.KeyTitle, "fingerprint": f.Fingerprint, "can_push": f.CanPush},
		})
	}
	for _, f := range rep.DeployTokenFindings {
		id := f.Username
		if id == "" {
			id = f.TokenName
		}
		resourceType := f.OwnerType
		if resourceType == "" {
			resourceType = "project"
		}
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleDeployTokens), ruleType: "deploy_token",
			resourceType: resourceType, resourcePath: f.OwnerPath, entity: []string{"deploy_tokens", id},
			webURL: f.OwnerWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"token_name": f.TokenName, "token_username": f.Username, "scopes": f.Scopes},
		})
	}
	for _, f := range rep.AccessTokenFindings {
		resourceType, resourcePath, webURL := f.TokenType, f.ResourcePath, f.ResourceWebURL
		if f.TokenType == audit.AccessTokenPersonal {
			resourceType, resourcePath, webURL = "user", f.Username, f.UserWebURL
			if resourcePath == "" {
				resourcePath = "users/" + strconv.FormatInt(f.UserID, 10)
			}
		}
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleAccessTokens), ruleType: "access_token",
			resourceType: resourceType, resourcePath: resourcePath, entity: []string{f.TokenType + "_access_tokens", strconv.FormatInt(f.TokenID, 10)},
			webURL: webURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"token_type": f.TokenType, "token_id": f.TokenID, "token_name": f.TokenName, "user_id": f.UserID, "username": f.Username,
				"scopes": f.Scopes, "last_used_at": f.LastUsedAt, "expires_at": f.ExpiresAt, "access_role": f.AccessRoleName},
		})
	}
	for _, f := range rep.GroupSettingFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleGroupSettings), ruleType: "group_security",
			resourceType: "group", resourcePath: f.GroupPath,
			webURL: f.GroupWebURL, severity: f.Severity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"visibility": f.Visibility},
		})
	}
	for _, f := range rep.InstanceUserFindings {
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModuleInstanceUsers), ruleType: f.ViolationType,
			resourceType: "user", resourcePath: f.Username,
			webURL: f.WebURL, severity: f.Severity,
			details: f.Details, violations: f.Violations, remediation: f.Remediation,
			extra: map[string]any{"user_id": f.UserID, "is_admin": f.IsAdmin, "is_external": f.IsExternal, "two_factor": f.TwoFactorLabel(), "account_type": f.AccountType},
		})
	}
	for _, f := range rep.PolicyDriftFindings {
		resourceType := f.ResourceType
		if resourceType == "" {
			resourceType = "project"
		}
		add(sarifFinding{
			instance: f.Instance, module: string(audit.ModulePolicyDrift), ruleType: f.Section,
			resourceType: resourceType, resourcePath: f.ResourcePath,
			webURL: f.ResourceWebURL, status: f.ProjectStatus, severity: f.Severity, original: f.OriginalSeverity,
			details: f.Details, violations: f.Changes, remediation: f.Remediation,
			extra: map[string]any{"section": f.Section},
		})
	}
	return out
}

func (f sarifFinding) toResult(ruleIndex int, seen map[string]int) sarifResult {
	loc := sarifLoc(f.instance, f.resourceType, f.resourcePath, f.entity...)

	text := strings.TrimSpace(f.details)
	if text == "" {
		text = strings.Join(f.violations, "; ")
	}
	if text == "" {
		text = f.ruleID
	}
	text = strings.TrimRight(text, ". ") + " (" + audit.Label(f.instance, f.resourcePath) + ")."
	if r := strings.TrimSpace(f.remediation); r != "" {
		text += " Remediation: " + r
	}

	// The fingerprint identifies the finding across runs: same check, same
	// instance and same resource and entity. The suffix counts duplicates.
	sum := sha256.Sum256([]byte(f.ruleID + "\x00" + f.instance + "\x00" + loc.PhysicalLocation.ArtifactLocation.URI))
	hash := hex.EncodeToString(sum[:8])
	seen[hash]++

	props := map[string]any{
		"module":         f.module,
		"severity":       string(f.severity),
		"resource_type":  f.resourceType,
		"resource_path":  f.resourcePath,
		"web_url":        f.webURL,
		"project_status": f.status,
		"instance":       f.instance,
		"remediation":    f.remediation,
	}
	if s := securitySeverity(f.severity); s != "" {
		props["security-severity"] = s
	}
	if f.original != "" {
		props["original_severity"] = string(f.original)
		props["severity_adjustment"] = audit.SeverityAdjustmentReason(f.original, f.status)
	}
	if len(f.violations) > 0 {
		props["violations"] = f.violations
	}
	for k, v := range f.extra {
		props[k] = v
	}

	return sarifResult{
		RuleID:              f.ruleID,
		RuleIndex:           ruleIndex,
		Level:               sarifLevel(f.severity),
		Rank:                sarifRank(f.severity),
		Message:             sarifMessage{Text: text},
		Locations:           []sarifLocation{loc},
		PartialFingerprints: map[string]string{"primaryLocationLineHash": fmt.Sprintf("%s:%d", hash, seen[hash])},
		Properties:          compactProps(props),
	}
}

func sarifLoc(instance, resourceType, resourcePath string, entity ...string) sarifLocation {
	var segs []string
	for _, s := range strings.Split(strings.Trim(resourcePath, "/"), "/") {
		if s != "" {
			segs = append(segs, url.PathEscape(s))
		}
	}
	for _, s := range entity {
		if s != "" {
			segs = append(segs, url.PathEscape(s))
		}
	}
	uri := strings.Join(segs, "/")
	if uri == "" {
		uri = "unknown"
	}
	kind := "module"
	if resourceType == "group" {
		kind = "namespace"
	}
	loc := sarifLocation{
		PhysicalLocation: &sarifPhysicalLoc{
			ArtifactLocation: sarifArtifactLoc{URI: uri, URIBaseID: sarifBaseIDFor(instance)},
			Region:           &sarifRegion{StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2},
		},
	}
	if resourcePath != "" {
		loc.LogicalLocations = []sarifLogicalLoc{{FullyQualifiedName: audit.Label(instance, resourcePath), Kind: kind}}
	}
	return loc
}

func sarifBaseIDFor(instance string) string {
	if instance == "" {
		return sarifBaseID
	}
	return sarifBaseID + "_" + strings.ToUpper(sarifSlug(instance))
}

// sarifBaseURIs works out each instance's web root from the findings' web
// URLs (".../team/app" minus "team/app"), falling back to an instance's API
// base URL without its /api/v4 suffix.
func sarifBaseURIs(rep *audit.AuditReport) map[string]string {
	bases := map[string]string{}
	try := func(instance, webURL, path string) {
		if _, ok := bases[instance]; ok || webURL == "" || path == "" {
			return
		}
		u, err := url.Parse(webURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return
		}
		p := strings.TrimSuffix(u.Path, "/")
		suffix := "/" + strings.Trim(path, "/")
		if !strings.HasSuffix(p, suffix) {
			return
		}
		p = strings.TrimSuffix(p, suffix)
		p = strings.TrimSuffix(p, "/groups")
		u.Path, u.RawPath, u.RawQuery, u.Fragment = p+"/", "", "", ""
		bases[instance] = u.String()
	}
	for _, f := range rep.UserAccessFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.BotAccessFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.ProtectedBranchFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.ProtectedEnvFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.PipelineRetentionFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.RepositoryFileFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.ProtectedTagFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.DeployKeyFindings {
		try(f.Instance, f.ProjectWebURL, f.ProjectPath)
	}
	for _, f := range rep.DeployTokenFindings {
		try(f.Instance, f.OwnerWebURL, f.OwnerPath)
	}
	for _, f := range rep.AccessTokenFindings {
		if f.TokenType != audit.AccessTokenPersonal {
			try(f.Instance, f.ResourceWebURL, f.ResourcePath)
		}
	}
	for _, f := range rep.GroupSettingFindings {
		try(f.Instance, f.GroupWebURL, f.GroupPath)
	}
	for _, f := range rep.PolicyDriftFindings {
		try(f.Instance, f.ResourceWebURL, f.ResourcePath)
	}
	for _, f := range rep.InstanceUserFindings {
		try(f.Instance, f.WebURL, f.Username)
	}
	for _, e := range rep.AuditErrors {
		try(e.Instance, e.ResourceWebURL, e.ResourcePath)
	}
	for _, inst := range rep.Instances {
		if _, ok := bases[inst.Name]; ok || inst.BaseURL == "" {
			continue
		}
		u, err := url.Parse(inst.BaseURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		p := strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), "/api/v4")
		u.Path, u.RawPath, u.RawQuery, u.Fragment = p+"/", "", "", ""
		bases[inst.Name] = u.String()
	}
	return bases
}

func newSARIFRule(id, module, ruleType string) *sarifReportingDesc {
	info, ok := sarifRules[id]
	if !ok {
		readable := strings.ReplaceAll(sarifSlug(ruleType), "_", " ")
		if module == string(audit.ModulePolicyDrift) {
			info = sarifRuleInfo{
				short: fmt.Sprintf("Live settings differ from the %s policy", ruleType),
				full:  fmt.Sprintf("policy_drift compared the live GitLab settings with the %s policy section and found differences.", ruleType),
				help:  fmt.Sprintf("Run gitlab-fleet-governor run to apply the %s policy, or update the policy if the live settings are intended.", ruleType),
			}
		} else {
			info = sarifRuleInfo{
				short: fmt.Sprintf("%s: %s", module, readable),
				full:  fmt.Sprintf("The %s audit module reported %s.", module, readable),
				help:  "Follow the remediation in each result's message.",
			}
		}
	}
	help := info.help + " Each result's message ends with the remediation for that finding."
	r := &sarifReportingDesc{
		ID:               id,
		Name:             info.name,
		ShortDescription: &sarifMessage{Text: info.short},
		FullDescription:  &sarifMessage{Text: info.full},
		Help:             &sarifMessage{Text: help},
		Properties: map[string]any{
			"tags":      []string{"security", "compliance", "gitlab", module},
			"precision": "very-high",
		},
	}
	return r
}

// sarifSlug turns "Pipeline Retention Disabled" or "INDEFINITE_OWNER_ACCESS"
// into "pipeline_retention_disabled" / "indefinite_owner_access".
func sarifSlug(s string) string {
	var b strings.Builder
	underscore := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			underscore = false
		default:
			if b.Len() > 0 && !underscore {
				b.WriteByte('_')
				underscore = true
			}
		}
	}
	return strings.TrimSuffix(b.String(), "_")
}

func severityRank(s audit.Severity) int {
	switch s {
	case audit.SeverityCritical:
		return 5
	case audit.SeverityHigh:
		return 4
	case audit.SeverityMedium:
		return 3
	case audit.SeverityLow:
		return 2
	case audit.SeverityInfo:
		return 1
	default:
		return 0
	}
}

// sarifLevel maps a severity to a SARIF level.
func sarifLevel(s audit.Severity) string {
	switch s {
	case audit.SeverityCritical, audit.SeverityHigh:
		return "error"
	case audit.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// sarifRank is the result rank (0-100). GitLab reads it before any other
// severity field, so it keeps CRITICAL distinct from HIGH.
func sarifRank(s audit.Severity) float64 {
	switch s {
	case audit.SeverityCritical:
		return 95
	case audit.SeverityHigh:
		return 80
	case audit.SeverityMedium:
		return 55
	case audit.SeverityLow:
		return 25
	default:
		return 5
	}
}

// securitySeverity is the GitHub "security-severity" score for a severity.
// INFO has none.
func securitySeverity(s audit.Severity) string {
	switch s {
	case audit.SeverityCritical:
		return "9.5"
	case audit.SeverityHigh:
		return "8.0"
	case audit.SeverityMedium:
		return "5.5"
	case audit.SeverityLow:
		return "2.5"
	default:
		return ""
	}
}

// compactProps drops empty values so the property bags stay readable.
func compactProps(m map[string]any) map[string]any {
	for k, v := range m {
		switch x := v.(type) {
		case string:
			if x == "" {
				delete(m, k)
			}
		case []string:
			if len(x) == 0 {
				delete(m, k)
			}
		case nil:
			delete(m, k)
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}
