package audit

import (
	"context"
	"fmt"
	"strings"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/discovery"
	gl "github.com/divmora/gitlab-fleet-governor/internal/gitlab"
)

// CodeOwnersPaths lists the locations GitLab reads a CODEOWNERS file from, in
// the order it checks them.
var CodeOwnersPaths = []string{"CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS"}

// ProtectedBranchesAuditor audits project branch protection configurations.
type ProtectedBranchesAuditor struct {
	registry *UserRegistry
	rules    []config.ProtectedBranchRuleConfig
}

// NewProtectedBranchesAuditor instantiates a new protected branches auditor.
func NewProtectedBranchesAuditor(registry ...*UserRegistry) *ProtectedBranchesAuditor {
	var reg *UserRegistry
	if len(registry) > 0 {
		reg = registry[0]
	}
	return &ProtectedBranchesAuditor{registry: reg}
}

// SetUserRegistry binds a UserRegistry to the auditor.
func (a *ProtectedBranchesAuditor) SetUserRegistry(r *UserRegistry) {
	a.registry = r
}

// SetProtectedBranchesPolicy binds the policy's protected_branches rules. A
// rule that sets code_owner_approval_required decides whether the code owner
// check applies to the branches it covers.
func (a *ProtectedBranchesAuditor) SetProtectedBranchesPolicy(rules []config.ProtectedBranchRuleConfig) {
	a.rules = rules
}

// codeOwnerPolicy returns the policy's code_owner_approval_required value for
// a protected branch rule, or nil when no policy rule sets it. An exact name
// match wins over a wildcard match.
func (a *ProtectedBranchesAuditor) codeOwnerPolicy(branch string) *bool {
	var wildcard *bool
	for i := range a.rules {
		r := &a.rules[i]
		if r.CodeOwnerApprovalRequired == nil {
			continue
		}
		if r.Name == branch {
			return r.CodeOwnerApprovalRequired
		}
		if wildcard == nil && MatchesBranchPattern(r.Name, branch) {
			wildcard = r.CodeOwnerApprovalRequired
		}
	}
	return wildcard
}

// hasCodeOwnersFile reports whether ref has a CODEOWNERS file in any location
// GitLab reads. It returns nil when that cannot be determined, for example
// when the token cannot read the repository.
func hasCodeOwnersFile(ctx context.Context, client gl.GitLabClient, projectID int64, ref string) *bool {
	found := false
	if ref == "" {
		return &found
	}
	for _, p := range CodeOwnersPaths {
		_, resp, err := client.RepositoryFiles().GetRawFile(projectID, p, &gitlab.GetRawFileOptions{Ref: new(ref)}, gitlab.WithContext(ctx))
		if err == nil {
			found = true
			return &found
		}
		if resp == nil || resp.StatusCode != 404 {
			return nil
		}
	}
	return &found
}

// Name returns the module identifier.
func (a *ProtectedBranchesAuditor) Name() string {
	return string(ModuleProtectedBranches)
}

// AuditProject inspects branch protection rules across a project.
func (a *ProtectedBranchesAuditor) AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]ProtectedBranchFinding, error) {
	if client == nil || project == nil {
		return nil, nil
	}

	// Project active/archived/inactive/pending deletion state
	var lastAct *time.Time
	isMarked := project.IsPendingDeletion()
	if project.Raw != nil {
		lastAct = project.Raw.LastActivityAt
	}
	projState, isArchived, isInactive := EvaluateProjectLifecycle(project.Archived, isMarked, lastAct)

	// 1. Fetch all protected branches
	var allBranches []*gitlab.ProtectedBranch
	page := int64(1)
	for {
		opts := &gitlab.ListProtectedBranchesOptions{
			ListOptions: gitlab.ListOptions{
				Page:    page,
				PerPage: 100,
			},
		}
		branches, resp, err := client.ProtectedBranches().ListProtectedBranches(project.ID, opts, gitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to list protected branches for project %d: %w", project.ID, err)
		}
		allBranches = append(allBranches, branches...)
		if resp == nil || resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	webURL := ""
	if project.Raw != nil {
		webURL = project.Raw.WebURL
	}
	if webURL == "" {
		webURL = fmt.Sprintf("%s/%s", strings.TrimSuffix(strings.TrimSuffix(client.BaseURL(), "/api/v4"), "/"), project.PathWithNamespace)
	}

	// An empty default_branch means the repository has no commits yet. Only then
	// fall back to the conventional main/master names.
	defaultBranch := project.DefaultBranch
	defaultCandidates := []string{defaultBranch}
	if defaultBranch == "" {
		defaultBranch = "main"
		defaultCandidates = []string{"main", "master"}
	}

	findings := make([]ProtectedBranchFinding, 0)
	defaultBranchFound := false

	// CODEOWNERS lookups are cached per ref. A wildcard rule is checked
	// against the default branch, the usual merge request target.
	codeOwnersByRef := make(map[string]*bool)
	codeOwnersOn := func(ref string) *bool {
		if v, ok := codeOwnersByRef[ref]; ok {
			return v
		}
		v := hasCodeOwnersFile(ctx, client, project.ID, ref)
		codeOwnersByRef[ref] = v
		return v
	}

	for _, b := range allBranches {
		if b == nil {
			continue
		}

		isDefault := false
		for _, candidate := range defaultCandidates {
			if MatchesBranchPattern(b.Name, candidate) {
				isDefault = true
				break
			}
		}
		if isDefault {
			defaultBranchFound = true
		}

		pushSummary, directUsers, directGroups := summarizeBranchAccessLevels(ctx, b.PushAccessLevels, a.registry)
		mergeSummary, _, _ := summarizeBranchAccessLevels(ctx, b.MergeAccessLevels, a.registry)

		var violations []string
		var remediations []string
		severity := SeverityPass

		// 1. Force Push Enabled Check
		if b.AllowForcePush {
			violations = append(violations, "Force push is enabled (allow_force_push = true)")
			remediations = append(remediations, "Set allow_force_push: false")
			severity = SeverityCritical
		}

		// 2. Direct User Push Grants Check
		if len(directUsers) > 0 {
			violations = append(violations, fmt.Sprintf("Direct user push access granted to: %s", strings.Join(directUsers, ", ")))
			remediations = append(remediations, "Remove individual user push grants; use role access tiers")
			if severity != SeverityCritical {
				severity = SeverityHigh
			}
		}

		// 3. Absent Code Owner Approval Requirements Check. The setting only
		// has an effect when the branch has a CODEOWNERS file, so without one
		// it is reported as INFO unless the policy requires it.
		var codeOwnersPresent *bool
		codeOwnersNote := ""
		policyRequires := a.codeOwnerPolicy(b.Name)
		if !b.CodeOwnerApprovalRequired && (policyRequires == nil || *policyRequires) {
			ref := b.Name
			if strings.Contains(ref, "*") {
				ref = project.DefaultBranch
			}
			codeOwnersPresent = codeOwnersOn(ref)
			switch {
			case policyRequires != nil:
				violations = append(violations, "Code Owner approval is disabled (code_owner_approval_required = false) but the policy requires it")
				if codeOwnersPresent != nil && !*codeOwnersPresent {
					remediations = append(remediations, "Enable code_owner_approval_required: true and add a CODEOWNERS file")
				} else {
					remediations = append(remediations, "Enable code_owner_approval_required: true")
				}
				if severity != SeverityCritical {
					severity = SeverityHigh
				}
			case codeOwnersPresent != nil && !*codeOwnersPresent:
				codeOwnersNote = "No CODEOWNERS file; code owner approval has no effect"
			default:
				violations = append(violations, "Code Owner approval is disabled (code_owner_approval_required = false)")
				remediations = append(remediations, "Enable code_owner_approval_required: true")
				if severity != SeverityCritical {
					severity = SeverityHigh
				}
			}
		}

		// 4. Unrestricted Push Permissions Check
		for _, access := range b.PushAccessLevels {
			if access != nil && access.AccessLevel == gitlab.DeveloperPermissions && access.UserID == 0 && access.GroupID == 0 {
				violations = append(violations, "Unrestricted push access: all Developers permitted to push directly to protected branch")
				remediations = append(remediations, "Restrict push access to Maintainers or Merge Requests only")
				if severity != SeverityCritical && severity != SeverityHigh {
					severity = SeverityMedium
				}
			}
		}

		details := "Branch protection meets all security baselines"
		remediation := "No action required"
		if len(violations) > 0 {
			details = strings.Join(violations, "; ")
			remediation = strings.Join(remediations, "; ")
		}
		if codeOwnersNote != "" {
			if len(violations) > 0 {
				details = fmt.Sprintf("%s; %s", details, codeOwnersNote)
			} else {
				details = codeOwnersNote
				severity = SeverityInfo
				remediation = "Add a CODEOWNERS file (CODEOWNERS, docs/CODEOWNERS or .gitlab/CODEOWNERS), then enable code_owner_approval_required: true"
			}
		}

		// De-prioritize archived, inactive, or pending deletion projects
		baseSeverity := severity
		severity = AdjustSeverityForProject(severity, isArchived, isInactive)
		if isMarked {
			details = fmt.Sprintf("[PENDING DELETION] %s", details)
			remediation = "Repository is scheduled for deletion; verify impending purge"
		} else if isArchived {
			details = fmt.Sprintf("[ARCHIVED PROJECT] %s", details)
			remediation = "Repository is archived; confirm branch protection baselines or maintain read-only state"
		} else if isInactive {
			details = fmt.Sprintf("[%s] %s", projState, details)
		}

		findings = append(findings, ProtectedBranchFinding{
			ProjectID:                 project.ID,
			ProjectName:               project.Name,
			ProjectPath:               project.PathWithNamespace,
			ProjectWebURL:             webURL,
			ProjectStatus:             projState,
			BranchName:                b.Name,
			IsDefaultBranch:           isDefault,
			IsProtected:               true,
			AllowForcePush:            b.AllowForcePush,
			CodeOwnerApprovalRequired: b.CodeOwnerApprovalRequired,
			CodeOwnersFilePresent:     codeOwnersPresent,
			PushAccessLevelsSummary:   pushSummary,
			MergeAccessLevelsSummary:  mergeSummary,
			DirectUserPushGrants:      directUsers,
			DirectGroupPushGrants:     directGroups,
			Severity:                  severity,
			OriginalSeverity:          SeverityBefore(baseSeverity, severity),
			Violations:                violations,
			Details:                   details,
			Remediation:               remediation,
		})
	}

	// Flag if the project's default branch has no branch protection configured
	if !defaultBranchFound {
		defSev := AdjustSeverityForProject(SeverityCritical, isArchived, isInactive)
		details := fmt.Sprintf("Default branch '%s' has zero branch protection rules configured", defaultBranch)
		remediation := fmt.Sprintf("Protect default branch '%s': configure push_access_level=40, merge_access_level=40, code_owner_approval_required=true", defaultBranch)
		if isMarked {
			details = fmt.Sprintf("[PENDING DELETION] %s", details)
			remediation = "Repository is scheduled for deletion; verify impending purge"
		} else if isArchived {
			details = fmt.Sprintf("[ARCHIVED PROJECT] %s", details)
			remediation = "Repository is archived; verify branch rules"
		} else if isInactive {
			details = fmt.Sprintf("[%s] %s", projState, details)
		}

		findings = append(findings, ProtectedBranchFinding{
			ProjectID:        project.ID,
			ProjectName:      project.Name,
			ProjectPath:      project.PathWithNamespace,
			ProjectWebURL:    webURL,
			ProjectStatus:    projState,
			BranchName:       defaultBranch,
			IsDefaultBranch:  true,
			IsProtected:      false,
			Severity:         defSev,
			OriginalSeverity: SeverityBefore(SeverityCritical, defSev),
			Violations:       []string{"Default branch is completely unprotected"},
			Details:          details,
			Remediation:      remediation,
		})
	}

	return findings, nil
}

func summarizeBranchAccessLevels(ctx context.Context, descs []*gitlab.BranchAccessDescription, reg *UserRegistry) (summary string, directUsers []string, directGroups []string) {
	if len(descs) == 0 {
		return "No access configured", nil, nil
	}

	parts := make([]string, 0, len(descs))
	for _, d := range descs {
		if d == nil {
			continue
		}
		if d.UserID > 0 {
			var uStr string
			if reg != nil {
				uStr = reg.FormatUser(ctx, d.UserID)
			} else {
				uStr = fmt.Sprintf("User ID %d", d.UserID)
			}
			directUsers = append(directUsers, uStr)
			parts = append(parts, uStr)
		} else if d.GroupID > 0 {
			gStr := fmt.Sprintf("Group ID %d", d.GroupID)
			directGroups = append(directGroups, gStr)
			parts = append(parts, gStr)
		} else if d.DeployKeyID > 0 {
			parts = append(parts, fmt.Sprintf("DeployKey %d", d.DeployKeyID))
		} else {
			parts = append(parts, AccessLevelToName(int(d.AccessLevel)))
		}
	}

	return strings.Join(parts, ", "), directUsers, directGroups
}

// MatchesBranchPattern reports whether a protected branch rule name covers
// branch, using GitLab's wildcard semantics: '*' matches any sequence of
// characters (including '/'), every other character matches itself, and the
// match is case-sensitive and anchored at both ends.
func MatchesBranchPattern(pattern, branch string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == branch
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(branch, parts[0]) {
		return false
	}
	rest := branch[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		idx := strings.Index(rest, part)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(part):]
	}
	return len(rest) >= len(last) && strings.HasSuffix(rest, last)
}
