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

// UserAccessAuditor audits project member permissions and expiration dates.
type UserAccessAuditor struct {
	registry   *UserRegistry
	classifier *BotClassifier
	policy     *config.MembersConfig
}

// inactiveAccountStates are GitLab user states in which the account can no
// longer sign in. Members in these states still hold their project and group
// roles, which come back if the account is unblocked or reactivated.
var inactiveAccountStates = map[string]struct{}{
	"blocked":      {},
	"deactivated":  {},
	"ldap_blocked": {},
	"banned":       {},
}

// IsInactiveAccountState reports whether a GitLab user state means the
// account is blocked, deactivated or banned.
func IsInactiveAccountState(state string) bool {
	_, ok := inactiveAccountStates[strings.ToLower(strings.TrimSpace(state))]
	return ok
}

// NewUserAccessAuditor instantiates a new user access audit module.
func NewUserAccessAuditor(registry ...*UserRegistry) *UserAccessAuditor {
	var reg *UserRegistry
	if len(registry) > 0 {
		reg = registry[0]
	}
	return &UserAccessAuditor{registry: reg}
}

// SetUserRegistry binds a UserRegistry to the auditor.
func (a *UserAccessAuditor) SetUserRegistry(r *UserRegistry) {
	a.registry = r
}

// SetClassifier sets the BotClassifier used for account classification.
func (a *UserAccessAuditor) SetClassifier(c *BotClassifier) {
	a.classifier = c
}

// SetMembersPolicy sets the members policy, which controls whether Owners
// also need an expiration date (members.owners_require_expiry).
func (a *UserAccessAuditor) SetMembersPolicy(p *config.MembersConfig) {
	a.policy = p
}

func (a *UserAccessAuditor) ownersRequireExpiry() bool {
	return a.policy != nil && a.policy.OwnersRequireExpiry != nil && *a.policy.OwnersRequireExpiry
}

// Name returns the module identifier.
func (a *UserAccessAuditor) Name() string {
	return string(ModuleUserAccess)
}

// AuditProject audits all direct and inherited members of a project.
func (a *UserAccessAuditor) AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]UserAccessFinding, error) {
	if client == nil || project == nil {
		return nil, nil
	}

	// Determine project active/archived/inactive/pending deletion status
	var lastAct *time.Time
	isMarked := project.IsPendingDeletion()
	if project.Raw != nil {
		lastAct = project.Raw.LastActivityAt
	}
	projState, isArchived, isInactive := EvaluateProjectLifecycle(project.Archived, isMarked, lastAct)

	// 1. Fetch direct project members to distinguish direct vs inherited
	directMembers, _, err := client.Members().ListProjectMembers(project.ID, &gitlab.ListProjectMembersOptions{
		ListOptions: gitlab.ListOptions{PerPage: 100},
	}, gitlab.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("failed to list direct project members for %d: %w", project.ID, err)
	}

	directMap := make(map[int64]struct{})
	for _, m := range directMembers {
		if m != nil {
			directMap[m.ID] = struct{}{}
		}
	}

	// 2. Fetch all members (both direct and inherited from parent groups)
	var allMembers []*gitlab.ProjectMember
	page := int64(1)
	for {
		opts := &gitlab.ListProjectMembersOptions{
			ListOptions: gitlab.ListOptions{
				Page:    page,
				PerPage: 100,
			},
		}
		members, resp, err := client.Members().ListAllProjectMembers(project.ID, opts, gitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to list all project members for %d: %w", project.ID, err)
		}
		allMembers = append(allMembers, members...)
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

	findings := make([]UserAccessFinding, 0, len(allMembers))

	for _, m := range allMembers {
		if m == nil {
			continue
		}

		// Register in fleet-wide user directory
		if a.registry != nil {
			a.registry.Register(m.ID, m.Username, m.Name, m.Email, m.State, m.WebURL, project.PathWithNamespace)
		}

		_, isDirect := directMap[m.ID]
		membershipType := "Inherited (Group)"
		if isDirect {
			membershipType = "Direct (Project)"
		}

		var isBot bool
		if a.classifier != nil {
			isBot = a.classifier.IsBot(m.ID, m.Username, m.Name, m.Email)
		} else {
			isBot = IsBotOrServiceAccount(m.Username, m.Name)
		}
		accountType := "Human"
		if isBot {
			accountType = "Service Account / Bot"
		}

		level := int(m.AccessLevel)
		roleName := AccessLevelToName(level)

		hasExpiration := m.ExpiresAt != nil && m.ExpiresAt.String() != ""
		expStr := ""
		if hasExpiration {
			expStr = m.ExpiresAt.String()
		}

		finding := UserAccessFinding{
			ProjectID:      project.ID,
			ProjectName:    project.Name,
			ProjectPath:    project.PathWithNamespace,
			ProjectWebURL:  webURL,
			ProjectStatus:  projState,
			UserID:         m.ID,
			Username:       m.Username,
			Name:           m.Name,
			Email:          m.Email,
			UserState:      m.State,
			AccessLevel:    level,
			AccessRoleName: roleName,
			IsDirect:       isDirect,
			MembershipType: membershipType,
			IsBot:          isBot,
			AccountType:    accountType,
			ExpiresAt:      expStr,
			HasExpiration:  hasExpiration,
			Severity:       SeverityPass,
			ViolationType:  "COMPLIANT",
			Details:        "Member has compliant access configuration",
			Remediation:    "No action required",
		}

		isOwner := level >= int(gitlab.OwnerPermissions)

		var baseSev Severity
		flagged := false
		switch {
		case IsInactiveAccountState(m.State):
			// Security Risk Evaluation: blocked, deactivated or banned accounts
			// that still hold a role, at any level including Owner.
			flagged = true
			baseSev = SeverityHigh
			if level >= int(gitlab.MaintainerPermissions) {
				baseSev = SeverityCritical
			}
			finding.ViolationType = "INACTIVE_ACCOUNT_RETAINS_ACCESS"
			finding.Details = fmt.Sprintf("Account %s is %s but still holds %s access", m.Username, strings.ToLower(m.State), roleName)
			if isDirect {
				finding.Remediation = "Remove the member from the project (DELETE /projects/:id/members/:user_id), or delete the account if it is no longer needed"
			} else {
				finding.Remediation = "Remove the member from the parent group that grants this access (DELETE /groups/:id/members/:user_id), or delete the account if it is no longer needed"
			}
		case isOwner && !hasExpiration && a.ownersRequireExpiry():
			// Security Risk Evaluation: Owners with indefinite access, only
			// when the policy sets members.owners_require_expiry.
			flagged = true
			baseSev = SeverityCritical
			finding.ViolationType = "INDEFINITE_OWNER_ACCESS"
			finding.Details = fmt.Sprintf("Owner %s has indefinite access with no expiration date configured", m.Username)
			if isBot {
				finding.Remediation = "Rotate bot token periodically and set explicit expiration on Project/Group Access Tokens (max 365 days)"
			} else {
				finding.Remediation = "Set an expiration date on the Owner membership, or grant Owner only for the time it is needed"
			}
		case !isOwner && !hasExpiration:
			// Security Risk Evaluation: Non-owner members with indefinite access
			flagged = true
			if level >= int(gitlab.MaintainerPermissions) {
				baseSev = SeverityCritical
				finding.ViolationType = "INDEFINITE_MAINTAINER_ACCESS"
				finding.Details = fmt.Sprintf("High-privilege Maintainer %s (%s) has indefinite access with no expiration date configured", m.Username, roleName)
				if isBot {
					finding.Remediation = "Rotate bot token periodically and set explicit expiration on Project/Group Access Tokens (max 365 days)"
				} else {
					finding.Remediation = "Set mandatory expiration date (expires_at <= 90 days) via Project Members API (PUT /projects/:id/members/:user_id) or GitLab UI"
				}
			} else {
				baseSev = SeverityHigh
				finding.ViolationType = "INDEFINITE_NON_OWNER_ACCESS"
				finding.Details = fmt.Sprintf("Non-owner member %s with %s permissions has indefinite access with no expiration date configured", m.Username, roleName)
				if isBot {
					finding.Remediation = "Set defined expiration on Project/Group Access Tokens"
				} else {
					finding.Remediation = "Enforce access expiration date according to enterprise access control policy"
				}
			}
		}

		if flagged {
			// De-prioritize archived, inactive, or pending deletion projects
			finding.Severity = AdjustSeverityForProject(baseSev, isArchived, isInactive)
			if isMarked {
				finding.Details = fmt.Sprintf("[PENDING DELETION] %s", finding.Details)
				finding.Remediation = "Repository is scheduled for deletion; verify impending purge or confirm access revocation"
			} else if isArchived {
				finding.Details = fmt.Sprintf("[ARCHIVED PROJECT] %s", finding.Details)
				finding.Remediation = "Repository is archived; confirm access revocation or maintain read-only state"
			} else if isInactive {
				finding.Details = fmt.Sprintf("[%s] %s", projState, finding.Details)
			}
		}

		findings = append(findings, finding)
	}

	return findings, nil
}
