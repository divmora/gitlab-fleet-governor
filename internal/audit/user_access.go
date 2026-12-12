package audit

import (
	"context"
	"fmt"
	"strings"
	"sync"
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

	groupsMu sync.Mutex
	groups   map[groupCacheKey]*groupMembership
}

// maxGroupDepth bounds the walk up a project's ancestor groups. GitLab
// allows at most 20 levels of nesting.
const maxGroupDepth = 20

type groupCacheKey struct {
	baseURL string
	groupID int64
}

// groupMembership holds what the auditor needs to know about one group to
// find the group that grants an inherited project membership.
type groupMembership struct {
	parentID int64
	fullPath string
	// members maps user ID to the access level of the user's direct
	// membership in this group. Nil if the members could not be listed.
	members map[int64]int
}

// memberSource names the group whose membership grants an inherited role.
type memberSource struct {
	groupID   int64
	groupPath string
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

	// 1. Fetch direct project members to distinguish direct vs inherited.
	// Every page is read: a member missed here would be labelled inherited.
	directMap := make(map[int64]struct{})
	directPage := int64(1)
	for {
		opts := &gitlab.ListProjectMembersOptions{
			ListOptions: gitlab.ListOptions{
				Page:    directPage,
				PerPage: 100,
			},
		}
		directMembers, resp, err := client.Members().ListProjectMembers(project.ID, opts, gitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to list direct project members for %d: %w", project.ID, err)
		}
		for _, m := range directMembers {
			if m != nil {
				directMap[m.ID] = struct{}{}
			}
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		directPage = resp.NextPage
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

	// The project's group is looked up only once an inherited member is seen.
	var nsGroupID int64
	nsResolved := false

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
		var src *memberSource
		if isDirect {
			membershipType = "Direct (Project)"
		} else {
			if !nsResolved {
				nsGroupID = a.projectNamespaceGroup(ctx, client, project)
				nsResolved = true
			}
			if nsGroupID != 0 {
				src = a.resolveMemberSource(ctx, client, nsGroupID, m.ID, int(m.AccessLevel))
			}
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
		if src != nil {
			finding.SourceGroupID = src.groupID
			finding.SourceGroupPath = src.groupPath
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
			finding.Remediation = removalTarget(isDirect, src, m.ID) + ", or delete the account if it is no longer needed"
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
				finding.Remediation = "Set an expiration date " + membershipLocation(isDirect, src, m.ID) + ", or grant Owner only for the time it is needed"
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
					finding.Remediation = "Set mandatory expiration date (expires_at <= 90 days) " + membershipLocation(isDirect, src, m.ID)
				}
			} else {
				baseSev = SeverityHigh
				finding.ViolationType = "INDEFINITE_NON_OWNER_ACCESS"
				finding.Details = fmt.Sprintf("Non-owner member %s with %s permissions has indefinite access with no expiration date configured", m.Username, roleName)
				if isBot {
					finding.Remediation = "Set defined expiration on Project/Group Access Tokens"
				} else {
					finding.Remediation = "Set an access expiration date according to enterprise access control policy " + membershipLocation(isDirect, src, m.ID)
				}
			}
		}

		if flagged {
			// De-prioritize archived, inactive, or pending deletion projects
			finding.Severity = AdjustSeverityForProject(baseSev, isArchived, isInactive)
			finding.OriginalSeverity = SeverityBefore(baseSev, finding.Severity)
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

// membershipLocation says where the membership that grants a role lives, and
// how to change its expiry date, for use in remediation text.
func membershipLocation(isDirect bool, src *memberSource, userID int64) string {
	switch {
	case isDirect:
		return "on the project membership via Project Members API (PUT /projects/:id/members/:user_id) or GitLab UI"
	case src != nil:
		return fmt.Sprintf("on the membership in group %s that grants this access, via Group Members API (PUT /groups/%d/members/%d) or GitLab UI", src.groupPath, src.groupID, userID)
	default:
		return "on the parent group membership that grants this access (or on the group the project is shared with), via Group Members API (PUT /groups/:id/members/:user_id) or GitLab UI"
	}
}

// removalTarget says where to remove a membership from, for use in
// remediation text.
func removalTarget(isDirect bool, src *memberSource, userID int64) string {
	switch {
	case isDirect:
		return "Remove the member from the project (DELETE /projects/:id/members/:user_id)"
	case src != nil:
		return fmt.Sprintf("Remove the member from group %s, which grants this access (DELETE /groups/%d/members/%d)", src.groupPath, src.groupID, userID)
	default:
		return "Remove the member from the parent group that grants this access, or from the group the project is shared with (DELETE /groups/:id/members/:user_id)"
	}
}

// projectNamespaceGroup returns the ID of the group the project lives in, or
// 0 if the project is in a user namespace or the group cannot be found.
func (a *UserAccessAuditor) projectNamespaceGroup(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) int64 {
	if project.Raw != nil && project.Raw.Namespace != nil {
		ns := project.Raw.Namespace
		if ns.Kind != "" && ns.Kind != "group" {
			return 0
		}
		if ns.ID != 0 {
			return ns.ID
		}
	}
	if project.NamespaceFullPath == "" || client.Groups() == nil {
		return 0
	}
	g, _, err := client.Groups().GetGroup(project.NamespaceFullPath, nil, gitlab.WithContext(ctx))
	if err != nil || g == nil {
		return 0
	}
	return g.ID
}

// resolveMemberSource walks up from the project's group and returns the
// nearest ancestor group in which the user is a direct member with the same
// access level as their effective project role. If no group matches the
// level, it returns the nearest group the user is a direct member of. It
// returns nil if no ancestor group holds the membership, for example when
// the access comes from a group the project is shared with.
func (a *UserAccessAuditor) resolveMemberSource(ctx context.Context, client gl.GitLabClient, startGroupID, userID int64, level int) *memberSource {
	var nearest *memberSource
	id := startGroupID
	for depth := 0; id != 0 && depth < maxGroupDepth; depth++ {
		g := a.groupInfo(ctx, client, id)
		if g == nil {
			break
		}
		if lvl, ok := g.members[userID]; ok {
			src := &memberSource{groupID: id, groupPath: g.fullPath}
			if lvl == level {
				return src
			}
			if nearest == nil {
				nearest = src
			}
		}
		id = g.parentID
	}
	return nearest
}

// groupInfo returns the parent, path and direct members of a group, cached
// per GitLab instance for the life of the auditor. It returns nil if the
// group cannot be read.
func (a *UserAccessAuditor) groupInfo(ctx context.Context, client gl.GitLabClient, groupID int64) *groupMembership {
	key := groupCacheKey{baseURL: client.BaseURL(), groupID: groupID}
	a.groupsMu.Lock()
	if g, ok := a.groups[key]; ok {
		a.groupsMu.Unlock()
		return g
	}
	a.groupsMu.Unlock()

	g := a.fetchGroup(ctx, client, groupID)

	a.groupsMu.Lock()
	defer a.groupsMu.Unlock()
	if a.groups == nil {
		a.groups = make(map[groupCacheKey]*groupMembership)
	}
	if existing, ok := a.groups[key]; ok {
		return existing
	}
	a.groups[key] = g
	return g
}

func (a *UserAccessAuditor) fetchGroup(ctx context.Context, client gl.GitLabClient, groupID int64) *groupMembership {
	if client.Groups() == nil || client.Members() == nil {
		return nil
	}
	group, _, err := client.Groups().GetGroup(groupID, nil, gitlab.WithContext(ctx))
	if err != nil || group == nil {
		return nil
	}
	g := &groupMembership{parentID: group.ParentID, fullPath: group.FullPath}
	if g.fullPath == "" {
		g.fullPath = group.Path
	}

	members := make(map[int64]int)
	page := int64(1)
	for {
		opts := &gitlab.ListGroupMembersOptions{ListOptions: gitlab.ListOptions{Page: page, PerPage: 100}}
		list, resp, err := client.Members().ListGroupMembers(groupID, opts, gitlab.WithContext(ctx))
		if err != nil {
			// Keep the parent link so the walk can go on past this group.
			return g
		}
		for _, m := range list {
			if m != nil {
				members[m.ID] = int(m.AccessLevel)
			}
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}
	g.members = members
	return g
}
