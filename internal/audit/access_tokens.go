package audit

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/discovery"
	gl "github.com/divmora/gitlab-fleet-governor/internal/gitlab"
)

// Access token types reported by the access_tokens module.
const (
	AccessTokenPersonal = "personal"
	AccessTokenProject  = "project"
	AccessTokenGroup    = "group"
)

// Defaults used when the policy sets no access_tokens value.
const (
	DefaultAccessTokenMaxUnusedDays      = 90
	DefaultAccessTokenExpiringWithinDays = 14
)

// privilegedTokenScopes act as other users or with administrator rights.
var privilegedTokenScopes = map[string]bool{"sudo": true, "admin_mode": true}

// writeAccessTokenScopes are access token scopes that can change data.
var writeAccessTokenScopes = map[string]bool{
	"api":                    true,
	"write_repository":       true,
	"write_registry":         true,
	"write_virtual_registry": true,
	"create_runner":          true,
	"manage_runner":          true,
}

// resourceBotUsername matches the bot users GitLab creates for project and
// group access tokens. Their tokens also appear in the administrator's
// personal token list.
var resourceBotUsername = regexp.MustCompile(`^(project|group)_\d+_bot(_|$)`)

// AccessTokensAuditor audits personal, project and group access tokens.
// It only reads: tokens are never rotated or revoked.
type AccessTokensAuditor struct {
	now func() time.Time

	mu   sync.Mutex
	seen map[int64]bool // project and group token IDs, left out of the personal list
}

// NewAccessTokensAuditor instantiates a new access tokens auditor.
func NewAccessTokensAuditor() *AccessTokensAuditor {
	return &AccessTokensAuditor{now: time.Now, seen: map[int64]bool{}}
}

// Name returns the module identifier.
func (a *AccessTokensAuditor) Name() string { return string(ModuleAccessTokens) }

func (a *AccessTokensAuditor) markSeen(id int64) {
	a.mu.Lock()
	a.seen[id] = true
	a.mu.Unlock()
}

func (a *AccessTokensAuditor) wasSeen(id int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seen[id]
}

// AuditProject audits the project's active access tokens.
func (a *AccessTokensAuditor) AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject, cfg *config.PolicyConfig) ([]AccessTokenFinding, error) {
	if client == nil || project == nil || client.ProjectAccessTokens() == nil {
		return nil, nil
	}
	var tokens []*gitlab.ProjectAccessToken
	page := int64(1)
	for {
		batch, resp, err := client.ProjectAccessTokens().ListProjectAccessTokens(project.ID, &gitlab.ListProjectAccessTokensOptions{
			ListOptions: gitlab.ListOptions{Page: page, PerPage: 100},
			State:       new("active"),
		}, gitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to list access tokens for project %d: %w", project.ID, err)
		}
		tokens = append(tokens, batch...)
		if resp == nil || resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	webURL, state, archived, inactive := projectContext(client, project)
	findings := make([]AccessTokenFinding, 0, len(tokens))
	for _, t := range tokens {
		if t == nil {
			continue
		}
		a.markSeen(t.ID)
		pat := gitlab.PersonalAccessToken(t.PersonalAccessToken)
		f, ok := a.evaluate(&pat, cfg)
		if !ok {
			continue
		}
		f.TokenType = AccessTokenProject
		f.ResourceID, f.ResourcePath, f.ResourceWebURL, f.ProjectStatus = project.ID, project.PathWithNamespace, webURL, state
		f.AccessLevel, f.AccessRoleName = int(t.AccessLevel), AccessLevelToName(int(t.AccessLevel))
		base := f.Severity
		f.Severity = AdjustSeverityForProject(base, archived, inactive)
		f.OriginalSeverity = SeverityBefore(base, f.Severity)
		findings = append(findings, f)
	}
	return findings, nil
}

// AuditGroup audits the group's active access tokens.
func (a *AccessTokensAuditor) AuditGroup(ctx context.Context, client gl.GitLabClient, group *discovery.TargetGroup, cfg *config.PolicyConfig) ([]AccessTokenFinding, error) {
	if client == nil || group == nil || client.GroupAccessTokens() == nil {
		return nil, nil
	}
	active := gitlab.AccessTokenStateActive
	var tokens []*gitlab.GroupAccessToken
	page := int64(1)
	for {
		batch, resp, err := client.GroupAccessTokens().ListGroupAccessTokens(group.ID, &gitlab.ListGroupAccessTokensOptions{
			ListOptions: gitlab.ListOptions{Page: page, PerPage: 100},
			State:       &active,
		}, gitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to list access tokens for group %d: %w", group.ID, err)
		}
		tokens = append(tokens, batch...)
		if resp == nil || resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	webURL := groupWebURL(client, group)
	findings := make([]AccessTokenFinding, 0, len(tokens))
	for _, t := range tokens {
		if t == nil {
			continue
		}
		a.markSeen(t.ID)
		pat := gitlab.PersonalAccessToken(t.PersonalAccessToken)
		f, ok := a.evaluate(&pat, cfg)
		if !ok {
			continue
		}
		f.TokenType = AccessTokenGroup
		f.ResourceID, f.ResourcePath, f.ResourceWebURL = group.ID, group.FullPath, webURL
		f.AccessLevel, f.AccessRoleName = int(t.AccessLevel), AccessLevelToName(int(t.AccessLevel))
		findings = append(findings, f)
	}
	return findings, nil
}

// ErrPersonalTokensNotChecked is returned by AuditPersonal when GitLab does
// not let the audit token list every user's personal access tokens.
type ErrPersonalTokensNotChecked struct{ Reason string }

func (e *ErrPersonalTokensNotChecked) Error() string { return e.Reason }

// AuditPersonal audits the active personal access tokens of every user on
// the instance. It needs an administrator token: without one GitLab lists
// only the caller's own tokens, so the check is reported as not checked
// instead of passing. Call it after the project and group audits, so that
// project and group access tokens (which GitLab also lists here, owned by
// their bot users) are not reported twice.
func (a *AccessTokensAuditor) AuditPersonal(ctx context.Context, client gl.GitLabClient, isAdmin bool, cfg *config.PolicyConfig) ([]AccessTokenFinding, error) {
	if client == nil || client.PersonalAccessTokens() == nil {
		return nil, nil
	}
	if !isAdmin {
		return nil, &ErrPersonalTokensNotChecked{Reason: "needs an administrator token: GitLab lists only the caller's own personal access tokens otherwise"}
	}
	var tokens []*gitlab.PersonalAccessToken
	page := int64(1)
	for {
		batch, resp, err := client.PersonalAccessTokens().ListPersonalAccessTokens(&gitlab.ListPersonalAccessTokensOptions{
			ListOptions: gitlab.ListOptions{Page: page, PerPage: 100},
			State:       new("active"),
		}, gitlab.WithContext(ctx))
		if err != nil {
			if gitlab.HasStatusCode(err, http.StatusForbidden) || gitlab.HasStatusCode(err, http.StatusUnauthorized) {
				return nil, &ErrPersonalTokensNotChecked{Reason: "GitLab refused to list personal access tokens: " + err.Error()}
			}
			return nil, fmt.Errorf("failed to list personal access tokens: %w", err)
		}
		tokens = append(tokens, batch...)
		if resp == nil || resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	users := map[int64]*gitlab.User{}
	lookup := func(id int64) *gitlab.User {
		if u, ok := users[id]; ok {
			return u
		}
		var u *gitlab.User
		if client.Users() != nil {
			u, _, _ = client.Users().GetUser(id, &gitlab.GetUserOptions{}, gitlab.WithContext(ctx))
		}
		users[id] = u
		return u
	}

	findings := make([]AccessTokenFinding, 0, len(tokens))
	for _, t := range tokens {
		if t == nil || a.wasSeen(t.ID) {
			continue
		}
		u := lookup(t.UserID)
		if u != nil && u.Bot && resourceBotUsername.MatchString(u.Username) {
			// A project or group access token outside the audited fleet.
			continue
		}
		f, ok := a.evaluate(t, cfg)
		if !ok {
			continue
		}
		f.TokenType = AccessTokenPersonal
		if u != nil {
			f.Username, f.UserState, f.UserWebURL = u.Username, u.State, u.WebURL
		}
		findings = append(findings, f)
	}
	return findings, nil
}

// evaluate applies the baseline rules and the policy's access_tokens rules
// to one token. It returns false for tokens that are revoked or inactive.
func (a *AccessTokensAuditor) evaluate(t *gitlab.PersonalAccessToken, cfg *config.PolicyConfig) (AccessTokenFinding, bool) {
	if t.Revoked || !t.Active {
		return AccessTokenFinding{}, false
	}
	var policy *config.AccessTokensConfig
	if cfg != nil {
		policy = cfg.Policies.AccessTokens
	}
	allowed := map[string]bool{}
	requireExpiry := true
	maxUnused := DefaultAccessTokenMaxUnusedDays
	expiringWithin := DefaultAccessTokenExpiringWithinDays
	var maxExpiration *int
	if policy != nil {
		for _, s := range policy.AllowedScopes {
			allowed[s] = true
		}
		if policy.RequireExpiresAt != nil {
			requireExpiry = *policy.RequireExpiresAt
		}
		if policy.MaxUnusedDays != nil {
			maxUnused = *policy.MaxUnusedDays
		}
		if policy.ExpiringWithinDays != nil {
			expiringWithin = *policy.ExpiringWithinDays
		}
		maxExpiration = policy.MaxExpirationDays
	}
	now := a.now()

	severity := SeverityPass
	var violations, fixes []string
	add := func(sev Severity, violation, fix string) {
		severity = worst(severity, sev)
		violations = append(violations, violation)
		fixes = append(fixes, fix)
	}

	scopes := append([]string(nil), t.Scopes...)
	sort.Strings(scopes)
	var privileged, notAllowed, write []string
	for _, s := range scopes {
		if privilegedTokenScopes[s] {
			privileged = append(privileged, s)
		}
		switch {
		case len(allowed) > 0 && !allowed[s]:
			notAllowed = append(notAllowed, s)
		case len(allowed) == 0 && writeAccessTokenScopes[s]:
			write = append(write, s)
		}
	}
	if len(privileged) > 0 {
		add(SeverityHigh, "Token has administrator scopes: "+strings.Join(privileged, ", "),
			"Replace the token with one without sudo or admin_mode unless it must act as other users or as an administrator")
	}
	if len(notAllowed) > 0 {
		add(SeverityHigh, "Scopes not allowed by policy: "+strings.Join(notAllowed, ", "),
			"Replace the token with one limited to access_tokens.allowed_scopes")
	}
	if len(write) > 0 {
		add(SeverityMedium, "Token has api or write scopes: "+strings.Join(write, ", "),
			"Use read-only scopes (read_api, read_repository) unless the token must write; set access_tokens.allowed_scopes to make this explicit")
	}

	expires := ""
	if t.ExpiresAt != nil {
		exp := time.Time(*t.ExpiresAt)
		expires = exp.Format(time.DateOnly)
		days := daysUntil(now, exp)
		switch {
		case maxExpiration != nil && days > *maxExpiration:
			add(SeverityLow, fmt.Sprintf("Token expires %s, more than %d days from now", expires, *maxExpiration),
				"Replace it with a shorter-lived token")
		case expiringWithin > 0 && days <= expiringWithin:
			add(SeverityLow, fmt.Sprintf("Token expires %s, in %d days", expires, max(days, 0)),
				"Rotate the token before it expires and update the places that use it")
		}
	} else if requireExpiry {
		add(SeverityMedium, "Token never expires", "Replace it with a token that has an expiry date")
	}

	created, lastUsed := "", ""
	if t.CreatedAt != nil {
		created = t.CreatedAt.Format(time.DateOnly)
	}
	if t.LastUsedAt != nil {
		lastUsed = t.LastUsedAt.Format(time.DateOnly)
	}
	if maxUnused > 0 {
		switch {
		case t.LastUsedAt != nil:
			if idle := int(now.Sub(*t.LastUsedAt).Hours() / 24); idle > maxUnused {
				add(SeverityMedium, fmt.Sprintf("Token not used for %d days (limit %d)", idle, maxUnused),
					"Revoke the token if nothing needs it any more")
			}
		case t.CreatedAt != nil:
			if age := int(now.Sub(*t.CreatedAt).Hours() / 24); age > maxUnused {
				add(SeverityMedium, fmt.Sprintf("Token never used, created %d days ago (limit %d)", age, maxUnused),
					"Revoke the token if nothing needs it")
			}
		}
	}

	details := "Access token is compliant"
	if len(violations) > 0 {
		details = strings.Join(violations, "; ")
	}
	return AccessTokenFinding{
		TokenID: t.ID, TokenName: t.Name, UserID: t.UserID, Scopes: scopes,
		CreatedAt: created, LastUsedAt: lastUsed, ExpiresAt: expires,
		Severity: severity, Violations: violations, Details: details, Remediation: strings.Join(fixes, "; "),
	}, true
}

// daysUntil returns the number of whole days from now until the date d
// (a date without time, as GitLab reports token expiry).
func daysUntil(now, d time.Time) int {
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	day := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
	return int(day.Sub(today).Hours() / 24)
}
