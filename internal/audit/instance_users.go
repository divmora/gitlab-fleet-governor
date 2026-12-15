package audit

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	gl "github.com/divmora/gitlab-fleet-governor/internal/gitlab"
)

// Instance user check types, used as InstanceUserFinding.ViolationType.
const (
	InstanceUserAdminWithout2FA = "admin_without_2fa"
	InstanceUserUnapprovedAdmin = "unapproved_admin"
	InstanceUserWithout2FA      = "user_without_2fa"
	InstanceUserExternal        = "external_user"
	InstanceUserAdministrator   = "administrator"
)

// Reasons for reporting instance_users as not checked.
const (
	instanceUsersSaaSReason = "GitLab.com does not let customers list instance administrators or other users' " +
		"two-factor status; instance_users runs on self-managed and GitLab Dedicated instances only"
	instanceUsersNoAdminReason = "the token is not an administrator token; listing administrators, external users " +
		"and users without two-factor authentication needs an administrator's token with the api or read_api scope"
	instanceUsersNoIdentityReason = "the token's user could not be read, so it is not known to be an administrator"
	instanceUsersAdminModeReason  = "GitLab ignored the administrator-only user filters, so the token is not acting " +
		"as an administrator; with Admin Mode on, the token also needs the admin_mode scope"
)

// InstanceUsersAuditor lists the instance's administrators, external users
// and active users without two-factor authentication. It runs once per
// GitLab instance and needs an administrator token.
type InstanceUsersAuditor struct{}

// NewInstanceUsersAuditor instantiates a new instance users auditor.
func NewInstanceUsersAuditor() *InstanceUsersAuditor { return &InstanceUsersAuditor{} }

// Name returns the module identifier.
func (a *InstanceUsersAuditor) Name() string { return string(ModuleInstanceUsers) }

// Audit returns one finding per user to review. When the instance cannot be
// checked (GitLab.com, or a token that is not an administrator's) it returns
// no findings and the reason, which the report shows as "Not checked". An
// error means a check failed part-way and its findings are missing.
func (a *InstanceUsersAuditor) Audit(ctx context.Context, client gl.GitLabClient, policy *config.InstanceUsersConfig,
	classifier *BotClassifier, tokenUser *gitlab.User,
) (findings []InstanceUserFinding, notChecked string, err error) {
	if client == nil || client.Users() == nil {
		return nil, "no GitLab client", nil
	}
	if IsGitLabSaaS(client.BaseURL()) {
		return nil, instanceUsersSaaSReason, nil
	}
	if tokenUser == nil {
		return nil, instanceUsersNoIdentityReason, nil
	}
	if !tokenUser.IsAdmin {
		return nil, instanceUsersNoAdminReason, nil
	}

	admins, err := listInstanceUsers(ctx, client, &gitlab.ListUsersOptions{Admins: new(true)})
	if err != nil {
		return nil, "", fmt.Errorf("failed to list instance administrators: %w", err)
	}
	// A token that is not acting as an administrator gets every user back,
	// without the administrator-only fields, instead of an error.
	for _, u := range admins {
		if !u.IsAdmin {
			return nil, instanceUsersAdminModeReason, nil
		}
	}
	external, err := listInstanceUsers(ctx, client, &gitlab.ListUsersOptions{External: new(true)})
	if err != nil {
		return nil, "", fmt.Errorf("failed to list external users: %w", err)
	}
	requireTwoFactor := policy.TwoFactorRequired()
	var noTwoFactor []*gitlab.User
	if requireTwoFactor {
		noTwoFactor, err = listInstanceUsers(ctx, client, &gitlab.ListUsersOptions{TwoFactor: new("disabled")})
		if err != nil {
			return nil, "", fmt.Errorf("failed to list users without two-factor authentication: %w", err)
		}
	}

	// One finding per user. Each list's filter is checked against the
	// user's own fields, so a filter an older GitLab ignores adds nobody.
	byID := map[int64]*gitlab.User{}
	var order []int64
	collect := func(users []*gitlab.User, keep func(*gitlab.User) bool) {
		for _, u := range users {
			if u == nil || !keep(u) {
				continue
			}
			if _, ok := byID[u.ID]; !ok {
				order = append(order, u.ID)
			}
			byID[u.ID] = u
		}
	}
	collect(admins, func(u *gitlab.User) bool { return u.IsAdmin })
	collect(external, func(u *gitlab.User) bool { return u.External })
	collect(noTwoFactor, func(u *gitlab.User) bool { return !u.TwoFactorEnabled })

	instanceWeb := instanceWebRoot(client.BaseURL())
	for _, id := range order {
		f := evaluateInstanceUser(byID[id], policy, requireTwoFactor, classifier, instanceWeb)
		// A bot or service account found only by the 2FA lookup has
		// nothing to review.
		if f.Severity != SeverityPass {
			findings = append(findings, f)
		}
	}
	return findings, "", nil
}

// evaluateInstanceUser applies the instance_users checks to one user.
func evaluateInstanceUser(u *gitlab.User, policy *config.InstanceUsersConfig, requireTwoFactor bool, classifier *BotClassifier, instanceWeb string) InstanceUserFinding {
	isBot := u.Bot || (classifier != nil && classifier.IsBot(u.ID, u.Username, u.Name, u.Email))
	acct := "Human"
	if isBot {
		acct = "Service Account / Bot"
	}
	f := InstanceUserFinding{
		UserID: u.ID, Username: u.Username, Name: u.Name, Email: u.Email, State: u.State,
		WebURL:  u.WebURL,
		IsAdmin: u.IsAdmin, IsExternal: u.External, IsBot: isBot, AccountType: acct,
		TwoFactorEnabled: u.TwoFactorEnabled,
		TwoFactorChecked: requireTwoFactor && !isBot,
		Severity:         SeverityPass,
	}
	if f.WebURL == "" && instanceWeb != "" && u.Username != "" {
		f.WebURL = instanceWeb + "/" + u.Username
	}
	if u.LastActivityOn != nil {
		f.LastActivityOn = time.Time(*u.LastActivityOn).Format(time.DateOnly)
	}
	if u.LastSignInAt != nil {
		f.LastSignInAt = u.LastSignInAt.UTC().Format(time.DateOnly)
	}
	if u.CreatedAt != nil {
		f.CreatedAt = u.CreatedAt.UTC().Format(time.DateOnly)
	}

	var fixes, notes []string
	flag := func(sev Severity, kind, violation, fix string) {
		if severityOrder(sev) > severityOrder(f.Severity) {
			f.Severity = sev
			f.ViolationType = kind
		}
		f.Violations = append(f.Violations, violation)
		fixes = append(fixes, fix)
	}

	if f.IsAdmin {
		if f.TwoFactorChecked && !f.TwoFactorEnabled {
			flag(SeverityCritical, InstanceUserAdminWithout2FA, "Administrator has no two-factor authentication",
				"Have the administrator enable two-factor authentication, or remove administrator access")
		}
		if !policy.AllowsAdmin(u.Username, strconv.FormatInt(u.ID, 10)) {
			flag(SeverityHigh, InstanceUserUnapprovedAdmin, "Administrator is not listed in instance_users.allowed_admins",
				"Remove administrator access, or add the user to instance_users.allowed_admins if it is approved")
		}
	} else if f.TwoFactorChecked && !f.TwoFactorEnabled {
		flag(SeverityHigh, InstanceUserWithout2FA, "Active user has no two-factor authentication",
			"Have the user enable two-factor authentication, or require it for the instance or the user's groups")
	}
	if f.IsExternal {
		notes = append(notes, "External user: listed for review")
		if f.Severity == SeverityPass {
			f.Severity = SeverityInfo
			f.ViolationType = InstanceUserExternal
		}
	}
	if f.IsAdmin {
		notes = append(notes, "Instance administrator: listed for review")
		if f.Severity == SeverityPass {
			f.Severity = SeverityInfo
			f.ViolationType = InstanceUserAdministrator
		}
	}
	if f.IsAdmin && isBot && requireTwoFactor && !f.TwoFactorEnabled {
		notes = append(notes, "2FA not checked for a bot or service account")
	}

	f.Details = strings.Join(append(append([]string{}, f.Violations...), notes...), "; ")
	f.Remediation = strings.Join(fixes, "; ")
	return f
}

// listInstanceUsers pages through active, non-internal users matching opt.
func listInstanceUsers(ctx context.Context, client gl.GitLabClient, opt *gitlab.ListUsersOptions) ([]*gitlab.User, error) {
	opt.Active = new(true)
	opt.ExcludeInternal = new(true)
	opt.PerPage = 100
	opt.Page = 1
	var all []*gitlab.User
	for {
		batch, resp, err := client.Users().ListUsers(opt, gitlab.WithContext(ctx))
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if resp == nil || resp.NextPage == 0 {
			return all, nil
		}
		opt.Page = resp.NextPage
	}
}

// IsGitLabSaaS reports whether baseURL points at GitLab.com.
func IsGitLabSaaS(baseURL string) bool {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "gitlab.com" || host == "www.gitlab.com"
}

// instanceWebRoot returns the instance's web root, the API base URL
// without /api/v4.
func instanceWebRoot(baseURL string) string {
	return strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(baseURL, "/"), "/api/v4"), "/")
}

// severityOrder ranks severities from PASS (0) to CRITICAL (5).
func severityOrder(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}
