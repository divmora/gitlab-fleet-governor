package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

func isoIn(days int) *gogitlab.ISOTime {
	d := gogitlab.ISOTime(time.Now().AddDate(0, 0, days))
	return &d
}

func ago(days int) *time.Time {
	t := time.Now().AddDate(0, 0, -days)
	return &t
}

func accessByName(findings []audit.AccessTokenFinding) map[string]audit.AccessTokenFinding {
	out := map[string]audit.AccessTokenFinding{}
	for _, f := range findings {
		out[f.TokenName] = f
	}
	return out
}

func TestAccessTokensAuditor_ProjectRules(t *testing.T) {
	ctx := context.Background()
	server, client, proj := setupMockGitLab(t)
	st := server.State()
	add := func(tok gogitlab.PersonalAccessToken) {
		st.AddResourceAccessToken("project", proj.ID, tok, gogitlab.MaintainerPermissions)
	}
	add(gogitlab.PersonalAccessToken{Name: "reader", Scopes: []string{"read_api"}, ExpiresAt: isoIn(100), LastUsedAt: ago(1)})
	add(gogitlab.PersonalAccessToken{Name: "writer", Scopes: []string{"api"}, ExpiresAt: isoIn(100), LastUsedAt: ago(1)})
	add(gogitlab.PersonalAccessToken{Name: "admin", Scopes: []string{"sudo", "read_api"}, ExpiresAt: isoIn(100), LastUsedAt: ago(1)})
	add(gogitlab.PersonalAccessToken{Name: "forever", Scopes: []string{"read_api"}, LastUsedAt: ago(1)})
	add(gogitlab.PersonalAccessToken{Name: "idle", Scopes: []string{"read_api"}, ExpiresAt: isoIn(100), LastUsedAt: ago(120)})
	add(gogitlab.PersonalAccessToken{Name: "unused", Scopes: []string{"read_api"}, ExpiresAt: isoIn(100), CreatedAt: ago(200)})
	add(gogitlab.PersonalAccessToken{Name: "new-unused", Scopes: []string{"read_api"}, ExpiresAt: isoIn(100), CreatedAt: ago(5)})
	add(gogitlab.PersonalAccessToken{Name: "soon", Scopes: []string{"read_api"}, ExpiresAt: isoIn(5), LastUsedAt: ago(1)})
	add(gogitlab.PersonalAccessToken{Name: "far", Scopes: []string{"read_api"}, ExpiresAt: isoIn(600), LastUsedAt: ago(1)})
	add(gogitlab.PersonalAccessToken{Name: "revoked", Scopes: []string{"api"}, Revoked: true})

	findings, err := audit.NewAccessTokensAuditor().AuditProject(ctx, client, proj, nil)
	require.NoError(t, err)
	got := accessByName(findings)
	require.Len(t, got, 9, "revoked tokens are left out")
	sev := func(name string) audit.Severity { return got[name].Severity }
	assert.Equal(t, audit.SeverityPass, sev("reader"))
	assert.Equal(t, audit.SeverityMedium, sev("writer"), "api scope without allowed_scopes")
	assert.Equal(t, audit.SeverityHigh, sev("admin"), "sudo")
	assert.Equal(t, audit.SeverityMedium, sev("forever"), "no expiry")
	assert.Equal(t, audit.SeverityMedium, sev("idle"), "not used for 120 days")
	assert.Equal(t, audit.SeverityMedium, sev("unused"), "never used, 200 days old")
	assert.Equal(t, audit.SeverityPass, sev("new-unused"))
	assert.Equal(t, audit.SeverityLow, sev("soon"), "expires within 14 days")
	assert.Equal(t, audit.SeverityPass, sev("far"), "no max_expiration_days without a policy")

	r := got["writer"]
	assert.Equal(t, audit.AccessTokenProject, r.TokenType)
	assert.Equal(t, proj.PathWithNamespace, r.ResourcePath)
	assert.Equal(t, proj.PathWithNamespace, r.Owner())
	assert.Equal(t, "Maintainer (40)", r.AccessRoleName)
	assert.NotZero(t, r.UserID)
	assert.NotEmpty(t, r.LastUsedAt)

	cfg := &config.PolicyConfig{Policies: config.PoliciesConfig{AccessTokens: &config.AccessTokensConfig{
		AllowedScopes:      []string{"read_api", "api"},
		RequireExpiresAt:   new(false),
		MaxExpirationDays:  new(365),
		MaxUnusedDays:      new(0),
		ExpiringWithinDays: new(0),
	}}}
	findings, err = audit.NewAccessTokensAuditor().AuditProject(ctx, client, proj, cfg)
	require.NoError(t, err)
	got = accessByName(findings)
	assert.Equal(t, audit.SeverityPass, sev("writer"), "api is allowed by the policy")
	assert.Equal(t, audit.SeverityHigh, sev("admin"), "sudo outside allowed_scopes")
	assert.Contains(t, got["admin"].Details, "Scopes not allowed by policy: sudo")
	assert.Equal(t, audit.SeverityPass, sev("forever"), "require_expires_at: false")
	assert.Equal(t, audit.SeverityPass, sev("idle"), "max_unused_days: 0 turns the check off")
	assert.Equal(t, audit.SeverityPass, sev("soon"), "expiring_within_days: 0 turns the check off")
	assert.Equal(t, audit.SeverityLow, sev("far"), "expires beyond max_expiration_days")
}

func TestAccessTokensInAudit_GroupAndPersonal(t *testing.T) {
	server, client, _ := setupMockGitLab(t)
	st := server.State()
	st.AddUser(&gogitlab.User{ID: 1, Username: "root", Name: "Root", State: "active", IsAdmin: true})
	st.AddUser(&gogitlab.User{ID: 2, Username: "alice", Name: "Alice", State: "active", WebURL: "https://gitlab.example.com/alice"})
	st.SetCurrentUser(1)
	st.AddGroup(&gogitlab.Group{ID: 50, Name: "Open", Path: "open", FullPath: "open"})

	st.AddResourceAccessToken("group", 50, gogitlab.PersonalAccessToken{Name: "group-ci", Scopes: []string{"read_api"}, ExpiresAt: isoIn(100), LastUsedAt: ago(1)}, gogitlab.DeveloperPermissions)
	// A project token outside the audited fleet: GitLab lists it as its bot user's personal token.
	st.AddResourceAccessToken("project", 999, gogitlab.PersonalAccessToken{Name: "elsewhere", Scopes: []string{"api"}}, gogitlab.OwnerPermissions)
	st.AddPersonalAccessToken(gogitlab.PersonalAccessToken{Name: "alice-laptop", UserID: 2, Scopes: []string{"api"}, LastUsedAt: ago(1)})
	st.AddPersonalAccessToken(gogitlab.PersonalAccessToken{Name: "root-admin", UserID: 1, Scopes: []string{"admin_mode", "api"}, ExpiresAt: isoIn(30), LastUsedAt: ago(1)})
	st.AddPersonalAccessToken(gogitlab.PersonalAccessToken{Name: "alice-old", UserID: 2, Scopes: []string{"read_api"}, Revoked: true})

	run := func() *audit.AuditReport {
		auditor, err := audit.NewAuditor(client,
			audit.WithAuditorTargets(config.TargetSelectors{GroupSelector: &config.GroupSelector{GroupPathsInclude: []string{"open"}, Recursive: new(false)}}),
			audit.WithAuditorModules([]string{"access_tokens"}),
		)
		require.NoError(t, err)
		report, err := auditor.Execute(context.Background())
		require.NoError(t, err)
		return report
	}

	report := run()
	got := accessByName(report.AccessTokenFindings)
	require.Len(t, got, 3, "the group token once, two personal tokens, no out-of-fleet bot token: %v", got)
	assert.Equal(t, audit.AccessTokenGroup, got["group-ci"].TokenType)
	assert.Equal(t, "open", got["group-ci"].Owner())
	assert.Equal(t, audit.SeverityPass, got["group-ci"].Severity)

	alice := got["alice-laptop"]
	assert.Equal(t, audit.AccessTokenPersonal, alice.TokenType)
	assert.Equal(t, "@alice", alice.Owner())
	assert.Equal(t, "https://gitlab.example.com/alice", alice.UserWebURL)
	assert.Equal(t, audit.SeverityMedium, alice.Severity)
	assert.Contains(t, alice.Details, "never expires")
	assert.Equal(t, audit.SeverityHigh, got["root-admin"].Severity)
	assert.Empty(t, report.AccessTokensNotChecked)
	assert.Equal(t, 2, report.Summary.AccessTokenViolations)
	assert.Equal(t, 2, report.Summary.ModuleViolations["access_tokens"])
	assert.Equal(t, audit.AccessTokenPersonal, report.AccessTokenFindings[0].TokenType, "personal tokens sort first")

	// Without an administrator token the personal check is "not checked", not a pass.
	st.AddUser(&gogitlab.User{ID: 1, Username: "root", Name: "Root", State: "active"})
	report = run()
	got = accessByName(report.AccessTokenFindings)
	require.Len(t, got, 1)
	assert.Contains(t, got, "group-ci")
	require.Len(t, report.AccessTokensNotChecked, 1)
	assert.Equal(t, audit.AccessTokenPersonal, report.AccessTokensNotChecked[0].TokenType)
	assert.Contains(t, report.AccessTokensNotChecked[0].Reason, "administrator")
	assert.False(t, report.IsIncomplete(), "not checked is not an audit error")
}

func TestAccessTokensInAudit_ProjectTokensAndFailure(t *testing.T) {
	server, client, proj := setupMockGitLab(t)
	st := server.State()
	st.AddUser(&gogitlab.User{ID: 1, Username: "root", State: "active", IsAdmin: true})
	st.SetCurrentUser(1)
	st.AddResourceAccessToken("project", proj.ID, gogitlab.PersonalAccessToken{Name: "deployer", Scopes: []string{"write_repository"}, ExpiresAt: isoIn(100), LastUsedAt: ago(1)}, gogitlab.DeveloperPermissions)

	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorTargets(config.TargetSelectors{ProjectSelector: &config.ProjectSelector{NamespacesInclude: []string{"fintech"}}}),
		audit.WithAuditorModules([]string{"access_tokens"}),
	)
	require.NoError(t, err)
	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)
	require.Len(t, report.AccessTokenFindings, 1, "the project token is not repeated as a personal token")
	f := report.AccessTokenFindings[0]
	assert.Equal(t, audit.AccessTokenProject, f.TokenType)
	assert.Equal(t, audit.SeverityMedium, f.Severity)
	assert.Equal(t, 1, report.Summary.NonCompliantProjectsCount)
}

func TestDeployTokensAuditor_ExpiringWithinDays(t *testing.T) {
	server, client, proj := setupMockGitLab(t)
	day := 24 * time.Hour
	soon, later := time.Now().Add(5*day), time.Now().Add(60*day)
	server.State().AddDeployToken("project", proj.ID, gogitlab.DeployToken{Name: "soon", ExpiresAt: &soon, Scopes: []string{"read_repository"}})
	server.State().AddDeployToken("project", proj.ID, gogitlab.DeployToken{Name: "later", ExpiresAt: &later, Scopes: []string{"read_repository"}})

	findings, err := audit.NewDeployTokensAuditor().AuditProject(context.Background(), client, proj, nil)
	require.NoError(t, err)
	for _, f := range findings {
		assert.Equal(t, audit.SeverityPass, f.Severity, "%s: opt-in without expiring_within_days", f.TokenName)
	}

	cfg := &config.PolicyConfig{Policies: config.PoliciesConfig{DeployTokens: &config.DeployTokensConfig{ExpiringWithinDays: new(14)}}}
	findings, err = audit.NewDeployTokensAuditor().AuditProject(context.Background(), client, proj, cfg)
	require.NoError(t, err)
	got := map[string]audit.DeployTokenFinding{}
	for _, f := range findings {
		got[f.TokenName] = f
	}
	assert.Equal(t, audit.SeverityLow, got["soon"].Severity)
	assert.Contains(t, got["soon"].Details, "in 5 days")
	assert.Equal(t, audit.SeverityPass, got["later"].Severity)
}
