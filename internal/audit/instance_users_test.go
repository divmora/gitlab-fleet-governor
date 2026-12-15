package audit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
	gl "github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
)

// fakeInstanceUsers serves GET /users with GitLab's admin-only filters.
type fakeInstanceUsers struct {
	current *gogitlab.User
	users   []*gogitlab.User
	// ignoreFilters returns every user without the admin-only fields, as
	// GitLab does for a token that is not acting as an administrator.
	ignoreFilters bool
	failOn        string
	calls         []string
}

func (f *fakeInstanceUsers) CurrentUser(...gogitlab.RequestOptionFunc) (*gogitlab.User, *gogitlab.Response, error) {
	return f.current, &gogitlab.Response{}, nil
}

func (f *fakeInstanceUsers) GetUser(int64, *gogitlab.GetUserOptions, ...gogitlab.RequestOptionFunc) (*gogitlab.User, *gogitlab.Response, error) {
	return nil, nil, errors.New("not implemented")
}

func (f *fakeInstanceUsers) ListUsers(opt *gogitlab.ListUsersOptions, _ ...gogitlab.RequestOptionFunc) ([]*gogitlab.User, *gogitlab.Response, error) {
	kind := "all"
	switch {
	case opt.Admins != nil && *opt.Admins:
		kind = "admins"
	case opt.External != nil && *opt.External:
		kind = "external"
	case opt.TwoFactor != nil:
		kind = "two_factor=" + *opt.TwoFactor
	}
	f.calls = append(f.calls, kind)
	if kind == f.failOn {
		return nil, nil, errors.New("500 Internal Server Error")
	}
	if opt.Active == nil || !*opt.Active || opt.ExcludeInternal == nil || !*opt.ExcludeInternal {
		return nil, nil, errors.New("expected active=true&exclude_internal=true")
	}
	var out []*gogitlab.User
	for _, u := range f.users {
		if f.ignoreFilters {
			cp := *u
			cp.IsAdmin, cp.External, cp.TwoFactorEnabled = false, false, false
			out = append(out, &cp)
			continue
		}
		if u.State != "active" {
			continue
		}
		switch kind {
		case "admins":
			if !u.IsAdmin {
				continue
			}
		case "external":
			if !u.External {
				continue
			}
		case "two_factor=disabled":
			if u.TwoFactorEnabled {
				continue
			}
		}
		out = append(out, u)
	}
	return out, &gogitlab.Response{}, nil
}

func instanceFixture() *fakeInstanceUsers {
	root := &gogitlab.User{ID: 1, Username: "root", Name: "Root", State: "active", IsAdmin: true, TwoFactorEnabled: true}
	return &fakeInstanceUsers{
		current: root,
		users: []*gogitlab.User{
			root,
			{ID: 2, Username: "alice", State: "active", IsAdmin: true, TwoFactorEnabled: false},
			{ID: 3, Username: "mallory", State: "active", IsAdmin: true, TwoFactorEnabled: true},
			{ID: 4, Username: "bob", State: "active", TwoFactorEnabled: false},
			{ID: 5, Username: "carol", State: "active", TwoFactorEnabled: true},
			{ID: 6, Username: "vendor", State: "active", External: true, TwoFactorEnabled: true},
			{ID: 7, Username: "ci-bot", State: "active", TwoFactorEnabled: false},
			{ID: 8, Username: "project_1_bot", State: "active", Bot: true, TwoFactorEnabled: false},
			{ID: 9, Username: "gone", State: "blocked", IsAdmin: true},
		},
	}
}

func instanceClient(t *testing.T, users gl.UsersService) gl.GitLabClient {
	t.Helper()
	server := mockserver.NewMockGitLabServer()
	t.Cleanup(server.Close)
	client, err := server.GovernorClient(gl.WithUsersService(users))
	require.NoError(t, err)
	return client
}

func byUsername(findings []audit.InstanceUserFinding) map[string]audit.InstanceUserFinding {
	out := map[string]audit.InstanceUserFinding{}
	for _, f := range findings {
		out[f.Username] = f
	}
	return out
}

func TestInstanceUsersAuditor(t *testing.T) {
	ctx := context.Background()
	fake := instanceFixture()
	client := instanceClient(t, fake)
	classifier := audit.NewBotClassifier([]string{"ci-bot"}, nil)
	policy := &config.InstanceUsersConfig{AllowedAdmins: []string{"@Root", "alice"}}

	findings, notChecked, err := audit.NewInstanceUsersAuditor().Audit(ctx, client, policy, classifier, fake.current)
	require.NoError(t, err)
	assert.Empty(t, notChecked)
	assert.Equal(t, []string{"admins", "external", "two_factor=disabled"}, fake.calls)

	got := byUsername(findings)
	require.Len(t, got, 5, "root, alice, mallory, bob and vendor")
	assert.Equal(t, audit.SeverityInfo, got["root"].Severity, "approved admin with 2FA is listed for review")
	assert.Equal(t, audit.InstanceUserAdministrator, got["root"].ViolationType)
	assert.Equal(t, audit.SeverityCritical, got["alice"].Severity)
	assert.Equal(t, audit.InstanceUserAdminWithout2FA, got["alice"].ViolationType)
	assert.Equal(t, audit.SeverityHigh, got["mallory"].Severity)
	assert.Equal(t, audit.InstanceUserUnapprovedAdmin, got["mallory"].ViolationType)
	assert.Equal(t, audit.SeverityHigh, got["bob"].Severity)
	assert.Equal(t, audit.InstanceUserWithout2FA, got["bob"].ViolationType)
	assert.Equal(t, "No", got["bob"].TwoFactorLabel())
	assert.Equal(t, audit.SeverityInfo, got["vendor"].Severity)
	assert.Equal(t, audit.InstanceUserExternal, got["vendor"].ViolationType)
	assert.Equal(t, "External", got["vendor"].Roles())
	assert.NotContains(t, got, "ci-bot", "service accounts are left out of the 2FA check")
	assert.NotContains(t, got, "project_1_bot", "bots are left out of the 2FA check")
	assert.NotContains(t, got, "gone", "blocked users are not active")
	assert.NotEmpty(t, got["alice"].WebURL)
}

func TestInstanceUsersAuditorSingleSignOn(t *testing.T) {
	fake := instanceFixture()
	client := instanceClient(t, fake)
	policy := &config.InstanceUsersConfig{RequireTwoFactor: new(false)}

	findings, notChecked, err := audit.NewInstanceUsersAuditor().Audit(context.Background(), client, policy, nil, fake.current)
	require.NoError(t, err)
	assert.Empty(t, notChecked)
	assert.Equal(t, []string{"admins", "external"}, fake.calls, "no 2FA lookup when require_two_factor is false")

	got := byUsername(findings)
	require.Len(t, got, 4, "the three admins and the external user")
	for _, f := range got {
		assert.Equal(t, audit.SeverityInfo, f.Severity, f.Username)
		assert.False(t, f.TwoFactorChecked)
		assert.Equal(t, "Not checked", f.TwoFactorLabel(), f.Username)
	}
}

func TestInstanceUsersAuditorNotChecked(t *testing.T) {
	ctx := context.Background()
	aud := audit.NewInstanceUsersAuditor()

	// Not an administrator token.
	fake := instanceFixture()
	user := *fake.current
	user.IsAdmin = false
	findings, notChecked, err := aud.Audit(ctx, instanceClient(t, fake), nil, nil, &user)
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Contains(t, notChecked, "not an administrator token")
	assert.Empty(t, fake.calls)

	// Token user unknown.
	_, notChecked, err = aud.Audit(ctx, instanceClient(t, fake), nil, nil, nil)
	require.NoError(t, err)
	assert.Contains(t, notChecked, "could not be read")

	// Admin Mode: GitLab ignores the admin-only filters.
	fake = instanceFixture()
	fake.ignoreFilters = true
	findings, notChecked, err = aud.Audit(ctx, instanceClient(t, fake), nil, nil, fake.current)
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Contains(t, notChecked, "admin_mode")

	// GitLab.com.
	fake = instanceFixture()
	saas, err := gl.NewClient(&gl.ResolvedAuth{BaseURL: "https://gitlab.com/api/v4", Token: "t", TokenType: gl.TokenTypePrivate}, gl.WithUsersService(fake))
	require.NoError(t, err)
	_, notChecked, err = aud.Audit(ctx, saas, nil, nil, fake.current)
	require.NoError(t, err)
	assert.Contains(t, notChecked, "GitLab.com")
	assert.Empty(t, fake.calls)
}

func TestInstanceUsersAuditorError(t *testing.T) {
	fake := instanceFixture()
	fake.failOn = "external"
	_, _, err := audit.NewInstanceUsersAuditor().Audit(context.Background(), instanceClient(t, fake), nil, nil, fake.current)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "external users")
}

func TestAuditorInstanceUsersModule(t *testing.T) {
	ctx := context.Background()

	// Administrator token: findings are in the report and counted.
	fake := instanceFixture()
	auditor, err := audit.NewAuditor(instanceClient(t, fake),
		audit.WithAuditorModules([]string{string(audit.ModuleInstanceUsers)}),
		audit.WithAuditorPolicy(&config.PolicyConfig{Policies: config.PoliciesConfig{
			InstanceUsers: &config.InstanceUsersConfig{AllowedAdmins: []string{"root", "alice"}},
		}}),
	)
	require.NoError(t, err)
	rep, err := auditor.Execute(ctx)
	require.NoError(t, err)
	assert.Empty(t, rep.ModulesNotChecked)
	assert.Len(t, rep.InstanceUserFindings, 6, "ci-bot is not a known service account here, so it is reported")
	assert.Equal(t, audit.SeverityCritical, rep.InstanceUserFindings[0].Severity, "sorted by severity")
	assert.Equal(t, 3, rep.Summary.InstanceAdminsCount)
	assert.Equal(t, 1, rep.Summary.ExternalUsersCount)
	assert.Equal(t, 3, rep.Summary.UsersWithoutTwoFactorCount)
	assert.Equal(t, 4, rep.Summary.InstanceUserViolations, "alice, mallory, bob and ci-bot")
	assert.Equal(t, 1, rep.Summary.CriticalSeverityCount)
	assert.Equal(t, 4, rep.Summary.ModuleViolations[string(audit.ModuleInstanceUsers)])

	// Non-admin token: not checked, not a pass.
	fake = instanceFixture()
	fake.current = &gogitlab.User{ID: 5, Username: "carol", State: "active"}
	auditor, err = audit.NewAuditor(instanceClient(t, fake), audit.WithAuditorModules([]string{string(audit.ModuleInstanceUsers)}))
	require.NoError(t, err)
	rep, err = auditor.Execute(ctx)
	require.NoError(t, err)
	assert.Empty(t, rep.InstanceUserFindings)
	require.Len(t, rep.ModulesNotChecked, 1)
	assert.Equal(t, string(audit.ModuleInstanceUsers), rep.ModulesNotChecked[0].Module)

	// A failed call is an audit error, not a pass, and marks no project incomplete.
	fake = instanceFixture()
	fake.failOn = "admins"
	auditor, err = audit.NewAuditor(instanceClient(t, fake), audit.WithAuditorModules([]string{string(audit.ModuleInstanceUsers)}))
	require.NoError(t, err)
	rep, err = auditor.Execute(ctx)
	require.NoError(t, err)
	require.Len(t, rep.AuditErrors, 1)
	assert.Equal(t, "instance", rep.AuditErrors[0].ResourceType)
	assert.True(t, rep.IsIncomplete())
	assert.Zero(t, rep.Summary.IncompleteProjectsCount)
	assert.Zero(t, rep.Summary.IncompleteGroupsCount)
}

func TestMergeReportsInstanceUsers(t *testing.T) {
	a := &audit.AuditReport{InstanceUserFindings: []audit.InstanceUserFinding{{Username: "root", IsAdmin: true, Severity: audit.SeverityInfo, Instance: "a"}}}
	b := &audit.AuditReport{ModulesNotChecked: []audit.ModuleSkip{{Instance: "b", Module: "instance_users", Reason: "GitLab.com"}}}
	merged := audit.MergeReports([]audit.InstanceResult{{Name: "a", Report: a}, {Name: "b", Report: b}}, a.GeneratedAt)
	assert.Len(t, merged.InstanceUserFindings, 1)
	assert.Len(t, merged.ModulesNotChecked, 1)
	assert.Equal(t, 1, merged.Summary.InstanceAdminsCount)
}
