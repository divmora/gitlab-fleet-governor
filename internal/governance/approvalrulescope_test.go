package governance_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/governance"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
)

const scopedRule = "Review Bot"

type scopeEnv struct {
	t      *testing.T
	srv    *mockserver.MockGitLabServer
	client gitlab.GitLabClient
	rec    *governance.ApprovalRulesReconciler
}

func newScopeEnv(t *testing.T) *scopeEnv {
	t.Helper()
	srv := mockserver.NewMockGitLabServer()
	t.Cleanup(srv.Close)
	srv.State().AddUser(&gogitlab.User{ID: 7, Username: "review-bot"})
	client, err := srv.GovernorClient()
	require.NoError(t, err)
	return &scopeEnv{t: t, srv: srv, client: client, rec: governance.NewApprovalRulesReconciler()}
}

func (e *scopeEnv) project(id int64, defaultBranch string, protected ...string) *gogitlab.Project {
	e.t.Helper()
	p := &gogitlab.Project{ID: id, Path: defaultBranch, PathWithNamespace: "grp/" + defaultBranch, DefaultBranch: defaultBranch}
	e.srv.State().AddProject(p)
	for _, name := range protected {
		_, ok := e.srv.State().ProtectBranch(id, &gogitlab.ProtectedBranch{Name: name})
		require.True(e.t, ok)
	}
	return p
}

func scopePolicy(edit func(*config.ApprovalRuleConfig)) *config.PolicyConfig {
	rule := config.ApprovalRuleConfig{Name: scopedRule, ApprovalsRequired: 1, UserUsernames: []string{"review-bot"}}
	if edit != nil {
		edit(&rule)
	}
	return &config.PolicyConfig{Policies: config.PoliciesConfig{
		ApprovalRules: &config.ApprovalRulesConfig{Rules: []config.ApprovalRuleConfig{rule}},
	}}
}

func byName(names ...string) func(*config.ApprovalRuleConfig) {
	return func(r *config.ApprovalRuleConfig) { r.ProtectedBranchNames = names }
}

func defaultOnly(r *config.ApprovalRuleConfig)  { r.DefaultBranchOnly = new(true) }
func allProtected(r *config.ApprovalRuleConfig) { r.AppliesToAllProtectedBranches = new(true) }

func (e *scopeEnv) plan(p *gogitlab.Project, cfg *config.PolicyConfig) *governance.PlanResult {
	e.t.Helper()
	res, err := e.rec.Plan(context.Background(), e.client, p, cfg)
	require.NoError(e.t, err)
	return res
}

func (e *scopeEnv) apply(p *gogitlab.Project, cfg *config.PolicyConfig) *governance.ApplyResult {
	e.t.Helper()
	res, err := e.rec.Apply(context.Background(), e.client, p, cfg)
	require.NoError(e.t, err)
	return res
}

// converge applies cfg and checks that a second run plans nothing.
func (e *scopeEnv) converge(p *gogitlab.Project, cfg *config.PolicyConfig) {
	e.t.Helper()
	e.apply(p, cfg)
	again := e.plan(p, cfg)
	assert.False(e.t, again.HasChanges, "second run must plan nothing: %v", again.Diffs)
}

func (e *scopeEnv) rule(p *gogitlab.Project) *gogitlab.ProjectApprovalRule {
	for _, r := range e.srv.State().ListApprovalRules(p.ID) {
		if r.Name == scopedRule {
			return r
		}
	}
	return nil
}

func (e *scopeEnv) branches(p *gogitlab.Project) []string {
	e.t.Helper()
	r := e.rule(p)
	require.NotNil(e.t, r)
	names := []string{}
	for _, b := range r.ProtectedBranches {
		names = append(names, b.Name)
	}
	return names
}

func scopeChange(res *governance.PlanResult) string {
	for _, d := range res.Diffs {
		for _, f := range d.Fields {
			if f.Field == "protected_branches" {
				return f.String()
			}
		}
	}
	return ""
}

func TestApprovalRuleScope_CreateNarrowAndClear(t *testing.T) {
	e := newScopeEnv(t)
	p := e.project(1, "main", "main", "release/*", "release/1.0")

	e.converge(p, scopePolicy(byName("main")))
	assert.Equal(t, []string{"main"}, e.branches(p))

	// Names match entries exactly, wildcards included.
	e.converge(p, scopePolicy(byName("release/*", "main")))
	assert.ElementsMatch(t, []string{"main", "release/*"}, e.branches(p))

	// Removing the scope clears it.
	assert.Equal(t, "~ protected_branches: main, release/* -> all branches", scopeChange(e.plan(p, scopePolicy(nil))))
	e.converge(p, scopePolicy(nil))
	assert.Empty(t, e.branches(p))

	// An existing all-branches rule is narrowed, and the dry run shows it.
	assert.Equal(t, "~ protected_branches: all branches -> main", scopeChange(e.plan(p, scopePolicy(byName("main")))))
	assert.Empty(t, e.branches(p), "plan must not write")
	e.converge(p, scopePolicy(byName("main")))
	assert.Equal(t, []string{"main"}, e.branches(p))
}

func TestApprovalRuleScope_DefaultBranchAcrossProjects(t *testing.T) {
	e := newScopeEnv(t)
	cfg := scopePolicy(defaultOnly)
	for id, branch := range map[int64]string{1: "main", 2: "master"} {
		p := e.project(id, branch, "main", "master", "release/*")
		e.converge(p, cfg)
		assert.Equal(t, []string{branch}, e.branches(p))
	}
}

func TestApprovalRuleScope_DefaultBranchFromProjectSettings(t *testing.T) {
	e := newScopeEnv(t)
	p := e.project(1, "master", "main", "master")
	cfg := scopePolicy(defaultOnly)
	cfg.Policies.ProjectSettings = &config.ProjectSettingsConfig{DefaultBranch: "main"}
	e.converge(p, cfg)
	assert.Equal(t, []string{"main"}, e.branches(p))
}

func TestApprovalRuleScope_AllProtected(t *testing.T) {
	e := newScopeEnv(t)
	p := e.project(1, "main", "main")
	e.converge(p, scopePolicy(allProtected))
	assert.True(t, e.rule(p).AppliesToAllProtectedBranches)

	e.converge(p, scopePolicy(byName("main")))
	assert.False(t, e.rule(p).AppliesToAllProtectedBranches)
	assert.Equal(t, []string{"main"}, e.branches(p))

	e.converge(p, scopePolicy(allProtected))
	e.converge(p, scopePolicy(nil))
	assert.False(t, e.rule(p).AppliesToAllProtectedBranches)
	assert.Empty(t, e.branches(p))
}

func TestApprovalRuleScope_UnresolvedNeverWidens(t *testing.T) {
	cases := map[string]struct {
		defaultBranch string
		edit          func(*config.ApprovalRuleConfig)
		want          string
	}{
		"name":                 {"main", byName("master"), "'master'"},
		"id of another branch": {"main", func(r *config.ApprovalRuleConfig) { r.ProtectedBranchIDs = []int64{999} }, "ID 999"},
		"default unprotected":  {"develop", defaultOnly, "default branch 'develop'"},
		"no default branch":    {"", defaultOnly, "the project has none"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newScopeEnv(t)
			// The wildcard entry covers every branch, so it must not be used.
			p := e.project(1, tc.defaultBranch, "main", "*")
			cfg := scopePolicy(tc.edit)
			cfg.Policies.ApprovalRules.Prune = new(true)

			res := e.plan(p, cfg)
			assert.Equal(t, governance.ActionAudit, res.Action)
			require.Len(t, res.Diffs, 1)
			assert.Contains(t, res.Diffs[0].Details, "skipped")
			assert.Contains(t, res.Diffs[0].Details, tc.want)
			applied := e.apply(p, cfg)
			assert.Equal(t, governance.ActionAudit, applied.Action)
			assert.True(t, applied.Success)
			assert.Nil(t, e.rule(p), "the rule must not be created")

			// An existing rule is neither changed nor pruned.
			e.srv.State().AddApprovalRule(p.ID, &gogitlab.ProjectApprovalRule{Name: scopedRule, ApprovalsRequired: 5, RuleType: "regular"})
			e.apply(p, cfg)
			require.NotNil(t, e.rule(p))
			assert.Equal(t, int64(5), e.rule(p).ApprovalsRequired)
		})
	}
}

func TestApprovalRuleScope_PartlyResolved(t *testing.T) {
	e := newScopeEnv(t)
	p := e.project(1, "main", "main")
	cfg := scopePolicy(byName("main", "release/*"))
	e.apply(p, cfg)
	assert.Equal(t, []string{"main"}, e.branches(p))

	again := e.plan(p, cfg)
	assert.Equal(t, governance.ActionAudit, again.Action, "only the missing branch is left to report")
	require.Len(t, again.Diffs, 1)
	assert.Contains(t, again.Diffs[0].Details, "'release/*'")
}

func TestApprovalRuleScope_WithProtectedBranchesPolicy(t *testing.T) {
	e := newScopeEnv(t)
	p := e.project(1, "main")
	cfg := scopePolicy(defaultOnly)
	cfg.Policies.ProtectedBranches = []config.ProtectedBranchRuleConfig{{Name: "main", AllowForcePush: new(false)}}

	// The dry run counts the branch as protected; apply needs the real entry.
	planned := e.plan(p, cfg)
	assert.Equal(t, governance.ActionUpdate, planned.Action)
	assert.Equal(t, "+ protected_branches: main", scopeChange(planned))
	assert.Equal(t, governance.ActionAudit, e.apply(p, cfg).Action)
	assert.Nil(t, e.rule(p))

	run := func() {
		t.Helper()
		_, err := governance.NewProtectedBranchesReconciler().Apply(context.Background(), e.client, p, cfg)
		require.NoError(t, err)
		e.converge(p, cfg)
		assert.Equal(t, []string{"main"}, e.branches(p))
	}
	run()

	// Changing the protection replaces the entry, which clears the rule's
	// branches in GitLab. The same run must restore them.
	cfg.Policies.ProtectedBranches[0].AllowForcePush = new(true)
	run()
}

// ignoreScopeClient saves approval rules without their branches.
type ignoreScopeClient struct{ gitlab.GitLabClient }

type ignoreScopeRules struct{ gitlab.ApprovalRulesService }

func (c ignoreScopeClient) ApprovalRules() gitlab.ApprovalRulesService {
	return ignoreScopeRules{c.GitLabClient.ApprovalRules()}
}

func (s ignoreScopeRules) CreateProjectApprovalRule(pid any, opt *gogitlab.CreateProjectLevelRuleOptions, options ...gogitlab.RequestOptionFunc) (*gogitlab.ProjectApprovalRule, *gogitlab.Response, error) {
	opt.ProtectedBranchIDs = nil
	return s.ApprovalRulesService.CreateProjectApprovalRule(pid, opt, options...)
}

func TestApprovalRuleScope_FailsWhenGitLabIgnoresIt(t *testing.T) {
	e := newScopeEnv(t)
	p := e.project(1, "main", "main")
	res, err := e.rec.Apply(context.Background(), ignoreScopeClient{e.client}, p, scopePolicy(byName("main")))
	require.Error(t, err)
	assert.ErrorContains(t, err, "for all branches instead of main")
	assert.False(t, res.Success)
}
