package governance_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/governance"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
)

func labelNames(labels []gogitlab.Label) map[string]gogitlab.Label {
	out := map[string]gogitlab.Label{}
	for _, l := range labels {
		out[l.Name] = l
	}
	return out
}

func labelsPolicy(p config.LabelGroupPolicy) *config.PolicyConfig {
	return &config.PolicyConfig{Policies: config.PoliciesConfig{Labels: &config.LabelsConfig{Groups: []config.LabelGroupPolicy{p}}}}
}

func standardLabels() []config.LabelConfig {
	return []config.LabelConfig{
		{Name: "type::bug", Color: "#CC0000", Description: new("Something that worked is broken")},
		{Name: "type::feature", Color: "#1F75CB", Description: new("New behaviour for users")},
	}
}

func TestLabels_GroupEnsureAndStrays(t *testing.T) {
	ctx := context.Background()
	srv, client, _ := seededSecurityServer(t)
	st := srv.State()
	st.AddLabel("group", 10, gogitlab.Label{Name: "type::bug", Color: "#ff0000", Description: "Something that worked is broken"})
	st.AddLabel("group", 10, gogitlab.Label{Name: "type::chore", Color: "#999999"})
	st.AddLabel("group", 10, gogitlab.Label{Name: "bug::perf", Color: "#999999"})
	st.AddLabel("group", 10, gogitlab.Label{Name: "frontend", Color: "#999999"})
	st.SetLabelUsage("group", 10, "type::chore", 2, 1)

	cfg := labelsPolicy(config.LabelGroupPolicy{
		Match:          []string{"platform"},
		Ensure:         standardLabels(),
		ManagedScopes:  []string{"type", "bug"},
		PruneUnmanaged: new(true),
	})
	group, ok := st.GetGroup(10)
	require.True(t, ok)
	rec := governance.NewLabelsReconciler()

	plan, err := rec.PlanGroup(ctx, client, group, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionUpdate, plan.Action)
	assert.Equal(t, map[string]governance.ActionType{
		"group_label:type::bug.color":           governance.ActionUpdate,
		"group_label:type::feature.color":       governance.ActionCreate,
		"group_label:type::feature.description": governance.ActionCreate,
		"group_label:bug::perf.label":           governance.ActionDelete,
		"group_label:type::chore.usage":         governance.ActionAudit,
	}, diffActions(plan))
	for _, d := range plan.Diffs {
		if d.Resource == "group_label:type::chore" {
			assert.Equal(t, "2 issues, 1 merge request", d.Fields[0].OldValue)
			assert.Contains(t, d.Details, "not deleted because it is in use")
		}
	}
	// Plan changes nothing.
	assert.Len(t, st.Labels("group", 10), 4)

	res, err := rec.ApplyGroup(ctx, client, group, cfg)
	require.NoError(t, err)
	assert.True(t, res.Success)

	live := labelNames(st.Labels("group", 10))
	assert.Equal(t, "#CC0000", live["type::bug"].Color)
	assert.Equal(t, "New behaviour for users", live["type::feature"].Description)
	assert.Contains(t, live, "type::chore", "a label in use is never deleted")
	assert.NotContains(t, live, "bug::perf")
	assert.Contains(t, live, "frontend", "labels outside managed scopes are left alone")

	// Converged: only the in-use stray is still reported.
	plan, err = rec.PlanGroup(ctx, client, group, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionAudit, plan.Action)
	assert.Equal(t, map[string]governance.ActionType{"group_label:type::chore.usage": governance.ActionAudit}, diffActions(plan))
}

func TestLabels_GroupReportOnlyByDefault(t *testing.T) {
	ctx := context.Background()
	srv, client, _ := seededSecurityServer(t)
	srv.State().AddLabel("group", 10, gogitlab.Label{Name: "bug::perf", Color: "#999999"})
	cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, ManagedScopes: []string{"bug"}})
	group, _ := srv.State().GetGroup(10)
	rec := governance.NewLabelsReconciler()

	res, err := rec.ApplyGroup(ctx, client, group, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionAudit, res.Action)
	assert.Len(t, srv.State().Labels("group", 10), 1)
}

func TestLabels_SubgroupInheritsAndCopiesAreStrays(t *testing.T) {
	ctx := context.Background()
	srv, client, _ := seededSecurityServer(t)
	st := srv.State()
	st.AddLabel("group", 10, gogitlab.Label{Name: "type::bug", Color: "#CC0000", Description: "Something that worked is broken"})
	st.AddLabel("group", 11, gogitlab.Label{Name: "type::bug", Color: "#00FF00"})
	st.AddLabel("group", 11, gogitlab.Label{Name: "Type::Feature", Color: "#00FF00"})
	st.SetLabelUsage("group", 11, "type::bug", 1, 0)
	sub, _ := st.GetGroup(11)
	rec := governance.NewLabelsReconciler()

	// Only the parent is matched: the subgroup's labels are checked against
	// the parent's policy, and nothing is created in the subgroup.
	cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, Ensure: standardLabels(), ManagedScopes: []string{"type"}})
	plan, err := rec.PlanGroup(ctx, client, sub, cfg)
	require.NoError(t, err)
	assert.Equal(t, map[string]governance.ActionType{
		"group_label:type::bug.usage":     governance.ActionAudit,
		"group_label:Type::Feature.usage": governance.ActionAudit,
	}, diffActions(plan))

	// Both matched: the subgroup inherits type::bug from the parent, so only
	// type::feature would be created there.
	both := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform", "platform/*"}, Ensure: standardLabels()})
	st2srv, client2, _ := seededSecurityServer(t)
	st2srv.State().AddLabel("group", 10, gogitlab.Label{Name: "type::bug", Color: "#CC0000"})
	plan, err = rec.PlanGroup(ctx, client2, sub, both)
	require.NoError(t, err)
	assert.Equal(t, map[string]governance.ActionType{
		"group_label:type::feature.color":       governance.ActionCreate,
		"group_label:type::feature.description": governance.ActionCreate,
	}, diffActions(plan))
}

func TestLabels_ProjectReport(t *testing.T) {
	ctx := context.Background()
	srv, client, proj := seededSecurityServer(t) // platform/fleet-governor
	st := srv.State()
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "type::bug", Color: "#CC0000"})
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "bug::perf", Color: "#999999"})
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "frontend", Color: "#999999"})
	st.SetLabelUsage("project", proj.ID, "bug::perf", 0, 3)
	cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, Ensure: standardLabels(), ManagedScopes: []string{"type", "bug"}})
	rec := governance.NewLabelsReconciler()

	res, err := rec.Apply(ctx, client, proj, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionAudit, res.Action)
	got := map[string]governance.Diff{}
	for _, d := range res.Diffs {
		got[d.Resource] = d
	}
	require.Len(t, got, 2)
	assert.Equal(t, "0 issues, 3 merge requests", got["project_label:bug::perf"].Fields[0].OldValue)
	assert.Contains(t, got["project_label:type::bug"].Details, "shadows the group label kept in platform")
	assert.Len(t, st.Labels("project", proj.ID), 3, "report mode changes nothing")
}

// GitLab lists the labels of the project's own group as well, marked with
// is_project_label: false, even with include_ancestor_groups=false.
func TestLabels_ProjectIgnoresGroupLabels(t *testing.T) {
	ctx := context.Background()
	rec := governance.NewLabelsReconciler()
	for _, mode := range []string{"report", "promote", "prune"} {
		t.Run(mode, func(t *testing.T) {
			srv, client, proj := seededSecurityServer(t)
			st := srv.State()
			st.AddLabel("group", 10, gogitlab.Label{Name: "type::bug", Color: "#CC0000"})
			st.AddLabel("group", 10, gogitlab.Label{Name: "bug::perf", Color: "#999999"})
			cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, Ensure: standardLabels(), ManagedScopes: []string{"bug"}, ProjectLabels: mode})

			listed, _, err := client.Labels().ListLabels(proj.ID, &gogitlab.ListLabelsOptions{IncludeAncestorGroups: new(false)})
			require.NoError(t, err)
			require.Len(t, listed, 2, "the group's labels are in the project's list")

			plan, err := rec.Plan(ctx, client, proj, cfg)
			require.NoError(t, err)
			assert.Equal(t, governance.ActionNoop, plan.Action)
			assert.Empty(t, plan.Diffs)
			res, err := rec.Apply(ctx, client, proj, cfg)
			require.NoError(t, err)
			assert.Equal(t, governance.ActionNoop, res.Action)
			assert.Len(t, st.Labels("group", 10), 2)

			// The project's own label of the same name is still found.
			st.AddLabel("project", proj.ID, gogitlab.Label{Name: "type::bug", Color: "#CC0000"})
			plan, err = rec.Plan(ctx, client, proj, cfg)
			require.NoError(t, err)
			require.Len(t, plan.Diffs, 1)
			assert.Equal(t, "project_label:type::bug", plan.Diffs[0].Resource)
		})
	}
}

func TestLabels_ProjectPromote(t *testing.T) {
	ctx := context.Background()
	srv, client, proj := seededSecurityServer(t)
	st := srv.State()
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "type::bug", Color: "#CC0000"})
	st.AddLabel("project", 102, gogitlab.Label{Name: "type::bug", Color: "#CC0000"}) // platform/core/cloud-infra
	cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, Ensure: standardLabels(), ProjectLabels: "promote"})
	rec := governance.NewLabelsReconciler()

	plan, err := rec.Plan(ctx, client, proj, cfg)
	require.NoError(t, err)
	assert.Equal(t, map[string]governance.ActionType{"project_label:type::bug.promote_to_group": governance.ActionUpdate}, diffActions(plan))
	_, err = rec.Apply(ctx, client, proj, cfg)
	require.NoError(t, err)
	assert.Empty(t, st.Labels("project", proj.ID))
	assert.Contains(t, labelNames(st.Labels("group", 10)), "type::bug")

	// A project in a subgroup would promote into the subgroup, not into the
	// group that keeps the managed label, so it is only reported.
	deep, ok := st.GetProject(102)
	require.True(t, ok)
	plan, err = rec.Plan(ctx, client, deep, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionAudit, plan.Action)
	require.Len(t, plan.Diffs, 1)
	assert.Contains(t, plan.Diffs[0].Details, "not promoted")
}

func TestLabels_ProjectPrune(t *testing.T) {
	ctx := context.Background()
	srv, client, proj := seededSecurityServer(t)
	st := srv.State()
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "bug::perf", Color: "#999999"})
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "bug::slow", Color: "#999999"})
	st.AddLabel("project", proj.ID, gogitlab.Label{Name: "bug::a,b", Color: "#999999"})
	st.SetLabelUsage("project", proj.ID, "bug::slow", 1, 0)
	cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, ManagedScopes: []string{"bug"}, ProjectLabels: "prune"})
	rec := governance.NewLabelsReconciler()

	plan, err := rec.Plan(ctx, client, proj, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionDelete, plan.Action)
	assert.Equal(t, map[string]governance.ActionType{
		"project_label:bug::perf.label": governance.ActionDelete,
		"project_label:bug::slow.usage": governance.ActionAudit,
		"project_label:bug::a,b.usage":  governance.ActionAudit,
	}, diffActions(plan))

	_, err = rec.Apply(ctx, client, proj, cfg)
	require.NoError(t, err)
	live := labelNames(st.Labels("project", proj.ID))
	assert.NotContains(t, live, "bug::perf")
	assert.Contains(t, live, "bug::slow")
	assert.Contains(t, live, "bug::a,b", "a label whose usage can't be counted is never deleted")
}

// Merge requests turned off answer 403. The project is still checked, and
// its labels are never deleted, because hidden items may still have them.
func TestLabels_ProjectWithDisabledFeatures(t *testing.T) {
	const mrPath = "/api/v4/projects/101/merge_requests"
	forbidden := func(path string) mockserver.FaultRule {
		return mockserver.FaultRule{Method: "GET", PathPrefix: path, StatusCode: 403, FailCount: 1000, Message: "403 Forbidden"}
	}
	for _, tc := range []struct {
		name  string
		setup func(srv *mockserver.MockGitLabServer, p *gogitlab.Project)
		usage string
	}{
		{"merge requests disabled", func(srv *mockserver.MockGitLabServer, p *gogitlab.Project) {
			p.MergeRequestsAccessLevel = gogitlab.DisabledAccessControl
			srv.Faults().AddRule(forbidden(mrPath))
		}, "0 issues, merge requests unknown (disabled in this project)"},
		{"merge requests forbidden", func(srv *mockserver.MockGitLabServer, _ *gogitlab.Project) {
			srv.Faults().AddRule(forbidden(mrPath))
		}, "0 issues, merge requests unknown (GitLab answered 403 Forbidden)"},
		{"issues disabled", func(_ *mockserver.MockGitLabServer, p *gogitlab.Project) {
			p.IssuesAccessLevel = gogitlab.DisabledAccessControl
		}, "issues unknown (disabled in this project), 0 merge requests"},
		{"both disabled", func(_ *mockserver.MockGitLabServer, p *gogitlab.Project) {
			p.IssuesAccessLevel = gogitlab.DisabledAccessControl
			p.MergeRequestsAccessLevel = gogitlab.DisabledAccessControl
		}, "usage unknown (disabled in this project)"},
	} {
		for _, mode := range []string{"report", "prune"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				ctx := context.Background()
				srv, client, seeded := seededSecurityServer(t)
				proj := *seeded
				tc.setup(srv, &proj)
				srv.State().AddLabel("project", proj.ID, gogitlab.Label{Name: "bug::perf", Color: "#999999"})
				cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"platform"}, ManagedScopes: []string{"bug"}, ProjectLabels: mode})

				res, err := governance.NewLabelsReconciler().Apply(ctx, client, &proj, cfg)
				require.NoError(t, err)
				assert.True(t, res.Success)
				require.Len(t, res.Diffs, 1)
				assert.Equal(t, governance.ActionAudit, res.Diffs[0].Action)
				assert.Equal(t, tc.usage, res.Diffs[0].Fields[0].OldValue)
				if mode == "prune" {
					assert.Contains(t, res.Diffs[0].Details, "not deleted because its usage is unknown")
				}
				assert.Len(t, srv.State().Labels("project", proj.ID), 1)
			})
		}
	}
}

func TestLabels_NotConfiguredOrNotMatched(t *testing.T) {
	ctx := context.Background()
	srv, client, proj := seededSecurityServer(t)
	rec := governance.NewLabelsReconciler()

	plan, err := rec.Plan(ctx, client, proj, &config.PolicyConfig{})
	require.NoError(t, err)
	assert.Equal(t, governance.ActionNoop, plan.Action)

	cfg := labelsPolicy(config.LabelGroupPolicy{Match: []string{"apps/*"}, ManagedScopes: []string{"type"}})
	plan, err = rec.Plan(ctx, client, proj, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionSkipped, plan.Action)

	group, _ := srv.State().GetGroup(20)
	gplan, err := rec.PlanGroup(ctx, client, group, cfg)
	require.NoError(t, err)
	assert.Equal(t, governance.ActionSkipped, gplan.Action)
}
