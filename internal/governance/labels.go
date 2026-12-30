package governance

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
)

// LabelsReconciler keeps a standard set of group labels in every group a
// labels policy matches, and finds labels that drift from it: group or
// project labels in a managed scope that the policy doesn't list, and
// project or subgroup labels that shadow a managed group label.
//
// Creating and updating group labels is the only change made by default.
// Promoting and deleting labels are opt-in, and a label is only deleted
// when no issue or merge request uses it, because deleting a label removes
// it from everything that has it and cannot be undone.
type LabelsReconciler struct{}

// NewLabelsReconciler instantiates a new LabelsReconciler.
func NewLabelsReconciler() *LabelsReconciler {
	return &LabelsReconciler{}
}

// Name returns the operation identifier.
func (r *LabelsReconciler) Name() string {
	return "labels"
}

// Order returns the execution order sequence (7), right after group
// settings, so standard group labels exist before projects are checked.
func (r *LabelsReconciler) Order() int {
	return 7
}

// labelChange is one mutation the reconciler will make.
type labelChange struct {
	action ActionType
	name   string
	run    func() error
}

// labelOwner abstracts the project and group label APIs.
type labelOwner struct {
	kind  ResourceType
	id    int64
	path  string
	usage func(name string) (labelUsage, error)
}

// labelUsage counts the issues and merge requests that carry a label. A
// count that can't be read has the reason it is unknown instead.
type labelUsage struct {
	issues, mergeRequests               int64
	issuesUnknown, mergeRequestsUnknown string
}

// unused reports whether the label is known not to be used anywhere.
func (u labelUsage) unused() bool {
	return !u.unknown() && u.issues == 0 && u.mergeRequests == 0
}

// unknown reports whether either count is missing.
func (u labelUsage) unknown() bool {
	return u.issuesUnknown != "" || u.mergeRequestsUnknown != ""
}

// keptReason says why prune keeps a label that isn't unused.
func (u labelUsage) keptReason() string {
	if u.unknown() && u.issues == 0 && u.mergeRequests == 0 {
		return "not deleted because its usage is unknown"
	}
	return "not deleted because it is in use"
}

func (u labelUsage) String() string {
	if u.issuesUnknown != "" && u.issuesUnknown == u.mergeRequestsUnknown {
		return "usage unknown (" + u.issuesUnknown + ")"
	}
	issues, mrs := plural(u.issues, "issue"), plural(u.mergeRequests, "merge request")
	if u.issuesUnknown != "" {
		issues = "issues unknown (" + u.issuesUnknown + ")"
	}
	if u.mergeRequestsUnknown != "" {
		mrs = "merge requests unknown (" + u.mergeRequestsUnknown + ")"
	}
	return issues + ", " + mrs
}

// featureCount counts the issues or merge requests of a project that carry
// a label. GitLab hides the items of a disabled feature: merge requests
// answer 403, and an empty list would not mean the label is unused, because
// the items come back when the feature is turned on again. So a disabled
// or forbidden feature gives a reason instead of a count.
func featureCount(access gogitlab.AccessControlValue, count func() (int64, error)) (n int64, unknown string, err error) {
	if access == gogitlab.DisabledAccessControl {
		return 0, "disabled in this project", nil
	}
	n, err = count()
	if gogitlab.HasStatusCode(err, http.StatusForbidden) {
		return 0, "GitLab answered 403 Forbidden", nil
	}
	return n, "", err
}

func plural(n int64, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// countFromResponse returns the number of items a one-per-page list found.
// GitLab leaves out X-Total on very large result sets, so a missing total
// with a next page counts as "at least two".
func countFromResponse[T any](items []T, resp *gogitlab.Response) int64 {
	if resp != nil && resp.TotalItems > 0 {
		return resp.TotalItems
	}
	n := int64(len(items))
	if resp != nil && resp.NextPage > 0 {
		n++
	}
	return n
}

// usageFilterable reports whether a label name can be used in the
// issues and merge requests `labels` filter: the filter splits on commas,
// and "None" and "Any" are keywords rather than label names.
func usageFilterable(name string) (bool, string) {
	if strings.Contains(name, ",") {
		return false, "name contains a comma"
	}
	switch strings.ToLower(name) {
	case "none", "any":
		return false, "name is a filter keyword"
	}
	return true, ""
}

func projectLabelOwner(ctx context.Context, client gitlab.GitLabClient, p *gogitlab.Project) labelOwner {
	opt := gogitlab.WithContext(ctx)
	return labelOwner{
		kind: ResourceTypeProject, id: p.ID, path: p.PathWithNamespace,
		usage: func(name string) (labelUsage, error) {
			if ok, why := usageFilterable(name); !ok {
				return labelUsage{issuesUnknown: why, mergeRequestsUnknown: why}, nil
			}
			lbl := gogitlab.LabelOptions{name}
			var u labelUsage
			var err error
			u.issues, u.issuesUnknown, err = featureCount(p.IssuesAccessLevel, func() (int64, error) {
				issues, resp, err := client.Issues().ListProjectIssues(p.ID, &gogitlab.ListProjectIssuesOptions{
					ListOptions: gogitlab.ListOptions{PerPage: 1}, Labels: &lbl, State: new("all"), Scope: new("all"),
				}, opt)
				return countFromResponse(issues, resp), err
			})
			if err != nil {
				return labelUsage{}, fmt.Errorf("failed to count issues with label %q: %w", name, err)
			}
			u.mergeRequests, u.mergeRequestsUnknown, err = featureCount(p.MergeRequestsAccessLevel, func() (int64, error) {
				mrs, resp, err := client.MergeRequests().ListProjectMergeRequests(p.ID, &gogitlab.ListProjectMergeRequestsOptions{
					ListOptions: gogitlab.ListOptions{PerPage: 1}, Labels: &lbl, State: new("all"), Scope: new("all"),
				}, opt)
				return countFromResponse(mrs, resp), err
			})
			if err != nil {
				return labelUsage{}, fmt.Errorf("failed to count merge requests with label %q: %w", name, err)
			}
			return u, nil
		},
	}
}

func groupLabelOwner(ctx context.Context, client gitlab.GitLabClient, g *gogitlab.Group) labelOwner {
	opt := gogitlab.WithContext(ctx)
	return labelOwner{
		kind: ResourceTypeGroup, id: g.ID, path: g.FullPath,
		usage: func(name string) (labelUsage, error) {
			if ok, why := usageFilterable(name); !ok {
				return labelUsage{issuesUnknown: why, mergeRequestsUnknown: why}, nil
			}
			lbl := gogitlab.LabelOptions{name}
			issues, resp, err := client.Issues().ListGroupIssues(g.ID, &gogitlab.ListGroupIssuesOptions{
				ListOptions: gogitlab.ListOptions{PerPage: 1}, Labels: &lbl, State: new("all"), Scope: new("all"),
			}, opt)
			if err != nil {
				return labelUsage{}, fmt.Errorf("failed to count issues with label %q: %w", name, err)
			}
			u := labelUsage{issues: countFromResponse(issues, resp)}
			mrs, resp, err := client.MergeRequests().ListGroupMergeRequests(g.ID, &gogitlab.ListGroupMergeRequestsOptions{
				ListOptions: gogitlab.ListOptions{PerPage: 1}, Labels: &lbl, State: new("all"), Scope: new("all"),
			}, opt)
			if err != nil {
				return labelUsage{}, fmt.Errorf("failed to count merge requests with label %q: %w", name, err)
			}
			u.mergeRequests = countFromResponse(mrs, resp)
			return u, nil
		},
	}
}

// Plan reports project labels that shadow a managed group label or sit in
// a managed scope, and what project_labels would do with them.
func (r *LabelsReconciler) Plan(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig) (*PlanResult, error) {
	start := time.Now()
	diffs, _, skip, err := r.evaluateProject(ctx, client, project, cfg)
	return r.planResult(ResourceTypeProject, project.ID, project.PathWithNamespace, diffs, skip, err, start)
}

// Apply promotes or deletes project labels as project_labels says.
func (r *LabelsReconciler) Apply(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig) (*ApplyResult, error) {
	start := time.Now()
	diffs, changes, skip, err := r.evaluateProject(ctx, client, project, cfg)
	return r.apply(ResourceTypeProject, project.ID, project.PathWithNamespace, diffs, changes, skip, err, start)
}

// PlanGroup reports the group labels to create and update, and stray
// group labels in managed scopes.
func (r *LabelsReconciler) PlanGroup(ctx context.Context, client gitlab.GitLabClient, group *gogitlab.Group, cfg *config.PolicyConfig) (*PlanResult, error) {
	start := time.Now()
	diffs, _, skip, err := r.evaluateGroup(ctx, client, group, cfg)
	return r.planResult(ResourceTypeGroup, group.ID, group.FullPath, diffs, skip, err, start)
}

// ApplyGroup creates and updates the standard group labels, and deletes
// unused stray group labels when prune_unmanaged is set.
func (r *LabelsReconciler) ApplyGroup(ctx context.Context, client gitlab.GitLabClient, group *gogitlab.Group, cfg *config.PolicyConfig) (*ApplyResult, error) {
	start := time.Now()
	diffs, changes, skip, err := r.evaluateGroup(ctx, client, group, cfg)
	return r.apply(ResourceTypeGroup, group.ID, group.FullPath, diffs, changes, skip, err, start)
}

func (r *LabelsReconciler) planResult(kind ResourceType, id int64, path string, diffs []Diff, skip string, err error, start time.Time) (*PlanResult, error) {
	if err != nil {
		return nil, err
	}
	if skip != "" {
		return NewSkippedPlanResult(r.Name(), kind, id, path, skip), nil
	}
	if len(diffs) == 0 {
		return NewNoopPlanResult(r.Name(), kind, id, path), nil
	}
	res := NewPlanResult(r.Name(), kind, id, path, overallLabelAction(diffs), diffs)
	res.Duration = time.Since(start)
	return res, nil
}

func (r *LabelsReconciler) apply(kind ResourceType, id int64, path string, diffs []Diff, changes []labelChange, skip string, err error, start time.Time) (*ApplyResult, error) {
	if err != nil {
		return NewApplyResult(r.Name(), kind, id, path, ActionNoop, StatusFailed, nil, err, start), err
	}
	if skip != "" {
		return NewSkippedApplyResult(r.Name(), kind, id, path, skip), nil
	}
	if len(diffs) == 0 {
		return NewNoopApplyResult(r.Name(), kind, id, path), nil
	}
	for _, c := range changes {
		if err := c.run(); err != nil {
			applyErr := fmt.Errorf("failed to %s label %q on %s %d: %w", strings.ToLower(string(c.action)), c.name, kind, id, err)
			return NewApplyResult(r.Name(), kind, id, path, c.action, StatusFailed, diffs, applyErr, start), applyErr
		}
	}
	return NewApplyResult(r.Name(), kind, id, path, overallLabelAction(diffs), StatusSuccess, diffs, nil, start), nil
}

// overallLabelAction is the single action of a set of diffs, or UPDATE
// when they mix changes. Findings alone are AUDIT.
func overallLabelAction(diffs []Diff) ActionType {
	var action ActionType
	for _, d := range diffs {
		if d.Action == ActionAudit {
			continue
		}
		if action == "" {
			action = d.Action
		} else if action != d.Action {
			return ActionUpdate
		}
	}
	if action == "" {
		return ActionAudit
	}
	return action
}

// labelSet indexes a policy's standard labels.
type labelSet struct {
	byName map[string]config.LabelConfig
	folded map[string]bool
	scopes map[string]bool
}

func newLabelSet(p *config.LabelGroupPolicy) labelSet {
	s := labelSet{byName: map[string]config.LabelConfig{}, folded: map[string]bool{}, scopes: map[string]bool{}}
	for _, l := range p.Ensure {
		s.byName[l.Name] = l
		s.folded[strings.ToLower(l.Name)] = true
	}
	for _, sc := range p.ManagedScopes {
		s.scopes[strings.ToLower(strings.TrimSpace(sc))] = true
	}
	return s
}

// strayReason says why a label that isn't one of the standard labels
// breaks the policy, or "" when it doesn't.
func (s labelSet) strayReason(name string) string {
	if s.folded[strings.ToLower(name)] {
		return "differs only in case from a managed label"
	}
	if sc := config.LabelScope(name); sc != "" && s.scopes[strings.ToLower(sc)] {
		return fmt.Sprintf("in managed scope %q but not in the policy", sc)
	}
	return ""
}

// projectNamespace returns the full path of the namespace a project is in.
func projectNamespace(p *gogitlab.Project) string {
	if p.Namespace != nil && p.Namespace.FullPath != "" {
		return p.Namespace.FullPath
	}
	if idx := strings.LastIndex(p.PathWithNamespace, "/"); idx > 0 {
		return p.PathWithNamespace[:idx]
	}
	return ""
}

func (r *LabelsReconciler) evaluateProject(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig) ([]Diff, []labelChange, string, error) {
	if cfg == nil || cfg.Policies.Labels == nil {
		return nil, nil, "", nil
	}
	if project.Namespace != nil && project.Namespace.Kind == "user" {
		return nil, nil, "project is in a personal namespace", nil
	}
	ns := projectNamespace(project)
	pol, matched := cfg.Policies.Labels.GoverningLabelPolicy(ns)
	if pol == nil {
		return nil, nil, "no labels policy matches this project's groups", nil
	}
	set := newLabelSet(pol)
	mode := pol.ProjectLabelsMode()
	// Promote merges a project label into a label of the project's own
	// group, so it only reaches the managed label when that group is the
	// one the policy keeps the standard labels in.
	canPromote := strings.EqualFold(ns, matched)

	opt := gogitlab.WithContext(ctx)
	labels, err := listAll(func(page int64) ([]*gogitlab.Label, *gogitlab.Response, error) {
		return client.Labels().ListLabels(project.ID, &gogitlab.ListLabelsOptions{
			ListOptions: gogitlab.ListOptions{PerPage: 100, Page: page}, IncludeAncestorGroups: new(false),
		}, opt)
	})
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to list labels for project %d: %w", project.ID, err)
	}
	sortLabels(labels)
	owner := projectLabelOwner(ctx, client, project)

	var diffs []Diff
	var changes []labelChange
	for _, l := range labels {
		// GitLab lists the labels of the project's own group even with
		// include_ancestor_groups=false. Those belong to the group, so they
		// must never be reported, promoted or deleted from here.
		if l == nil || !l.IsProjectLabel {
			continue
		}
		_, shadow := set.byName[l.Name]
		reason := ""
		if shadow {
			reason = fmt.Sprintf("shadows the group label kept in %s", matched)
		} else if reason = set.strayReason(l.Name); reason == "" {
			continue
		}
		resource := "project_label:" + l.Name

		if mode == config.ProjectLabelsPromote && shadow && canPromote {
			b := NewDiffBuilder()
			b.AddField("promote_to_group", l.Name, matched, ActionUpdate)
			b.SetDetails(reason + "; promote merges it into the group label")
			diffs = append(diffs, b.Build(resource, ActionUpdate))
			labelID := l.ID
			changes = append(changes, labelChange{action: ActionUpdate, name: l.Name, run: func() error {
				_, err := client.Labels().PromoteLabel(project.ID, labelID, opt)
				return err
			}})
			continue
		}

		usage, err := owner.usage(l.Name)
		if err != nil {
			return nil, nil, "", fmt.Errorf("project %d: %w", project.ID, err)
		}
		if mode == config.ProjectLabelsPrune && usage.unused() {
			b := NewDiffBuilder()
			b.AddField("label", l.Name, nil, ActionDelete)
			b.SetDetails(reason + "; not used by any issue or merge request")
			diffs = append(diffs, b.Build(resource, ActionDelete))
			labelID := l.ID
			changes = append(changes, labelChange{action: ActionDelete, name: l.Name, run: func() error {
				_, err := client.Labels().DeleteLabel(project.ID, labelID, nil, opt)
				return err
			}})
			continue
		}

		details := reason
		switch {
		case mode == config.ProjectLabelsPromote && shadow:
			details += fmt.Sprintf("; not promoted because the managed label is kept in %s, not in this project's group %s", matched, ns)
		case mode == config.ProjectLabelsPrune:
			details += "; " + usage.keptReason()
		}
		b := NewDiffBuilder()
		b.AddField("usage", usage.String(), nil, ActionAudit)
		b.SetDetails(details)
		diffs = append(diffs, b.Build(resource, ActionAudit))
	}
	return diffs, changes, "", nil
}

func (r *LabelsReconciler) evaluateGroup(ctx context.Context, client gitlab.GitLabClient, group *gogitlab.Group, cfg *config.PolicyConfig) ([]Diff, []labelChange, string, error) {
	if cfg == nil || cfg.Policies.Labels == nil {
		return nil, nil, "", nil
	}
	pol, matched := cfg.Policies.Labels.GoverningLabelPolicy(group.FullPath)
	if pol == nil {
		return nil, nil, "no labels policy matches this group", nil
	}
	set := newLabelSet(pol)
	own := strings.EqualFold(matched, group.FullPath)
	prune := pol.PruneUnmanaged != nil && *pol.PruneUnmanaged

	opt := gogitlab.WithContext(ctx)
	list := func(ancestors bool) ([]*gogitlab.GroupLabel, error) {
		return listAll(func(page int64) ([]*gogitlab.GroupLabel, *gogitlab.Response, error) {
			return client.GroupLabels().ListGroupLabels(group.ID, &gogitlab.ListGroupLabelsOptions{
				ListOptions:             gogitlab.ListOptions{PerPage: 100, Page: page},
				IncludeAncestorGroups:   new(ancestors),
				IncludeDescendantGroups: new(false),
				OnlyGroupLabels:         new(true),
			}, opt)
		})
	}
	labels, err := list(false)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to list labels for group %d: %w", group.ID, err)
	}
	byName := map[string]*gogitlab.GroupLabel{}
	for _, l := range labels {
		if l != nil {
			byName[l.Name] = l
		}
	}

	var diffs []Diff
	var changes []labelChange

	if own {
		var inherited map[string]bool
		for _, want := range pol.Ensure {
			resource := "group_label:" + want.Name
			live, found := byName[want.Name]
			if !found {
				// A label an ancestor group already has is inherited here;
				// creating a copy would split it in two.
				if inherited == nil {
					inherited = map[string]bool{}
					if group.ParentID != 0 {
						all, err := list(true)
						if err != nil {
							return nil, nil, "", fmt.Errorf("failed to list inherited labels for group %d: %w", group.ID, err)
						}
						for _, l := range all {
							if l != nil {
								inherited[l.Name] = true
							}
						}
					}
				}
				if inherited[want.Name] {
					continue
				}
				b := NewDiffBuilder()
				b.AddField("color", nil, want.Color, ActionCreate)
				if want.Description != nil {
					b.AddField("description", nil, *want.Description, ActionCreate)
				}
				b.SetDetails("standard label missing from the group")
				diffs = append(diffs, b.Build(resource, ActionCreate))
				create := &gogitlab.CreateGroupLabelOptions{Name: new(want.Name), Color: new(want.Color), Description: want.Description}
				changes = append(changes, labelChange{action: ActionCreate, name: want.Name, run: func() error {
					_, _, err := client.GroupLabels().CreateGroupLabel(group.ID, create, opt)
					return err
				}})
				continue
			}

			b := NewDiffBuilder()
			update := &gogitlab.UpdateGroupLabelOptions{}
			if config.NormalizeLabelColor(live.Color) != config.NormalizeLabelColor(want.Color) {
				b.AddField("color", live.Color, want.Color, ActionUpdate)
				update.Color = new(want.Color)
			}
			if want.Description != nil && live.Description != *want.Description {
				b.AddField("description", live.Description, *want.Description, ActionUpdate)
				update.Description = want.Description
			}
			if !b.HasChanges() {
				continue
			}
			b.SetDetails("standard label differs from the policy")
			diffs = append(diffs, b.Build(resource, ActionUpdate))
			labelID := live.ID
			changes = append(changes, labelChange{action: ActionUpdate, name: want.Name, run: func() error {
				_, _, err := client.GroupLabels().UpdateGroupLabel(group.ID, labelID, update, opt)
				return err
			}})
		}
	}

	owner := groupLabelOwner(ctx, client, group)
	sorted := make([]*gogitlab.GroupLabel, 0, len(labels))
	for _, l := range labels {
		if l != nil {
			sorted = append(sorted, l)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, l := range sorted {
		_, managed := set.byName[l.Name]
		reason := ""
		switch {
		case managed && own:
			continue
		case managed:
			reason = fmt.Sprintf("copy of the group label kept in %s", matched)
		default:
			if reason = set.strayReason(l.Name); reason == "" {
				continue
			}
		}
		resource := "group_label:" + l.Name
		usage, err := owner.usage(l.Name)
		if err != nil {
			return nil, nil, "", fmt.Errorf("group %d: %w", group.ID, err)
		}
		if prune && usage.unused() {
			b := NewDiffBuilder()
			b.AddField("label", l.Name, nil, ActionDelete)
			b.SetDetails(reason + "; not used by any issue or merge request")
			diffs = append(diffs, b.Build(resource, ActionDelete))
			labelID := l.ID
			changes = append(changes, labelChange{action: ActionDelete, name: l.Name, run: func() error {
				_, err := client.GroupLabels().DeleteGroupLabel(group.ID, labelID, nil, opt)
				return err
			}})
			continue
		}
		details := reason
		if prune {
			details += "; " + usage.keptReason()
		}
		b := NewDiffBuilder()
		b.AddField("usage", usage.String(), nil, ActionAudit)
		b.SetDetails(details)
		diffs = append(diffs, b.Build(resource, ActionAudit))
	}
	return diffs, changes, "", nil
}

func sortLabels(labels []*gogitlab.Label) {
	sort.SliceStable(labels, func(i, j int) bool {
		if labels[i] == nil || labels[j] == nil {
			return labels[j] == nil && labels[i] != nil
		}
		return labels[i].Name < labels[j].Name
	})
}
