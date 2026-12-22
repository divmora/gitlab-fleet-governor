package governance

import (
	"context"
	"fmt"
	"slices"
	"strings"

	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
)

// scopeKind says which target branches an approval rule covers.
type scopeKind int

const (
	// scopeNone means the policy names branches but none is protected in the
	// project. The rule must not be written, because GitLab applies a rule
	// without branches to every branch.
	scopeNone scopeKind = iota
	scopeAllBranches
	scopeAllProtected
	scopeNamed
)

// branchScope is the set of target branches of one approval rule in one project.
type branchScope struct {
	kind       scopeKind
	names      []string // sorted, for scopeNamed
	ids        []int64
	unresolved []string // branches in the policy with no protected branch entry
}

// String renders the scope for diffs.
func (s branchScope) String() string {
	switch s.kind {
	case scopeAllBranches:
		return "all branches"
	case scopeAllProtected:
		return "all protected branches"
	case scopeNamed:
		return strings.Join(s.names, ", ")
	default:
		return "none"
	}
}

// equal compares by name: a branch that is unprotected and protected again
// gets a new ID, and GitLab drops the old one from the rule.
func (s branchScope) equal(o branchScope) bool {
	return s.kind == o.kind && slices.Equal(s.names, o.names)
}

// options returns the API fields that give a rule this scope. live is nil for
// a new rule. Fields that don't need to be sent are nil.
func (s branchScope) options(live *gogitlab.ProjectApprovalRule) (branchIDs *[]int64, allProtected *bool) {
	if s.kind == scopeAllProtected {
		return nil, new(true)
	}
	if live != nil && live.AppliesToAllProtectedBranches {
		allProtected = new(false)
	}
	if s.kind == scopeNamed {
		return &s.ids, allProtected
	}
	if live != nil {
		// An empty list clears the branches.
		return &[]int64{}, allProtected
	}
	return nil, nil
}

// verify fails when GitLab saved a rule for named branches as a rule for every
// branch. GitLab ignores branch IDs it doesn't accept instead of refusing them.
func (s branchScope) verify(saved *gogitlab.ProjectApprovalRule) error {
	if s.kind != scopeNamed || saved == nil || liveBranchScope(saved).kind != scopeAllBranches {
		return nil
	}
	return fmt.Errorf("GitLab saved approval rule '%s' (ID %d) for all branches instead of %s", saved.Name, saved.ID, s)
}

func liveBranchScope(live *gogitlab.ProjectApprovalRule) branchScope {
	// GitLab lists every protected branch on such a rule, so check it first.
	if live.AppliesToAllProtectedBranches {
		return branchScope{kind: scopeAllProtected}
	}
	var s branchScope
	for _, pb := range live.ProtectedBranches {
		if pb != nil {
			s.names = append(s.names, pb.Name)
		}
	}
	if len(s.names) == 0 {
		return branchScope{kind: scopeAllBranches}
	}
	s.kind = scopeNamed
	slices.Sort(s.names)
	s.names = slices.Compact(s.names)
	return s
}

// unresolvedScopeDiff reports branches that a rule can't cover. The message is
// a field value because the CSV and Markdown reports show only fields.
func unresolvedScopeDiff(rule string, s branchScope) Diff {
	missing := strings.Join(s.unresolved, ", ")
	msg := fmt.Sprintf("rule '%s' skipped: no protected branch entry for %s", rule, missing)
	if s.kind == scopeNamed {
		msg = fmt.Sprintf("rule '%s' covers only %s: no protected branch entry for %s", rule, s, missing)
	}
	return NewDiffBuilder().
		AddField("unresolved_branches", msg, nil, ActionAudit).
		SetDetails(msg).
		Build(fmt.Sprintf("approval_rule:%s", rule), ActionAudit)
}

// branchScopeResolver turns the branch fields of approval rules into one
// project's protected branches.
type branchScopeResolver struct {
	live          []*gogitlab.ProtectedBranch
	planned       map[string]bool
	defaultBranch string
}

// newBranchScopeResolver lists the project's protected branches if any rule
// needs them.
func newBranchScopeResolver(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig, planned map[string]bool) (*branchScopeResolver, error) {
	r := &branchScopeResolver{planned: planned, defaultBranch: project.DefaultBranch}
	// project_settings runs later and may change the default branch.
	if ps := cfg.Policies.ProjectSettings; ps != nil && ps.DefaultBranch != "" {
		r.defaultBranch = ps.DefaultBranch
	}

	if !slices.ContainsFunc(cfg.Policies.ApprovalRules.Rules, namesBranches) {
		return r, nil
	}
	live, err := NewProtectedBranchesReconciler().fetchAllLiveProtectedBranches(ctx, client, project.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to list protected branches for project %d: %w", project.ID, err)
	}
	r.live = live
	return r, nil
}

func isTrue(b *bool) bool { return b != nil && *b }

func namesBranches(rule config.ApprovalRuleConfig) bool {
	return isTrue(rule.DefaultBranchOnly) || len(rule.ProtectedBranchNames) > 0 || len(rule.ProtectedBranchIDs) > 0
}

func (r *branchScopeResolver) resolve(rule config.ApprovalRuleConfig) branchScope {
	if isTrue(rule.AppliesToAllProtectedBranches) {
		return branchScope{kind: scopeAllProtected}
	}
	if !namesBranches(rule) {
		return branchScope{kind: scopeAllBranches}
	}

	var s branchScope
	add := func(label string, matches func(*gogitlab.ProtectedBranch) bool) {
		found := false
		for _, pb := range r.live {
			if pb != nil && matches(pb) {
				s.names = append(s.names, pb.Name)
				s.ids = append(s.ids, pb.ID)
				found = true
			}
		}
		if !found {
			s.unresolved = append(s.unresolved, label)
		}
	}
	addName := func(name, label string) {
		if r.planned[name] && !slices.ContainsFunc(r.live, func(pb *gogitlab.ProtectedBranch) bool { return pb != nil && pb.Name == name }) {
			s.names = append(s.names, name)
			return
		}
		add(label, func(pb *gogitlab.ProtectedBranch) bool { return pb.Name == name })
	}

	for _, name := range rule.ProtectedBranchNames {
		name = strings.TrimSpace(name)
		addName(name, fmt.Sprintf("'%s'", name))
	}
	for _, id := range rule.ProtectedBranchIDs {
		add(fmt.Sprintf("ID %d", id), func(pb *gogitlab.ProtectedBranch) bool { return pb.ID == id })
	}
	if isTrue(rule.DefaultBranchOnly) {
		if r.defaultBranch == "" {
			s.unresolved = append(s.unresolved, "the default branch (the project has none)")
		} else {
			addName(r.defaultBranch, fmt.Sprintf("default branch '%s'", r.defaultBranch))
		}
	}

	if len(s.names) > 0 {
		s.kind = scopeNamed
	}
	slices.Sort(s.names)
	s.names = slices.Compact(s.names)
	slices.Sort(s.ids)
	s.ids = slices.Compact(s.ids)
	return s
}
