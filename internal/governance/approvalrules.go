package governance

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
)

// CachingResolver resolves GitLab usernames and group paths to numeric IDs
// with thread-safe in-memory caching to eliminate redundant API queries.
type CachingResolver struct {
	mu         sync.RWMutex
	userCache  map[string]int64 // username (lowercase) -> userID
	groupCache map[string]int64 // groupPath (lowercase) -> groupID
}

// NewCachingResolver initializes a new CachingResolver.
func NewCachingResolver() *CachingResolver {
	return &CachingResolver{
		userCache:  make(map[string]int64),
		groupCache: make(map[string]int64),
	}
}

// ResolveUsername looks up a username and returns its GitLab user ID.
func (r *CachingResolver) ResolveUsername(ctx context.Context, client gitlab.GitLabClient, username string) (int64, error) {
	cleanUser := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(username)), "@")
	if cleanUser == "" {
		return 0, fmt.Errorf("empty username provided")
	}

	r.mu.RLock()
	if id, ok := r.userCache[cleanUser]; ok {
		r.mu.RUnlock()
		return id, nil
	}
	r.mu.RUnlock()

	users, _, err := client.Users().ListUsers(&gogitlab.ListUsersOptions{
		Username: new(cleanUser),
	}, gogitlab.WithContext(ctx))
	if err != nil {
		return 0, fmt.Errorf("failed to lookup user '%s': %w", cleanUser, err)
	}

	if len(users) == 0 {
		return 0, fmt.Errorf("user '%s' not found in GitLab instance", cleanUser)
	}

	userID := users[0].ID
	r.mu.Lock()
	r.userCache[cleanUser] = userID
	r.mu.Unlock()

	return userID, nil
}

// ResolveGroupPath looks up a group full path and returns its GitLab group ID.
func (r *CachingResolver) ResolveGroupPath(ctx context.Context, client gitlab.GitLabClient, groupPath string) (int64, error) {
	cleanPath := strings.Trim(strings.TrimSpace(strings.ToLower(groupPath)), "/")
	if cleanPath == "" {
		return 0, fmt.Errorf("empty group path provided")
	}

	r.mu.RLock()
	if id, ok := r.groupCache[cleanPath]; ok {
		r.mu.RUnlock()
		return id, nil
	}
	r.mu.RUnlock()

	group, _, err := client.Groups().GetGroup(cleanPath, nil, gogitlab.WithContext(ctx))
	if err != nil {
		return 0, fmt.Errorf("failed to lookup group '%s': %w", cleanPath, err)
	}
	if group == nil {
		return 0, fmt.Errorf("group '%s' not found in GitLab instance", cleanPath)
	}

	r.mu.Lock()
	r.groupCache[cleanPath] = group.ID
	r.mu.Unlock()

	return group.ID, nil
}

// ApprovalRulesReconciler reconciles project MR approval settings and named approval rules.
type ApprovalRulesReconciler struct {
	resolver *CachingResolver
}

// NewApprovalRulesReconciler instantiates an ApprovalRulesReconciler.
func NewApprovalRulesReconciler(resolver ...*CachingResolver) *ApprovalRulesReconciler {
	var res *CachingResolver
	if len(resolver) > 0 && resolver[0] != nil {
		res = resolver[0]
	} else {
		res = NewCachingResolver()
	}
	return &ApprovalRulesReconciler{resolver: res}
}

// NewApprovalRulesOperation creates an ApprovalRulesReconciler.
func NewApprovalRulesOperation(resolver ...*CachingResolver) *ApprovalRulesReconciler {
	return NewApprovalRulesReconciler(resolver...)
}

// Name returns the operation identifier.
func (r *ApprovalRulesReconciler) Name() string {
	return "approval_rules"
}

// Order returns the execution order sequence (30).
func (r *ApprovalRulesReconciler) Order() int {
	return 30
}

// approvalRuleStep is one change to a project's approval rules.
type approvalRuleStep struct {
	rule     config.ApprovalRuleConfig
	live     *gogitlab.ProjectApprovalRule // nil when the rule is created
	userIDs  []int64
	groupIDs []int64
	scope    branchScope
	prune    bool
}

// approvalPlan holds everything one project needs to match the policy. Plan
// reports diffs, Apply also executes settingsChanged and steps.
type approvalPlan struct {
	settings        *config.ApprovalSettingsConfig
	settingsChanged bool
	steps           []approvalRuleStep
	diffs           []Diff
}

// action is Update when anything changes and Audit when there are only findings.
func (p *approvalPlan) action() ActionType {
	if !p.settingsChanged && len(p.steps) == 0 {
		return ActionAudit
	}
	return ActionUpdate
}

// Plan computes the diff between desired MR approval configuration/rules and GitLab state.
func (r *ApprovalRulesReconciler) Plan(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig) (*PlanResult, error) {
	if cfg == nil || cfg.Policies.ApprovalRules == nil {
		return NewNoopPlanResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace), nil
	}

	// protected_branches runs before this reconciler, so a branch it is about
	// to protect counts as protected in a dry run.
	planned := make(map[string]bool, len(cfg.Policies.ProtectedBranches))
	for _, pb := range cfg.Policies.ProtectedBranches {
		planned[pb.Name] = true
	}

	plan, err := r.buildPlan(ctx, client, project, cfg, planned)
	if err != nil {
		return nil, err
	}
	if len(plan.diffs) == 0 {
		return NewNoopPlanResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace), nil
	}
	return NewPlanResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace, plan.action(), plan.diffs), nil
}

// buildPlan compares the policy with the live project. planned names the
// branches that will be protected before the rules are applied.
func (r *ApprovalRulesReconciler) buildPlan(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig, planned map[string]bool) (*approvalPlan, error) {
	appConfig := cfg.Policies.ApprovalRules
	plan := &approvalPlan{settings: effectiveApprovalSettings(appConfig)}

	// 1. Project General MR Approval Settings
	if plan.settings != nil {
		liveApprovals, _, err := client.ApprovalRules().GetApprovalConfiguration(project.ID, gogitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to get project approval configuration for project %d: %w", project.ID, err)
		}
		if liveApprovals == nil {
			liveApprovals = &gogitlab.ProjectApprovals{}
		}

		if d := r.diffApprovalSettings(plan.settings, liveApprovals); d.HasChanges() {
			plan.settingsChanged = true
			plan.diffs = append(plan.diffs, d)
		}
	}

	// 2. Named Approval Rules
	liveRules, _, err := client.ApprovalRules().GetProjectApprovalRules(project.ID, nil, gogitlab.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("failed to list project approval rules for project %d: %w", project.ID, err)
	}

	liveRulesMap := make(map[string]*gogitlab.ProjectApprovalRule)
	for _, lr := range liveRules {
		if lr != nil {
			liveRulesMap[strings.ToLower(strings.TrimSpace(lr.Name))] = lr
		}
	}

	branches, err := newBranchScopeResolver(ctx, client, project, cfg, planned)
	if err != nil {
		return nil, err
	}

	matchedLiveRuleIDs := make(map[int64]bool)
	for _, ruleCfg := range appConfig.Rules {
		live := liveRulesMap[strings.ToLower(strings.TrimSpace(ruleCfg.Name))]
		if live != nil {
			// Set before the scope is checked, so that prune never deletes a
			// rule the policy declares.
			matchedLiveRuleIDs[live.ID] = true
		}

		userIDs, err := r.resolveUserIDs(ctx, client, ruleCfg)
		if err != nil {
			return nil, fmt.Errorf("rule '%s' user resolution failed: %w", ruleCfg.Name, err)
		}
		groupIDs, err := r.resolveGroupIDs(ctx, client, ruleCfg)
		if err != nil {
			return nil, fmt.Errorf("rule '%s' group resolution failed: %w", ruleCfg.Name, err)
		}

		scope := branches.resolve(ruleCfg)
		if len(scope.unresolved) > 0 {
			plan.diffs = append(plan.diffs, unresolvedScopeDiff(ruleCfg.Name, scope))
		}
		if scope.kind == scopeNone {
			// GitLab treats a rule without branches as a rule for every
			// branch, so leave the project as it is.
			continue
		}

		var diff Diff
		if live == nil {
			diff = createRuleDiff(ruleCfg, userIDs, groupIDs, scope)
		} else {
			diff = r.diffSingleRule(ruleCfg, live, userIDs, groupIDs, scope)
		}
		if diff.HasChanges() {
			plan.diffs = append(plan.diffs, diff)
			plan.steps = append(plan.steps, approvalRuleStep{rule: ruleCfg, live: live, userIDs: userIDs, groupIDs: groupIDs, scope: scope})
		}
	}

	// 3. Drift Pruning of unmanaged rules (if prune is enabled)
	if appConfig.Prune != nil && *appConfig.Prune {
		for _, lr := range liveRules {
			if lr == nil || matchedLiveRuleIDs[lr.ID] {
				continue
			}
			// Skip system/report/code_owner rules unless regular
			if lr.RuleType != "" && lr.RuleType != "regular" {
				continue
			}
			builder := NewDiffBuilder()
			builder.AddField("name", lr.Name, nil, ActionDelete)
			builder.AddField("id", lr.ID, nil, ActionDelete)
			builder.SetDetails(fmt.Sprintf("Prune unmanaged approval rule '%s' (ID: %d)", lr.Name, lr.ID))
			plan.diffs = append(plan.diffs, builder.Build(fmt.Sprintf("approval_rule:%s", lr.Name), ActionDelete))
			plan.steps = append(plan.steps, approvalRuleStep{live: lr, prune: true})
		}
	}

	return plan, nil
}

// Apply executes planned MR approval settings and named approval rules changes.
func (r *ApprovalRulesReconciler) Apply(ctx context.Context, client gitlab.GitLabClient, project *gogitlab.Project, cfg *config.PolicyConfig) (*ApplyResult, error) {
	start := time.Now()
	if cfg == nil || cfg.Policies.ApprovalRules == nil {
		return NewNoopApplyResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace), nil
	}

	plan, err := r.buildPlan(ctx, client, project, cfg, nil)
	if err != nil {
		return NewApplyResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace, ActionNoop, StatusFailed, nil, err, start), err
	}
	if len(plan.diffs) == 0 {
		return NewNoopApplyResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace), nil
	}

	if plan.settingsChanged {
		if _, _, err := client.ApprovalRules().ChangeApprovalConfiguration(project.ID, approvalSettingsOptions(plan.settings), gogitlab.WithContext(ctx)); err != nil {
			applyErr := fmt.Errorf("failed to change approval configuration: %w", err)
			return NewApplyResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace, ActionUpdate, StatusFailed, plan.diffs, applyErr, start), applyErr
		}
	}

	for _, step := range plan.steps {
		if action, err := applyRuleStep(ctx, client, project.ID, step); err != nil {
			return NewApplyResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace, action, StatusFailed, plan.diffs, err, start), err
		}
	}

	return NewApplyResult(r.Name(), ResourceTypeProject, project.ID, project.PathWithNamespace, plan.action(), StatusSuccess, plan.diffs, nil, start), nil
}

func applyRuleStep(ctx context.Context, client gitlab.GitLabClient, projectID int64, step approvalRuleStep) (ActionType, error) {
	if step.prune {
		if _, err := client.ApprovalRules().DeleteProjectApprovalRule(projectID, step.live.ID, gogitlab.WithContext(ctx)); err != nil {
			return ActionDelete, fmt.Errorf("failed to delete unmanaged approval rule '%s' (ID %d): %w", step.live.Name, step.live.ID, err)
		}
		return ActionDelete, nil
	}

	branchIDs, allProtected := step.scope.options(step.live)
	if step.live == nil {
		opts := &gogitlab.CreateProjectLevelRuleOptions{
			Name:                          new(step.rule.Name),
			ApprovalsRequired:             new(step.rule.ApprovalsRequired),
			UserIDs:                       &step.userIDs,
			GroupIDs:                      &step.groupIDs,
			ProtectedBranchIDs:            branchIDs,
			AppliesToAllProtectedBranches: allProtected,
		}
		if step.rule.RuleType != "" {
			opts.RuleType = new(step.rule.RuleType)
		}
		saved, _, err := client.ApprovalRules().CreateProjectApprovalRule(projectID, opts, gogitlab.WithContext(ctx))
		if err != nil {
			return ActionCreate, fmt.Errorf("failed to create approval rule '%s': %w", step.rule.Name, err)
		}
		return ActionCreate, step.scope.verify(saved)
	}

	saved, _, err := client.ApprovalRules().UpdateProjectApprovalRule(projectID, step.live.ID, &gogitlab.UpdateProjectLevelRuleOptions{
		Name:                          new(step.rule.Name),
		ApprovalsRequired:             new(step.rule.ApprovalsRequired),
		UserIDs:                       &step.userIDs,
		GroupIDs:                      &step.groupIDs,
		ProtectedBranchIDs:            branchIDs,
		AppliesToAllProtectedBranches: allProtected,
	}, gogitlab.WithContext(ctx))
	if err != nil {
		return ActionUpdate, fmt.Errorf("failed to update approval rule '%s' (ID %d): %w", step.rule.Name, step.live.ID, err)
	}
	return ActionUpdate, step.scope.verify(saved)
}

func approvalSettingsOptions(effSettings *config.ApprovalSettingsConfig) *gogitlab.ChangeApprovalConfigurationOptions {
	changeOpts := &gogitlab.ChangeApprovalConfigurationOptions{}

	if effSettings.ApprovalsBeforeMerge != nil {
		changeOpts.ApprovalsBeforeMerge = effSettings.ApprovalsBeforeMerge //nolint:staticcheck // SA1019: approvals_before_merge is a supported policy setting; GitLab still honors it.
	}
	if effSettings.ResetApprovalsOnPush != nil {
		changeOpts.ResetApprovalsOnPush = effSettings.ResetApprovalsOnPush
	}
	if effSettings.AllowAuthorApproval != nil {
		changeOpts.MergeRequestsAuthorApproval = effSettings.AllowAuthorApproval
	}
	if effSettings.AllowCommitterApproval != nil {
		// Inverted boolean
		disabled := !(*effSettings.AllowCommitterApproval)
		changeOpts.MergeRequestsDisableCommittersApproval = &disabled
	}
	if effSettings.AllowOverridesToApproverListPerMergeRequest != nil {
		// Inverted boolean
		disabled := !(*effSettings.AllowOverridesToApproverListPerMergeRequest)
		changeOpts.DisableOverridingApproversPerMergeRequest = &disabled
	}
	if effSettings.RetainApprovalsOnPush != nil {
		// Inverted boolean
		reset := !(*effSettings.RetainApprovalsOnPush)
		changeOpts.ResetApprovalsOnPush = &reset
	}
	if effSettings.SelectiveCodeOwnerRemovals != nil {
		changeOpts.SelectiveCodeOwnerRemovals = effSettings.SelectiveCodeOwnerRemovals
	}
	if effSettings.RequirePasswordToApprove != nil {
		changeOpts.RequirePasswordToApprove = effSettings.RequirePasswordToApprove //nolint:staticcheck // SA1019: kept for compatibility with older GitLab versions.
	}
	return changeOpts
}

// PlanGroup is a no-op since GitLab approval rules are project-scoped.
func (r *ApprovalRulesReconciler) PlanGroup(ctx context.Context, client gitlab.GitLabClient, group *gogitlab.Group, cfg *config.PolicyConfig) (*PlanResult, error) {
	return NewSkippedPlanResult(r.Name(), ResourceTypeGroup, group.ID, group.FullPath, "Approval rules are not applicable to groups"), nil
}

// ApplyGroup is a no-op since GitLab approval rules are project-scoped.
func (r *ApprovalRulesReconciler) ApplyGroup(ctx context.Context, client gitlab.GitLabClient, group *gogitlab.Group, cfg *config.PolicyConfig) (*ApplyResult, error) {
	return NewSkippedApplyResult(r.Name(), ResourceTypeGroup, group.ID, group.FullPath, "Approval rules are not applicable to groups"), nil
}

// ============================================================================
// Internal Helpers & Diff Computations
// ============================================================================

func (r *ApprovalRulesReconciler) resolveUserIDs(ctx context.Context, client gitlab.GitLabClient, ruleCfg config.ApprovalRuleConfig) ([]int64, error) {
	idSet := make(map[int64]bool)
	for _, id := range ruleCfg.UserIDs {
		if id > 0 {
			idSet[id] = true
		}
	}
	for _, u := range ruleCfg.UserUsernames {
		if u != "" {
			uid, err := r.resolver.ResolveUsername(ctx, client, u)
			if err != nil {
				return nil, err
			}
			idSet[uid] = true
		}
	}
	result := make([]int64, 0, len(idSet))
	for id := range idSet {
		result = append(result, id)
	}
	slices.Sort(result)
	return result, nil
}

func (r *ApprovalRulesReconciler) resolveGroupIDs(ctx context.Context, client gitlab.GitLabClient, ruleCfg config.ApprovalRuleConfig) ([]int64, error) {
	idSet := make(map[int64]bool)
	for _, id := range ruleCfg.GroupIDs {
		if id > 0 {
			idSet[id] = true
		}
	}
	for _, g := range ruleCfg.GroupPaths {
		if g != "" {
			gid, err := r.resolver.ResolveGroupPath(ctx, client, g)
			if err != nil {
				return nil, err
			}
			idSet[gid] = true
		}
	}
	result := make([]int64, 0, len(idSet))
	for id := range idSet {
		result = append(result, id)
	}
	slices.Sort(result)
	return result, nil
}

func (r *ApprovalRulesReconciler) diffApprovalSettings(desired *config.ApprovalSettingsConfig, live *gogitlab.ProjectApprovals) Diff {
	builder := NewDiffBuilder()

	liveApprovalsBeforeMerge := live.ApprovalsBeforeMerge //nolint:staticcheck // SA1019: approvals_before_merge is a supported policy setting; GitLab still honors it.
	if desired.ApprovalsBeforeMerge != nil && liveApprovalsBeforeMerge != *desired.ApprovalsBeforeMerge {
		builder.AddField("approvals_before_merge", liveApprovalsBeforeMerge, *desired.ApprovalsBeforeMerge, ActionUpdate)
	}
	if desired.ResetApprovalsOnPush != nil && live.ResetApprovalsOnPush != *desired.ResetApprovalsOnPush {
		builder.AddField("reset_approvals_on_push", live.ResetApprovalsOnPush, *desired.ResetApprovalsOnPush, ActionUpdate)
	}
	if desired.AllowAuthorApproval != nil && live.MergeRequestsAuthorApproval != *desired.AllowAuthorApproval {
		builder.AddField("allow_author_approval", live.MergeRequestsAuthorApproval, *desired.AllowAuthorApproval, ActionUpdate)
	}
	if desired.AllowCommitterApproval != nil {
		liveAllowed := !live.MergeRequestsDisableCommittersApproval
		if liveAllowed != *desired.AllowCommitterApproval {
			builder.AddField("allow_committer_approval", liveAllowed, *desired.AllowCommitterApproval, ActionUpdate)
		}
	}
	if desired.AllowOverridesToApproverListPerMergeRequest != nil {
		liveAllowed := !live.DisableOverridingApproversPerMergeRequest
		if liveAllowed != *desired.AllowOverridesToApproverListPerMergeRequest {
			builder.AddField("allow_overrides_to_approver_list_per_merge_request", liveAllowed, *desired.AllowOverridesToApproverListPerMergeRequest, ActionUpdate)
		}
	}
	if desired.RetainApprovalsOnPush != nil {
		liveRetained := !live.ResetApprovalsOnPush
		if liveRetained != *desired.RetainApprovalsOnPush {
			builder.AddField("retain_approvals_on_push", liveRetained, *desired.RetainApprovalsOnPush, ActionUpdate)
		}
	}
	if desired.SelectiveCodeOwnerRemovals != nil && live.SelectiveCodeOwnerRemovals != *desired.SelectiveCodeOwnerRemovals {
		builder.AddField("selective_code_owner_removals", live.SelectiveCodeOwnerRemovals, *desired.SelectiveCodeOwnerRemovals, ActionUpdate)
	}
	if desired.RequirePasswordToApprove != nil && live.RequirePasswordToApprove != *desired.RequirePasswordToApprove { //nolint:staticcheck // SA1019: kept for compatibility with older GitLab versions.
		builder.AddField("require_password_to_approve", live.RequirePasswordToApprove, *desired.RequirePasswordToApprove, ActionUpdate)
	}

	return builder.Build("project_approval_settings", ActionUpdate)
}

func effectiveApprovalSettings(appConfig *config.ApprovalRulesConfig) *config.ApprovalSettingsConfig {
	if appConfig == nil {
		return nil
	}
	if appConfig.Settings == nil && appConfig.ApprovalsBeforeMerge == nil && appConfig.ResetApprovalsOnPush == nil {
		return nil
	}
	res := &config.ApprovalSettingsConfig{}
	if appConfig.Settings != nil {
		*res = *appConfig.Settings
	}
	if appConfig.ApprovalsBeforeMerge != nil {
		res.ApprovalsBeforeMerge = appConfig.ApprovalsBeforeMerge
	}
	if appConfig.ResetApprovalsOnPush != nil {
		res.ResetApprovalsOnPush = appConfig.ResetApprovalsOnPush
	}
	return res
}

func (r *ApprovalRulesReconciler) diffSingleRule(desired config.ApprovalRuleConfig, live *gogitlab.ProjectApprovalRule, desiredUserIDs, desiredGroupIDs []int64, scope branchScope) Diff {
	builder := NewDiffBuilder()

	if live.ApprovalsRequired != desired.ApprovalsRequired {
		builder.AddField("approvals_required", live.ApprovalsRequired, desired.ApprovalsRequired, ActionUpdate)
	}

	// Live user IDs
	liveUserIDs := make([]int64, 0, len(live.Users))
	for _, u := range live.Users {
		if u != nil {
			liveUserIDs = append(liveUserIDs, u.ID)
		}
	}
	slices.Sort(liveUserIDs)
	if !slicesEqual(liveUserIDs, desiredUserIDs) {
		builder.AddField("user_ids", liveUserIDs, desiredUserIDs, ActionUpdate)
	}

	// Live group IDs
	liveGroupIDs := make([]int64, 0, len(live.Groups))
	for _, g := range live.Groups {
		if g != nil {
			liveGroupIDs = append(liveGroupIDs, g.ID)
		}
	}
	slices.Sort(liveGroupIDs)
	if !slicesEqual(liveGroupIDs, desiredGroupIDs) {
		builder.AddField("group_ids", liveGroupIDs, desiredGroupIDs, ActionUpdate)
	}

	if liveScope := liveBranchScope(live); !scope.equal(liveScope) {
		builder.AddField("protected_branches", liveScope.String(), scope.String(), ActionUpdate)
	}

	return builder.Build(fmt.Sprintf("approval_rule:%s", desired.Name), ActionUpdate)
}

func createRuleDiff(rule config.ApprovalRuleConfig, userIDs, groupIDs []int64, scope branchScope) Diff {
	builder := NewDiffBuilder()
	builder.AddField("name", nil, rule.Name, ActionCreate)
	builder.AddField("approvals_required", nil, rule.ApprovalsRequired, ActionCreate)
	if len(userIDs) > 0 {
		builder.AddField("user_ids", nil, userIDs, ActionCreate)
	}
	if len(groupIDs) > 0 {
		builder.AddField("group_ids", nil, groupIDs, ActionCreate)
	}
	builder.AddField("protected_branches", nil, scope.String(), ActionCreate)
	builder.SetDetails(fmt.Sprintf("Create approval rule '%s' requiring %d approvals", rule.Name, rule.ApprovalsRequired))
	return builder.Build(fmt.Sprintf("approval_rule:%s", rule.Name), ActionCreate)
}

func slicesEqual(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
