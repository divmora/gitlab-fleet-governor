package audit

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/discovery"
	gl "github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/governance"
)

// driftSection is one policy section that the policy_drift module checks by
// running its reconciler's read-only Plan.
type driftSection struct {
	name       string
	feature    string   // licence feature, same as `run` requires
	severity   Severity // severity of drift in this section
	configured func(p *config.PoliciesConfig) bool
}

// driftSections lists the sections checked by policy_drift, in the order
// they are reported. The most security-critical sections (four-eyes
// approval, branch protection, production deploy gates, secret blocking)
// are HIGH, housekeeping sections are LOW and the rest are MEDIUM.
var driftSections = []driftSection{
	{"push_rules", "governance.push_rules", SeverityMedium, func(p *config.PoliciesConfig) bool { return p.PushRules != nil }},
	{"secret_push_protection", "governance.secret_push_protection", SeverityHigh, func(p *config.PoliciesConfig) bool { return p.SecretPushProtection != nil }},
	{"protected_branches", "governance.protected_branches", SeverityHigh, func(p *config.PoliciesConfig) bool { return len(p.ProtectedBranches) > 0 }},
	{"protected_tags", "governance.protected_tags", SeverityMedium, func(p *config.PoliciesConfig) bool {
		return p.ProtectedTags != nil && (len(p.ProtectedTags.Rules) > 0 || (p.ProtectedTags.Prune != nil && *p.ProtectedTags.Prune))
	}},
	{"protected_environments", "governance.protected_environments", SeverityHigh, func(p *config.PoliciesConfig) bool {
		return p.ProtectedEnvironments != nil && (len(p.ProtectedEnvironments.Rules) > 0 || (p.ProtectedEnvironments.Prune != nil && *p.ProtectedEnvironments.Prune))
	}},
	{"approval_rules", "governance.approval_rules", SeverityHigh, func(p *config.PoliciesConfig) bool { return p.ApprovalRules != nil }},
	{"project_settings", "governance.project_settings", SeverityMedium, func(p *config.PoliciesConfig) bool { return p.ProjectSettings != nil }},
	{"job_token_scope", "governance.job_token_scope", SeverityMedium, func(p *config.PoliciesConfig) bool { return p.JobTokenScope != nil }},
	{"variables", "governance.variables", SeverityMedium, func(p *config.PoliciesConfig) bool { return len(p.Variables) > 0 }},
	{"runners", "governance.runners", SeverityMedium, func(p *config.PoliciesConfig) bool { return p.Runners != nil }},
	{"webhooks", "governance.webhooks", SeverityMedium, func(p *config.PoliciesConfig) bool { return len(p.Webhooks) > 0 }},
	{"members", "governance.members", SeverityMedium, func(p *config.PoliciesConfig) bool { return p.Members != nil }},
	{"pipeline_retention", "governance.pipeline_retention", SeverityLow, func(p *config.PoliciesConfig) bool { return p.PipelineRetention != nil }},
	{"target_branch_rules", "governance.target_branch_rules", SeverityLow, func(p *config.PoliciesConfig) bool { return p.TargetBranchRules != nil }},
	{"compliance", "governance.compliance_frameworks", SeverityLow, func(p *config.PoliciesConfig) bool { return p.Compliance != nil }},
	{"labels", "governance.labels", SeverityLow, func(p *config.PoliciesConfig) bool { return p.Labels != nil && len(p.Labels.Groups) > 0 }},
}

// driftGroupSections are the sections whose reconcilers check groups as
// well as projects. The others skip groups or return no-op without
// reading anything, which would give a PASS finding that isn't evidence.
var driftGroupSections = map[string]bool{"push_rules": true, "variables": true, "members": true, "labels": true}

// driftSectionRank orders findings the same way as driftSections.
func driftSectionRank(name string) int {
	for i, s := range driftSections {
		if s.name == name {
			return i
		}
	}
	return len(driftSections)
}

// driftExcluded lists reconcilers that policy_drift leaves out, and why.
var driftExcluded = map[string]string{
	"group_settings":   "checked against the policy by the group_settings module",
	"repository_files": "checked against the policy by the repository_files module",
	"deploy_keys":      "checked against the policy by the deploy_keys module",
	"deploy_tokens":    "checked against the policy by the deploy_tokens module",
	"branch_merges":    "an automation that opens merge requests, not a control",
}

// PolicyDriftAuditor reports where live GitLab settings differ from the
// policy. It runs the same reconcilers as `run`, read-only, so audit and
// enforcement always agree on what drift is.
type PolicyDriftAuditor struct {
	registry *governance.OperationsRegistry
}

// NewPolicyDriftAuditor instantiates a policy drift auditor.
func NewPolicyDriftAuditor() *PolicyDriftAuditor {
	return &PolicyDriftAuditor{registry: governance.NewDefaultRegistry(nil)}
}

// Name returns the module identifier.
func (a *PolicyDriftAuditor) Name() string { return string(ModulePolicyDrift) }

// Sections returns the configured sections that will be checked and the
// configured sections that won't be, because the licence doesn't include
// their feature.
func (a *PolicyDriftAuditor) Sections(cfg *config.PolicyConfig, entitled func(feature string) bool) ([]driftSection, []PolicyDriftSkip) {
	if cfg == nil {
		return nil, nil
	}
	var active []driftSection
	var skipped []PolicyDriftSkip
	for _, s := range driftSections {
		if !s.configured(&cfg.Policies) {
			continue
		}
		if entitled != nil && !entitled(s.feature) {
			skipped = append(skipped, PolicyDriftSkip{
				Section: s.name,
				Reason:  fmt.Sprintf("not checked: needs a licence with %s", s.feature),
			})
			continue
		}
		active = append(active, s)
	}
	return active, skipped
}

// AuditProject checks each section in sections on one project. A section
// with no drift gives a PASS finding, which is evidence that the control
// held; a section that doesn't apply to the project gives none.
func (a *PolicyDriftAuditor) AuditProject(ctx context.Context, client gl.GitLabClient, p *discovery.TargetProject, cfg *config.PolicyConfig, sections []driftSection) []PolicyDriftFinding {
	if client == nil || p == nil || len(sections) == 0 {
		return nil
	}
	webURL, state, archived, inactive := projectContext(client, p)
	raw := rawProject(p)
	base := PolicyDriftFinding{
		ResourceType: string(governance.ResourceTypeProject), ResourceID: p.ID,
		ResourcePath: p.PathWithNamespace, ResourceWebURL: webURL, ProjectStatus: state,
	}
	var out []PolicyDriftFinding
	for _, s := range sections {
		op, ok := a.registry.Get(s.name)
		if !ok {
			continue
		}
		plan, err := op.Plan(ctx, client, raw, cfg)
		if f, ok := driftFinding(base, s, plan, err); ok {
			if f.Severity != SeverityPass && f.Severity != SeverityInfo {
				orig := f.Severity
				f.Severity = AdjustSeverityForProject(orig, archived, inactive)
				f.OriginalSeverity = SeverityBefore(orig, f.Severity)
			}
			out = append(out, f)
		}
	}
	return out
}

// AuditGroup checks the sections in sections that apply to groups
// (driftGroupSections) on one group.
func (a *PolicyDriftAuditor) AuditGroup(ctx context.Context, client gl.GitLabClient, g *discovery.TargetGroup, cfg *config.PolicyConfig, sections []driftSection) []PolicyDriftFinding {
	if client == nil || g == nil || len(sections) == 0 {
		return nil
	}
	raw := g.Raw
	if raw == nil {
		raw = &gitlab.Group{ID: g.ID, Name: g.Name, Path: g.Path, FullPath: g.FullPath, ParentID: g.ParentID}
	}
	base := PolicyDriftFinding{
		ResourceType: string(governance.ResourceTypeGroup), ResourceID: g.ID,
		ResourcePath: g.FullPath, ResourceWebURL: groupWebURL(client, g),
	}
	var out []PolicyDriftFinding
	for _, s := range sections {
		if !driftGroupSections[s.name] {
			continue
		}
		op, ok := a.registry.Get(s.name)
		if !ok {
			continue
		}
		plan, err := op.PlanGroup(ctx, client, raw, cfg)
		if f, ok := driftFinding(base, s, plan, err); ok {
			out = append(out, f)
		}
	}
	return out
}

// driftFinding turns one plan into a finding. It returns false when the
// section doesn't apply to the resource.
func driftFinding(base PolicyDriftFinding, s driftSection, plan *governance.PlanResult, err error) (PolicyDriftFinding, bool) {
	f := base
	f.Section = s.name
	if err == nil && plan != nil && plan.Error != nil {
		err = plan.Error
	}
	if err != nil {
		// Not counted as a violation, but kept in the report so that a gap
		// in the evidence is visible.
		f.Severity = SeverityInfo
		f.Details = "Could not check: " + redactText(err.Error())
		f.Remediation = "Check that the token can read this setting and that the GitLab tier supports it"
		return f, true
	}
	if plan == nil || plan.Action == governance.ActionSkipped {
		return f, false
	}
	if !plan.HasChanges {
		f.Severity = SeverityPass
		f.Details = "Matches the policy"
		return f, true
	}
	f.Changes = driftChanges(plan.Diffs)
	f.Severity = s.severity
	f.Details = fmt.Sprintf("%d difference(s) from the policy: %s", len(f.Changes), strings.Join(f.Changes, "; "))
	f.Remediation = fmt.Sprintf("Run `gitlab-fleet-governor run` to enforce %s, or change the policy if the live setting is intended", s.name)
	if onlyAuditActions(plan.Diffs) {
		f.Remediation = fmt.Sprintf("Review by hand: %s reports these differences but does not change them", s.name)
	}
	return f, true
}

func onlyAuditActions(diffs []governance.Diff) bool {
	if len(diffs) == 0 {
		return false
	}
	for _, d := range diffs {
		if len(d.Fields) == 0 {
			if d.Action != governance.ActionAudit {
				return false
			}
			continue
		}
		for _, fd := range d.Fields {
			if fd.Action != governance.ActionAudit {
				return false
			}
		}
	}
	return true
}

// driftChanges renders diffs as one line per field, with secret values
// and URL paths removed. Audit reports are shared with auditors, so they
// must never carry a variable value, a token or a webhook URL path.
func driftChanges(diffs []governance.Diff) []string {
	var lines []string
	for _, d := range diffs {
		resource := redactText(d.Resource)
		if len(d.Fields) == 0 {
			line := fmt.Sprintf("%s %s", strings.ToLower(string(d.Action)), resource)
			if d.Details != "" {
				line += ": " + redactText(d.Details)
			}
			lines = append(lines, strings.TrimSpace(line))
			continue
		}
		for _, fd := range d.Fields {
			if sensitiveField(fd.Field) {
				if fd.OldValue != nil {
					fd.OldValue = "(redacted)"
				}
				if fd.NewValue != nil {
					fd.NewValue = "(redacted)"
				}
			}
			line := redactText(fd.String())
			if resource != "" {
				line = resource + " " + line
			}
			lines = append(lines, line)
		}
	}
	return lines
}

func sensitiveField(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"value", "token", "secret", "password"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

var urlPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// redactText keeps only the scheme and host of any URL in s, because a
// webhook URL's path or query is often the credential.
func redactText(s string) string {
	return urlPattern.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "(url redacted)"
		}
		out := u.Scheme + "://" + u.Hostname()
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			out += "/…"
		}
		return out
	})
}

func rawProject(p *discovery.TargetProject) *gitlab.Project {
	if p.Raw != nil {
		return p.Raw
	}
	raw := &gitlab.Project{
		ID: p.ID, Name: p.Name, Path: p.Path, PathWithNamespace: p.PathWithNamespace,
		DefaultBranch: p.DefaultBranch, Archived: p.Archived,
	}
	if p.MarkedForDeletionAt != nil {
		iso := gitlab.ISOTime(*p.MarkedForDeletionAt)
		raw.MarkedForDeletionOn = &iso
	}
	return raw
}
