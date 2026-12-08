package audit_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	auditreport "github.com/divmora/gitlab-fleet-governor/internal/audit/report"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

func driftBySection(findings []audit.PolicyDriftFinding) map[string]audit.PolicyDriftFinding {
	out := map[string]audit.PolicyDriftFinding{}
	for _, f := range findings {
		out[f.Section] = f
	}
	return out
}

func TestPolicyDriftAudit(t *testing.T) {
	_, client, _ := setupMockGitLab(t)

	const secret = "s3cr3t-db-password"
	policy := &config.PolicyConfig{Policies: config.PoliciesConfig{
		// Free sections: checked without a licence.
		ProjectSettings: &config.ProjectSettingsConfig{
			DefaultBranch:                    "main", // matches
			OnlyAllowMergeIfPipelineSucceeds: gogitlab.Ptr(true),
		},
		ProtectedBranches: []config.ProtectedBranchRuleConfig{{
			Name:           "main",
			AllowedToPush:  []config.BranchAccessDescription{{AccessLevel: 40}},
			AllowedToMerge: []config.BranchAccessDescription{{AccessLevel: 40}},
		}},
		Variables: []config.VariableConfig{{Key: "DB_PASSWORD", Value: secret}},
		// Pro sections: listed as not checked without a licence.
		Webhooks:      []config.WebhookConfig{{URL: "https://hooks.example.com/services/T0/B0/XYZ"}},
		ApprovalRules: &config.ApprovalRulesConfig{ApprovalsBeforeMerge: gogitlab.Ptr(int64(2))},
	}}

	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorTargets(config.TargetSelectors{ProjectSelector: &config.ProjectSelector{NamespacesInclude: []string{"fintech"}}}),
		audit.WithAuditorPolicy(policy),
		audit.WithAuditorModules([]string{"policy_drift"}),
	)
	require.NoError(t, err)
	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)

	got := driftBySection(report.PolicyDriftFindings)
	require.Len(t, got, 3, "project_settings, protected_branches and variables")

	ps := got["project_settings"]
	assert.Equal(t, audit.SeverityMedium, ps.Severity)
	assert.Equal(t, "project", ps.ResourceType)
	assert.Equal(t, "fintech/payments-api", ps.ResourcePath)
	assert.Contains(t, ps.Details, "only_allow_merge_if_pipeline_succeeds")
	assert.NotContains(t, ps.Details, "default_branch", "matching settings aren't reported")
	assert.Contains(t, ps.Remediation, "gitlab-fleet-governor run")

	assert.Equal(t, audit.SeverityHigh, got["protected_branches"].Severity, "branch protection drift is HIGH")

	vars := got["variables"]
	assert.Equal(t, audit.SeverityMedium, vars.Severity)
	assert.Contains(t, vars.Details, "DB_PASSWORD")
	assert.Contains(t, vars.Details, "(redacted)")

	require.Len(t, report.PolicyDriftNotChecked, 2)
	notChecked := map[string]string{}
	for _, sk := range report.PolicyDriftNotChecked {
		notChecked[sk.Section] = sk.Reason
	}
	assert.Contains(t, notChecked["webhooks"], "governance.webhooks")
	assert.Contains(t, notChecked["approval_rules"], "governance.approval_rules")

	assert.Equal(t, 3, report.Summary.PolicyDriftViolations)
	assert.Equal(t, 3, report.Summary.ModuleViolations["policy_drift"])
	assert.Equal(t, 1, report.Summary.HighSeverityCount)
	assert.Equal(t, 1, report.Summary.NonCompliantProjectsCount)

	// No secret value or webhook path in any report format.
	for _, format := range []auditreport.ExportFormat{auditreport.FormatJSON, auditreport.FormatCSV, auditreport.FormatMarkdown, auditreport.FormatHTML, auditreport.FormatTable} {
		var buf bytes.Buffer
		require.NoError(t, auditreport.ExportAuditReport(report, format, &buf), format)
		out := buf.String()
		assert.NotContains(t, out, secret, format)
		assert.NotContains(t, out, "T0/B0/XYZ", format)
		if format != auditreport.FormatJSON {
			assert.Contains(t, out, "olicy", format) // the section or summary is rendered
		}
	}
}

func TestPolicyDriftAudit_PassIsEvidence(t *testing.T) {
	_, client, _ := setupMockGitLab(t)
	policy := &config.PolicyConfig{Policies: config.PoliciesConfig{
		ProjectSettings: &config.ProjectSettingsConfig{DefaultBranch: "main"},
	}}
	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorTargets(config.TargetSelectors{ProjectSelector: &config.ProjectSelector{NamespacesInclude: []string{"fintech"}}}),
		audit.WithAuditorPolicy(policy),
		audit.WithAuditorModules([]string{"policy_drift"}),
	)
	require.NoError(t, err)
	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)

	require.Len(t, report.PolicyDriftFindings, 1)
	f := report.PolicyDriftFindings[0]
	assert.Equal(t, audit.SeverityPass, f.Severity)
	assert.Equal(t, "Matches the policy", f.Details)
	assert.Equal(t, 0, report.Summary.PolicyDriftViolations)
	assert.Empty(t, report.PolicyDriftNotChecked)
}

func TestPolicyDriftAudit_NoPolicySectionsNoFindings(t *testing.T) {
	_, client, _ := setupMockGitLab(t)
	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorTargets(config.TargetSelectors{ProjectSelector: &config.ProjectSelector{NamespacesInclude: []string{"fintech"}}}),
		audit.WithAuditorPolicy(&config.PolicyConfig{}),
		audit.WithAuditorModules([]string{"policy_drift"}),
	)
	require.NoError(t, err)
	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)
	assert.Empty(t, report.PolicyDriftFindings)
	assert.Empty(t, report.PolicyDriftNotChecked)
}

func TestMergeReports_IncludesPolicyDrift(t *testing.T) {
	a := &audit.AuditReport{
		PolicyDriftFindings:   []audit.PolicyDriftFinding{{ResourceType: "project", ResourceID: 1, ResourcePath: "a/x", Section: "variables", Severity: audit.SeverityMedium}},
		PolicyDriftNotChecked: []audit.PolicyDriftSkip{{Section: "webhooks", Reason: "needs a licence"}},
	}
	b := &audit.AuditReport{
		PolicyDriftFindings: []audit.PolicyDriftFinding{{ResourceType: "project", ResourceID: 1, ResourcePath: "b/y", Section: "variables", Severity: audit.SeverityPass}},
	}
	merged := audit.MergeReports([]audit.InstanceResult{{Name: "one", Report: a}, {Name: "two", Report: b}}, a.GeneratedAt)
	require.Len(t, merged.PolicyDriftFindings, 2)
	require.Len(t, merged.PolicyDriftNotChecked, 1)
	assert.Equal(t, 1, merged.Summary.PolicyDriftViolations)
	assert.Equal(t, 1, merged.Summary.NonCompliantProjectsCount, "same project ID on two instances counts once per instance")
}
