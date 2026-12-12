package audit_test

import (
	"context"
	"net/http"
	"testing"

	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
)

// A module that fails on a project must show up in the report instead of
// silently dropping the project's findings (#160).
func TestAuditorRecordsFailedChecks(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID: 10, Username: "developer_one", AccessLevel: gogitlab.DeveloperPermissions,
	})
	server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{
		ID: 1, Name: "main",
		PushAccessLevels: []*gogitlab.BranchAccessDescription{{AccessLevel: gogitlab.MaintainerPermissions}},
	})
	server.Faults().AddRule(mockserver.FaultRule{
		Method:     http.MethodGet,
		PathPrefix: "/api/v4/projects/101/members",
		StatusCode: http.StatusForbidden,
		FailCount:  1000,
		Message:    `{"message":"403 Forbidden"}`,
	})

	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorTargets(config.TargetSelectors{
			ProjectSelector: &config.ProjectSelector{NamespacesInclude: []string{"fintech"}},
		}),
		audit.WithAuditorModules([]string{"user_access", "protected_branches"}),
	)
	require.NoError(t, err)

	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)

	require.Len(t, report.AuditErrors, 1)
	ae := report.AuditErrors[0]
	assert.Equal(t, "project", ae.ResourceType)
	assert.Equal(t, int64(101), ae.ResourceID)
	assert.Equal(t, "fintech/payments-api", ae.ResourcePath)
	assert.Equal(t, "user_access", ae.Module)
	assert.Contains(t, ae.Error, "403")
	assert.NotEmpty(t, ae.ResourceWebURL)

	assert.True(t, report.IsIncomplete())
	assert.Equal(t, 1, report.Summary.AuditErrorCount)
	assert.Equal(t, 1, report.Summary.IncompleteProjectsCount)
	// The other module still reports on the project.
	assert.Len(t, report.ProtectedBranchFindings, 1)
	assert.Empty(t, report.UserAccessFindings)
	// An incomplete project is not counted as fully compliant.
	assert.Equal(t, 0, report.Summary.CompliantProjectsCount)
}

func TestComputeSummaryIncompleteProjects(t *testing.T) {
	r := &audit.AuditReport{
		Summary: audit.SummaryMetrics{TotalProjectsScanned: 4},
		ProtectedBranchFindings: []audit.ProtectedBranchFinding{
			{ProjectID: 1, Severity: audit.SeverityHigh},
			{ProjectID: 2, Severity: audit.SeverityPass},
		},
		AuditErrors: []audit.AuditError{
			{ResourceType: "project", ResourceID: 1, Module: "user_access"},
			{ResourceType: "project", ResourceID: 2, Module: "user_access"},
			{ResourceType: "project", ResourceID: 2, Module: "deploy_keys"},
			{ResourceType: "group", ResourceID: 2, Module: "group_settings"},
		},
	}
	r.ComputeSummary()
	assert.Equal(t, 4, r.Summary.AuditErrorCount)
	assert.Equal(t, 2, r.Summary.IncompleteProjectsCount)
	assert.Equal(t, 1, r.Summary.IncompleteGroupsCount)
	assert.Equal(t, 1, r.Summary.NonCompliantProjectsCount)
	// 4 scanned - 1 non-compliant - 1 incomplete only (project 2).
	assert.Equal(t, 2, r.Summary.CompliantProjectsCount)
}

func TestPipelineRetentionNotApplicableWhenCIDisabled(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)
	targetProj.Raw.BuildsAccessLevel = gogitlab.DisabledAccessControl
	// GitLab answers 403 on pipeline endpoints of such projects; the
	// auditor must not call them.
	server.Faults().AddRule(mockserver.FaultRule{
		PathPrefix: "/api/v4/projects/101",
		StatusCode: http.StatusForbidden,
		FailCount:  1000,
		Message:    `{"message":"403 Forbidden"}`,
	})

	findings, err := audit.NewPipelineRetentionAuditor().AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.True(t, findings[0].NotApplicable)
	assert.Equal(t, audit.SeverityInfo, findings[0].Severity)
	assert.Equal(t, "Not Applicable", findings[0].ViolationType)
}
