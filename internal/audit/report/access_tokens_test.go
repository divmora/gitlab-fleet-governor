package report_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xuri/excelize/v2"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/audit/report"
)

func accessTokenReport() *audit.AuditReport {
	rep := sampleAuditReport()
	rep.ActiveModules = append(rep.ActiveModules, "access_tokens")
	rep.AccessTokenFindings = []audit.AccessTokenFinding{
		{
			TokenType: audit.AccessTokenProject, TokenID: 7001, TokenName: "ci-writer",
			ResourceID: 101, ResourcePath: "fintech/payments-api", ResourceWebURL: "https://gitlab.example.com/fintech/payments-api",
			ProjectStatus: "Active", UserID: 900, AccessRoleName: "Maintainer (40)",
			Scopes: []string{"api"}, CreatedAt: "2026-01-01", LastUsedAt: "2026-12-01", ExpiresAt: "2027-06-01",
			Severity: audit.SeverityMedium, Violations: []string{"Token has api or write scopes: api"},
			Details: "Token has api or write scopes: api", Remediation: "Use read-only scopes",
		},
		{
			TokenType: audit.AccessTokenPersonal, TokenID: 7002, TokenName: "laptop",
			UserID: 2, Username: "alice", UserWebURL: "https://gitlab.example.com/alice",
			Scopes: []string{"sudo"}, CreatedAt: "2026-01-01",
			Severity: audit.SeverityHigh, Violations: []string{"Token has administrator scopes: sudo"},
			Details: "Token has administrator scopes: sudo", Remediation: "Replace the token",
		},
	}
	rep.AccessTokensNotChecked = []audit.AccessTokenSkip{{TokenType: audit.AccessTokenPersonal, Reason: "needs an administrator token"}}
	rep.SortFindings()
	rep.ComputeSummary()
	return rep
}

func TestAccessTokensInReports(t *testing.T) {
	rep := accessTokenReport()
	assert.Equal(t, 2, rep.Summary.AccessTokenViolations)

	var buf bytes.Buffer
	require.NoError(t, report.GenerateXLSX(rep, &buf))
	xl, err := excelize.OpenReader(&buf)
	require.NoError(t, err)
	defer func() { _ = xl.Close() }()
	assert.Contains(t, xl.GetSheetList(), "Access Tokens")
	rows, err := xl.GetRows("Access Tokens")
	require.NoError(t, err)
	require.Len(t, rows, 4, "header, two tokens, one not-checked row")
	assert.Equal(t, "Token Type", rows[0][0])
	assert.Equal(t, []string{"personal", "@alice"}, rows[1][:2], "personal tokens first")
	assert.Equal(t, "fintech/payments-api", rows[2][1])
	assert.Equal(t, "Never", rows[1][10], "no expiry")
	assert.Equal(t, "NOT CHECKED", rows[3][11])

	for _, tc := range []struct {
		format report.ExportFormat
		want   []string
	}{
		{report.FormatCSV, []string{"Access Tokens,101,project,fintech/payments-api", "Access Tokens,2,personal,'@alice", "NOT CHECKED"}},
		{report.FormatMarkdown, []string{"## 9b. Access Tokens Audit (`access_tokens`)", "| Access Token Violations | 2 |", "**Not checked:** personal access tokens"}},
		{report.FormatHTML, []string{"Access Tokens Audit", "Access Token Violations", "NOT CHECKED"}},
		{report.FormatTable, []string{"[ACCESS TOKENS FINDINGS]", "Access tokens not checked: personal"}},
	} {
		var out bytes.Buffer
		require.NoError(t, report.ExportAuditReport(rep, tc.format, &out))
		for _, w := range tc.want {
			assert.Contains(t, out.String(), w, tc.format)
		}
	}

	doc := exportSARIF(t, rep)
	run := doc.Runs[0]
	uris := map[string]string{}
	for _, r := range run.Results {
		if r.RuleID == "access_tokens/access_token" {
			uris[r.Locations[0].PhysicalLocation.ArtifactLocation.URI] = r.Level
		}
	}
	assert.Equal(t, map[string]string{
		"fintech/payments-api/project_access_tokens/7001": "warning",
		"alice/personal_access_tokens/7002":               "error",
	}, uris)
}
