package report_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xuri/excelize/v2"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/audit/report"
)

func incompleteReport() *audit.AuditReport {
	r := sampleAuditReport()
	r.AuditErrors = []audit.AuditError{{
		ResourceType:   "project",
		ResourceID:     102,
		ResourcePath:   "fintech/ledger",
		ResourceWebURL: "https://gitlab.example.com/fintech/ledger",
		Module:         "user_access",
		Error:          "GET https://gitlab.example.com/api/v4/projects/102/members/all: 503",
	}}
	r.ComputeSummary()
	return r
}

// Every format must say that the audit is incomplete and list the failed
// check (#160).
func TestExportShowsAuditErrors(t *testing.T) {
	r := incompleteReport()
	for _, format := range []report.ExportFormat{report.FormatMarkdown, report.FormatHTML, report.FormatTable, report.FormatCSV} {
		t.Run(string(format), func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, report.ExportAuditReport(r, format, &buf))
			out := buf.String()
			assert.Contains(t, out, "fintech/ledger")
			assert.Contains(t, out, "members/all: 503")
		})
	}

	var buf bytes.Buffer
	require.NoError(t, report.ExportAuditReport(r, report.FormatJSON, &buf))
	var decoded struct {
		Summary struct {
			IncompleteProjects int `json:"incomplete_projects_count"`
			AuditErrorCount    int `json:"audit_error_count"`
		} `json:"summary"`
		AuditErrors []audit.AuditError `json:"audit_errors"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
	assert.Equal(t, 1, decoded.Summary.IncompleteProjects)
	assert.Equal(t, 1, decoded.Summary.AuditErrorCount)
	require.Len(t, decoded.AuditErrors, 1)
	assert.Equal(t, "user_access", decoded.AuditErrors[0].Module)
}

func TestGenerateXLSXAuditErrorsSheet(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, report.GenerateXLSX(incompleteReport(), &buf))
	f, err := excelize.OpenReader(&buf)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	rows, err := f.GetRows("Audit Errors")
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.Equal(t, "fintech/ledger", rows[1][2])
	assert.Equal(t, "user_access", rows[1][4])

	// A complete audit has no Audit Errors sheet.
	buf.Reset()
	require.NoError(t, report.GenerateXLSX(sampleAuditReport(), &buf))
	f2, err := excelize.OpenReader(&buf)
	require.NoError(t, err)
	defer func() { _ = f2.Close() }()
	idx, err := f2.GetSheetIndex("Audit Errors")
	require.NoError(t, err)
	assert.Equal(t, -1, idx)
}
