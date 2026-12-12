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

func openXLSX(t *testing.T, r *audit.AuditReport, opts ...report.XLSXOptions) *excelize.File {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, report.GenerateXLSX(r, &buf, opts...))
	f, err := excelize.OpenReader(&buf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestGenerateXLSX_MergeProjectCellsOptIn(t *testing.T) {
	f := openXLSX(t, sampleAuditReport(), report.XLSXOptions{MergeProjectCells: true})

	merged, err := f.GetMergeCells("User Access")
	require.NoError(t, err)
	var axes []string
	for _, m := range merged {
		axes = append(axes, m.GetStartAxis()+":"+m.GetEndAxis())
	}
	assert.Contains(t, axes, "A2:A3", "project 101 spans rows 2 and 3")
}

func TestGenerateXLSX_AutoFilterAndFrozenHeader(t *testing.T) {
	f := openXLSX(t, sampleAuditReport())

	for _, sheet := range []string{"User Access", "Protected Branch Access", "Protected Environments Access", "User Directory"} {
		panes, err := f.GetPanes(sheet)
		require.NoError(t, err, sheet)
		assert.True(t, panes.Freeze, "%s: header row frozen", sheet)
		assert.Equal(t, 1, panes.YSplit, sheet)
	}

	// excelize records an autofilter as the sheet's _FilterDatabase name.
	filters := map[string]string{}
	for _, dn := range f.GetDefinedName() {
		if dn.Name == "_xlnm._FilterDatabase" {
			filters[dn.Scope] = dn.RefersTo
		}
	}
	assert.Equal(t, "'User Access'!$A$1:$P$4", filters["User Access"])
	assert.Contains(t, filters, "Protected Tags")
}

func TestGenerateXLSX_EmptySheetsExplainThemselves(t *testing.T) {
	r := sampleAuditReport()
	r.ActiveModules = []string{string(audit.ModuleUserAccess), string(audit.ModuleDeployTokens)}
	f := openXLSX(t, r)

	// The module ran and found nothing: the sheet stays visible with a note.
	note, err := f.GetCellValue("Deploy Tokens", "A2")
	require.NoError(t, err)
	assert.Contains(t, note, "no project or group in scope has deploy tokens")
	visible, err := f.GetSheetVisible("Deploy Tokens")
	require.NoError(t, err)
	assert.True(t, visible)

	// The module didn't run: the sheet says so and is hidden.
	note, err = f.GetCellValue("Group Settings", "A2")
	require.NoError(t, err)
	assert.Contains(t, note, "group_settings module was not selected")
	visible, err = f.GetSheetVisible("Group Settings")
	require.NoError(t, err)
	assert.False(t, visible)

	// Sheets with rows are not touched.
	visible, err = f.GetSheetVisible("User Access")
	require.NoError(t, err)
	assert.True(t, visible)
}

func TestGenerateXLSX_SeverityAdjustmentColumn(t *testing.T) {
	r := sampleAuditReport()
	r.UserAccessFindings[0].ProjectStatus = "Archived"
	r.UserAccessFindings[0].Severity = audit.SeverityLow
	r.UserAccessFindings[0].OriginalSeverity = audit.SeverityHigh
	f := openXLSX(t, r)

	header, err := f.GetCellValue("User Access", "P1")
	require.NoError(t, err)
	assert.Equal(t, "Severity Adjustment", header)
	note, err := f.GetCellValue("User Access", "P2")
	require.NoError(t, err)
	assert.Equal(t, "Lowered from HIGH because the project is archived", note)
	unchanged, err := f.GetCellValue("User Access", "P3")
	require.NoError(t, err)
	assert.Empty(t, unchanged)
}
