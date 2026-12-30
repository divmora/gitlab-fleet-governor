package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/engine"
	"github.com/divmora/gitlab-fleet-governor/internal/report"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
)

// A project GitLab refuses must be named in the report, with its error, and
// counted as one failure. It used to be left out.
func TestReport_ListsFailedTarget(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		t.Run(map[bool]string{true: "plan", false: "apply"}[dryRun], func(t *testing.T) {
			srv := mockserver.NewMockGitLabServer()
			defer srv.Close()
			srv.Seed()
			srv.Faults().AddRule(mockserver.FaultRule{PathPrefix: "/api/v4/projects/101/push_rule", StatusCode: 403, FailCount: 1000, Message: "403 Forbidden"})
			client, err := srv.GovernorClient()
			require.NoError(t, err)

			eng, err := engine.NewGovernanceEngine(client, &config.PolicyConfig{
				Version:  "v1",
				Settings: config.SettingsConfig{DryRun: &dryRun, Concurrency: 2},
				Targets:  config.TargetSelectors{GroupSelector: &config.GroupSelector{GroupIDsInclude: []int64{10}, Recursive: new(true)}},
				Policies: config.PoliciesConfig{PushRules: &config.PushRulesConfig{PreventSecrets: new(true)}},
			})
			require.NoError(t, err)
			res, err := eng.Run(context.Background())
			require.NoError(t, err)
			assert.False(t, res.Success)
			assert.True(t, res.HasErrors())
			assert.Equal(t, 1, res.ErrorCount(), "one failed project is one error")

			var buf bytes.Buffer
			rep, err := report.NewReporter(report.FormatJSON, &buf)
			require.NoError(t, err)
			require.NoError(t, rep.Render(report.FromExecutionResult(res)))
			var got report.ReportData
			require.NoError(t, json.Unmarshal(buf.Bytes(), &got))

			assert.Equal(t, 1, got.TotalFailed)
			var failed []report.TargetReport
			for _, tr := range got.Targets {
				if tr.Status == "FAILED" {
					failed = append(failed, tr)
				}
			}
			require.Len(t, failed, 1)
			assert.Equal(t, int64(101), failed[0].ID)
			assert.Contains(t, failed[0].Error, "403")
			assert.Greater(t, len(got.Targets), 1, "the other targets are still reported")
			for _, ch := range res.ProjectChanges {
				assert.NotEqual(t, int64(101), ch.ProjectID, "a failed change is not listed as made")
			}
		})
	}
}
