package report_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/audit/report"
)

// validateSARIF checks out against the OASIS SARIF 2.1.0 schema
// (testdata/sarif-schema-2.1.0.json, from oasis-tcs/sarif-spec).
func validateSARIF(t *testing.T, out []byte) map[string]any {
	t.Helper()
	f, err := os.Open("testdata/sarif-schema-2.1.0.json")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	schemaDoc, err := jsonschema.UnmarshalJSON(f)
	require.NoError(t, err)

	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("sarif-schema-2.1.0.json", schemaDoc))
	sch, err := c.Compile("sarif-schema-2.1.0.json")
	require.NoError(t, err)

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(out))
	require.NoError(t, err)
	require.NoError(t, sch.Validate(inst), "output must be valid SARIF 2.1.0")

	var doc map[string]any
	require.NoError(t, json.Unmarshal(out, &doc))
	return doc
}

type sarifDoc struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID               string `json:"id"`
					ShortDescription struct{ Text string }
					FullDescription  struct{ Text string }
					Help             struct{ Text string }
					Properties       map[string]any `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		OriginalURIBaseIDs map[string]struct {
			URI string `json:"uri"`
		} `json:"originalUriBaseIds"`
		Invocations []struct {
			ExecutionSuccessful        bool `json:"executionSuccessful"`
			ToolExecutionNotifications []struct {
				Level   string
				Message struct{ Text string }
			} `json:"toolExecutionNotifications"`
			ToolConfigurationNotifications []struct {
				Level   string
				Message struct{ Text string }
			} `json:"toolConfigurationNotifications"`
		} `json:"invocations"`
		Results []struct {
			RuleID    string  `json:"ruleId"`
			RuleIndex int     `json:"ruleIndex"`
			Level     string  `json:"level"`
			Rank      float64 `json:"rank"`
			Message   struct{ Text string }
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Properties          map[string]any    `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func exportSARIF(t *testing.T, rep *audit.AuditReport) sarifDoc {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, report.ExportAuditReport(rep, report.FormatSARIF, &buf))
	validateSARIF(t, buf.Bytes())
	var doc sarifDoc
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	return doc
}

func TestExportSARIF(t *testing.T) {
	rep := sampleAuditReport()
	rep.GovernorVersion = "0.28.0"
	rep.UserAccessFindings = append(rep.UserAccessFindings, audit.UserAccessFinding{
		ProjectID: 103, ProjectName: "old", ProjectPath: "fintech/old",
		ProjectWebURL: "https://gitlab.example.com/fintech/old", ProjectStatus: "Archived",
		Username: "dave", AccessRoleName: "Maintainer (40)",
		Severity: audit.SeverityLow, OriginalSeverity: audit.SeverityHigh,
		ViolationType: "INDEFINITE_MAINTAINER_ACCESS",
		Details:       "Maintainer has indefinite access", Remediation: "Set an expiry date",
	})
	rep.PipelineRetentionFindings = append(rep.PipelineRetentionFindings, audit.PipelineRetentionFinding{
		ProjectPath: "fintech/no-ci", ProjectWebURL: "https://gitlab.example.com/fintech/no-ci",
		NotApplicable: true, Severity: audit.SeverityInfo, ViolationType: "Not Applicable",
	})
	rep.GroupSettingFindings = append(rep.GroupSettingFindings, audit.GroupSettingFinding{
		GroupID: 9, GroupPath: "fintech", GroupWebURL: "https://gitlab.example.com/groups/fintech",
		Severity: audit.SeverityHigh, Violations: []string{"Two-factor authentication is not required"},
		Details: "Two-factor authentication is not required.", Remediation: "Require 2FA",
	})
	rep.ComputeSummary()

	doc := exportSARIF(t, rep)
	assert.Equal(t, "2.1.0", doc.Version)
	assert.Equal(t, "https://json.schemastore.org/sarif-2.1.0.json", doc.Schema)
	require.Len(t, doc.Runs, 1)
	run := doc.Runs[0]
	assert.Equal(t, "GitLab Fleet Governor", run.Tool.Driver.Name)
	assert.Equal(t, "https://gitlab.example.com/", run.OriginalURIBaseIDs["GITLAB"].URI)
	assert.True(t, run.Invocations[0].ExecutionSuccessful)

	// PASS findings and not-applicable checks are left out.
	for _, r := range run.Results {
		assert.NotEqual(t, "user_access/compliant", r.RuleID)
		assert.NotContains(t, r.RuleID, "not_applicable")
	}

	rules := map[string]int{}
	for i, r := range run.Tool.Driver.Rules {
		rules[r.ID] = i
		assert.NotEmpty(t, r.ShortDescription.Text, r.ID)
		assert.NotEmpty(t, r.FullDescription.Text, r.ID)
		assert.NotEmpty(t, r.Help.Text, r.ID)
	}
	require.Contains(t, rules, "user_access/indefinite_maintainer_access")
	require.Contains(t, rules, "protected_branches/branch_protection")
	require.Contains(t, rules, "group_settings/group_security")

	byURI := map[string]int{}
	fingerprints := map[string]bool{}
	for i, r := range run.Results {
		assert.Equal(t, rules[r.RuleID], r.RuleIndex, "ruleIndex must point at the rule")
		require.Len(t, r.Locations, 1)
		loc := r.Locations[0].PhysicalLocation
		assert.Equal(t, "GITLAB", loc.ArtifactLocation.URIBaseID)
		assert.Equal(t, 1, loc.Region.StartLine)
		fp := r.PartialFingerprints["primaryLocationLineHash"]
		require.NotEmpty(t, fp)
		assert.False(t, fingerprints[fp], "fingerprints are unique")
		fingerprints[fp] = true
		byURI[loc.ArtifactLocation.URI] = i
	}

	bob := run.Results[byURI["fintech/payments-api/members/bob"]]
	assert.Equal(t, "user_access/indefinite_maintainer_access", bob.RuleID)
	assert.Equal(t, "error", bob.Level)
	assert.Equal(t, float64(95), bob.Rank)
	assert.Contains(t, bob.Message.Text, "Remediation: Enforce expiration date")
	assert.Equal(t, "9.5", bob.Properties["security-severity"])

	dave := run.Results[byURI["fintech/old/members/dave"]]
	assert.Equal(t, "note", dave.Level)
	assert.Equal(t, "HIGH", dave.Properties["original_severity"])
	assert.Equal(t, "Lowered from HIGH because the project is archived", dave.Properties["severity_adjustment"])

	group := run.Results[byURI["fintech"]]
	assert.Equal(t, "group_settings/group_security", group.RuleID)

	// The rule carries the highest severity of its results for GitHub.
	rule := run.Tool.Driver.Rules[rules["user_access/indefinite_maintainer_access"]]
	assert.Equal(t, "9.5", rule.Properties["security-severity"])
	assert.Contains(t, rule.Properties["tags"], "security")
}

func TestExportSARIFAuditErrors(t *testing.T) {
	doc := exportSARIF(t, incompleteReport())
	inv := doc.Runs[0].Invocations[0]
	assert.False(t, inv.ExecutionSuccessful)
	require.Len(t, inv.ToolExecutionNotifications, 1)
	n := inv.ToolExecutionNotifications[0]
	assert.Equal(t, "error", n.Level)
	assert.Contains(t, n.Message.Text, "user_access check failed on project fintech/ledger")
}

func TestExportSARIFEmptyAndMultiInstance(t *testing.T) {
	empty := exportSARIF(t, &audit.AuditReport{Title: "empty"})
	require.Len(t, empty.Runs, 1)
	assert.Empty(t, empty.Runs[0].Results)

	rep := &audit.AuditReport{
		Instances: []audit.InstanceAudit{
			{Name: "saas", BaseURL: "https://gitlab.com/api/v4"},
			{Name: "self", BaseURL: "https://git.internal.example/api/v4"},
		},
		ProtectedBranchFindings: []audit.ProtectedBranchFinding{
			{Instance: "saas", ProjectPath: "team/app", ProjectWebURL: "https://gitlab.com/team/app",
				BranchName: "release/*", Severity: audit.SeverityHigh, Violations: []string{"Force push is enabled"}},
			{Instance: "self", ProjectPath: "team/app", BranchName: "release/*",
				Severity: audit.SeverityHigh, Violations: []string{"Force push is enabled"}},
		},
		RepositoryFileFindings: []audit.RepositoryFileFinding{
			{Instance: "self", ProjectPath: "team/app", FilePath: "docs/SECURITY policy.md",
				Severity: audit.SeverityMedium, ViolationType: "MISSING_FILE", Details: "missing"},
		},
	}
	doc := exportSARIF(t, rep)
	run := doc.Runs[0]
	assert.Equal(t, "https://gitlab.com/", run.OriginalURIBaseIDs["GITLAB_SAAS"].URI)
	assert.Equal(t, "https://git.internal.example/", run.OriginalURIBaseIDs["GITLAB_SELF"].URI)
	require.Len(t, run.Results, 3)
	assert.Equal(t, "team/app/protected_branches/release%2F%2A", run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	assert.Equal(t, "GITLAB_SELF", run.Results[1].Locations[0].PhysicalLocation.ArtifactLocation.URIBaseID)
	assert.NotEqual(t, run.Results[0].PartialFingerprints, run.Results[1].PartialFingerprints,
		"the same project path on two instances is two findings")
	assert.Equal(t, "team/app/docs/SECURITY%20policy.md", run.Results[2].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	assert.Equal(t, "warning", run.Results[2].Level)
	assert.True(t, strings.HasPrefix(run.Results[0].Message.Text, "Force push is enabled (saas:team/app)."))
}

func TestFormatForFile(t *testing.T) {
	assert.Equal(t, report.FormatSARIF, report.FormatForFile("audit.sarif"))
	assert.Equal(t, report.FormatSARIF, report.FormatForFile("out/AUDIT.SARIF.JSON"))
	assert.Equal(t, report.FormatJSON, report.FormatForFile("audit.json"))
	assert.Equal(t, report.FormatXLSX, report.FormatForFile("audit.xlsx"))
	assert.Equal(t, report.FormatTable, report.FormatForFile("audit.txt"))
}

func TestExportSARIFInstanceUsers(t *testing.T) {
	rep := &audit.AuditReport{
		Title: "instance",
		InstanceUserFindings: []audit.InstanceUserFinding{
			{UserID: 2, Username: "alice", WebURL: "https://gitlab.example.com/alice", IsAdmin: true, TwoFactorChecked: true,
				ViolationType: audit.InstanceUserAdminWithout2FA, Severity: audit.SeverityCritical,
				Violations: []string{"Administrator has no two-factor authentication"}, Details: "Administrator has no two-factor authentication", Remediation: "Enable 2FA"},
			{UserID: 6, Username: "vendor", WebURL: "https://gitlab.example.com/vendor", IsExternal: true,
				ViolationType: audit.InstanceUserExternal, Severity: audit.SeverityInfo, Details: "External user: listed for review"},
		},
		ModulesNotChecked: []audit.ModuleSkip{{Instance: "saas", Module: "instance_users", Reason: "GitLab.com"}},
	}
	rep.ComputeSummary()
	doc := exportSARIF(t, rep)
	run := doc.Runs[0]
	require.Len(t, run.Results, 2)
	byRule := map[string]string{}
	for _, r := range run.Results {
		byRule[r.RuleID] = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
	}
	assert.Equal(t, "alice", byRule["instance_users/admin_without_2fa"])
	assert.Equal(t, "vendor", byRule["instance_users/external_user"])
	for _, r := range run.Tool.Driver.Rules {
		assert.NotContains(t, r.ShortDescription.Text, "instance_users:", "catalogued rule %s", r.ID)
	}
	assert.Equal(t, "https://gitlab.example.com/", run.OriginalURIBaseIDs["GITLAB"].URI)
	require.Len(t, run.Invocations[0].ToolConfigurationNotifications, 1)
	assert.Contains(t, run.Invocations[0].ToolConfigurationNotifications[0].Message.Text, "instance_users was not checked")
}
