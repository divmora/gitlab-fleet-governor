package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

// Helper to execute commands with buffer capture.
func executeCommand(ctx context.Context, args ...string) (string, string, error) {
	cmd := NewRootCmd()
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SetArgs(args)

	err := cmd.ExecuteContext(ctx)
	return stdout.String(), stderr.String(), err
}

func TestRootCommand_Help(t *testing.T) {
	ctx := context.Background()
	stdout, _, err := executeCommand(ctx, "--help")
	require.NoError(t, err)
	assert.Contains(t, stdout, "gitlab-fleet-governor")
	assert.Contains(t, stdout, "run")
	assert.Contains(t, stdout, "audit")
	assert.Contains(t, stdout, "validate")
	assert.Contains(t, stdout, "version")
	assert.Contains(t, stdout, "lambda")
}

func TestVersionCommand(t *testing.T) {
	ctx := context.Background()

	t.Run("Standard Text Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "version")
		require.NoError(t, err)
		assert.Contains(t, stdout, "gitlab-fleet-governor")
		assert.Contains(t, stdout, "commit:")
	})

	t.Run("Short Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "version", "--short")
		require.NoError(t, err)
		assert.Equal(t, version.Version, strings.TrimSpace(stdout))
	})

	t.Run("JSON Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "version", "--json")
		require.NoError(t, err)

		var info version.Info
		err = json.Unmarshal([]byte(stdout), &info)
		require.NoError(t, err)
		assert.NotEmpty(t, info.Version)
		assert.NotEmpty(t, info.GoVersion)
		assert.NotEmpty(t, info.Platform)
		assert.NotEmpty(t, info.Provenance.Status)
	})

	t.Run("Verify Unattested Custom Build", func(t *testing.T) {
		origSig := version.ReleaseSignature
		version.ReleaseSignature = "none"
		defer func() { version.ReleaseSignature = origSig }()

		stdout, _, err := executeCommand(ctx, "version", "--verify")
		require.Error(t, err)
		assert.Contains(t, stdout, "UNVERIFIED")
		assert.Contains(t, stdout, "UNATTESTED_CUSTOM_BUILD")
	})

	t.Run("Verify Cryptographically Signed Official Release", func(t *testing.T) {
		pubRel, privRel, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		version.SetReleaseVerificationPublicKey(pubRel)
		defer version.ResetReleaseVerificationPublicKey()

		origSig := version.ReleaseSignature
		origVer := version.Version
		origCommit := version.GitCommit
		origDate := version.BuildDate
		defer func() {
			version.ReleaseSignature = origSig
			version.Version = origVer
			version.GitCommit = origCommit
			version.BuildDate = origDate
		}()

		version.Version = "0.5.0"
		version.GitCommit = "4b825dc642cb"
		version.BuildDate = "2026-09-11T12:00:00Z"

		token, err := version.SignRelease(&version.ReleaseClaims{
			Version:   "0.5.0",
			GitCommit: "4b825dc642cb",
			BuildDate: "2026-09-11T12:00:00Z",
			Authority: "DIVMORA Technologies Release Authority",
		}, privRel)
		require.NoError(t, err)
		version.ReleaseSignature = token

		stdout, _, err := executeCommand(ctx, "version", "--verify")
		require.NoError(t, err)
		assert.Contains(t, stdout, "PASSED (Cryptographically verified official release)")
		assert.Contains(t, stdout, "DIVMORA Technologies Release Authority")
		assert.Contains(t, stdout, "VERIFIED_OFFICIAL_RELEASE")
	})
}

func TestValidateCommand(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	validYAML := `
settings:
  concurrency: 5
  dry_run: true
  gitlab:
    base_url: "https://gitlab.example.com"
targets:
  group_selector:
    group_ids_include: [100, 200]
policies:
  push_rules:
    author_email_regex: "@company\\.com$"
`
	validFile := filepath.Join(tempDir, "valid.yaml")
	require.NoError(t, os.WriteFile(validFile, []byte(validYAML), 0600))

	invalidYAML := `
settings:
  concurrency: -5
targets:
  project_selector:
    project_name_regex_include: "[unclosed_regex"
`
	invalidFile := filepath.Join(tempDir, "invalid.yaml")
	require.NoError(t, os.WriteFile(invalidFile, []byte(invalidYAML), 0600))

	warningYAML := `
settings:
  concurrency: 5
  dry_run: true
targets:
  group_selector:
    group_ids_include: [100]
policies:
  target_branch_rules:
    rules:
      - name: "*"
        target_branch: "main"
      - name: "feature/*"
        target_branch: "develop"
`
	warningFile := filepath.Join(tempDir, "warning.yaml")
	require.NoError(t, os.WriteFile(warningFile, []byte(warningYAML), 0600))

	t.Run("Valid Config Standard Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "validate", "-c", validFile)
		require.NoError(t, err)
		assert.Contains(t, stdout, "valid")
	})

	t.Run("Valid Config Quiet Mode", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "validate", "-c", validFile, "--quiet")
		require.NoError(t, err)
		assert.Empty(t, stdout)
	})

	t.Run("Valid Config JSON Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "validate", "-c", validFile, "--json")
		require.NoError(t, err)

		var out ValidateJSONOutput
		err = json.Unmarshal([]byte(stdout), &out)
		require.NoError(t, err)
		assert.True(t, out.Valid)
		assert.Equal(t, "VALID", out.Status)
		assert.Empty(t, out.Errors)
	})

	t.Run("Warning Config Standard Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "validate", "-c", warningFile)
		require.NoError(t, err)
		assert.Contains(t, stdout, "WARNING")
		assert.Contains(t, stdout, "universal catch-all '*' is placed before subsequent pattern 'feature/*'")
	})

	t.Run("Warning Config JSON Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "validate", "-c", warningFile, "--json")
		require.NoError(t, err)

		var out ValidateJSONOutput
		err = json.Unmarshal([]byte(stdout), &out)
		require.NoError(t, err)
		assert.True(t, out.Valid)
		assert.Equal(t, "VALID", out.Status)
		assert.Empty(t, out.Errors)
		require.Len(t, out.Warnings, 1)
		assert.Equal(t, "policies.target_branch_rules.rules[0].name", out.Warnings[0].Field)
	})

	t.Run("Invalid Config Error Reporting", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "validate", "-c", invalidFile)
		require.Error(t, err)
	})

	t.Run("Invalid Config JSON Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "validate", "-c", invalidFile, "--json")
		require.Error(t, err)

		var out ValidateJSONOutput
		jsonErr := json.Unmarshal([]byte(stdout), &out)
		require.NoError(t, jsonErr)
		assert.False(t, out.Valid)
		assert.Equal(t, "INVALID", out.Status)
		assert.NotEmpty(t, out.Errors)
	})
}

func TestValidateCommand_JSON_MinimalConfig(t *testing.T) {
	ctx := context.Background()

	// Locate examples/minimal.yaml across different test working directories
	configPath := filepath.Join("..", "..", "examples", "minimal.yaml")
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		configPath = filepath.Join("examples", "minimal.yaml")
	}

	stdout, stderr, err := executeCommand(ctx, "validate", "-c", configPath, "--json")
	require.NoError(t, err, "stderr: %s", stderr)

	var out ValidateJSONOutput
	err = json.Unmarshal([]byte(stdout), &out)
	require.NoError(t, err)

	assert.True(t, out.Valid)
	assert.Equal(t, "VALID", out.Status)
	assert.Empty(t, out.Errors)

	require.NotNil(t, out.Targets)
	assert.Equal(t, 0, out.Targets.GroupIDsIncluded)
	assert.Equal(t, 1, out.Targets.GroupPathsIncluded)
	assert.True(t, out.Targets.HasProjectSelectors)

	require.NotNil(t, out.Policies)
	assert.True(t, out.Policies.PushRules)
	assert.Equal(t, 1, out.Policies.ProtectedBranches)
	assert.True(t, out.Policies.PipelineRetention)
	assert.Equal(t, 0, out.Policies.ApprovalRules)
	assert.Equal(t, 0, out.Policies.Runners)
	assert.Equal(t, 0, out.Policies.Members)
	assert.False(t, out.Policies.ProjectSettings)
	assert.False(t, out.Policies.Compliance)
}

func TestLambdaCommand(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	eventPayload := `{
  "action": "dry_run",
  "config": {
    "settings": {
      "concurrency": 2,
      "dry_run": true,
      "gitlab": {
        "token": "glpat-mock-token-12345",
        "base_url": "https://gitlab.example.com"
      }
    },
    "targets": {
      "group_selector": {
        "group_ids_include": [42]
      }
    }
  }
}`
	eventFile := filepath.Join(tempDir, "direct_event.json")
	require.NoError(t, os.WriteFile(eventFile, []byte(eventPayload), 0600))

	t.Run("Direct Event Execution", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "lambda", "--event", eventFile)
		require.NoError(t, err)
		assert.Contains(t, stdout, "DIRECT_INVOCATION")
	})

	t.Run("Missing Event Flag", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "lambda")
		require.Error(t, err)
	})
}

func TestGlobalFlagsValidation(t *testing.T) {
	ctx := context.Background()

	t.Run("Invalid Log Level", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "version", "--log-level", "super_verbose")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid log level")
	})

	t.Run("Invalid Report Format", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "version", "--report-format", "pdf")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported report format")
	})

	t.Run("Invalid Concurrency", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "version", "--concurrency", "0")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "concurrency must be at least 1")
	})
}

func TestRunCommand_MissingConfig(t *testing.T) {
	ctx := context.Background()
	_, _, err := executeCommand(ctx, "run", "-c", "non-existent-config-file.yaml")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to load configuration")
}

func TestAuditCommand(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	t.Run("Audit Help", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "audit", "--help")
		require.NoError(t, err)
		assert.Contains(t, stdout, "audit")
		assert.Contains(t, stdout, "--modules")
		assert.Contains(t, stdout, "--format")
		assert.Contains(t, stdout, "--smtp-host")
		assert.Contains(t, stdout, "--smtp-to")
		assert.Contains(t, stdout, "--smtp-cc")
		assert.Contains(t, stdout, "--smtp-bcc")
	})

	t.Run("Audit Missing Config", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "audit", "-c", "non-existent-file.yaml")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to load configuration")
	})

	t.Run("Audit Execution With Mock Server", func(t *testing.T) {
		server := mockserver.NewMockGitLabServer()
		defer server.Close()

		// Populate mock project and compliant member
		proj := &gitlab.Project{
			ID:                201,
			Name:              "audit-project",
			Path:              "audit-project",
			PathWithNamespace: "compliance/audit-project",
			DefaultBranch:     "main",
		}
		server.State().AddProject(proj)
		isoTime := gitlab.ISOTime(gitlab.ISOTime{})
		_ = isoTime.UnmarshalJSON([]byte(`"2027-01-01"`))
		server.State().AddProjectMember(proj.ID, &gitlab.ProjectMember{
			ID:          1,
			Username:    "secops",
			AccessLevel: gitlab.DeveloperPermissions,
			ExpiresAt:   &isoTime,
		})
		server.State().ProtectBranch(proj.ID, &gitlab.ProtectedBranch{
			ID:                        1,
			Name:                      "main",
			AllowForcePush:            false,
			CodeOwnerApprovalRequired: true,
		})
		server.State().ProtectEnvironment(proj.ID, &gitlab.ProtectedEnvironment{
			Name:                  "production",
			RequiredApprovalCount: 1,
		})
		server.State().ProtectTag(proj.ID, &gitlab.ProtectedTag{
			Name: "v*",
			CreateAccessLevels: []*gitlab.TagAccessDescription{
				{AccessLevel: gitlab.MaintainerPermissions},
			},
		})

		configYAML := fmt.Sprintf(`
settings:
  concurrency: 2
  gitlab:
    base_url: "%s"
    token: "mock-token"
targets:
  project_selector:
    namespaces_include: ["compliance"]
`, server.BaseURL())

		configFile := filepath.Join(tempDir, "audit_config.yaml")
		require.NoError(t, os.WriteFile(configFile, []byte(configYAML), 0600))

		// 1. Terminal Table Output
		stdout, stderr, err := executeCommand(ctx, "audit", "-c", configFile)
		require.NoError(t, err)
		assert.Contains(t, stdout+stderr, "GITLAB FLEET COMPLIANCE & SECURITY AUDIT")

		// 2. JSON Output to File
		jsonOut := filepath.Join(tempDir, "audit.json")
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--format=json", "-o", jsonOut)
		require.NoError(t, err)
		require.FileExists(t, jsonOut)
		jsonBytes, err := os.ReadFile(jsonOut)
		require.NoError(t, err)
		assert.Contains(t, string(jsonBytes), "compliance/audit-project")

		// 3. Markdown Output to File
		mdOut := filepath.Join(tempDir, "audit.md")
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--format=markdown", "-o", mdOut)
		require.NoError(t, err)
		require.FileExists(t, mdOut)
		mdBytes, err := os.ReadFile(mdOut)
		require.NoError(t, err)
		assert.Contains(t, string(mdBytes), "# GitLab Fleet Compliance & Security Audit Report")

		// 4. Excel (.xlsx) Output to File: an Enterprise feature, needed even
		// though audit runs with dry-run settings (#118).
		xlsxOut := filepath.Join(tempDir, "audit.xlsx")
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "-o", xlsxOut)
		require.ErrorContains(t, err, "audit.export.xlsx")
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--dry-run", "-o", xlsxOut)
		require.ErrorContains(t, err, "audit.export.xlsx", "--dry-run doesn't exempt an audit")

		// SARIF needs audit.export.sarif (#179), by flag, extension or
		// settings.audit.format.
		sarifOut := filepath.Join(tempDir, "audit.sarif")
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--format=sarif", "-o", filepath.Join(tempDir, "x.json"))
		require.ErrorContains(t, err, "audit.export.sarif")
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "-o", sarifOut)
		require.ErrorContains(t, err, "audit.export.sarif")

		license.SetVerificationPublicKey(testutil.GetTestPublicKey())
		defer license.ResetVerificationPublicKey()
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--license-key="+testutil.CLITestToken, "-o", xlsxOut)
		require.NoError(t, err)
		require.FileExists(t, xlsxOut)

		// 5. Module Filtering
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--modules=user_access", "--format=json", "-o", filepath.Join(tempDir, "user_access.json"))
		require.NoError(t, err)

		// 6. SARIF (#179)
		// A Maintainer without an expiry date gives the SARIF run a result.
		server.State().AddProjectMember(proj.ID, &gitlab.ProjectMember{
			ID:          2,
			Username:    "ops-admin",
			AccessLevel: gitlab.MaintainerPermissions,
		})
		// The violation fails the command, after the report is written.
		_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--license-key="+testutil.CLITestToken, "-o", sarifOut)
		require.ErrorContains(t, err, "security violations")
		sarifBytes, err := os.ReadFile(sarifOut)
		require.NoError(t, err)
		assert.Contains(t, string(sarifBytes), `"version": "2.1.0"`)
		assert.Contains(t, string(sarifBytes), `"uri": "compliance/audit-project/members/ops-admin"`)
		assert.Contains(t, string(sarifBytes), `"ruleId": "user_access/indefinite_maintainer_access"`)

		settingsCfg := filepath.Join(tempDir, "audit_sarif_config.yaml")
		settingsOut := filepath.Join(tempDir, "from-settings.out")
		require.NoError(t, os.WriteFile(settingsCfg, []byte(strings.Replace(configYAML, "settings:\n",
			"settings:\n  audit:\n    format: sarif\n    output_file: \""+settingsOut+"\"\n", 1)), 0600))
		_, _, err = executeCommand(ctx, "audit", "-c", settingsCfg, "--license-key="+testutil.CLITestToken)
		require.ErrorContains(t, err, "security violations")
		settingsBytes, err := os.ReadFile(settingsOut)
		require.NoError(t, err)
		assert.Contains(t, string(settingsBytes), `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`)
	})
}

// A check that fails leaves the report incomplete: the command warns, and
// exits non-zero only with --fail-on-audit-error (#160).
func TestAuditCommandFailOnAuditError(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()
	server := mockserver.NewMockGitLabServer()
	defer server.Close()

	server.State().AddProject(&gitlab.Project{
		ID: 301, Name: "flaky", Path: "flaky", PathWithNamespace: "compliance/flaky", DefaultBranch: "main",
	})
	server.Faults().AddRule(mockserver.FaultRule{
		Method: http.MethodGet, PathPrefix: "/api/v4/projects/301/members", StatusCode: http.StatusForbidden,
		FailCount: 1000, Message: `{"message":"403 Forbidden"}`,
	})
	configFile := filepath.Join(tempDir, "audit_config.yaml")
	require.NoError(t, os.WriteFile(configFile, []byte(fmt.Sprintf(`
settings:
  gitlab:
    base_url: "%s"
    token: "mock-token"
targets:
  project_selector:
    namespaces_include: ["compliance"]
`, server.BaseURL())), 0600))

	jsonOut := filepath.Join(tempDir, "audit.json")
	_, stderr, err := executeCommand(ctx, "audit", "-c", configFile, "--modules=user_access", "-o", jsonOut)
	require.NoError(t, err)
	assert.Contains(t, stderr, "audit is incomplete")
	data, err := os.ReadFile(jsonOut)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"audit_errors"`)
	assert.Contains(t, string(data), "compliance/flaky")

	summaryFile := filepath.Join(tempDir, "summary.json")
	_, _, err = executeCommand(ctx, "audit", "-c", configFile, "--modules=user_access", "--fail-on-audit-error",
		"--summary-file", summaryFile, "-o", jsonOut)
	require.ErrorContains(t, err, "audit incomplete: 1 check(s) failed on 1 project(s)")
	summary, err := os.ReadFile(summaryFile)
	require.NoError(t, err)
	assert.Contains(t, string(summary), `"success":false`)
	assert.Contains(t, string(summary), `"failed":1`)
}

func TestLicenseCommand(t *testing.T) {
	ctx := context.Background()

	pub := testutil.GetTestPublicKey()
	license.SetVerificationPublicKey(pub)
	defer license.ResetVerificationPublicKey()

	validToken := testutil.CLITestToken

	t.Run("License Help", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "--help")
		require.NoError(t, err)
		assert.Contains(t, stdout, "license")
		assert.Contains(t, stdout, "status")
		assert.Contains(t, stdout, "check")
		assert.Contains(t, stdout, "fingerprint")
	})

	t.Run("License Status Without License (Free Tier)", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "status")
		require.NoError(t, err)
		assert.Contains(t, stdout, "Free Community Tier")
		assert.Contains(t, stdout, "25 managed projects")
	})

	t.Run("License Status JSON Without License", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "status", "--json")
		require.NoError(t, err)
		assert.Contains(t, stdout, `"tier": "community"`)
		assert.Contains(t, stdout, `"free_tier_limit": 25`)
	})

	t.Run("License Status With Valid Token Flag", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "status", "--license-key="+validToken)
		require.NoError(t, err)
		assert.Contains(t, stdout, "Test CLI Corp")
		assert.Contains(t, stdout, "ENTERPRISE")
		assert.Contains(t, stdout, "250")
		assert.Contains(t, stdout, "ACTIVE")
	})

	t.Run("License Status JSON With Valid Token", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "status", "--license-key="+validToken, "--json")
		require.NoError(t, err)
		assert.Contains(t, stdout, `"valid": true`)
		assert.Contains(t, stdout, `"plan": "enterprise"`)
	})

	t.Run("License Status via DIVMORA_LICENSE_KEY environment variable", func(t *testing.T) {
		t.Setenv("DIVMORA_LICENSE_KEY", validToken)
		stdout, _, err := executeCommand(ctx, "license", "status")
		require.NoError(t, err)
		assert.Contains(t, stdout, "Test CLI Corp")
		assert.Contains(t, stdout, "ENTERPRISE")
	})

	t.Run("License Check Without Token", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "check")
		require.NoError(t, err)
		assert.Contains(t, stdout, "OK: No commercial license provided")
	})

	t.Run("License Check With Valid Token", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "check", "--license-key="+validToken)
		require.NoError(t, err)
		assert.Contains(t, stdout, "OK: License lic_cli_test is valid for Test CLI Corp")
	})

	t.Run("License Check With Invalid Token", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "license", "check", "--license-key=invalid.token")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "license check failed")
	})

	t.Run("License Status When Converted to Apache 2.0", func(t *testing.T) {
		origDate := version.BuildDate
		origEpoch := version.ProductGenesisEpoch
		origSig := version.ReleaseSignature
		defer func() {
			version.BuildDate = origDate
			version.ProductGenesisEpoch = origEpoch
			version.ReleaseSignature = origSig
		}()
		version.ProductGenesisEpoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		fourYearsAgo := time.Now().UTC().AddDate(-4, 0, 0).Format(time.RFC3339)
		version.BuildDate = fourYearsAgo

		// Sign test release for this build
		pubRel, privRel, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		version.SetReleaseVerificationPublicKey(pubRel)
		defer version.ResetReleaseVerificationPublicKey()

		token, err := version.SignRelease(&version.ReleaseClaims{
			Version:   version.Version,
			GitCommit: version.GitCommit,
			BuildDate: fourYearsAgo,
			Authority: "DIVMORA Technologies",
		}, privRel)
		require.NoError(t, err)
		version.ReleaseSignature = token

		stdout, _, err := executeCommand(ctx, "license", "status")
		require.NoError(t, err)
		assert.Contains(t, stdout, "Apache License, Version 2.0")
		assert.Contains(t, stdout, "100% Free & Open Source")

		stdoutJSON, _, err := executeCommand(ctx, "license", "status", "--json")
		require.NoError(t, err)
		assert.Contains(t, stdoutJSON, `"status": "apache_2_converted"`)
		assert.Contains(t, stdoutJSON, `"license": "Apache-2.0"`)

		stdoutCheck, _, err := executeCommand(ctx, "license", "check")
		require.NoError(t, err)
		assert.Contains(t, stdoutCheck, "converted to Apache License 2.0")
	})

	t.Run("License Fingerprint Default Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "fingerprint")
		require.NoError(t, err)
		assert.Contains(t, stdout, "Machine Fingerprint")
		assert.Contains(t, stdout, "Primary ID")
		assert.Contains(t, stdout, "Platform")
		assert.Contains(t, stdout, "Canonical Digest")
	})

	t.Run("License Fingerprint JSON Output", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "fingerprint", "--json")
		require.NoError(t, err)
		assert.Contains(t, stdout, `"primary": "fp:`)
		assert.Contains(t, stdout, `"platform":`)
		assert.Contains(t, stdout, `"canonical_digest":`)

		var parsed map[string]interface{}
		err = json.Unmarshal([]byte(stdout), &parsed)
		require.NoError(t, err)
		assert.NotEmpty(t, parsed["primary"])
		assert.NotEmpty(t, parsed["platform"])
	})

	t.Run("License Fingerprint Quiet Flag", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "fingerprint", "-q")
		require.NoError(t, err)
		trimmed := strings.TrimSpace(stdout)
		assert.True(t, strings.HasPrefix(trimmed, "fp:"), "expected fp: prefix in quiet output")
		assert.NotContains(t, trimmed, "\n", "quiet mode should output a single line")
	})

	t.Run("License Fingerprint Platform Flag Host", func(t *testing.T) {
		stdout, _, err := executeCommand(ctx, "license", "fingerprint", "--platform=host", "-q")
		require.NoError(t, err)
		trimmed := strings.TrimSpace(stdout)
		assert.True(t, strings.HasPrefix(trimmed, "fp:host:"))
	})

	t.Run("License Fingerprint Invalid Platform", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "license", "fingerprint", "--platform=invalid-platform")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown platform")
	})
}

func TestMergeCommand(t *testing.T) {
	ctx := context.Background()

	t.Run("Missing Required Flags", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "merge")
		require.Error(t, err)
	})

	t.Run("Identical Source and Target Branch", func(t *testing.T) {
		_, _, err := executeCommand(ctx, "merge", "--project", "101", "--source", "main", "--target", "main")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "target branch cannot be identical to source branch")
	})

	t.Run("DryRun and Live Execution with Mock Server", func(t *testing.T) {
		srv := mockserver.NewMockGitLabServer()
		defer srv.Close()
		srv.Seed()

		srv.State().CreateBranch(101, "cli-feature", "")
		srv.State().CreateBranch(101, "cli-target", "")

		t.Setenv("GITLAB_TOKEN", "mock-token")
		t.Setenv("GITLAB_BASE_URL", srv.URL()+"/api/v4")

		// 1. Dry run simulation
		stdout, stderr, err := executeCommand(ctx, "merge", "--project", "101", "--source", "cli-feature", "--target", "cli-target", "--dry-run")
		require.NoError(t, err, "stderr: %s", stderr)
		assert.Contains(t, stdout, "SIMULATION (Dry-Run)")

		// 2. Live apply
		stdout, stderr, err = executeCommand(ctx, "merge", "--project", "101", "--source", "cli-feature", "--target", "cli-target", "--dry-run=false")
		require.NoError(t, err, "stderr: %s", stderr)
		assert.Contains(t, stdout, "branch merge applied (SUCCESS)")

		// Verify on mock server
		mrs := srv.State().ListMergeRequests(101, "cli-feature", "cli-target", "merged")
		require.Len(t, mrs, 1)
	})
}

func TestEnvInt(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want int
	}{
		{"unset", "", 587},
		{"valid", "465", 465},
		{"padded", " 25 ", 25},
		{"invalid", "smtp", 587},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GFG_TEST_ENV_INT", tc.val)
			if got := envInt("GFG_TEST_ENV_INT", 587); got != tc.want {
				t.Fatalf("envInt(%q) = %d, want %d", tc.val, got, tc.want)
			}
		})
	}
}

func TestAuditSMTPPortFromEnv(t *testing.T) {
	t.Setenv("SMTP_PORT", "2525")
	cmd := newAuditCmd()
	if got := cmd.Flags().Lookup("smtp-port").DefValue; got != "2525" {
		t.Fatalf("smtp-port default = %s, want 2525", got)
	}
}

func TestServeCommand_Preflight(t *testing.T) {
	ctx := context.Background()
	t.Setenv("GLFG_WEBHOOK_SECRET", "")

	_, _, err := executeCommand(ctx, "serve", "-c", "-")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stdin")

	_, _, err = executeCommand(ctx, "serve", "-c", "policy.yaml")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hook secret is required")

	t.Setenv("GLFG_WEBHOOK_SECRET", "0123456789abcdef0123")
	_, _, err = executeCommand(ctx, "serve", "-c", "policy.yaml", "--events", "merge_request")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported webhook event")

	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policy, []byte("version: v1\nsettings:\n  gitlab:\n    token: x\ntargets:\n  group_selector:\n    group_paths_include: [acme]\n"), 0o600))
	t.Setenv("DIVMORA_LICENSE_KEY", "")
	t.Setenv("DIVMORA_LICENSE_FILE", "")
	t.Setenv("HOME", dir)
	_, _, err = executeCommand(ctx, "serve", "-c", policy, "--license-key=")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "runtime.webhook_receiver")
}

func TestServeCommand_ReconcilesEventProjectOnly(t *testing.T) {
	license.SetVerificationPublicKey(testutil.GetTestPublicKey())
	defer license.ResetVerificationPublicKey()

	gl := mockserver.NewMockGitLabServer()
	gl.Seed()
	defer gl.Close()

	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policy, []byte(fmt.Sprintf(`
settings:
  dry_run: false
  concurrency: 2
  gitlab:
    base_url: "%s"
    token: "mock-token"
targets:
  group_selector:
    group_ids_include: [10]
    recursive: true
policies:
  push_rules:
    commit_message_regex: "^WEBHOOK-TEST"
`, gl.BaseURL())), 0o600))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	const secret = "serve-test-secret-0123456789"
	t.Setenv("GLFG_WEBHOOK_SECRET", secret)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := executeCommand(ctx, "serve", "-c", policy, "--listen", addr,
			"--debounce", "20ms", "--license-key="+testutil.CLITestToken)
		done <- err
	}()

	base := "http://" + addr
	require.Eventually(t, func() bool {
		resp, err := http.Get(base + "/readyz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 20*time.Millisecond)

	req, err := http.NewRequest(http.MethodPost, base+"/hooks/gitlab",
		strings.NewReader(`{"event_name":"project_create","project_id":101,"path_with_namespace":"platform/fleet-governor"}`))
	require.NoError(t, err)
	req.Header.Set("X-Gitlab-Event", "System Hook")
	req.Header.Set("X-Gitlab-Token", secret)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	require.Eventually(t, func() bool {
		resp, err := http.Get(base + "/metrics")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return strings.Contains(buf.String(), `glfg_webhook_runs_total{instance="",status="success"} 1`)
	}, 10*time.Second, 50*time.Millisecond)

	rule, ok := gl.State().GetProjectPushRule(101)
	require.True(t, ok, "event project should get a push rule")
	assert.Equal(t, "^WEBHOOK-TEST", rule.CommitMessageRegex)
	if other, ok := gl.State().GetProjectPushRule(102); ok {
		assert.NotEqual(t, "^WEBHOOK-TEST", other.CommitMessageRegex, "project outside the event scope must not be reconciled")
	}

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not shut down")
	}
}
