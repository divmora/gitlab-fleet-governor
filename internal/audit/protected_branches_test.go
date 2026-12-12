package audit_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

func TestMatchesBranchPattern(t *testing.T) {
	cases := []struct {
		pattern, branch string
		want            bool
	}{
		{"main", "main", true},
		{"main", "main2", false},
		{"Main", "main", false},
		{"*", "develop", true},
		{"*", "release/1.0", true},
		{"ma*", "main", true},
		{"ma*", "master", true},
		{"ma*", "develop", false},
		{"release/*", "release/1.0", true},
		{"release/*", "release/1.0/hotfix", true},
		{"release/*", "release", false},
		{"*-stable", "16-stable", true},
		{"*-stable", "16-stable-x", false},
		{"feat/*/x", "feat/a/b/x", true},
		{"a*b*b", "abb", true},
		{"a*b*b", "ab", false},
		{"rel.*", "relx1", false},
		{"rel.*", "rel.1", true},
		{"[ab]*", "a1", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, audit.MatchesBranchPattern(tc.pattern, tc.branch), "pattern %q branch %q", tc.pattern, tc.branch)
	}
}

func defaultBranchFinding(t *testing.T, findings []audit.ProtectedBranchFinding) *audit.ProtectedBranchFinding {
	t.Helper()
	for i := range findings {
		if findings[i].IsDefaultBranch && !findings[i].IsProtected {
			return &findings[i]
		}
	}
	return nil
}

func TestProtectedBranchesDefaultBranchDetection(t *testing.T) {
	maintainerOnly := []*gogitlab.BranchAccessDescription{{AccessLevel: gogitlab.MaintainerPermissions}}

	t.Run("protected main does not cover unprotected non-main default", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)
		targetProj.DefaultBranch = "develop"
		server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{ID: 1, Name: "main", PushAccessLevels: maintainerOnly})

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 2)

		for _, f := range findings {
			if f.BranchName == "main" {
				assert.False(t, f.IsDefaultBranch)
			}
		}
		unprotected := defaultBranchFinding(t, findings)
		require.NotNil(t, unprotected)
		assert.Equal(t, "develop", unprotected.BranchName)
		assert.Equal(t, audit.SeverityCritical, unprotected.Severity)
	})

	for _, pattern := range []string{"*", "dev*", "*elop"} {
		t.Run("wildcard "+pattern+" covers default branch", func(t *testing.T) {
			server, client, targetProj := setupMockGitLab(t)
			targetProj.DefaultBranch = "develop"
			server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{ID: 1, Name: pattern, PushAccessLevels: maintainerOnly})

			findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, targetProj)
			require.NoError(t, err)
			require.Len(t, findings, 1)
			assert.Equal(t, pattern, findings[0].BranchName)
			assert.True(t, findings[0].IsDefaultBranch)
			assert.True(t, findings[0].IsProtected)
		})
	}

	t.Run("release wildcard covers release default branch", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)
		targetProj.DefaultBranch = "release/2.0"
		server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{ID: 1, Name: "release/*", PushAccessLevels: maintainerOnly})

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.True(t, findings[0].IsDefaultBranch)
	})

	t.Run("non-matching wildcard leaves default unprotected", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)
		server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{ID: 1, Name: "release/*", PushAccessLevels: maintainerOnly})

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 2)
		unprotected := defaultBranchFinding(t, findings)
		require.NotNil(t, unprotected)
		assert.Equal(t, "main", unprotected.BranchName)
	})

	t.Run("empty repository falls back to master", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)
		targetProj.DefaultBranch = ""
		server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{ID: 1, Name: "master", PushAccessLevels: maintainerOnly})

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.True(t, findings[0].IsDefaultBranch)
	})

	t.Run("empty repository without protection reports main", func(t *testing.T) {
		_, client, targetProj := setupMockGitLab(t)
		targetProj.DefaultBranch = ""

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, "main", findings[0].BranchName)
		assert.False(t, findings[0].IsProtected)
	})
}

func TestProtectedBranchesCodeOwnerCheck(t *testing.T) {
	maintainerOnly := []*gogitlab.BranchAccessDescription{{AccessLevel: gogitlab.MaintainerPermissions}}
	protect := func(server interface {
		ProtectBranch(any, *gogitlab.ProtectedBranch) (*gogitlab.ProtectedBranch, bool)
	}, id int64, name string, codeOwners bool) {
		server.ProtectBranch(id, &gogitlab.ProtectedBranch{ID: 1, Name: name, PushAccessLevels: maintainerOnly, MergeAccessLevels: maintainerOnly, CodeOwnerApprovalRequired: codeOwners})
	}
	enabled, disabled := true, false

	t.Run("no CODEOWNERS file reports INFO", func(t *testing.T) {
		server, client, proj := setupMockGitLab(t)
		protect(server.State(), proj.ID, "main", false)

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, proj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, audit.SeverityInfo, findings[0].Severity)
		assert.Empty(t, findings[0].Violations)
		assert.Contains(t, findings[0].Details, "No CODEOWNERS file")
		require.NotNil(t, findings[0].CodeOwnersFilePresent)
		assert.False(t, *findings[0].CodeOwnersFilePresent)
	})

	for _, path := range audit.CodeOwnersPaths {
		t.Run("CODEOWNERS at "+path+" reports HIGH", func(t *testing.T) {
			server, client, proj := setupMockGitLab(t)
			protect(server.State(), proj.ID, "main", false)
			server.State().SetFile(proj.ID, path, "main", []byte("* @team\n"))

			findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, proj)
			require.NoError(t, err)
			require.Len(t, findings, 1)
			assert.Equal(t, audit.SeverityHigh, findings[0].Severity)
			assert.Len(t, findings[0].Violations, 1)
		})
	}

	t.Run("CODEOWNERS on another branch does not count", func(t *testing.T) {
		server, client, proj := setupMockGitLab(t)
		protect(server.State(), proj.ID, "main", false)
		server.State().SetFile(proj.ID, "CODEOWNERS", "develop", []byte("* @team\n"))

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, proj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, audit.SeverityInfo, findings[0].Severity)
	})

	t.Run("wildcard rule checks the default branch", func(t *testing.T) {
		server, client, proj := setupMockGitLab(t)
		protect(server.State(), proj.ID, "ma*", false)
		server.State().SetFile(proj.ID, "docs/CODEOWNERS", "main", []byte("* @team\n"))

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, proj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, audit.SeverityHigh, findings[0].Severity)
	})

	t.Run("enabled setting is not checked", func(t *testing.T) {
		server, client, proj := setupMockGitLab(t)
		protect(server.State(), proj.ID, "main", true)

		findings, err := audit.NewProtectedBranchesAuditor().AuditProject(context.Background(), client, proj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, audit.SeverityPass, findings[0].Severity)
		assert.Nil(t, findings[0].CodeOwnersFilePresent)
	})

	t.Run("policy requiring code owner approval reports HIGH without CODEOWNERS", func(t *testing.T) {
		server, client, proj := setupMockGitLab(t)
		protect(server.State(), proj.ID, "main", false)

		a := audit.NewProtectedBranchesAuditor()
		a.SetProtectedBranchesPolicy([]config.ProtectedBranchRuleConfig{{Name: "*", CodeOwnerApprovalRequired: &enabled}})
		findings, err := a.AuditProject(context.Background(), client, proj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, audit.SeverityHigh, findings[0].Severity)
		assert.Contains(t, findings[0].Violations[0], "policy requires it")
		assert.Contains(t, findings[0].Remediation, "add a CODEOWNERS file")
	})

	t.Run("policy not requiring code owner approval skips the check", func(t *testing.T) {
		server, client, proj := setupMockGitLab(t)
		protect(server.State(), proj.ID, "main", false)
		server.State().SetFile(proj.ID, "CODEOWNERS", "main", []byte("* @team\n"))

		a := audit.NewProtectedBranchesAuditor()
		a.SetProtectedBranchesPolicy([]config.ProtectedBranchRuleConfig{
			{Name: "*", CodeOwnerApprovalRequired: &enabled},
			{Name: "main", CodeOwnerApprovalRequired: &disabled},
		})
		findings, err := a.AuditProject(context.Background(), client, proj)
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, audit.SeverityPass, findings[0].Severity)
		assert.Nil(t, findings[0].CodeOwnersFilePresent)
	})
}
