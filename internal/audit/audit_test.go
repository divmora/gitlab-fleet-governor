package audit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/discovery"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

func setupMockGitLab(t *testing.T) (*mockserver.MockGitLabServer, gitlab.GitLabClient, *discovery.TargetProject) {
	t.Helper()
	server := mockserver.NewMockGitLabServer()
	t.Cleanup(func() {
		server.Close()
	})

	// Add test project
	proj := &gogitlab.Project{
		ID:                101,
		Name:              "payments-api",
		Path:              "payments-api",
		PathWithNamespace: "fintech/payments-api",
		DefaultBranch:     "main",
		WebURL:            server.URL() + "/fintech/payments-api",
	}
	server.State().AddProject(proj)

	client, err := server.GovernorClient()
	require.NoError(t, err)

	targetProj := &discovery.TargetProject{
		ID:                proj.ID,
		Name:              proj.Name,
		Path:              proj.Path,
		PathWithNamespace: proj.PathWithNamespace,
		DefaultBranch:     proj.DefaultBranch,
		Raw:               proj,
	}

	return server, client, targetProj
}

func TestUserAccessAuditor(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	// Add members:
	// 1. Owner (Level 50) without expiration -> Compliant (Owners can be indefinite)
	// 2. Maintainer (Level 40) without expiration -> CRITICAL violation
	// 3. Developer (Level 30) without expiration -> HIGH violation
	// 4. Developer (Level 30) with expiration -> Compliant
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID:          1,
		Username:    "alice_owner",
		Name:        "Alice Owner",
		AccessLevel: gogitlab.OwnerPermissions,
		ExpiresAt:   nil,
	})
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID:          2,
		Username:    "bob_maint",
		Name:        "Bob Maintainer",
		AccessLevel: gogitlab.MaintainerPermissions,
		ExpiresAt:   nil,
	})
	isoTime := gogitlab.ISOTime(gogitlab.ISOTime{})
	_ = isoTime.UnmarshalJSON([]byte(`"2026-12-31"`))
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID:          3,
		Username:    "carol_dev_exp",
		Name:        "Carol Developer",
		AccessLevel: gogitlab.DeveloperPermissions,
		ExpiresAt:   &isoTime,
	})
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID:          4,
		Username:    "dan_dev_noexp",
		Name:        "Dan Developer",
		AccessLevel: gogitlab.DeveloperPermissions,
		ExpiresAt:   nil,
	})

	auditor := audit.NewUserAccessAuditor()
	assert.Equal(t, "user_access", auditor.Name())

	findings, err := auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 4)

	findingMap := make(map[string]audit.UserAccessFinding)
	for _, f := range findings {
		findingMap[f.Username] = f
	}

	// Alice (Owner)
	alice := findingMap["alice_owner"]
	assert.Equal(t, audit.SeverityPass, alice.Severity)
	assert.False(t, alice.HasExpiration)

	// Bob (Maintainer indefinite)
	bob := findingMap["bob_maint"]
	assert.Equal(t, audit.SeverityCritical, bob.Severity)
	assert.Equal(t, "INDEFINITE_MAINTAINER_ACCESS", bob.ViolationType)

	// Carol (Developer with expiration)
	carol := findingMap["carol_dev_exp"]
	assert.Equal(t, audit.SeverityPass, carol.Severity)
	assert.True(t, carol.HasExpiration)

	// Dan (Developer indefinite)
	dan := findingMap["dan_dev_noexp"]
	assert.Equal(t, audit.SeverityHigh, dan.Severity)
	assert.Equal(t, "INDEFINITE_NON_OWNER_ACCESS", dan.ViolationType)
}

func TestProtectedBranchesAuditor(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	// 1. Unprotected default branch test
	auditor := audit.NewProtectedBranchesAuditor()
	assert.Equal(t, "protected_branches", auditor.Name())

	findings, err := auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, "main", findings[0].BranchName)
	assert.Equal(t, audit.SeverityCritical, findings[0].Severity)
	assert.False(t, findings[0].IsProtected)

	// 2. Protected branch with force push and missing code owners
	server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{
		ID:                        1,
		Name:                      "main",
		AllowForcePush:            true,
		CodeOwnerApprovalRequired: false,
		PushAccessLevels: []*gogitlab.BranchAccessDescription{
			{UserID: 99, AccessLevelDescription: "User ID 99"},
			{AccessLevel: gogitlab.DeveloperPermissions},
		},
		MergeAccessLevels: []*gogitlab.BranchAccessDescription{
			{AccessLevel: gogitlab.MaintainerPermissions},
		},
	})

	findings, err = auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 1)

	mainFinding := findings[0]
	assert.Equal(t, "main", mainFinding.BranchName)
	assert.True(t, mainFinding.IsProtected)
	assert.True(t, mainFinding.AllowForcePush)
	assert.False(t, mainFinding.CodeOwnerApprovalRequired)
	assert.Equal(t, audit.SeverityCritical, mainFinding.Severity)
	assert.Contains(t, mainFinding.DirectUserPushGrants, "User ID 99")
	// force push, direct user, unrestricted push; code owner is only a note
	// because the branch has no CODEOWNERS file.
	assert.Len(t, mainFinding.Violations, 3)
	require.NotNil(t, mainFinding.CodeOwnersFilePresent)
	assert.False(t, *mainFinding.CodeOwnersFilePresent)
	assert.Contains(t, mainFinding.Details, "No CODEOWNERS file")

	// With a CODEOWNERS file the code owner check is a violation again.
	server.State().SetFile(targetProj.ID, ".gitlab/CODEOWNERS", "main", []byte("* @team\n"))
	findings, err = auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Len(t, findings[0].Violations, 4) // force push, direct user, code owner, unrestricted push
	require.NotNil(t, findings[0].CodeOwnersFilePresent)
	assert.True(t, *findings[0].CodeOwnersFilePresent)
}

func TestProtectedEnvironmentsAuditor(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	auditor := audit.NewProtectedEnvironmentsAuditor()
	assert.Equal(t, "protected_environments", auditor.Name())

	// 1. Add non-compliant production environment (0 approvals, direct user deploy)
	server.State().ProtectEnvironment(targetProj.ID, &gogitlab.ProtectedEnvironment{
		Name:                  "production",
		RequiredApprovalCount: 0,
		DeployAccessLevels: []*gogitlab.EnvironmentAccessDescription{
			{UserID: 42, AccessLevelDescription: "User ID 42"},
			{AccessLevel: gogitlab.DeveloperPermissions},
		},
	})

	// 2. Add compliant staging environment
	server.State().ProtectEnvironment(targetProj.ID, &gogitlab.ProtectedEnvironment{
		Name:                  "staging",
		RequiredApprovalCount: 1,
		DeployAccessLevels: []*gogitlab.EnvironmentAccessDescription{
			{AccessLevel: gogitlab.MaintainerPermissions},
		},
	})

	// 3. Add project environments in GitLab (one protected, one completely unprotected)
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{
		Name: "production",
	})
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{
		Name: "prod-customer-facing",
	})

	findings, err := auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 3)

	findingMap := make(map[string]audit.ProtectedEnvironmentFinding)
	for _, f := range findings {
		findingMap[f.EnvironmentName] = f
	}

	prod := findingMap["production"]
	assert.True(t, prod.IsProduction)
	assert.Equal(t, int64(0), prod.RequiredApprovalCount)
	assert.Equal(t, audit.SeverityCritical, prod.Severity)
	assert.Contains(t, prod.DirectUserDeployGrants, "User ID 42")

	staging := findingMap["staging"]
	assert.False(t, staging.IsProduction)
	assert.Equal(t, int64(1), staging.RequiredApprovalCount)
	assert.Equal(t, audit.SeverityPass, staging.Severity)
	assert.Empty(t, staging.Violations)

	unprotected := findingMap["prod-customer-facing"]
	assert.True(t, unprotected.IsProduction)
	assert.Equal(t, int64(0), unprotected.RequiredApprovalCount)
	assert.Equal(t, audit.SeverityCritical, unprotected.Severity)
	assert.Equal(t, "Unprotected", unprotected.DeployAccessLevelsSummary)
	assert.Contains(t, unprotected.Details, "completely unprotected")
}

func TestAuditorCoordinator(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	// Populate full environment for targetProj
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID:          10,
		Username:    "developer_one",
		AccessLevel: gogitlab.DeveloperPermissions,
	})
	server.State().ProtectBranch(targetProj.ID, &gogitlab.ProtectedBranch{
		ID:                        1,
		Name:                      "main",
		AllowForcePush:            false,
		CodeOwnerApprovalRequired: true,
		PushAccessLevels: []*gogitlab.BranchAccessDescription{
			{AccessLevel: gogitlab.MaintainerPermissions},
		},
	})
	server.State().ProtectEnvironment(targetProj.ID, &gogitlab.ProtectedEnvironment{
		Name:                  "production",
		RequiredApprovalCount: 2,
		DeployAccessLevels: []*gogitlab.EnvironmentAccessDescription{
			{AccessLevel: gogitlab.MaintainerPermissions},
		},
	})
	server.State().ProtectTag(targetProj.ID, &gogitlab.ProtectedTag{
		Name: "v*",
		CreateAccessLevels: []*gogitlab.TagAccessDescription{
			{AccessLevel: gogitlab.MaintainerPermissions},
		},
	})

	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorConcurrency(5),
		audit.WithAuditorTargets(config.TargetSelectors{
			ProjectSelector: &config.ProjectSelector{
				NamespacesInclude: []string{"fintech"},
			},
		}),
	)
	require.NoError(t, err)

	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)
	require.NotNil(t, report)

	assert.Equal(t, 1, report.Summary.TotalProjectsScanned)
	assert.NotEmpty(t, report.ActiveModules)
	assert.Len(t, report.UserAccessFindings, 1)
	assert.Len(t, report.ProtectedBranchFindings, 1)
	assert.Len(t, report.ProtectedEnvFindings, 1)
	assert.Len(t, report.ProtectedTagFindings, 1)
	assert.Equal(t, audit.SeverityPass, report.ProtectedTagFindings[0].Severity)

	// User has no expiration -> 1 violation in summary
	assert.Equal(t, 1, report.Summary.TotalViolations)
	assert.Equal(t, 1, report.Summary.HighSeverityCount)
	assert.Equal(t, 0, report.Summary.CriticalSeverityCount)

	// Verify LicenseAttestation for community tier
	require.NotNil(t, report.LicenseAttestation)
	assert.NotEmpty(t, report.GovernorVersion)
	assert.Equal(t, report.GovernorVersion, report.LicenseAttestation.GovernorVersion)
	assert.Equal(t, "COMMUNITY_TIER", report.LicenseAttestation.Status)
	assert.Equal(t, "BSL-1.1", report.LicenseAttestation.LicenseModel)
	assert.Equal(t, "COMMUNITY", report.LicenseAttestation.Tier)
	assert.Equal(t, 1, report.LicenseAttestation.DiscoveredProjects)
	assert.Equal(t, 25, report.LicenseAttestation.MaxProjects)
	assert.Contains(t, report.LicenseAttestation.AttestationStatement, "Free Community Tier")
}

func TestBotClassifier(t *testing.T) {
	classifier := audit.NewBotClassifier(
		[]string{"custom-agent", "ops-bot@custom.org", "999"},
		[]string{"*automation*", "*-ci@*"},
	)

	// 1. Explicit email match
	assert.True(t, classifier.IsBot(10, "bob", "Bob", "ops-bot@custom.org"))

	// 2. Explicit username match
	assert.True(t, classifier.IsBot(11, "custom-agent", "Agent Smith", "agent@custom.org"))

	// 3. Explicit numeric user ID match
	assert.True(t, classifier.IsBot(999, "unknown_user", "Random", "random@domain.com"))

	// 4. Custom pattern matches (wildcards in username/email)
	assert.True(t, classifier.IsBot(12, "my-automation-runner", "Runner", "runner@company.com"))
	assert.True(t, classifier.IsBot(13, "deployer", "Deployer", "deploy-ci@company.com"))

	// 5. Universal GitLab token and built-in bot conventions
	assert.True(t, classifier.IsBot(14, "project_101_bot_12345", "Token", ""))
	assert.True(t, classifier.IsBot(15, "group_202_bot_67890", "Group Token", ""))
	assert.True(t, classifier.IsBot(16, "renovate-bot", "Renovate", ""))
	assert.True(t, classifier.IsBot(17, "gitlab-bot", "GitLab Bot", ""))
	assert.True(t, classifier.IsBot(18, "service_account_984f1a", "Service Account", "service_account_984f1a@noreply.gitlab.example.com"))
	assert.True(t, classifier.IsBot(19, "ci_builder", "CI Builder", "service_account_customhash@noreply.mycompany.org"))

	// 6. Regular humans (must NOT match)
	assert.False(t, classifier.IsBot(1, "alice", "Alice Admin", "alice@company.com"))
	assert.False(t, classifier.IsBot(2, "john.doe", "John Doe", "john.doe@company.com"))
}

func TestAuditor_LicenseAttestationVariants(t *testing.T) {
	_, client, _ := setupMockGitLab(t)

	targetOpts := audit.WithAuditorTargets(config.TargetSelectors{
		ProjectSelector: &config.ProjectSelector{
			NamespacesInclude: []string{"fintech"},
		},
	})

	t.Run("DryRun Flag Is Ignored", func(t *testing.T) {
		// An audit only reads, so it is always licensed as production use (#118).
		auditor, err := audit.NewAuditor(client,
			targetOpts,
			audit.WithAuditorLicense("", "", true),
		)
		require.NoError(t, err)

		report, err := auditor.Execute(context.Background())
		require.NoError(t, err)
		require.NotNil(t, report.LicenseAttestation)

		assert.Equal(t, "COMMUNITY_TIER", report.LicenseAttestation.Status)
		assert.NotContains(t, report.LicenseAttestation.AttestationStatement, "dry-run")
	})

	t.Run("Valid Commercial License", func(t *testing.T) {
		pub := testutil.GetTestPublicKey()
		license.SetVerificationPublicKey(pub)
		defer license.ResetVerificationPublicKey()

		token := testutil.AuditEntToken

		auditor, err := audit.NewAuditor(client,
			targetOpts,
			audit.WithAuditorLicense(token, "", false),
		)
		require.NoError(t, err)

		report, err := auditor.Execute(context.Background())
		require.NoError(t, err)
		require.NotNil(t, report.LicenseAttestation)

		assert.Equal(t, "VALID_COMMERCIAL", report.LicenseAttestation.Status)
		assert.Equal(t, "BSL-1.1", report.LicenseAttestation.LicenseModel)
		assert.Equal(t, "ENTERPRISE", report.LicenseAttestation.Tier)
		assert.Equal(t, "Fintech Enterprise Corp", report.LicenseAttestation.LicensedTo)
		assert.Equal(t, "lic-audit-ent-999", report.LicenseAttestation.LicenseID)
		assert.Equal(t, 500, report.LicenseAttestation.MaxProjects)
		assert.Equal(t, 1, report.LicenseAttestation.DiscoveredProjects)
		assert.Contains(t, report.LicenseAttestation.AttestationStatement, "Ed25519 asymmetric signature")
	})

	t.Run("Valid Commercial License in DryRun Mode", func(t *testing.T) {
		pub := testutil.GetTestPublicKey()
		license.SetVerificationPublicKey(pub)
		defer license.ResetVerificationPublicKey()

		token := testutil.AuditPixelvideToken

		auditor, err := audit.NewAuditor(client,
			targetOpts,
			audit.WithAuditorLicense(token, "", true),
		)
		require.NoError(t, err)

		report, err := auditor.Execute(context.Background())
		require.NoError(t, err)
		require.NotNil(t, report.LicenseAttestation)

		assert.Equal(t, "VALID_COMMERCIAL", report.LicenseAttestation.Status)
		assert.Equal(t, "BSL-1.1", report.LicenseAttestation.LicenseModel)
		assert.Equal(t, "ENTERPRISE", report.LicenseAttestation.Tier)
		assert.Equal(t, "Pixelvide", report.LicenseAttestation.LicensedTo)
		assert.Equal(t, "lic-audit-pixelvide-001", report.LicenseAttestation.LicenseID)
		assert.Equal(t, 500, report.LicenseAttestation.MaxProjects)
		assert.Equal(t, 1, report.LicenseAttestation.DiscoveredProjects)
		assert.Contains(t, report.LicenseAttestation.AttestationStatement, "Pixelvide")
	})

	t.Run("Apache 2 Converted", func(t *testing.T) {
		origEpoch := version.ProductGenesisEpoch
		origDate := version.BuildDate
		origSig := version.ReleaseSignature
		version.ProductGenesisEpoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		version.BuildDate = "2020-01-02T00:00:00Z"
		defer func() {
			version.ProductGenesisEpoch = origEpoch
			version.BuildDate = origDate
			version.ReleaseSignature = origSig
		}()

		pubRel, privRel, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		version.SetReleaseVerificationPublicKey(pubRel)
		defer version.ResetReleaseVerificationPublicKey()

		token, err := version.SignRelease(&version.ReleaseClaims{
			Version:   version.Version,
			GitCommit: version.GitCommit,
			BuildDate: "2020-01-02T00:00:00Z",
			Authority: "DIVMORA Technologies",
		}, privRel)
		require.NoError(t, err)
		version.ReleaseSignature = token

		auditor, err := audit.NewAuditor(client,
			targetOpts,
			audit.WithAuditorLicense("", "", false),
		)
		require.NoError(t, err)

		report, err := auditor.Execute(context.Background())
		require.NoError(t, err)
		require.NotNil(t, report.LicenseAttestation)

		assert.Equal(t, "APACHE_2_CONVERTED", report.LicenseAttestation.Status)
		assert.Equal(t, "Apache-2.0", report.LicenseAttestation.LicenseModel)
		assert.Equal(t, "OPEN-SOURCE", report.LicenseAttestation.Tier)
		assert.Contains(t, report.LicenseAttestation.AttestationStatement, "Apache License, Version 2.0")
	})
}

func TestAuditor_MarkedForDeletionProject(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	now := time.Now()
	isoNow := gogitlab.ISOTime(now)
	targetProj.MarkedForDeletion = true
	targetProj.MarkedForDeletionAt = &now
	server.State().UpdateProject(targetProj.ID, func(p *gogitlab.Project) {
		p.MarkedForDeletionOn = &isoNow
	})

	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{
		ID:          10,
		Username:    "developer_one",
		AccessLevel: gogitlab.DeveloperPermissions,
	})

	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorConcurrency(5),
		audit.WithAuditorTargets(config.TargetSelectors{
			ProjectSelector: &config.ProjectSelector{
				NamespacesInclude: []string{"fintech"},
			},
		}),
	)
	require.NoError(t, err)

	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)
	require.NotNil(t, report)

	assert.Equal(t, 1, report.Summary.TotalProjectsScanned)
	assert.Equal(t, 0, report.Summary.ActiveProjectsCount)
	assert.Equal(t, 0, report.Summary.ArchivedProjectsCount)
	assert.Equal(t, 1, report.Summary.PendingDeletionProjectsCount)

	require.NotEmpty(t, report.UserAccessFindings)
	f := report.UserAccessFindings[0]
	assert.Equal(t, "Pending Deletion", f.ProjectStatus)
	assert.Contains(t, f.Details, "[PENDING DELETION]")
}

func TestProtectedTagsAuditor(t *testing.T) {
	t.Run("Zero Protected Tags Configured", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)
		_ = server

		auditor := audit.NewProtectedTagsAuditor()
		assert.Equal(t, "protected_tags", auditor.Name())

		findings, err := auditor.AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 1)

		assert.Equal(t, "(none)", findings[0].TagNamePattern)
		assert.False(t, findings[0].IsProtected)
		assert.Equal(t, audit.SeverityCritical, findings[0].Severity)
		assert.Contains(t, findings[0].Details, "zero protected tags configured")
		assert.Contains(t, findings[0].Remediation, "create_access_level=40")
	})

	t.Run("Compliant Protected Release Tag", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)

		server.State().ProtectTag(targetProj.ID, &gogitlab.ProtectedTag{
			Name: "v*",
			CreateAccessLevels: []*gogitlab.TagAccessDescription{
				{
					AccessLevel:            gogitlab.MaintainerPermissions,
					AccessLevelDescription: "Maintainers",
				},
			},
		})

		auditor := audit.NewProtectedTagsAuditor()
		findings, err := auditor.AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 1)

		assert.Equal(t, "v*", findings[0].TagNamePattern)
		assert.True(t, findings[0].IsProtected)
		assert.Equal(t, audit.SeverityPass, findings[0].Severity)
		assert.Equal(t, "No action required", findings[0].Remediation)
	})

	t.Run("Broad Wildcard and Direct User Grants and Permissive Developer Access", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)

		server.State().ProtectTag(targetProj.ID, &gogitlab.ProtectedTag{
			Name: "*",
			CreateAccessLevels: []*gogitlab.TagAccessDescription{
				{
					AccessLevel:            gogitlab.DeveloperPermissions,
					AccessLevelDescription: "Developers",
				},
				{
					UserID: 42,
				},
			},
		})

		auditor := audit.NewProtectedTagsAuditor()
		findings, err := auditor.AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 1)

		assert.Equal(t, "*", findings[0].TagNamePattern)
		assert.True(t, findings[0].IsProtected)
		assert.Equal(t, audit.SeverityHigh, findings[0].Severity)
		assert.Contains(t, findings[0].Details, "Broad wildcard protection")
		assert.Contains(t, findings[0].Details, "Direct user tag creation access granted")
		assert.Contains(t, findings[0].Details, "Permissive tag creation")
	})

	t.Run("Missing Release Protection When Other Tags Protected", func(t *testing.T) {
		server, client, targetProj := setupMockGitLab(t)

		server.State().ProtectTag(targetProj.ID, &gogitlab.ProtectedTag{
			Name: "staging-*",
			CreateAccessLevels: []*gogitlab.TagAccessDescription{
				{
					AccessLevel:            gogitlab.MaintainerPermissions,
					AccessLevelDescription: "Maintainers",
				},
			},
		})

		auditor := audit.NewProtectedTagsAuditor()
		findings, err := auditor.AuditProject(context.Background(), client, targetProj)
		require.NoError(t, err)
		require.Len(t, findings, 2)

		// Finding 0: staging-* (PASS)
		assert.Equal(t, "staging-*", findings[0].TagNamePattern)
		assert.Equal(t, audit.SeverityPass, findings[0].Severity)

		// Finding 1: synthetic v* (HIGH - missing release protection)
		assert.Equal(t, "v*", findings[1].TagNamePattern)
		assert.False(t, findings[1].IsProtected)
		assert.Equal(t, audit.SeverityHigh, findings[1].Severity)
		assert.Contains(t, findings[1].Details, "Standard release tag patterns")
	})
}

func TestUserAccessAuditorInactiveAccounts(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	exp := gogitlab.ISOTime(time.Now().AddDate(0, 1, 0))
	members := []*gogitlab.ProjectMember{
		{ID: 11, Username: "gone_owner", State: "deactivated", AccessLevel: gogitlab.OwnerPermissions},
		{ID: 12, Username: "blocked_maint", State: "blocked", AccessLevel: gogitlab.MaintainerPermissions},
		{ID: 13, Username: "ldap_dev_exp", State: "ldap_blocked", AccessLevel: gogitlab.DeveloperPermissions, ExpiresAt: &exp},
		{ID: 14, Username: "banned_guest", State: "banned", AccessLevel: gogitlab.GuestPermissions},
		{ID: 15, Username: "active_owner", State: "active", AccessLevel: gogitlab.OwnerPermissions},
	}
	for _, m := range members {
		server.State().AddProjectMember(targetProj.ID, m)
	}

	findings, err := audit.NewUserAccessAuditor().AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	got := make(map[string]audit.UserAccessFinding)
	for _, f := range findings {
		got[f.Username] = f
	}

	for name, want := range map[string]audit.Severity{
		"gone_owner":    audit.SeverityCritical,
		"blocked_maint": audit.SeverityCritical,
		"ldap_dev_exp":  audit.SeverityHigh,
		"banned_guest":  audit.SeverityHigh,
	} {
		f := got[name]
		assert.Equal(t, "INACTIVE_ACCOUNT_RETAINS_ACCESS", f.ViolationType, name)
		assert.Equal(t, want, f.Severity, name)
		assert.NotEmpty(t, f.UserState, name)
	}
	assert.Contains(t, got["gone_owner"].Details, "deactivated")

	assert.Equal(t, audit.SeverityPass, got["active_owner"].Severity, "owners need no expiry by default")
	assert.Equal(t, "active", got["active_owner"].UserState)
}

func TestUserAccessAuditorOwnersRequireExpiry(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	exp := gogitlab.ISOTime(time.Now().AddDate(0, 1, 0))
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{ID: 21, Username: "owner_forever", State: "active", AccessLevel: gogitlab.OwnerPermissions})
	server.State().AddProjectMember(targetProj.ID, &gogitlab.ProjectMember{ID: 22, Username: "owner_expiring", State: "active", AccessLevel: gogitlab.OwnerPermissions, ExpiresAt: &exp})

	policy := &config.PolicyConfig{Policies: config.PoliciesConfig{Members: &config.MembersConfig{OwnersRequireExpiry: new(true)}}}
	auditor, err := audit.NewAuditor(client,
		audit.WithAuditorPolicy(policy),
		audit.WithAuditorModules([]string{"user_access"}),
	)
	require.NoError(t, err)
	report, err := auditor.Execute(context.Background())
	require.NoError(t, err)

	got := make(map[string]audit.UserAccessFinding)
	for _, f := range report.UserAccessFindings {
		got[f.Username] = f
	}
	require.Contains(t, got, "owner_forever")
	assert.Equal(t, "INDEFINITE_OWNER_ACCESS", got["owner_forever"].ViolationType)
	assert.Equal(t, audit.SeverityCritical, got["owner_forever"].Severity)
	assert.Equal(t, audit.SeverityPass, got["owner_expiring"].Severity)
}

func TestUserAccessAuditorInheritedMemberSourceGroup(t *testing.T) {
	server, client, _ := setupMockGitLab(t)

	server.State().AddGroup(&gogitlab.Group{ID: 900, Name: "acme", Path: "acme", FullPath: "acme"})
	server.State().AddGroup(&gogitlab.Group{ID: 901, Name: "payments", Path: "payments", FullPath: "acme/payments", ParentID: 900})
	proj := &gogitlab.Project{
		ID:                950,
		Name:              "ledger",
		Path:              "ledger",
		PathWithNamespace: "acme/payments/ledger",
		Namespace:         &gogitlab.ProjectNamespace{ID: 901, Kind: "group", FullPath: "acme/payments"},
	}
	server.State().AddProject(proj)
	target := &discovery.TargetProject{ID: proj.ID, Name: proj.Name, Path: proj.Path, PathWithNamespace: proj.PathWithNamespace, Raw: proj}

	// Maintainer through the top-level group.
	server.State().AddGroupMember(900, &gogitlab.GroupMember{ID: 21, Username: "top_maint", State: "active", AccessLevel: gogitlab.MaintainerPermissions})
	// Guest in the top-level group, Developer in the subgroup: the subgroup grants the role.
	server.State().AddGroupMember(900, &gogitlab.GroupMember{ID: 22, Username: "sub_dev", State: "active", AccessLevel: gogitlab.GuestPermissions})
	server.State().AddGroupMember(901, &gogitlab.GroupMember{ID: 22, Username: "sub_dev", State: "active", AccessLevel: gogitlab.DeveloperPermissions})
	// Blocked account in the subgroup.
	server.State().AddGroupMember(901, &gogitlab.GroupMember{ID: 24, Username: "blocked_sub", State: "blocked", AccessLevel: gogitlab.ReporterPermissions})
	// Direct project Maintainer.
	server.State().AddProjectMember(proj.ID, &gogitlab.ProjectMember{ID: 23, Username: "direct_maint", State: "active", AccessLevel: gogitlab.MaintainerPermissions})

	auditor := audit.NewUserAccessAuditor()
	findings, err := auditor.AuditProject(context.Background(), client, target)
	require.NoError(t, err)
	got := make(map[string]audit.UserAccessFinding)
	for _, f := range findings {
		got[f.Username] = f
	}
	require.Len(t, got, 4)

	top := got["top_maint"]
	assert.False(t, top.IsDirect)
	assert.Equal(t, "INDEFINITE_MAINTAINER_ACCESS", top.ViolationType)
	assert.Equal(t, int64(900), top.SourceGroupID)
	assert.Equal(t, "acme", top.SourceGroupPath)
	assert.Contains(t, top.Remediation, "PUT /groups/900/members/21")
	assert.Contains(t, top.Remediation, "group acme ")
	assert.NotContains(t, top.Remediation, "/projects/")

	sub := got["sub_dev"]
	assert.Equal(t, "INDEFINITE_NON_OWNER_ACCESS", sub.ViolationType)
	assert.Equal(t, int64(901), sub.SourceGroupID)
	assert.Equal(t, "acme/payments", sub.SourceGroupPath)
	assert.Contains(t, sub.Remediation, "PUT /groups/901/members/22")

	blocked := got["blocked_sub"]
	assert.Equal(t, "INACTIVE_ACCOUNT_RETAINS_ACCESS", blocked.ViolationType)
	assert.Contains(t, blocked.Remediation, "DELETE /groups/901/members/24")

	direct := got["direct_maint"]
	assert.True(t, direct.IsDirect)
	assert.Zero(t, direct.SourceGroupID)
	assert.Empty(t, direct.SourceGroupPath)
	assert.Contains(t, direct.Remediation, "PUT /projects/:id/members/:user_id")
}

func TestUserAccessAuditorInheritedMemberUnknownSource(t *testing.T) {
	server, client, _ := setupMockGitLab(t)

	server.State().AddGroup(&gogitlab.Group{ID: 910, Name: "ops", Path: "ops", FullPath: "ops"})
	proj := &gogitlab.Project{
		ID:                960,
		Name:              "infra",
		Path:              "infra",
		PathWithNamespace: "ops/infra",
		Namespace:         &gogitlab.ProjectNamespace{ID: 910, Kind: "group", FullPath: "ops"},
	}
	server.State().AddProject(proj)
	server.State().AddGroupMember(910, &gogitlab.GroupMember{ID: 31, Username: "ops_maint", State: "active", AccessLevel: gogitlab.MaintainerPermissions})
	target := &discovery.TargetProject{ID: proj.ID, Name: proj.Name, Path: proj.Path, PathWithNamespace: proj.PathWithNamespace, Raw: proj}

	// The group's member list fails after the project members were read, as
	// when the token cannot list that group's members.
	auditor := audit.NewUserAccessAuditor()
	server.Faults().Inject5xx(http.MethodGet, "/api/v4/groups/910/members", http.StatusForbidden, 100)
	findings, err := auditor.AuditProject(context.Background(), client, target)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	f := findings[0]
	assert.Equal(t, "INDEFINITE_MAINTAINER_ACCESS", f.ViolationType)
	assert.Zero(t, f.SourceGroupID)
	assert.Contains(t, f.Remediation, "parent group membership")
	assert.Contains(t, f.Remediation, "PUT /groups/:id/members/:user_id")
	assert.NotContains(t, f.Remediation, "/projects/")
}

func TestUserAccessAuditorDirectMembersPaged(t *testing.T) {
	server, client, _ := setupMockGitLab(t)

	server.State().AddGroup(&gogitlab.Group{ID: 920, Name: "big", Path: "big", FullPath: "big"})
	proj := &gogitlab.Project{
		ID:                970,
		Name:              "monorepo",
		Path:              "monorepo",
		PathWithNamespace: "big/monorepo",
		Namespace:         &gogitlab.ProjectNamespace{ID: 920, Kind: "group", FullPath: "big"},
	}
	server.State().AddProject(proj)
	target := &discovery.TargetProject{ID: proj.ID, Name: proj.Name, Path: proj.Path, PathWithNamespace: proj.PathWithNamespace, Raw: proj}

	// More direct members than fit on one page of 100.
	const direct = 250
	for i := 1; i <= direct; i++ {
		server.State().AddProjectMember(proj.ID, &gogitlab.ProjectMember{
			ID:          int64(1000 + i),
			Username:    fmt.Sprintf("direct_%03d", i),
			State:       "active",
			AccessLevel: gogitlab.DeveloperPermissions,
		})
	}
	server.State().AddGroupMember(920, &gogitlab.GroupMember{ID: 41, Username: "group_dev", State: "active", AccessLevel: gogitlab.DeveloperPermissions})

	findings, err := audit.NewUserAccessAuditor().AuditProject(context.Background(), client, target)
	require.NoError(t, err)
	require.Len(t, findings, direct+1)
	for _, f := range findings {
		if f.Username == "group_dev" {
			assert.False(t, f.IsDirect)
			assert.Equal(t, int64(920), f.SourceGroupID)
			continue
		}
		assert.True(t, f.IsDirect, "%s should be a direct member", f.Username)
		assert.Zero(t, f.SourceGroupID, f.Username)
		assert.Contains(t, f.Remediation, "/projects/", f.Username)
	}
}

func TestProtectedEnvironmentsAuditor_EnvironmentFilter(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)

	server.State().ProtectEnvironment(targetProj.ID, &gogitlab.ProtectedEnvironment{Name: "production", RequiredApprovalCount: 1})
	server.State().ProtectEnvironment(targetProj.ID, &gogitlab.ProtectedEnvironment{Name: "review/feature-a", RequiredApprovalCount: 0})
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{Name: "production", State: "available"})
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{Name: "review/feature-a", State: "available"})
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{Name: "review/feature-b", State: "available"})
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{Name: "staging-old", State: "stopped"})
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{Name: "staging", State: "available"})

	names := func(fs []audit.ProtectedEnvironmentFinding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.EnvironmentName)
		}
		return out
	}

	auditor := audit.NewProtectedEnvironmentsAuditor()
	all, err := auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"production", "review/feature-a", "review/feature-b", "staging-old", "staging"}, names(all),
		"without a filter every environment is reported")

	auditor.SetEnvironmentFilter(config.AuditEnvironmentsConfig{ExcludeStopped: true, ExcludePatterns: []string{"review/*"}})
	filtered, err := auditor.AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"production", "staging"}, names(filtered))
}

func TestSeverityAdjustment(t *testing.T) {
	assert.Equal(t, audit.Severity(""), audit.SeverityBefore(audit.SeverityHigh, audit.SeverityHigh))
	assert.Equal(t, audit.SeverityCritical, audit.SeverityBefore(audit.SeverityCritical, audit.SeverityMedium))

	assert.Empty(t, audit.SeverityAdjustmentReason("", "Archived"))
	assert.Equal(t, "Lowered from CRITICAL because the project is archived",
		audit.SeverityAdjustmentReason(audit.SeverityCritical, "Archived"))
	assert.Equal(t, "Lowered from HIGH because the project is pending deletion",
		audit.SeverityAdjustmentReason(audit.SeverityHigh, "Pending Deletion"))
	assert.Equal(t, "Lowered from HIGH because the project is inactive (no activity for 200d)",
		audit.SeverityAdjustmentReason(audit.SeverityHigh, "Inactive (200d)"))
}

func TestProtectedEnvironmentsAuditor_RecordsOriginalSeverity(t *testing.T) {
	server, client, targetProj := setupMockGitLab(t)
	targetProj.Archived = true
	server.State().AddEnvironment(targetProj.ID, &gogitlab.Environment{Name: "production"})

	findings, err := audit.NewProtectedEnvironmentsAuditor().AuditProject(context.Background(), client, targetProj)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, audit.SeverityMedium, findings[0].Severity)
	assert.Equal(t, audit.SeverityCritical, findings[0].OriginalSeverity)
}
