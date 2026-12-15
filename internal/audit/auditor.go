package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/discovery"
	gl "github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

// ProjectModuleAuditor is the interface implemented by audit modules.
type ProjectModuleAuditor interface {
	Name() string
}

// UserAccessModuleAuditor defines project audit for user access.
type UserAccessModuleAuditor interface {
	AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]UserAccessFinding, error)
}

// ProtectedBranchesModuleAuditor defines project audit for protected branches.
type ProtectedBranchesModuleAuditor interface {
	AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]ProtectedBranchFinding, error)
}

// ProtectedEnvironmentsModuleAuditor defines project audit for protected environments.
type ProtectedEnvironmentsModuleAuditor interface {
	AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]ProtectedEnvironmentFinding, error)
}

// PipelineRetentionModuleAuditor defines project audit for pipeline retention policies.
type PipelineRetentionModuleAuditor interface {
	AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]PipelineRetentionFinding, error)
}

// RepositoryFilesModuleAuditor defines project audit for standardized repository files.
type RepositoryFilesModuleAuditor interface {
	AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject, cfg *config.PolicyConfig) ([]RepositoryFileFinding, error)
}

// ProtectedTagsModuleAuditor defines project audit for protected tags.
type ProtectedTagsModuleAuditor interface {
	AuditProject(ctx context.Context, client gl.GitLabClient, project *discovery.TargetProject) ([]ProtectedTagFinding, error)
}

// Auditor coordinates fleet discovery and parallel module audits.
type Auditor struct {
	client        gl.GitLabClient
	targets       config.TargetSelectors
	policyCfg     *config.PolicyConfig
	concurrency   int
	activeModules map[string]bool
	classifier    *BotClassifier

	userAccessAuditor    UserAccessModuleAuditor
	protectedBranchAud   ProtectedBranchesModuleAuditor
	protectedEnvAud      ProtectedEnvironmentsModuleAuditor
	pipelineRetentionAud PipelineRetentionModuleAuditor
	repositoryFilesAud   RepositoryFilesModuleAuditor
	protectedTagAud      ProtectedTagsModuleAuditor
	deployKeysAud        *DeployKeysAuditor
	deployTokensAud      *DeployTokensAuditor
	accessTokensAud      *AccessTokensAuditor
	groupSettingsAud     *GroupSettingsAuditor
	policyDriftAud       *PolicyDriftAuditor
	instanceUsersAud     *InstanceUsersAuditor

	// Policy sections that policy_drift checks in this run, decided once
	// the licence is known.
	driftSections []driftSection

	licenseKey       string
	licenseFile      string
	licenseCRL       string
	licenseCRLFile   string
	licenseCRLURL    string
	requiredFeatures []string

	// Multi-instance audits: the instance name stamped on findings, the
	// number of instances, and projects already audited on earlier ones.
	instance      string
	instanceCount int
	priorProjects int
}

// WithAuditorInstance marks the audit as one instance of a multi-instance
// policy. Findings and users are tagged with name, more than one instance
// requires the multi-instance licence feature, and priorProjects (projects
// found on earlier instances) counts towards licence limits.
func WithAuditorInstance(name string, count, priorProjects int) AuditorOption {
	return func(a *Auditor) {
		a.instance = name
		a.instanceCount = count
		a.priorProjects = priorProjects
	}
}

// AuditorOption provides functional configuration for Auditor.
type AuditorOption func(*Auditor)

// WithAuditorRequiredFeatures configures required commercial feature flags for the audit run.
func WithAuditorRequiredFeatures(features ...string) AuditorOption {
	return func(a *Auditor) {
		a.requiredFeatures = append(a.requiredFeatures, features...)
	}
}

// WithAuditorLicense configures commercial license enforcement settings for
// the audit run. An audit only reads from GitLab, so it is always licensed
// as production use: dryRun is accepted for compatibility and ignored.
func WithAuditorLicense(key, file string, dryRun bool) AuditorOption {
	_ = dryRun
	return func(a *Auditor) {
		a.licenseKey = key
		a.licenseFile = file
	}
}

// WithAuditorCRL configures offline Certificate Revocation List (CRL) parameters for the audit run.
func WithAuditorCRL(crl, file string) AuditorOption {
	return func(a *Auditor) {
		a.licenseCRL = crl
		a.licenseCRLFile = file
	}
}

// WithAuditorCRLURL configures remote dynamic Certificate Revocation List synchronization URL.
func WithAuditorCRLURL(url string) AuditorOption {
	return func(a *Auditor) {
		a.licenseCRLURL = url
	}
}

// WithAuditorConcurrency sets the worker concurrency.
func WithAuditorConcurrency(c int) AuditorOption {
	return func(a *Auditor) {
		if c > 0 {
			a.concurrency = c
		}
	}
}

// WithAuditorTargets sets target discovery selectors.
func WithAuditorTargets(targets config.TargetSelectors) AuditorOption {
	return func(a *Auditor) {
		a.targets = targets
	}
}

// WithAuditorPolicy sets the policy configuration for audit modules that evaluate declared policies.
func WithAuditorPolicy(cfg *config.PolicyConfig) AuditorOption {
	return func(a *Auditor) {
		a.policyCfg = cfg
	}
}

// WithAuditorModules filters the active audit modules by name.
func WithAuditorModules(modules []string) AuditorOption {
	return func(a *Auditor) {
		if len(modules) > 0 {
			a.activeModules = make(map[string]bool)
			for _, m := range modules {
				a.activeModules[strings.ToLower(strings.TrimSpace(m))] = true
			}
		}
	}
}

// WithAuditorClassifier sets a custom BotClassifier for account classification.
func WithAuditorClassifier(c *BotClassifier) AuditorOption {
	return func(a *Auditor) {
		a.classifier = c
	}
}

// WithAuditorServiceAccounts configures explicit service accounts and bot matching patterns.
func WithAuditorServiceAccounts(serviceAccounts []string, botPatterns []string) AuditorOption {
	return func(a *Auditor) {
		a.classifier = NewBotClassifier(serviceAccounts, botPatterns)
	}
}

// WithAuditorSubModules allows injecting custom module implementations (for testing or extensibility).
func WithAuditorSubModules(
	userAccess UserAccessModuleAuditor,
	protectedBranches ProtectedBranchesModuleAuditor,
	protectedEnvironments ProtectedEnvironmentsModuleAuditor,
	pipelineRetention ...PipelineRetentionModuleAuditor,
) AuditorOption {
	return func(a *Auditor) {
		if userAccess != nil {
			a.userAccessAuditor = userAccess
		}
		if protectedBranches != nil {
			a.protectedBranchAud = protectedBranches
		}
		if protectedEnvironments != nil {
			a.protectedEnvAud = protectedEnvironments
		}
		if len(pipelineRetention) > 0 && pipelineRetention[0] != nil {
			a.pipelineRetentionAud = pipelineRetention[0]
		}
	}
}

// WithPipelineRetentionAuditor allows injecting a custom pipeline retention auditor.
func WithPipelineRetentionAuditor(aud PipelineRetentionModuleAuditor) AuditorOption {
	return func(a *Auditor) {
		if aud != nil {
			a.pipelineRetentionAud = aud
		}
	}
}

// WithProtectedTagsAuditor allows injecting a custom protected tags auditor.
func WithProtectedTagsAuditor(aud ProtectedTagsModuleAuditor) AuditorOption {
	return func(a *Auditor) {
		if aud != nil {
			a.protectedTagAud = aud
		}
	}
}

// NewAuditor constructs an initialized Auditor instance.
func NewAuditor(client gl.GitLabClient, opts ...AuditorOption) (*Auditor, error) {
	if client == nil {
		return nil, fmt.Errorf("gitlab client cannot be nil")
	}

	a := &Auditor{
		client:        client,
		concurrency:   10,
		activeModules: make(map[string]bool),
	}

	for _, m := range AllModuleNames() {
		a.activeModules[m] = true
	}

	for _, opt := range opts {
		opt(a)
	}

	reg := NewUserRegistry(client, a.classifier)

	if a.userAccessAuditor == nil {
		ua := NewUserAccessAuditor(reg)
		ua.SetClassifier(a.classifier)
		a.userAccessAuditor = ua
	} else {
		if setter, ok := a.userAccessAuditor.(interface{ SetUserRegistry(*UserRegistry) }); ok {
			setter.SetUserRegistry(reg)
		}
		if setter, ok := a.userAccessAuditor.(interface{ SetClassifier(*BotClassifier) }); ok {
			setter.SetClassifier(a.classifier)
		}
	}
	if a.policyCfg != nil {
		if setter, ok := a.userAccessAuditor.(interface{ SetMembersPolicy(*config.MembersConfig) }); ok {
			setter.SetMembersPolicy(a.policyCfg.Policies.Members)
		}
	}

	if a.protectedBranchAud == nil {
		a.protectedBranchAud = NewProtectedBranchesAuditor(reg)
	} else if setter, ok := a.protectedBranchAud.(interface{ SetUserRegistry(*UserRegistry) }); ok {
		setter.SetUserRegistry(reg)
	}
	if a.policyCfg != nil {
		if setter, ok := a.protectedBranchAud.(interface {
			SetProtectedBranchesPolicy([]config.ProtectedBranchRuleConfig)
		}); ok {
			setter.SetProtectedBranchesPolicy(a.policyCfg.Policies.ProtectedBranches)
		}
	}

	if a.protectedEnvAud == nil {
		a.protectedEnvAud = NewProtectedEnvironmentsAuditor(reg)
	} else if setter, ok := a.protectedEnvAud.(interface{ SetUserRegistry(*UserRegistry) }); ok {
		setter.SetUserRegistry(reg)
	}
	if a.policyCfg != nil {
		if setter, ok := a.protectedEnvAud.(interface {
			SetEnvironmentFilter(config.AuditEnvironmentsConfig)
		}); ok {
			setter.SetEnvironmentFilter(a.policyCfg.Settings.Audit.ProtectedEnvironments)
		}
	}

	if a.pipelineRetentionAud == nil {
		a.pipelineRetentionAud = NewPipelineRetentionAuditor()
	}

	if a.repositoryFilesAud == nil {
		a.repositoryFilesAud = NewRepositoryFilesAuditor()
	}

	if a.protectedTagAud == nil {
		a.protectedTagAud = NewProtectedTagsAuditor(reg)
	} else if setter, ok := a.protectedTagAud.(interface{ SetUserRegistry(*UserRegistry) }); ok {
		setter.SetUserRegistry(reg)
	}

	a.deployKeysAud = NewDeployKeysAuditor()
	a.deployTokensAud = NewDeployTokensAuditor()
	a.accessTokensAud = NewAccessTokensAuditor()
	a.groupSettingsAud = NewGroupSettingsAuditor()
	a.policyDriftAud = NewPolicyDriftAuditor()
	a.instanceUsersAud = NewInstanceUsersAuditor()

	return a, nil
}

// Execute performs fleet discovery and runs all active audit modules across the target projects.
func (a *Auditor) Execute(ctx context.Context) (*AuditReport, error) {
	startTime := time.Now()

	slog.Info("Starting fleet-wide compliance & security audit",
		"concurrency", a.concurrency,
		"modules", a.activeModuleList(),
	)

	// 1. Discover Target Fleet Projects
	fleet, err := discovery.DiscoverFleet(ctx, a.client, a.targets, discovery.WithConcurrency(a.concurrency))
	if err != nil {
		return nil, fmt.Errorf("fleet discovery for audit failed: %w", err)
	}

	projects := fleet.ProjectList()
	slog.Info("Fleet discovery completed for audit",
		"scanned_projects", fleet.ScannedProjectsCount,
		"matched_projects", len(projects),
	)

	// 2. License Enforcement Phase (BSL 1.1)
	var targetPaths []string
	for _, p := range projects {
		targetPaths = append(targetPaths, p.PathWithNamespace)
	}
	baseURL := ""
	var serverTime time.Time
	if a.client != nil {
		baseURL = a.client.BaseURL()
		serverTime = a.client.ServerTime()
	}

	var requiredFeatures []string
	fleetProjects := a.priorProjects + len(projects)
	if fleetProjects > license.FreeTierMaxProjects || a.licenseKey != "" || a.licenseFile != "" {
		requiredFeatures = append(requiredFeatures, "audit.run")
	}
	requiredFeatures = append(requiredFeatures, a.requiredFeatures...)
	if a.instanceCount > 1 {
		requiredFeatures = append(requiredFeatures, license.FeatureMultiInstance)
	}
	if os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" || os.Getenv("AWS_LAMBDA_RUNTIME_API") != "" {
		requiredFeatures = append(requiredFeatures, "runtime.lambda")
	}

	licStatus, err := license.Enforce(license.EnforcementOptions{
		DiscoveredProjects: fleetProjects,
		IsDryRun:           false, // an audit is production use (#118)
		GitLabBaseURL:      baseURL,
		GitLabServerTime:   serverTime,
		TargetPaths:        targetPaths,
		LicenseKey:         a.licenseKey,
		LicenseFile:        a.licenseFile,
		CRL:                a.licenseCRL,
		CRLFile:            a.licenseCRLFile,
		CRLURL:             a.licenseCRLURL,
		Command:            "audit",
		RequiredFeatures:   requiredFeatures,
	})
	if err != nil {
		return nil, err
	}

	licenseAttestation := a.buildLicenseAttestation(licStatus, fleetProjects, serverTime)

	// policy_drift checks only the sections the licence includes; the rest
	// are listed in the report as not checked.
	var driftSkipped []PolicyDriftSkip
	if a.isModuleActive(string(ModulePolicyDrift)) && a.policyDriftAud != nil {
		evalTime := serverTime
		if evalTime.IsZero() {
			evalTime = time.Now()
		}
		converted := version.Get().IsApacheConverted(evalTime)
		entitled := func(feature string) bool {
			return converted || license.AuditDriftEntitled(licStatus, feature)
		}
		a.driftSections, driftSkipped = a.policyDriftAud.Sections(a.policyCfg, entitled)
		for _, sk := range driftSkipped {
			slog.Warn("Policy drift not checked for a section", "section", sk.Section, "reason", sk.Reason)
		}
	}

	activeCount := 0
	archivedCount := 0
	pendingDeletionCount := 0
	for _, p := range projects {
		if p.IsPendingDeletion() {
			pendingDeletionCount++
		} else if p.Archived {
			archivedCount++
		} else {
			activeCount++
		}
	}

	// Determine authenticated token user identity
	var authUser *UserInfo
	var auditedBy string
	var currentUser *gitlab.User
	isAdmin := false
	if a.client != nil && a.client.Users() != nil {
		var err error
		currentUser, _, err = a.client.Users().CurrentUser(gitlab.WithContext(ctx))
		if err != nil {
			slog.Debug("Unable to retrieve authenticated token user", "error", err)
		} else if currentUser != nil {
			isBot := false
			acctType := "Human"
			if a.classifier != nil && a.classifier.IsBot(currentUser.ID, currentUser.Username, currentUser.Name, currentUser.Email) {
				isBot = true
				acctType = "Service Account / Bot"
			}
			authUser = &UserInfo{
				ID:          currentUser.ID,
				Username:    currentUser.Username,
				Name:        currentUser.Name,
				Email:       currentUser.Email,
				State:       currentUser.State,
				WebURL:      currentUser.WebURL,
				IsBot:       isBot,
				AccountType: acctType,
			}
			auditedBy = fmt.Sprintf("@%s", currentUser.Username)
			if currentUser.Name != "" && currentUser.Name != currentUser.Username {
				auditedBy += fmt.Sprintf(" (%s)", currentUser.Name)
			}
			if currentUser.Email != "" {
				auditedBy += fmt.Sprintf(" <%s>", currentUser.Email)
			}
			if currentUser.ID > 0 {
				auditedBy += fmt.Sprintf(" [ID: %d]", currentUser.ID)
			}
			slog.Info("Audit running under authenticated identity",
				"identity", auditedBy,
				"username", currentUser.Username,
				"id", currentUser.ID,
			)
			isAdmin = currentUser.IsAdmin
			a.warnInvisibleEmailServiceAccounts(currentUser.IsAdmin, currentUser.Email)
		}
	}

	vInfo := version.Get()
	report := &AuditReport{
		Title:              "GitLab Fleet Compliance & Security Audit Report",
		GovernorVersion:    vInfo.Version,
		GeneratedAt:        startTime,
		AuthenticatedUser:  authUser,
		ActiveModules:      a.activeModuleList(),
		LicenseAttestation: licenseAttestation,
		Summary: SummaryMetrics{
			TotalProjectsScanned:         len(projects),
			ActiveProjectsCount:          activeCount,
			ArchivedProjectsCount:        archivedCount,
			PendingDeletionProjectsCount: pendingDeletionCount,
			AuditedBy:                    auditedBy,
		},
		UserAccessFindings:        make([]UserAccessFinding, 0),
		BotAccessFindings:         make([]UserAccessFinding, 0),
		ProtectedBranchFindings:   make([]ProtectedBranchFinding, 0),
		ProtectedEnvFindings:      make([]ProtectedEnvironmentFinding, 0),
		PipelineRetentionFindings: make([]PipelineRetentionFinding, 0),
		RepositoryFileFindings:    make([]RepositoryFileFinding, 0),
		ProtectedTagFindings:      make([]ProtectedTagFinding, 0),
		DeployKeyFindings:         make([]DeployKeyFinding, 0),
		DeployTokenFindings:       make([]DeployTokenFinding, 0),
		AccessTokenFindings:       make([]AccessTokenFinding, 0),
		GroupSettingFindings:      make([]GroupSettingFinding, 0),
		PolicyDriftFindings:       make([]PolicyDriftFinding, 0),
		PolicyDriftNotChecked:     driftSkipped,
		InstanceUserFindings:      make([]InstanceUserFinding, 0),
	}

	// Register user registry on modules
	var reg *UserRegistry
	if uAud, ok := a.userAccessAuditor.(*UserAccessAuditor); ok {
		reg = uAud.registry
	}

	// Instance-level audit: once per GitLab instance, whatever the targets.
	a.auditInstanceUsers(ctx, currentUser, report)

	// Group-level audits (group settings and group deploy tokens) run over
	// the discovered groups, even when no projects matched.
	groups := fleet.GroupList()
	report.Summary.TotalGroupsScanned = len(groups)
	if err := a.auditGroups(ctx, groups, report); err != nil {
		return nil, err
	}

	if len(projects) == 0 {
		a.auditPersonalAccessTokens(ctx, isAdmin, report)
		report.Duration = time.Since(startTime)
		report.DurationString = report.Duration.Round(time.Millisecond).String()
		report.tagInstance(a.instance)
		report.SortFindings()
		report.ComputeSummary()
		return report, nil
	}

	// 2. Concurrently audit each matched project
	var mu sync.Mutex
	sem := make(chan struct{}, a.concurrency)
	var wg sync.WaitGroup

	for _, proj := range projects {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(p *discovery.TargetProject) {
			defer wg.Done()
			defer func() { <-sem }()

			uFindings, bFindings, eFindings, rFindings, fFindings, tFindings, modErrs := a.auditSingleProject(ctx, p)
			kFindings, kTokens, aTokens, credErrs := a.auditProjectCredentials(ctx, p)
			var dFindings []PolicyDriftFinding
			if len(a.driftSections) > 0 {
				dFindings = a.policyDriftAud.AuditProject(ctx, a.client, p, a.policyCfg, a.driftSections)
			}
			modErrs = append(modErrs, credErrs...)
			for _, me := range modErrs {
				slog.Warn("Audit module failed on project; its findings are missing from the report",
					"project", p.PathWithNamespace, "module", me.module, "error", me.err)
			}

			mu.Lock()
			for _, me := range modErrs {
				report.AuditErrors = append(report.AuditErrors, projectAuditError(p, me))
			}
			for _, uf := range uFindings {
				if uf.IsBot {
					report.BotAccessFindings = append(report.BotAccessFindings, uf)
				} else {
					report.UserAccessFindings = append(report.UserAccessFindings, uf)
				}
			}
			if len(bFindings) > 0 {
				report.ProtectedBranchFindings = append(report.ProtectedBranchFindings, bFindings...)
			}
			if len(eFindings) > 0 {
				report.ProtectedEnvFindings = append(report.ProtectedEnvFindings, eFindings...)
			}
			if len(rFindings) > 0 {
				report.PipelineRetentionFindings = append(report.PipelineRetentionFindings, rFindings...)
			}
			if len(fFindings) > 0 {
				report.RepositoryFileFindings = append(report.RepositoryFileFindings, fFindings...)
			}
			if len(tFindings) > 0 {
				report.ProtectedTagFindings = append(report.ProtectedTagFindings, tFindings...)
			}
			report.DeployKeyFindings = append(report.DeployKeyFindings, kFindings...)
			report.DeployTokenFindings = append(report.DeployTokenFindings, kTokens...)
			report.AccessTokenFindings = append(report.AccessTokenFindings, aTokens...)
			report.PolicyDriftFindings = append(report.PolicyDriftFindings, dFindings...)
			mu.Unlock()
		}(proj)
	}

	wg.Wait()

	// Personal access tokens are checked once per instance, after the
	// project and group tokens they would otherwise repeat.
	a.auditPersonalAccessTokens(ctx, isAdmin, report)

	// 3. Populate fleet-wide user directory
	if reg != nil {
		report.UserDirectory = reg.AllUsers()
	}

	a.warnUnmatchedServiceAccounts()

	// 4. Finalize report metadata and metrics
	report.tagInstance(a.instance)
	report.SortFindings()
	report.ComputeSummary()
	report.Duration = time.Since(startTime)
	report.DurationString = report.Duration.Round(time.Millisecond).String()

	slog.Info("Fleet audit finished",
		"duration", report.DurationString,
		"projects_scanned", report.Summary.TotalProjectsScanned,
		"violations", report.Summary.TotalViolations,
		"critical", report.Summary.CriticalSeverityCount,
		"high", report.Summary.HighSeverityCount,
	)
	if report.IsIncomplete() {
		slog.Warn("Fleet audit is incomplete: some checks failed and their findings are missing (see audit errors in the report)",
			"audit_errors", report.Summary.AuditErrorCount,
			"incomplete_projects", report.Summary.IncompleteProjectsCount,
			"incomplete_groups", report.Summary.IncompleteGroupsCount,
		)
	}

	return report, nil
}

func (a *Auditor) auditSingleProject(ctx context.Context, p *discovery.TargetProject) (
	[]UserAccessFinding,
	[]ProtectedBranchFinding,
	[]ProtectedEnvironmentFinding,
	[]PipelineRetentionFinding,
	[]RepositoryFileFinding,
	[]ProtectedTagFinding,
	[]moduleError,
) {
	var uFindings []UserAccessFinding
	var bFindings []ProtectedBranchFinding
	var eFindings []ProtectedEnvironmentFinding
	var rFindings []PipelineRetentionFinding
	var fFindings []RepositoryFileFinding
	var tFindings []ProtectedTagFinding
	var errs []moduleError

	// User Access Module
	if a.isModuleActive(string(ModuleUserAccess)) && a.userAccessAuditor != nil {
		findings, err := a.userAccessAuditor.AuditProject(ctx, a.client, p)
		if err != nil {
			errs = append(errs, moduleError{ModuleUserAccess, err})
		} else {
			uFindings = findings
		}
	}

	// Protected Branches Module
	if a.isModuleActive(string(ModuleProtectedBranches)) && a.protectedBranchAud != nil {
		findings, err := a.protectedBranchAud.AuditProject(ctx, a.client, p)
		if err != nil {
			errs = append(errs, moduleError{ModuleProtectedBranches, err})
		} else {
			bFindings = findings
		}
	}

	// Protected Environments Module
	if a.isModuleActive(string(ModuleProtectedEnvironments)) && a.protectedEnvAud != nil {
		findings, err := a.protectedEnvAud.AuditProject(ctx, a.client, p)
		if err != nil {
			errs = append(errs, moduleError{ModuleProtectedEnvironments, err})
		} else {
			eFindings = findings
		}
	}

	// Pipeline Retention Module
	if a.isModuleActive(string(ModulePipelineRetention)) && a.pipelineRetentionAud != nil {
		findings, err := a.pipelineRetentionAud.AuditProject(ctx, a.client, p)
		if err != nil {
			errs = append(errs, moduleError{ModulePipelineRetention, err})
		} else {
			rFindings = findings
		}
	}

	// Repository Files Module
	if a.isModuleActive(string(ModuleRepositoryFiles)) && a.repositoryFilesAud != nil && a.policyCfg != nil {
		findings, err := a.repositoryFilesAud.AuditProject(ctx, a.client, p, a.policyCfg)
		if err != nil {
			errs = append(errs, moduleError{ModuleRepositoryFiles, err})
		} else {
			fFindings = findings
		}
	}

	// Protected Tags Module
	if a.isModuleActive(string(ModuleProtectedTags)) && a.protectedTagAud != nil {
		findings, err := a.protectedTagAud.AuditProject(ctx, a.client, p)
		if err != nil {
			errs = append(errs, moduleError{ModuleProtectedTags, err})
		} else {
			tFindings = findings
		}
	}

	return uFindings, bFindings, eFindings, rFindings, fFindings, tFindings, errs
}

// moduleError is one audit module that failed on a project or group.
type moduleError struct {
	module ModuleName
	err    error
}

func projectAuditError(p *discovery.TargetProject, me moduleError) AuditError {
	ae := AuditError{
		ResourceType: "project",
		ResourceID:   p.ID,
		ResourcePath: p.PathWithNamespace,
		Module:       string(me.module),
		Error:        me.err.Error(),
	}
	if p.Raw != nil {
		ae.ResourceWebURL = p.Raw.WebURL
	}
	return ae
}

func groupAuditError(g *discovery.TargetGroup, module ModuleName, err error) AuditError {
	ae := AuditError{
		ResourceType: "group",
		ResourceID:   g.ID,
		ResourcePath: g.FullPath,
		Module:       string(module),
		Error:        err.Error(),
	}
	if g.Raw != nil {
		ae.ResourceWebURL = g.Raw.WebURL
	}
	return ae
}

// auditProjectCredentials runs the deploy key, deploy token and access token
// modules on one project.
func (a *Auditor) auditProjectCredentials(ctx context.Context, p *discovery.TargetProject) ([]DeployKeyFinding, []DeployTokenFinding, []AccessTokenFinding, []moduleError) {
	var keys []DeployKeyFinding
	var tokens []DeployTokenFinding
	var access []AccessTokenFinding
	var errs []moduleError
	if a.isModuleActive(string(ModuleDeployKeys)) && a.deployKeysAud != nil {
		f, err := a.deployKeysAud.AuditProject(ctx, a.client, p, a.policyCfg)
		if err != nil {
			errs = append(errs, moduleError{ModuleDeployKeys, err})
		}
		keys = f
	}
	if a.isModuleActive(string(ModuleDeployTokens)) && a.deployTokensAud != nil {
		f, err := a.deployTokensAud.AuditProject(ctx, a.client, p, a.policyCfg)
		if err != nil {
			errs = append(errs, moduleError{ModuleDeployTokens, err})
		}
		tokens = f
	}
	if a.isModuleActive(string(ModuleAccessTokens)) && a.accessTokensAud != nil {
		f, err := a.accessTokensAud.AuditProject(ctx, a.client, p, a.policyCfg)
		if err != nil {
			errs = append(errs, moduleError{ModuleAccessTokens, err})
		}
		access = f
	}
	return keys, tokens, access, errs
}

// auditPersonalAccessTokens runs the access_tokens module's instance-wide
// personal token check. Without an administrator token it is recorded as
// not checked, not as a pass; a failure is an audit error on the instance.
func (a *Auditor) auditPersonalAccessTokens(ctx context.Context, isAdmin bool, report *AuditReport) {
	if !a.isModuleActive(string(ModuleAccessTokens)) || a.accessTokensAud == nil {
		return
	}
	f, err := a.accessTokensAud.AuditPersonal(ctx, a.client, isAdmin, a.policyCfg)
	var skip *ErrPersonalTokensNotChecked
	switch {
	case errors.As(err, &skip):
		slog.Warn("Personal access tokens not checked", "reason", skip.Reason)
		report.AccessTokensNotChecked = append(report.AccessTokensNotChecked, AccessTokenSkip{TokenType: AccessTokenPersonal, Reason: skip.Reason})
	case err != nil:
		slog.Warn("Personal access token audit failed; its findings are missing from the report", "error", err)
		ae := AuditError{ResourceType: "instance", ResourcePath: "personal access tokens", Module: string(ModuleAccessTokens), Error: err.Error()}
		if a.client != nil {
			ae.ResourceWebURL = strings.TrimSuffix(strings.TrimSuffix(a.client.BaseURL(), "/"), "/api/v4")
		}
		report.AuditErrors = append(report.AuditErrors, ae)
	default:
		report.AccessTokenFindings = append(report.AccessTokenFindings, f...)
	}
}

// auditGroups runs the group-level modules over the discovered groups.
// A module that fails on a group is logged and recorded in the report's
// audit errors, like project module errors.
func (a *Auditor) auditGroups(ctx context.Context, groups []*discovery.TargetGroup, report *AuditReport) error {
	settings := a.isModuleActive(string(ModuleGroupSettings)) && a.groupSettingsAud != nil
	tokens := a.isModuleActive(string(ModuleDeployTokens)) && a.deployTokensAud != nil
	access := a.isModuleActive(string(ModuleAccessTokens)) && a.accessTokensAud != nil
	drift := len(a.driftSections) > 0 && a.policyDriftAud != nil
	if !settings && !tokens && !access && !drift {
		return nil
	}
	for _, g := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		if settings {
			f, err := a.groupSettingsAud.AuditGroup(ctx, a.client, g, a.policyCfg)
			if err != nil {
				slog.Warn("Group settings audit failed", "group", g.FullPath, "error", err)
				report.AuditErrors = append(report.AuditErrors, groupAuditError(g, ModuleGroupSettings, err))
			} else if f != nil {
				report.GroupSettingFindings = append(report.GroupSettingFindings, *f)
			}
		}
		if tokens {
			f, err := a.deployTokensAud.AuditGroup(ctx, a.client, g, a.policyCfg)
			if err != nil {
				slog.Warn("Group deploy token audit failed", "group", g.FullPath, "error", err)
				report.AuditErrors = append(report.AuditErrors, groupAuditError(g, ModuleDeployTokens, err))
			} else {
				report.DeployTokenFindings = append(report.DeployTokenFindings, f...)
			}
		}
		if access {
			f, err := a.accessTokensAud.AuditGroup(ctx, a.client, g, a.policyCfg)
			if err != nil {
				slog.Warn("Group access token audit failed", "group", g.FullPath, "error", err)
				report.AuditErrors = append(report.AuditErrors, groupAuditError(g, ModuleAccessTokens, err))
			} else {
				report.AccessTokenFindings = append(report.AccessTokenFindings, f...)
			}
		}
		if drift {
			report.PolicyDriftFindings = append(report.PolicyDriftFindings, a.policyDriftAud.AuditGroup(ctx, a.client, g, a.policyCfg, a.driftSections)...)
		}
	}
	return nil
}

// auditInstanceUsers runs the instance_users module. When the instance
// cannot be checked, the module is listed as not checked with the reason;
// when a call fails, the failure is recorded as an audit error.
func (a *Auditor) auditInstanceUsers(ctx context.Context, tokenUser *gitlab.User, report *AuditReport) {
	if !a.isModuleActive(string(ModuleInstanceUsers)) || a.instanceUsersAud == nil || a.client == nil {
		return
	}
	var policy *config.InstanceUsersConfig
	if a.policyCfg != nil {
		policy = a.policyCfg.Policies.InstanceUsers
	}
	findings, notChecked, err := a.instanceUsersAud.Audit(ctx, a.client, policy, a.classifier, tokenUser)
	switch {
	case err != nil:
		slog.Warn("Instance users audit failed", "error", err)
		web := instanceWebRoot(a.client.BaseURL())
		report.AuditErrors = append(report.AuditErrors, AuditError{
			ResourceType: "instance", ResourcePath: web, ResourceWebURL: web,
			Module: string(ModuleInstanceUsers), Error: err.Error(),
		})
	case notChecked != "":
		slog.Warn("Instance users not checked", "reason", notChecked)
		report.ModulesNotChecked = append(report.ModulesNotChecked, ModuleSkip{Module: string(ModuleInstanceUsers), Reason: notChecked})
	default:
		report.InstanceUserFindings = append(report.InstanceUserFindings, findings...)
	}
}

func (a *Auditor) isModuleActive(mod string) bool {
	return a.activeModules[strings.ToLower(mod)]
}

func (a *Auditor) activeModuleList() []string {
	var list []string
	for _, m := range AllModuleNames() {
		if a.activeModules[m] {
			list = append(list, m)
		}
	}
	return list
}

func (a *Auditor) buildLicenseAttestation(status *license.ValidationStatus, projectCount int, serverTime time.Time) *LicenseAttestation {
	vInfo := version.Get()
	changeDateStr := "Unknown"
	if cd, ok := vInfo.ChangeDate(); ok {
		changeDateStr = cd.Format("2006-01-02")
	}

	evalTime := time.Now().UTC()
	if !serverTime.IsZero() {
		evalTime = serverTime.UTC()
	}

	if vInfo.IsApacheConverted(evalTime) {
		return &LicenseAttestation{
			GovernorVersion:      vInfo.Version,
			Status:               "APACHE_2_CONVERTED",
			LicenseModel:         "Apache-2.0",
			Tier:                 "OPEN-SOURCE",
			LicensedTo:           "Open Source Commons",
			MaxProjects:          0,
			DiscoveredProjects:   projectCount,
			ChangeDate:           changeDateStr,
			AttestationStatement: fmt.Sprintf("Governed under the Apache License, Version 2.0 (converted on %s pursuant to BSL 1.1 Change Date terms). Unrestricted enterprise production governance permitted.", changeDateStr),
		}
	}

	if status != nil && status.Claims != nil {
		statusStr := "VALID_COMMERCIAL"
		if status.InGracePeriod {
			statusStr = "OPERATING_IN_GRACE_PERIOD"
		}
		plan := license.GetClaimsPlan(status.Claims)
		maxProjects := license.GetClaimsMaxProjects(status.Claims)
		return &LicenseAttestation{
			GovernorVersion:      vInfo.Version,
			Status:               statusStr,
			LicenseModel:         "BSL-1.1",
			Tier:                 strings.ToUpper(plan),
			LicensedTo:           status.Claims.Customer.Name,
			LicenseID:            status.Claims.ID,
			MaxProjects:          maxProjects,
			DiscoveredProjects:   projectCount,
			ChangeDate:           changeDateStr,
			AttestationStatement: fmt.Sprintf("Certified commercial governance under Business Source License 1.1. Licensed to %s (%s Tier, Capacity: %d projects, License ID: %s). Cryptographically attested via Ed25519 asymmetric signature.", status.Claims.Customer.Name, strings.ToUpper(plan), maxProjects, status.Claims.ID),
		}
	}

	return &LicenseAttestation{
		GovernorVersion:      vInfo.Version,
		Status:               "COMMUNITY_TIER",
		LicenseModel:         "BSL-1.1",
		Tier:                 "COMMUNITY",
		LicensedTo:           "Community Tier (Unlicensed)",
		LicenseID:            "community",
		MaxProjects:          license.FreeTierMaxProjects,
		DiscoveredProjects:   projectCount,
		ChangeDate:           changeDateStr,
		AttestationStatement: fmt.Sprintf("Governed under Business Source License 1.1 Free Community Tier (governing %d/%d production projects). Unrestricted for fleets up to %d projects.", projectCount, license.FreeTierMaxProjects, license.FreeTierMaxProjects),
	}
}

// warnInvisibleEmailServiceAccounts warns when service_accounts lists email addresses but the
// token is not an administrator. GitLab returns member emails only to administrators (and for
// the token owner's own account), so those entries can never match and the accounts would be
// classified as humans.
func (a *Auditor) warnInvisibleEmailServiceAccounts(tokenIsAdmin bool, tokenEmail string) {
	if tokenIsAdmin || a.classifier == nil {
		return
	}
	own := strings.ToLower(strings.TrimSpace(tokenEmail))
	var invisible []string
	for _, e := range a.classifier.EmailEntries() {
		if e != own {
			invisible = append(invisible, e)
		}
	}
	if len(invisible) == 0 {
		return
	}
	slog.Warn("service_accounts contains email addresses, but the token is not a GitLab administrator, "+
		"so GitLab does not return member emails and these entries will not match; "+
		"those accounts will be classified as humans. Use usernames or user IDs instead",
		"entries", strings.Join(invisible, ","),
	)
}

// warnUnmatchedServiceAccounts lists service_accounts entries that matched no user during the
// run, which catches typos, accounts outside the audited scope, and emails GitLab did not return.
func (a *Auditor) warnUnmatchedServiceAccounts() {
	if a.classifier == nil || a.classifier.UsersSeen() == 0 {
		return
	}
	unmatched := a.classifier.UnmatchedEntries()
	if len(unmatched) == 0 {
		return
	}
	slog.Warn("Some service_accounts entries matched no user in this audit "+
		"(check for typos, accounts outside the audited projects, or emails the token cannot see)",
		"entries", strings.Join(unmatched, ","),
	)
}
