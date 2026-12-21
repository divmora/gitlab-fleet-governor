package gitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"golang.org/x/oauth2"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// Client is the concrete high-level GitLab governance client implementation
// wrapping *gitlab.Client and providing mockable service implementations.
type Client struct {
	raw                   *gitlab.Client
	baseURL               string
	auth                  *ResolvedAuth
	httpClient            *http.Client
	transportConfig       *GovernorTransportConfig
	projects              ProjectsService
	groups                GroupsService
	protectedBranches     ProtectedBranchesService
	protectedTags         ProtectedTagsService
	pushRules             PushRulesService
	approvalRules         ApprovalRulesService
	variables             VariablesService
	runners               RunnersService
	compliance            ComplianceService
	webhooks              WebhooksService
	members               MembersService
	users                 UsersService
	protectedEnvironments ProtectedEnvironmentsService
	environments          EnvironmentsService
	pipelines             PipelinesService
	targetBranchRules     TargetBranchRulesService
	repositoryFiles       RepositoryFilesService
	branches              BranchesService
	mergeRequests         MergeRequestsService
	jobTokenScope         JobTokenScopeService
	securitySettings      SecuritySettingsService
	deployKeys            DeployKeysService
	deployTokens          DeployTokensService
	labels                LabelsService
	groupLabels           GroupLabelsService
	issues                IssuesService
	projectAccessTokens   ProjectAccessTokensService
	groupAccessTokens     GroupAccessTokensService
	personalAccessTokens  PersonalAccessTokensService

	serverTimeMu   sync.RWMutex
	lastServerTime time.Time
}

// ClientOption defines functional configuration options for Client.
type ClientOption func(*Client)

// WithHTTPClient allows injecting a custom *http.Client (e.g. rate limited or retry transport).
func WithHTTPClient(httpClient *http.Client) ClientOption {
	return func(c *Client) {
		c.httpClient = httpClient
	}
}

// WithRateLimit configures token-bucket rate limiting on the client transport.
func WithRateLimit(rps float64, burst int) ClientOption {
	return func(c *Client) {
		if c.transportConfig == nil {
			cfg := DefaultGovernorTransportConfig()
			c.transportConfig = &cfg
		}
		c.transportConfig.RateLimitRPS = rps
		c.transportConfig.RateLimitBurst = burst
	}
}

// WithMaxRetries configures maximum retry attempts.
func WithMaxRetries(retries int) ClientOption {
	return func(c *Client) {
		if c.transportConfig == nil {
			cfg := DefaultGovernorTransportConfig()
			c.transportConfig = &cfg
		}
		c.transportConfig.MaxRetries = retries
	}
}

// WithBackoff configures retry backoff parameters.
func WithBackoff(base, max time.Duration, jitter ...float64) ClientOption {
	return func(c *Client) {
		if c.transportConfig == nil {
			cfg := DefaultGovernorTransportConfig()
			c.transportConfig = &cfg
		}
		c.transportConfig.BaseBackoff = base
		c.transportConfig.MaxBackoff = max
		if len(jitter) > 0 {
			c.transportConfig.JitterRatio = jitter[0]
		}
	}
}

// WithRetryBaseDelay configures base delay for retries.
func WithRetryBaseDelay(delay time.Duration) ClientOption {
	return func(c *Client) {
		if c.transportConfig == nil {
			cfg := DefaultGovernorTransportConfig()
			c.transportConfig = &cfg
		}
		c.transportConfig.BaseBackoff = delay
	}
}

// WithProjectsService overrides the default ProjectsService.
func WithProjectsService(s ProjectsService) ClientOption {
	return func(c *Client) { c.projects = s }
}

// WithGroupsService overrides the default GroupsService.
func WithGroupsService(s GroupsService) ClientOption {
	return func(c *Client) { c.groups = s }
}

// WithProtectedBranchesService overrides the default ProtectedBranchesService.
func WithProtectedBranchesService(s ProtectedBranchesService) ClientOption {
	return func(c *Client) { c.protectedBranches = s }
}

// WithProtectedTagsService overrides the default ProtectedTagsService.
func WithProtectedTagsService(s ProtectedTagsService) ClientOption {
	return func(c *Client) { c.protectedTags = s }
}

// WithPushRulesService overrides the default PushRulesService.
func WithPushRulesService(s PushRulesService) ClientOption {
	return func(c *Client) { c.pushRules = s }
}

// WithApprovalRulesService overrides the default ApprovalRulesService.
func WithApprovalRulesService(s ApprovalRulesService) ClientOption {
	return func(c *Client) { c.approvalRules = s }
}

// WithVariablesService overrides the default VariablesService.
func WithVariablesService(s VariablesService) ClientOption {
	return func(c *Client) { c.variables = s }
}

// WithRunnersService overrides the default RunnersService.
func WithRunnersService(s RunnersService) ClientOption {
	return func(c *Client) { c.runners = s }
}

// WithComplianceService overrides the default ComplianceService.
func WithComplianceService(s ComplianceService) ClientOption {
	return func(c *Client) { c.compliance = s }
}

// WithWebhooksService overrides the default WebhooksService.
func WithWebhooksService(s WebhooksService) ClientOption {
	return func(c *Client) { c.webhooks = s }
}

// WithMembersService overrides the default MembersService.
func WithMembersService(s MembersService) ClientOption {
	return func(c *Client) { c.members = s }
}

// WithUsersService overrides the default UsersService.
func WithUsersService(s UsersService) ClientOption {
	return func(c *Client) { c.users = s }
}

// WithProtectedEnvironmentsService overrides the default ProtectedEnvironmentsService.
func WithProtectedEnvironmentsService(s ProtectedEnvironmentsService) ClientOption {
	return func(c *Client) { c.protectedEnvironments = s }
}

// WithEnvironmentsService overrides the default EnvironmentsService.
func WithEnvironmentsService(s EnvironmentsService) ClientOption {
	return func(c *Client) { c.environments = s }
}

// WithPipelinesService overrides the default PipelinesService.
func WithPipelinesService(s PipelinesService) ClientOption {
	return func(c *Client) { c.pipelines = s }
}

// WithTargetBranchRulesService overrides the default TargetBranchRulesService.
func WithTargetBranchRulesService(s TargetBranchRulesService) ClientOption {
	return func(c *Client) { c.targetBranchRules = s }
}

// WithRepositoryFilesService overrides the default RepositoryFilesService.
func WithRepositoryFilesService(s RepositoryFilesService) ClientOption {
	return func(c *Client) { c.repositoryFiles = s }
}

// WithBranchesService overrides the default BranchesService.
func WithBranchesService(s BranchesService) ClientOption {
	return func(c *Client) { c.branches = s }
}

// WithJobTokenScopeService overrides the default JobTokenScopeService.
func WithJobTokenScopeService(s JobTokenScopeService) ClientOption {
	return func(c *Client) { c.jobTokenScope = s }
}

// WithSecuritySettingsService overrides the default SecuritySettingsService.
func WithSecuritySettingsService(s SecuritySettingsService) ClientOption {
	return func(c *Client) { c.securitySettings = s }
}

// WithDeployKeysService overrides the default DeployKeysService.
func WithDeployKeysService(s DeployKeysService) ClientOption {
	return func(c *Client) { c.deployKeys = s }
}

// WithLabelsService overrides the default LabelsService.
func WithLabelsService(s LabelsService) ClientOption {
	return func(c *Client) { c.labels = s }
}

// WithGroupLabelsService overrides the default GroupLabelsService.
func WithGroupLabelsService(s GroupLabelsService) ClientOption {
	return func(c *Client) { c.groupLabels = s }
}

// WithIssuesService overrides the default IssuesService.
func WithIssuesService(s IssuesService) ClientOption {
	return func(c *Client) { c.issues = s }
}

// WithDeployTokensService overrides the default DeployTokensService.
func WithDeployTokensService(s DeployTokensService) ClientOption {
	return func(c *Client) { c.deployTokens = s }
}

// WithProjectAccessTokensService overrides the default ProjectAccessTokensService.
func WithProjectAccessTokensService(s ProjectAccessTokensService) ClientOption {
	return func(c *Client) { c.projectAccessTokens = s }
}

// WithGroupAccessTokensService overrides the default GroupAccessTokensService.
func WithGroupAccessTokensService(s GroupAccessTokensService) ClientOption {
	return func(c *Client) { c.groupAccessTokens = s }
}

// WithPersonalAccessTokensService overrides the default PersonalAccessTokensService.
func WithPersonalAccessTokensService(s PersonalAccessTokensService) ClientOption {
	return func(c *Client) { c.personalAccessTokens = s }
}

// WithMergeRequestsService overrides the default MergeRequestsService.
func WithMergeRequestsService(s MergeRequestsService) ClientOption {
	return func(c *Client) { c.mergeRequests = s }
}

// NewClient constructs a new GitLabClient wrapper from resolved authentication.
func NewClient(auth *ResolvedAuth, opts ...ClientOption) (*Client, error) {
	if auth == nil {
		return nil, fmt.Errorf("resolved auth is required")
	}

	c := &Client{
		baseURL: auth.BaseURL,
		auth:    auth,
	}

	for _, opt := range opts {
		opt(c)
	}

	if c.httpClient == nil && c.transportConfig != nil {
		transport := NewGovernorTransport(*c.transportConfig)
		c.httpClient = &http.Client{Transport: transport}
	}

	sdkOptions := []gitlab.ClientOptionFunc{
		gitlab.WithBaseURL(auth.BaseURL),
	}

	if c.httpClient != nil {
		sdkOptions = append(sdkOptions, gitlab.WithHTTPClient(c.httpClient))
	}

	var rawClient *gitlab.Client
	var err error

	switch auth.TokenType {
	case TokenTypeOAuth:
		rawClient, err = gitlab.NewAuthSourceClient(gitlab.OAuthTokenSource{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: auth.Token}),
		}, sdkOptions...)
	case TokenTypeJob:
		rawClient, err = gitlab.NewJobClient(auth.Token, sdkOptions...)
	case TokenTypePrivate:
		fallthrough
	default:
		rawClient, err = gitlab.NewClient(auth.Token, sdkOptions...)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to create gitlab sdk client: %w", err)
	}

	c.raw = rawClient

	// Wire default service adapters if not overridden
	if c.projects == nil {
		c.projects = &defaultProjectsService{client: rawClient}
	}
	if c.groups == nil {
		c.groups = &defaultGroupsService{client: rawClient}
	}
	if c.protectedBranches == nil {
		c.protectedBranches = &defaultProtectedBranchesService{client: rawClient}
	}
	if c.protectedTags == nil {
		c.protectedTags = &defaultProtectedTagsService{client: rawClient}
	}
	if c.pushRules == nil {
		c.pushRules = &defaultPushRulesService{client: rawClient}
	}
	if c.approvalRules == nil {
		c.approvalRules = &defaultApprovalRulesService{client: rawClient}
	}
	if c.variables == nil {
		c.variables = &defaultVariablesService{client: rawClient}
	}
	if c.runners == nil {
		c.runners = &defaultRunnersService{client: rawClient}
	}
	if c.compliance == nil {
		c.compliance = &defaultComplianceService{
			httpClient: c.httpClient,
			baseURL:    auth.BaseURL,
			token:      auth.Token,
			tokenType:  auth.TokenType,
		}
	}
	if c.webhooks == nil {
		c.webhooks = &defaultWebhooksService{client: rawClient}
	}
	if c.members == nil {
		c.members = &defaultMembersService{client: rawClient}
	}
	if c.users == nil {
		c.users = &defaultUsersService{client: rawClient}
	}
	if c.protectedEnvironments == nil {
		c.protectedEnvironments = &defaultProtectedEnvironmentsService{client: rawClient}
	}
	if c.environments == nil {
		c.environments = &defaultEnvironmentsService{client: rawClient}
	}
	if c.pipelines == nil {
		c.pipelines = &defaultPipelinesService{client: rawClient}
	}
	if c.targetBranchRules == nil {
		c.targetBranchRules = &defaultTargetBranchRulesService{
			httpClient: c.httpClient,
			baseURL:    auth.BaseURL,
			token:      auth.Token,
			tokenType:  auth.TokenType,
		}
	}
	if c.repositoryFiles == nil {
		c.repositoryFiles = &defaultRepositoryFilesService{client: rawClient}
	}
	if c.branches == nil {
		c.branches = &defaultBranchesService{client: rawClient}
	}
	if c.mergeRequests == nil {
		c.mergeRequests = &defaultMergeRequestsService{client: rawClient}
	}
	if c.jobTokenScope == nil {
		c.jobTokenScope = rawClient.JobTokenScope
	}
	if c.securitySettings == nil {
		c.securitySettings = rawClient.ProjectSecuritySettings
	}
	if c.deployKeys == nil {
		c.deployKeys = rawClient.DeployKeys
	}
	if c.deployTokens == nil {
		c.deployTokens = rawClient.DeployTokens
	}
	if c.labels == nil {
		c.labels = rawClient.Labels
	}
	if c.groupLabels == nil {
		c.groupLabels = rawClient.GroupLabels
	}
	if c.issues == nil {
		c.issues = rawClient.Issues
	}
	if c.projectAccessTokens == nil {
		c.projectAccessTokens = rawClient.ProjectAccessTokens
	}
	if c.groupAccessTokens == nil {
		c.groupAccessTokens = rawClient.GroupAccessTokens
	}
	if c.personalAccessTokens == nil {
		c.personalAccessTokens = rawClient.PersonalAccessTokens
	}

	return c, nil
}

// NewClientFromConfig resolves credentials and instantiates a new Client.
func NewClientFromConfig(cfg *config.GitLabSettingsConfig, lookup ...EnvLookupFunc) (*Client, error) {
	auth, err := ResolveAuth(cfg, lookup...)
	if err != nil {
		return nil, err
	}

	transportCfg := DefaultGovernorTransportConfig()
	timeout := 30 * time.Second
	if cfg != nil {
		if cfg.RateLimitRPS > 0 {
			transportCfg.RateLimitRPS = cfg.RateLimitRPS
		}
		if cfg.RateLimitBurst > 0 {
			transportCfg.RateLimitBurst = cfg.RateLimitBurst
		}
		if cfg.MaxRetries >= 0 {
			transportCfg.MaxRetries = cfg.MaxRetries
		}
		if cfg.RetryBaseDelayMs > 0 {
			transportCfg.BaseBackoff = time.Duration(cfg.RetryBaseDelayMs) * time.Millisecond
		}
		if cfg.RetryMaxDelayMs > 0 {
			transportCfg.MaxBackoff = time.Duration(cfg.RetryMaxDelayMs) * time.Millisecond
		}
		if cfg.TimeoutSeconds > 0 {
			timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
		}
	}

	transport := NewGovernorTransport(transportCfg)
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	return NewClient(auth, WithHTTPClient(httpClient))
}

// Accessor methods implementing GitLabClient interface:

func (c *Client) Projects() ProjectsService                           { return c.projects }
func (c *Client) Groups() GroupsService                               { return c.groups }
func (c *Client) ProtectedBranches() ProtectedBranchesService         { return c.protectedBranches }
func (c *Client) ProtectedTags() ProtectedTagsService                 { return c.protectedTags }
func (c *Client) PushRules() PushRulesService                         { return c.pushRules }
func (c *Client) ApprovalRules() ApprovalRulesService                 { return c.approvalRules }
func (c *Client) Variables() VariablesService                         { return c.variables }
func (c *Client) Runners() RunnersService                             { return c.runners }
func (c *Client) Compliance() ComplianceService                       { return c.compliance }
func (c *Client) Webhooks() WebhooksService                           { return c.webhooks }
func (c *Client) Members() MembersService                             { return c.members }
func (c *Client) Users() UsersService                                 { return c.users }
func (c *Client) ProtectedEnvironments() ProtectedEnvironmentsService { return c.protectedEnvironments }
func (c *Client) Environments() EnvironmentsService                   { return c.environments }
func (c *Client) Pipelines() PipelinesService                         { return c.pipelines }
func (c *Client) TargetBranchRules() TargetBranchRulesService         { return c.targetBranchRules }
func (c *Client) RepositoryFiles() RepositoryFilesService             { return c.repositoryFiles }
func (c *Client) Branches() BranchesService                           { return c.branches }
func (c *Client) MergeRequests() MergeRequestsService                 { return c.mergeRequests }
func (c *Client) JobTokenScope() JobTokenScopeService                 { return c.jobTokenScope }
func (c *Client) SecuritySettings() SecuritySettingsService           { return c.securitySettings }
func (c *Client) DeployKeys() DeployKeysService                       { return c.deployKeys }
func (c *Client) DeployTokens() DeployTokensService                   { return c.deployTokens }
func (c *Client) Labels() LabelsService                               { return c.labels }
func (c *Client) GroupLabels() GroupLabelsService                     { return c.groupLabels }
func (c *Client) Issues() IssuesService                               { return c.issues }
func (c *Client) ProjectAccessTokens() ProjectAccessTokensService     { return c.projectAccessTokens }
func (c *Client) GroupAccessTokens() GroupAccessTokensService         { return c.groupAccessTokens }
func (c *Client) PersonalAccessTokens() PersonalAccessTokensService   { return c.personalAccessTokens }
func (c *Client) BaseURL() string                                     { return c.baseURL }
func (c *Client) RawClient() *gitlab.Client                           { return c.raw }

// ServerTime returns the most recently observed authoritative timestamp parsed from
// the GitLab server's HTTP Date response header. If requests were executed through
// GovernorTransport, its recorded server time is returned.
// Returns a zero time.Time if no server responses have been received.
func (c *Client) ServerTime() time.Time {
	c.serverTimeMu.RLock()
	manual := c.lastServerTime
	c.serverTimeMu.RUnlock()
	if !manual.IsZero() {
		return manual
	}

	if c.httpClient != nil {
		if gt, ok := c.httpClient.Transport.(*GovernorTransport); ok {
			if t := gt.GetLastServerTime(); !t.IsZero() {
				return t
			}
		}
	}
	return time.Time{}
}

// SetServerTime explicitly sets the authoritative server timestamp (primarily for testing).
func (c *Client) SetServerTime(t time.Time) {
	c.serverTimeMu.Lock()
	defer c.serverTimeMu.Unlock()
	c.lastServerTime = t.UTC()
}

// ----------------------------------------------------------------------------
// Default Concrete SDK Service Adapters
// ----------------------------------------------------------------------------

type defaultProjectsService struct{ client *gitlab.Client }

func (s *defaultProjectsService) GetProject(pid any, opt *gitlab.GetProjectOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Project, *gitlab.Response, error) {
	return s.client.Projects.GetProject(pid, opt, options...)
}
func (s *defaultProjectsService) EditProject(pid any, opt *gitlab.EditProjectOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Project, *gitlab.Response, error) {
	return s.client.Projects.EditProject(pid, opt, options...)
}
func (s *defaultProjectsService) ListProjects(opt *gitlab.ListProjectsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Project, *gitlab.Response, error) {
	return s.client.Projects.ListProjects(opt, options...)
}
func (s *defaultProjectsService) GetProjectPipelineRetention(pid any, options ...gitlab.RequestOptionFunc) (int, *gitlab.Response, error) {
	u := fmt.Sprintf("projects/%v", gitlab.PathEscape(fmt.Sprintf("%v", pid)))
	req, err := s.client.NewRequest(http.MethodGet, u, nil, options)
	if err != nil {
		return 0, nil, err
	}
	var proj struct {
		CIDeletePipelinesInSeconds int `json:"ci_delete_pipelines_in_seconds"`
	}
	resp, err := s.client.Do(req, &proj)
	if err != nil {
		return 0, resp, err
	}
	return proj.CIDeletePipelinesInSeconds, resp, nil
}
func (s *defaultProjectsService) SetProjectPipelineRetention(pid any, seconds int, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	u := fmt.Sprintf("projects/%v", gitlab.PathEscape(fmt.Sprintf("%v", pid)))
	body := map[string]int{"ci_delete_pipelines_in_seconds": seconds}
	req, err := s.client.NewRequest(http.MethodPut, u, body, options)
	if err != nil {
		return nil, err
	}
	return s.client.Do(req, nil)
}

type defaultGroupsService struct{ client *gitlab.Client }

func (s *defaultGroupsService) GetGroup(gid any, opt *gitlab.GetGroupOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Group, *gitlab.Response, error) {
	return s.client.Groups.GetGroup(gid, opt, options...)
}
func (s *defaultGroupsService) ListSubgroups(gid any, opt *gitlab.ListSubGroupsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Group, *gitlab.Response, error) {
	return s.client.Groups.ListSubGroups(gid, opt, options...)
}
func (s *defaultGroupsService) ListGroupProjects(gid any, opt *gitlab.ListGroupProjectsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Project, *gitlab.Response, error) {
	return s.client.Groups.ListGroupProjects(gid, opt, options...)
}
func (s *defaultGroupsService) UpdateGroup(gid any, opt *gitlab.UpdateGroupOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Group, *gitlab.Response, error) {
	return s.client.Groups.UpdateGroup(gid, opt, options...)
}

type defaultProtectedBranchesService struct{ client *gitlab.Client }

func (s *defaultProtectedBranchesService) ListProtectedBranches(pid any, opt *gitlab.ListProtectedBranchesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProtectedBranch, *gitlab.Response, error) {
	return s.client.ProtectedBranches.ListProtectedBranches(pid, opt, options...)
}
func (s *defaultProtectedBranchesService) ProtectRepositoryBranches(pid any, opt *gitlab.ProtectRepositoryBranchesOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedBranch, *gitlab.Response, error) {
	return s.client.ProtectedBranches.ProtectRepositoryBranches(pid, opt, options...)
}
func (s *defaultProtectedBranchesService) UnprotectRepositoryBranches(pid any, branch string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.ProtectedBranches.UnprotectRepositoryBranches(pid, branch, options...)
}
func (s *defaultProtectedBranchesService) UpdateProtectedBranch(pid any, branch string, opt *gitlab.UpdateProtectedBranchOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedBranch, *gitlab.Response, error) {
	return s.client.ProtectedBranches.UpdateProtectedBranch(pid, branch, opt, options...)
}

type defaultProtectedTagsService struct{ client *gitlab.Client }

func (s *defaultProtectedTagsService) ListProtectedTags(pid any, opt *gitlab.ListProtectedTagsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProtectedTag, *gitlab.Response, error) {
	return s.client.ProtectedTags.ListProtectedTags(pid, opt, options...)
}
func (s *defaultProtectedTagsService) GetProtectedTag(pid any, tag string, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedTag, *gitlab.Response, error) {
	return s.client.ProtectedTags.GetProtectedTag(pid, tag, options...)
}
func (s *defaultProtectedTagsService) ProtectRepositoryTags(pid any, opt *gitlab.ProtectRepositoryTagsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedTag, *gitlab.Response, error) {
	return s.client.ProtectedTags.ProtectRepositoryTags(pid, opt, options...)
}
func (s *defaultProtectedTagsService) UnprotectRepositoryTags(pid any, tag string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.ProtectedTags.UnprotectRepositoryTags(pid, tag, options...)
}

type defaultProtectedEnvironmentsService struct{ client *gitlab.Client }

func (s *defaultProtectedEnvironmentsService) ListProtectedEnvironments(pid any, opt *gitlab.ListProtectedEnvironmentsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProtectedEnvironment, *gitlab.Response, error) {
	return s.client.ProtectedEnvironments.ListProtectedEnvironments(pid, opt, options...)
}

func (s *defaultProtectedEnvironmentsService) GetProtectedEnvironment(pid any, environment string, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedEnvironment, *gitlab.Response, error) {
	return s.client.ProtectedEnvironments.GetProtectedEnvironment(pid, environment, options...)
}

func (s *defaultProtectedEnvironmentsService) ProtectRepositoryEnvironments(pid any, opt *gitlab.ProtectRepositoryEnvironmentsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedEnvironment, *gitlab.Response, error) {
	return s.client.ProtectedEnvironments.ProtectRepositoryEnvironments(pid, opt, options...)
}

func (s *defaultProtectedEnvironmentsService) UnprotectEnvironment(pid any, environment string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.ProtectedEnvironments.UnprotectEnvironment(pid, environment, options...)
}

func (s *defaultProtectedEnvironmentsService) UpdateProtectedEnvironments(pid any, environment string, opt *gitlab.UpdateProtectedEnvironmentsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedEnvironment, *gitlab.Response, error) {
	return s.client.ProtectedEnvironments.UpdateProtectedEnvironments(pid, environment, opt, options...)
}

type defaultEnvironmentsService struct{ client *gitlab.Client }

func (s *defaultEnvironmentsService) ListEnvironments(pid any, opt *gitlab.ListEnvironmentsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Environment, *gitlab.Response, error) {
	return s.client.Environments.ListEnvironments(pid, opt, options...)
}

type defaultPushRulesService struct{ client *gitlab.Client }

func (s *defaultPushRulesService) GetProjectPushRule(pid any, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectPushRules, *gitlab.Response, error) {
	return s.client.Projects.GetProjectPushRules(pid, options...)
}
func (s *defaultPushRulesService) AddProjectPushRule(pid any, opt *gitlab.AddProjectPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectPushRules, *gitlab.Response, error) {
	return s.client.Projects.AddProjectPushRule(pid, opt, options...)
}
func (s *defaultPushRulesService) EditProjectPushRule(pid any, opt *gitlab.EditProjectPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectPushRules, *gitlab.Response, error) {
	return s.client.Projects.EditProjectPushRule(pid, opt, options...)
}
func (s *defaultPushRulesService) GetGroupPushRule(gid any, options ...gitlab.RequestOptionFunc) (*gitlab.GroupPushRules, *gitlab.Response, error) {
	return s.client.Groups.GetGroupPushRules(gid, options...)
}
func (s *defaultPushRulesService) AddGroupPushRule(gid any, opt *gitlab.AddGroupPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupPushRules, *gitlab.Response, error) {
	return s.client.Groups.AddGroupPushRule(gid, opt, options...)
}
func (s *defaultPushRulesService) EditGroupPushRule(gid any, opt *gitlab.EditGroupPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupPushRules, *gitlab.Response, error) {
	return s.client.Groups.EditGroupPushRule(gid, opt, options...)
}

type defaultApprovalRulesService struct{ client *gitlab.Client }

func (s *defaultApprovalRulesService) GetApprovalConfiguration(pid any, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovals, *gitlab.Response, error) {
	return s.client.Projects.GetApprovalConfiguration(pid, options...)
}
func (s *defaultApprovalRulesService) ChangeApprovalConfiguration(pid any, opt *gitlab.ChangeApprovalConfigurationOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovals, *gitlab.Response, error) {
	return s.client.Projects.ChangeApprovalConfiguration(pid, opt, options...)
}
func (s *defaultApprovalRulesService) GetProjectApprovalRules(pid any, opt *gitlab.GetProjectApprovalRulesListsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectApprovalRule, *gitlab.Response, error) {
	return s.client.Projects.GetProjectApprovalRules(pid, opt, options...)
}
func (s *defaultApprovalRulesService) CreateProjectApprovalRule(pid any, opt *gitlab.CreateProjectLevelRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovalRule, *gitlab.Response, error) {
	return s.client.Projects.CreateProjectApprovalRule(pid, opt, options...)
}
func (s *defaultApprovalRulesService) UpdateProjectApprovalRule(pid any, rule int64, opt *gitlab.UpdateProjectLevelRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovalRule, *gitlab.Response, error) {
	return s.client.Projects.UpdateProjectApprovalRule(pid, rule, opt, options...)
}
func (s *defaultApprovalRulesService) DeleteProjectApprovalRule(pid any, rule int64, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.Projects.DeleteProjectApprovalRule(pid, rule, options...)
}

type defaultVariablesService struct{ client *gitlab.Client }

func (s *defaultVariablesService) ListProjectVariables(pid any, opt *gitlab.ListProjectVariablesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectVariable, *gitlab.Response, error) {
	return s.client.ProjectVariables.ListVariables(pid, opt, options...)
}
func (s *defaultVariablesService) CreateProjectVariable(pid any, opt *gitlab.CreateProjectVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectVariable, *gitlab.Response, error) {
	return s.client.ProjectVariables.CreateVariable(pid, opt, options...)
}
func (s *defaultVariablesService) UpdateProjectVariable(pid any, key string, opt *gitlab.UpdateProjectVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectVariable, *gitlab.Response, error) {
	return s.client.ProjectVariables.UpdateVariable(pid, key, opt, options...)
}
func (s *defaultVariablesService) RemoveProjectVariable(pid any, key string, opt *gitlab.RemoveProjectVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.ProjectVariables.RemoveVariable(pid, key, opt, options...)
}
func (s *defaultVariablesService) ListGroupVariables(gid any, opt *gitlab.ListGroupVariablesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.GroupVariable, *gitlab.Response, error) {
	return s.client.GroupVariables.ListVariables(gid, opt, options...)
}
func (s *defaultVariablesService) CreateGroupVariable(gid any, opt *gitlab.CreateGroupVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupVariable, *gitlab.Response, error) {
	return s.client.GroupVariables.CreateVariable(gid, opt, options...)
}
func (s *defaultVariablesService) UpdateGroupVariable(gid any, key string, opt *gitlab.UpdateGroupVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupVariable, *gitlab.Response, error) {
	return s.client.GroupVariables.UpdateVariable(gid, key, opt, options...)
}
func (s *defaultVariablesService) RemoveGroupVariable(gid any, key string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.GroupVariables.RemoveVariable(gid, key, nil, options...)
}

type defaultRunnersService struct{ client *gitlab.Client }

func (s *defaultRunnersService) ListProjectRunners(pid any, opt *gitlab.ListProjectRunnersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Runner, *gitlab.Response, error) {
	return s.client.Runners.ListProjectRunners(pid, opt, options...)
}
func (s *defaultRunnersService) ListGroupsRunners(gid any, opt *gitlab.ListGroupsRunnersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Runner, *gitlab.Response, error) {
	return s.client.Runners.ListGroupsRunners(gid, opt, options...)
}
func (s *defaultRunnersService) GetRunnerDetails(rid any, options ...gitlab.RequestOptionFunc) (*gitlab.RunnerDetails, *gitlab.Response, error) {
	return s.client.Runners.GetRunnerDetails(rid, options...)
}
func (s *defaultRunnersService) UpdateRunnerDetails(rid any, opt *gitlab.UpdateRunnerDetailsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.RunnerDetails, *gitlab.Response, error) {
	return s.client.Runners.UpdateRunnerDetails(rid, opt, options...)
}

type defaultComplianceService struct {
	httpClient *http.Client
	baseURL    string
	token      string
	tokenType  TokenType
}

func (s *defaultComplianceService) GetProjectComplianceFrameworks(ctx context.Context, projectID int64) ([]ComplianceFramework, error) {
	query := fmt.Sprintf(`{"query": "{ project(fullPath: \"%d\") { complianceFrameworks { nodes { id name description color default } } } }"}`, projectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/graphql", bytes.NewBufferString(query))
	if err != nil {
		return nil, err
	}
	s.setAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("graphql compliance query returned status %d", resp.StatusCode)
	}

	var res struct {
		Data struct {
			Project struct {
				ComplianceFrameworks struct {
					Nodes []ComplianceFramework `json:"nodes"`
				} `json:"complianceFrameworks"`
			} `json:"project"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	return res.Data.Project.ComplianceFrameworks.Nodes, nil
}

func (s *defaultComplianceService) SetProjectComplianceFramework(ctx context.Context, projectID int64, frameworkID string) error {
	mutation := fmt.Sprintf(`{"query": "mutation { projectSetComplianceFramework(input: { projectId: \"gid://gitlab/Project/%d\", complianceFrameworkId: \"%s\" }) { clientMutationId errors } }"}`, projectID, frameworkID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/graphql", bytes.NewBufferString(mutation))
	if err != nil {
		return err
	}
	s.setAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("set compliance framework failed (%d): %s", resp.StatusCode, string(body))
	}
	return nil
}

func (s *defaultComplianceService) RemoveProjectComplianceFramework(ctx context.Context, projectID int64, frameworkID string) error {
	mutation := fmt.Sprintf(`{"query": "mutation { projectSetComplianceFramework(input: { projectId: \"gid://gitlab/Project/%d\", complianceFrameworkId: null }) { clientMutationId errors } }"}`, projectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/graphql", bytes.NewBufferString(mutation))
	if err != nil {
		return err
	}
	s.setAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("remove compliance framework failed (%d): %s", resp.StatusCode, string(body))
	}
	return nil
}

func (s *defaultComplianceService) setAuthHeader(req *http.Request) {
	switch s.tokenType {
	case TokenTypeOAuth:
		req.Header.Set("Authorization", "Bearer "+s.token)
	case TokenTypeJob:
		req.Header.Set("JOB-TOKEN", s.token)
	case TokenTypePrivate:
		fallthrough
	default:
		req.Header.Set("PRIVATE-TOKEN", s.token)
	}
}

type defaultRepositoryFilesService struct{ client *gitlab.Client }

func (s *defaultRepositoryFilesService) GetFile(pid any, fileName string, opt *gitlab.GetFileOptions, options ...gitlab.RequestOptionFunc) (*gitlab.File, *gitlab.Response, error) {
	return s.client.RepositoryFiles.GetFile(pid, fileName, opt, options...)
}
func (s *defaultRepositoryFilesService) GetRawFile(pid any, fileName string, opt *gitlab.GetRawFileOptions, options ...gitlab.RequestOptionFunc) ([]byte, *gitlab.Response, error) {
	return s.client.RepositoryFiles.GetRawFile(pid, fileName, opt, options...)
}
func (s *defaultRepositoryFilesService) CreateFile(pid any, fileName string, opt *gitlab.CreateFileOptions, options ...gitlab.RequestOptionFunc) (*gitlab.FileInfo, *gitlab.Response, error) {
	return s.client.RepositoryFiles.CreateFile(pid, fileName, opt, options...)
}
func (s *defaultRepositoryFilesService) UpdateFile(pid any, fileName string, opt *gitlab.UpdateFileOptions, options ...gitlab.RequestOptionFunc) (*gitlab.FileInfo, *gitlab.Response, error) {
	return s.client.RepositoryFiles.UpdateFile(pid, fileName, opt, options...)
}

type defaultBranchesService struct{ client *gitlab.Client }

func (s *defaultBranchesService) GetBranch(pid any, branch string, options ...gitlab.RequestOptionFunc) (*gitlab.Branch, *gitlab.Response, error) {
	return s.client.Branches.GetBranch(pid, branch, options...)
}
func (s *defaultBranchesService) CreateBranch(pid any, opt *gitlab.CreateBranchOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Branch, *gitlab.Response, error) {
	return s.client.Branches.CreateBranch(pid, opt, options...)
}

type defaultMergeRequestsService struct{ client *gitlab.Client }

func (s *defaultMergeRequestsService) ListProjectMergeRequests(pid any, opt *gitlab.ListProjectMergeRequestsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.BasicMergeRequest, *gitlab.Response, error) {
	return s.client.MergeRequests.ListProjectMergeRequests(pid, opt, options...)
}
func (s *defaultMergeRequestsService) ListGroupMergeRequests(gid any, opt *gitlab.ListGroupMergeRequestsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.BasicMergeRequest, *gitlab.Response, error) {
	return s.client.MergeRequests.ListGroupMergeRequests(gid, opt, options...)
}
func (s *defaultMergeRequestsService) GetMergeRequest(pid any, mr int64, opt *gitlab.GetMergeRequestsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.MergeRequest, *gitlab.Response, error) {
	return s.client.MergeRequests.GetMergeRequest(pid, mr, opt, options...)
}
func (s *defaultMergeRequestsService) CreateMergeRequest(pid any, opt *gitlab.CreateMergeRequestOptions, options ...gitlab.RequestOptionFunc) (*gitlab.MergeRequest, *gitlab.Response, error) {
	return s.client.MergeRequests.CreateMergeRequest(pid, opt, options...)
}
func (s *defaultMergeRequestsService) AcceptMergeRequest(pid any, mr int64, opt *gitlab.AcceptMergeRequestOptions, options ...gitlab.RequestOptionFunc) (*gitlab.MergeRequest, *gitlab.Response, error) {
	return s.client.MergeRequests.AcceptMergeRequest(pid, mr, opt, options...)
}

type defaultWebhooksService struct{ client *gitlab.Client }

func (s *defaultWebhooksService) ListProjectHooks(pid any, opt *gitlab.ListProjectHooksOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectHook, *gitlab.Response, error) {
	return s.client.Projects.ListProjectHooks(pid, opt, options...)
}
func (s *defaultWebhooksService) AddProjectHook(pid any, opt *gitlab.AddProjectHookOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectHook, *gitlab.Response, error) {
	return s.client.Projects.AddProjectHook(pid, opt, options...)
}
func (s *defaultWebhooksService) EditProjectHook(pid any, hook int64, opt *gitlab.EditProjectHookOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectHook, *gitlab.Response, error) {
	return s.client.Projects.EditProjectHook(pid, hook, opt, options...)
}
func (s *defaultWebhooksService) DeleteProjectHook(pid any, hook int64, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error) {
	return s.client.Projects.DeleteProjectHook(pid, hook, options...)
}

type defaultMembersService struct{ client *gitlab.Client }

func (s *defaultMembersService) ListProjectMembers(pid any, opt *gitlab.ListProjectMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectMember, *gitlab.Response, error) {
	return s.client.ProjectMembers.ListProjectMembers(pid, opt, options...)
}
func (s *defaultMembersService) ListAllProjectMembers(pid any, opt *gitlab.ListProjectMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectMember, *gitlab.Response, error) {
	return s.client.ProjectMembers.ListAllProjectMembers(pid, opt, options...)
}
func (s *defaultMembersService) ListGroupMembers(gid any, opt *gitlab.ListGroupMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.GroupMember, *gitlab.Response, error) {
	return s.client.Groups.ListGroupMembers(gid, opt, options...)
}
func (s *defaultMembersService) ListAllGroupMembers(gid any, opt *gitlab.ListGroupMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.GroupMember, *gitlab.Response, error) {
	return s.client.Groups.ListAllGroupMembers(gid, opt, options...)
}

type defaultUsersService struct{ client *gitlab.Client }

func (s *defaultUsersService) CurrentUser(options ...gitlab.RequestOptionFunc) (*gitlab.User, *gitlab.Response, error) {
	return s.client.Users.CurrentUser(options...)
}
func (s *defaultUsersService) ListUsers(opt *gitlab.ListUsersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.User, *gitlab.Response, error) {
	return s.client.Users.ListUsers(opt, options...)
}
func (s *defaultUsersService) GetUser(user int64, opt *gitlab.GetUserOptions, options ...gitlab.RequestOptionFunc) (*gitlab.User, *gitlab.Response, error) {
	return s.client.Users.GetUser(user, opt, options...)
}

type defaultPipelinesService struct{ client *gitlab.Client }

func (s *defaultPipelinesService) ListProjectPipelines(pid any, opt *gitlab.ListProjectPipelinesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.PipelineInfo, *gitlab.Response, error) {
	return s.client.Pipelines.ListProjectPipelines(pid, opt, options...)
}

type defaultTargetBranchRulesService struct {
	httpClient *http.Client
	baseURL    string
	token      string
	tokenType  TokenType
}

func (s *defaultTargetBranchRulesService) GetTargetBranchRules(ctx context.Context, projectFullPath string) ([]TargetBranchRule, error) {
	query := map[string]any{
		"query": `query getTargetBranchRules($fullPath: ID!) {
  project(fullPath: $fullPath) {
    id
    targetBranchRules {
      nodes {
        id
        name
        targetBranch
        createdAt
      }
    }
  }
}`,
		"variables": map[string]any{
			"fullPath": projectFullPath,
		},
	}

	bodyBytes, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal target branch rules query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.graphqlURL(), bytes.NewBuffer(bodyBytes))
	if err != nil {
		return nil, err
	}
	s.setAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("graphql target branch rules query returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var res struct {
		Data struct {
			Project *struct {
				ID                string `json:"id"`
				TargetBranchRules struct {
					Nodes []TargetBranchRule `json:"nodes"`
				} `json:"targetBranchRules"`
			} `json:"project"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("failed to decode target branch rules query response: %w", err)
	}

	if len(res.Errors) > 0 {
		return nil, fmt.Errorf("graphql target branch rules query error: %s", res.Errors[0].Message)
	}

	if res.Data.Project == nil {
		return nil, fmt.Errorf("project not found: %s", projectFullPath)
	}

	return res.Data.Project.TargetBranchRules.Nodes, nil
}

func formatProjectGID(id any) string {
	switch v := id.(type) {
	case int:
		return fmt.Sprintf("gid://gitlab/Project/%d", v)
	case int64:
		return fmt.Sprintf("gid://gitlab/Project/%d", v)
	case string:
		if strings.HasPrefix(v, "gid://gitlab/Project/") {
			return v
		}
		if _, err := strconv.Atoi(v); err == nil {
			return fmt.Sprintf("gid://gitlab/Project/%s", v)
		}
		return v
	default:
		return fmt.Sprintf("gid://gitlab/Project/%v", v)
	}
}

func (s *defaultTargetBranchRulesService) CreateTargetBranchRule(ctx context.Context, projectID any, name, targetBranch string) (*TargetBranchRule, error) {
	gid := formatProjectGID(projectID)
	mutation := map[string]any{
		"query": `mutation createTargetBranchRule($input: ProjectTargetBranchRuleCreateInput!) {
  projectTargetBranchRuleCreate(input: $input) {
    errors
    targetBranchRule {
      id
      name
      targetBranch
    }
  }
}`,
		"variables": map[string]any{
			"input": map[string]any{
				"projectId":    gid,
				"name":         name,
				"targetBranch": targetBranch,
			},
		},
	}

	bodyBytes, err := json.Marshal(mutation)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal create target branch rule mutation: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.graphqlURL(), bytes.NewBuffer(bodyBytes))
	if err != nil {
		return nil, err
	}
	s.setAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("graphql create target branch rule mutation returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var res struct {
		Data struct {
			ProjectTargetBranchRuleCreate struct {
				Errors           []string          `json:"errors"`
				TargetBranchRule *TargetBranchRule `json:"targetBranchRule"`
			} `json:"projectTargetBranchRuleCreate"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("failed to decode create target branch rule response: %w", err)
	}

	if len(res.Errors) > 0 {
		return nil, fmt.Errorf("graphql create target branch rule error: %s", res.Errors[0].Message)
	}

	if len(res.Data.ProjectTargetBranchRuleCreate.Errors) > 0 {
		return nil, fmt.Errorf("create target branch rule error: %s", res.Data.ProjectTargetBranchRuleCreate.Errors[0])
	}

	return res.Data.ProjectTargetBranchRuleCreate.TargetBranchRule, nil
}

func (s *defaultTargetBranchRulesService) DestroyTargetBranchRule(ctx context.Context, ruleID string) error {
	mutation := map[string]any{
		"query": `mutation destroyTargetBranchRule($input: ProjectTargetBranchRuleDestroyInput!) {
  projectTargetBranchRuleDestroy(input: $input) {
    errors
  }
}`,
		"variables": map[string]any{
			"input": map[string]any{
				"id": ruleID,
			},
		},
	}

	bodyBytes, err := json.Marshal(mutation)
	if err != nil {
		return fmt.Errorf("failed to marshal destroy target branch rule mutation: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.graphqlURL(), bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}
	s.setAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("graphql destroy target branch rule mutation returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var res struct {
		Data struct {
			ProjectTargetBranchRuleDestroy struct {
				Errors []string `json:"errors"`
			} `json:"projectTargetBranchRuleDestroy"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return fmt.Errorf("failed to decode destroy target branch rule response: %w", err)
	}

	if len(res.Errors) > 0 {
		return fmt.Errorf("graphql destroy target branch rule error: %s", res.Errors[0].Message)
	}

	if len(res.Data.ProjectTargetBranchRuleDestroy.Errors) > 0 {
		return fmt.Errorf("destroy target branch rule error: %s", res.Data.ProjectTargetBranchRuleDestroy.Errors[0])
	}

	return nil
}

func (s *defaultTargetBranchRulesService) graphqlURL() string {
	u := strings.TrimSuffix(s.baseURL, "/")
	u = strings.TrimSuffix(u, "/api/v4")
	return u + "/api/graphql"
}

func (s *defaultTargetBranchRulesService) setAuthHeader(req *http.Request) {
	switch s.tokenType {
	case TokenTypeOAuth:
		req.Header.Set("Authorization", "Bearer "+s.token)
	case TokenTypeJob:
		req.Header.Set("JOB-TOKEN", s.token)
	case TokenTypePrivate:
		fallthrough
	default:
		req.Header.Set("PRIVATE-TOKEN", s.token)
	}
}
