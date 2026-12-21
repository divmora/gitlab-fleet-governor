package gitlab

import (
	"context"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

// GitLabClient is the top-level interface unifying all GitLab governance sub-services.
type GitLabClient interface {
	Projects() ProjectsService
	Groups() GroupsService
	ProtectedBranches() ProtectedBranchesService
	ProtectedTags() ProtectedTagsService
	PushRules() PushRulesService
	ApprovalRules() ApprovalRulesService
	Variables() VariablesService
	Runners() RunnersService
	Compliance() ComplianceService
	Webhooks() WebhooksService
	Members() MembersService
	Users() UsersService
	ProtectedEnvironments() ProtectedEnvironmentsService
	Environments() EnvironmentsService
	Pipelines() PipelinesService
	TargetBranchRules() TargetBranchRulesService
	RepositoryFiles() RepositoryFilesService
	Branches() BranchesService
	MergeRequests() MergeRequestsService
	JobTokenScope() JobTokenScopeService
	SecuritySettings() SecuritySettingsService
	DeployKeys() DeployKeysService
	DeployTokens() DeployTokensService
	Labels() LabelsService
	GroupLabels() GroupLabelsService
	Issues() IssuesService
	ProjectAccessTokens() ProjectAccessTokensService
	GroupAccessTokens() GroupAccessTokensService
	PersonalAccessTokens() PersonalAccessTokensService

	// BaseURL returns the configured base URL for the client.
	BaseURL() string

	// RawClient returns the underlying SDK client if direct access is required.
	RawClient() *gitlab.Client

	// ServerTime returns the most recently observed authoritative timestamp parsed from
	// the GitLab server's HTTP Date response header. Returns a zero time.Time if no responses
	// have been observed yet.
	ServerTime() time.Time
}

// ProjectsService abstracts project retrieval, editing, and listing.
type ProjectsService interface {
	GetProject(pid any, opt *gitlab.GetProjectOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Project, *gitlab.Response, error)
	EditProject(pid any, opt *gitlab.EditProjectOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Project, *gitlab.Response, error)
	ListProjects(opt *gitlab.ListProjectsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Project, *gitlab.Response, error)
	GetProjectPipelineRetention(pid any, options ...gitlab.RequestOptionFunc) (int, *gitlab.Response, error)
	SetProjectPipelineRetention(pid any, seconds int, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
}

// GroupsService abstracts group retrieval, subgroup traversal, and group project queries.
type GroupsService interface {
	GetGroup(gid any, opt *gitlab.GetGroupOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Group, *gitlab.Response, error)
	ListSubgroups(gid any, opt *gitlab.ListSubGroupsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Group, *gitlab.Response, error)
	ListGroupProjects(gid any, opt *gitlab.ListGroupProjectsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Project, *gitlab.Response, error)
	UpdateGroup(gid any, opt *gitlab.UpdateGroupOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Group, *gitlab.Response, error)
}

// ProtectedBranchesService abstracts project branch protection rules.
type ProtectedBranchesService interface {
	ListProtectedBranches(pid any, opt *gitlab.ListProtectedBranchesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProtectedBranch, *gitlab.Response, error)
	ProtectRepositoryBranches(pid any, opt *gitlab.ProtectRepositoryBranchesOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedBranch, *gitlab.Response, error)
	UnprotectRepositoryBranches(pid any, branch string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
	UpdateProtectedBranch(pid any, branch string, opt *gitlab.UpdateProtectedBranchOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedBranch, *gitlab.Response, error)
}

// ProtectedTagsService abstracts project tag protection rules.
type ProtectedTagsService interface {
	ListProtectedTags(pid any, opt *gitlab.ListProtectedTagsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProtectedTag, *gitlab.Response, error)
	GetProtectedTag(pid any, tag string, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedTag, *gitlab.Response, error)
	ProtectRepositoryTags(pid any, opt *gitlab.ProtectRepositoryTagsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedTag, *gitlab.Response, error)
	UnprotectRepositoryTags(pid any, tag string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
}

// ProtectedEnvironmentsService abstracts project protected environments.
type ProtectedEnvironmentsService interface {
	ListProtectedEnvironments(pid any, opt *gitlab.ListProtectedEnvironmentsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProtectedEnvironment, *gitlab.Response, error)
	GetProtectedEnvironment(pid any, environment string, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedEnvironment, *gitlab.Response, error)
	ProtectRepositoryEnvironments(pid any, opt *gitlab.ProtectRepositoryEnvironmentsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedEnvironment, *gitlab.Response, error)
	UnprotectEnvironment(pid any, environment string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
	UpdateProtectedEnvironments(pid any, environment string, opt *gitlab.UpdateProtectedEnvironmentsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProtectedEnvironment, *gitlab.Response, error)
}

// EnvironmentsService abstracts project deployment environments.
type EnvironmentsService interface {
	ListEnvironments(pid any, opt *gitlab.ListEnvironmentsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Environment, *gitlab.Response, error)
}

// PushRulesService abstracts project-level and group-level push rules.
type PushRulesService interface {
	GetProjectPushRule(pid any, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectPushRules, *gitlab.Response, error)
	AddProjectPushRule(pid any, opt *gitlab.AddProjectPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectPushRules, *gitlab.Response, error)
	EditProjectPushRule(pid any, opt *gitlab.EditProjectPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectPushRules, *gitlab.Response, error)
	GetGroupPushRule(gid any, options ...gitlab.RequestOptionFunc) (*gitlab.GroupPushRules, *gitlab.Response, error)
	AddGroupPushRule(gid any, opt *gitlab.AddGroupPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupPushRules, *gitlab.Response, error)
	EditGroupPushRule(gid any, opt *gitlab.EditGroupPushRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupPushRules, *gitlab.Response, error)
}

// ApprovalRulesService abstracts project merge request approval configuration and named rules.
type ApprovalRulesService interface {
	GetApprovalConfiguration(pid any, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovals, *gitlab.Response, error)
	ChangeApprovalConfiguration(pid any, opt *gitlab.ChangeApprovalConfigurationOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovals, *gitlab.Response, error)
	GetProjectApprovalRules(pid any, opt *gitlab.GetProjectApprovalRulesListsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectApprovalRule, *gitlab.Response, error)
	CreateProjectApprovalRule(pid any, opt *gitlab.CreateProjectLevelRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovalRule, *gitlab.Response, error)
	UpdateProjectApprovalRule(pid any, rule int64, opt *gitlab.UpdateProjectLevelRuleOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectApprovalRule, *gitlab.Response, error)
	DeleteProjectApprovalRule(pid any, rule int64, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
}

// VariablesService abstracts CI/CD project and group variable operations.
type VariablesService interface {
	ListProjectVariables(pid any, opt *gitlab.ListProjectVariablesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectVariable, *gitlab.Response, error)
	CreateProjectVariable(pid any, opt *gitlab.CreateProjectVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectVariable, *gitlab.Response, error)
	UpdateProjectVariable(pid any, key string, opt *gitlab.UpdateProjectVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectVariable, *gitlab.Response, error)
	RemoveProjectVariable(pid any, key string, opt *gitlab.RemoveProjectVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
	ListGroupVariables(gid any, opt *gitlab.ListGroupVariablesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.GroupVariable, *gitlab.Response, error)
	CreateGroupVariable(gid any, opt *gitlab.CreateGroupVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupVariable, *gitlab.Response, error)
	UpdateGroupVariable(gid any, key string, opt *gitlab.UpdateGroupVariableOptions, options ...gitlab.RequestOptionFunc) (*gitlab.GroupVariable, *gitlab.Response, error)
	RemoveGroupVariable(gid any, key string, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
}

// RunnersService abstracts CI/CD runner inspection and management.
type RunnersService interface {
	ListProjectRunners(pid any, opt *gitlab.ListProjectRunnersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Runner, *gitlab.Response, error)
	ListGroupsRunners(gid any, opt *gitlab.ListGroupsRunnersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.Runner, *gitlab.Response, error)
	GetRunnerDetails(rid any, options ...gitlab.RequestOptionFunc) (*gitlab.RunnerDetails, *gitlab.Response, error)
	UpdateRunnerDetails(rid any, opt *gitlab.UpdateRunnerDetailsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.RunnerDetails, *gitlab.Response, error)
}

// ComplianceFramework represents a compliance framework descriptor.
type ComplianceFramework struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Color       string `json:"color,omitempty"`
	Default     bool   `json:"default,omitempty"`
}

// ComplianceService abstracts compliance framework label queries and assignments.
type ComplianceService interface {
	GetProjectComplianceFrameworks(ctx context.Context, projectID int64) ([]ComplianceFramework, error)
	SetProjectComplianceFramework(ctx context.Context, projectID int64, frameworkID string) error
	RemoveProjectComplianceFramework(ctx context.Context, projectID int64, frameworkID string) error
}

// WebhooksService abstracts project webhook integrations.
type WebhooksService interface {
	ListProjectHooks(pid any, opt *gitlab.ListProjectHooksOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectHook, *gitlab.Response, error)
	AddProjectHook(pid any, opt *gitlab.AddProjectHookOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectHook, *gitlab.Response, error)
	EditProjectHook(pid any, hook int64, opt *gitlab.EditProjectHookOptions, options ...gitlab.RequestOptionFunc) (*gitlab.ProjectHook, *gitlab.Response, error)
	DeleteProjectHook(pid any, hook int64, options ...gitlab.RequestOptionFunc) (*gitlab.Response, error)
}

// MembersService abstracts project and group member lists.
type MembersService interface {
	ListProjectMembers(pid any, opt *gitlab.ListProjectMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectMember, *gitlab.Response, error)
	ListAllProjectMembers(pid any, opt *gitlab.ListProjectMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.ProjectMember, *gitlab.Response, error)
	ListGroupMembers(gid any, opt *gitlab.ListGroupMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.GroupMember, *gitlab.Response, error)
	ListAllGroupMembers(gid any, opt *gitlab.ListGroupMembersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.GroupMember, *gitlab.Response, error)
}

// UsersService abstracts user lookup operations.
type UsersService interface {
	CurrentUser(options ...gitlab.RequestOptionFunc) (*gitlab.User, *gitlab.Response, error)
	ListUsers(opt *gitlab.ListUsersOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.User, *gitlab.Response, error)
	GetUser(user int64, opt *gitlab.GetUserOptions, options ...gitlab.RequestOptionFunc) (*gitlab.User, *gitlab.Response, error)
}

// PipelinesService abstracts project pipeline queries.
type PipelinesService interface {
	ListProjectPipelines(pid any, opt *gitlab.ListProjectPipelinesOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.PipelineInfo, *gitlab.Response, error)
}

// TargetBranchRule represents a GitLab MR target branch rule entity from GraphQL.
type TargetBranchRule struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	TargetBranch string    `json:"targetBranch"`
	CreatedAt    time.Time `json:"createdAt,omitempty"`
}

// TargetBranchRulesService abstracts GraphQL operations for project target branch rules.
type TargetBranchRulesService interface {
	GetTargetBranchRules(ctx context.Context, projectFullPath string) ([]TargetBranchRule, error)
	CreateTargetBranchRule(ctx context.Context, projectID any, name, targetBranch string) (*TargetBranchRule, error)
	DestroyTargetBranchRule(ctx context.Context, ruleID string) error
}

// RepositoryFilesService abstracts repository file retrieval, creation, and updates.
type RepositoryFilesService interface {
	GetFile(pid any, fileName string, opt *gitlab.GetFileOptions, options ...gitlab.RequestOptionFunc) (*gitlab.File, *gitlab.Response, error)
	GetRawFile(pid any, fileName string, opt *gitlab.GetRawFileOptions, options ...gitlab.RequestOptionFunc) ([]byte, *gitlab.Response, error)
	CreateFile(pid any, fileName string, opt *gitlab.CreateFileOptions, options ...gitlab.RequestOptionFunc) (*gitlab.FileInfo, *gitlab.Response, error)
	UpdateFile(pid any, fileName string, opt *gitlab.UpdateFileOptions, options ...gitlab.RequestOptionFunc) (*gitlab.FileInfo, *gitlab.Response, error)
}

// BranchesService abstracts Git branch inspection and creation operations.
type BranchesService interface {
	GetBranch(pid any, branch string, options ...gitlab.RequestOptionFunc) (*gitlab.Branch, *gitlab.Response, error)
	CreateBranch(pid any, opt *gitlab.CreateBranchOptions, options ...gitlab.RequestOptionFunc) (*gitlab.Branch, *gitlab.Response, error)
}

// MergeRequestsService abstracts merge request creation, listing, inspection, and auto-merge operations.
type MergeRequestsService interface {
	ListProjectMergeRequests(pid any, opt *gitlab.ListProjectMergeRequestsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.BasicMergeRequest, *gitlab.Response, error)
	ListGroupMergeRequests(gid any, opt *gitlab.ListGroupMergeRequestsOptions, options ...gitlab.RequestOptionFunc) ([]*gitlab.BasicMergeRequest, *gitlab.Response, error)
	GetMergeRequest(pid any, mr int64, opt *gitlab.GetMergeRequestsOptions, options ...gitlab.RequestOptionFunc) (*gitlab.MergeRequest, *gitlab.Response, error)
	CreateMergeRequest(pid any, opt *gitlab.CreateMergeRequestOptions, options ...gitlab.RequestOptionFunc) (*gitlab.MergeRequest, *gitlab.Response, error)
	AcceptMergeRequest(pid any, mr int64, opt *gitlab.AcceptMergeRequestOptions, options ...gitlab.RequestOptionFunc) (*gitlab.MergeRequest, *gitlab.Response, error)
}

// JobTokenScopeService manages a project's CI/CD job token access settings
// and inbound allowlist.
type JobTokenScopeService = gitlab.JobTokenScopeServiceInterface

// SecuritySettingsService reads and updates project security settings such
// as secret push protection.
type SecuritySettingsService = gitlab.ProjectSecuritySettingsServiceInterface

// DeployKeysService manages project deploy keys.
type DeployKeysService = gitlab.DeployKeysServiceInterface

// DeployTokensService manages project and group deploy tokens.
type DeployTokensService = gitlab.DeployTokensServiceInterface

// ProjectAccessTokensService reads project access tokens.
type ProjectAccessTokensService = gitlab.ProjectAccessTokensServiceInterface

// GroupAccessTokensService reads group access tokens.
type GroupAccessTokensService = gitlab.GroupAccessTokensServiceInterface

// PersonalAccessTokensService reads personal access tokens.
type PersonalAccessTokensService = gitlab.PersonalAccessTokensServiceInterface

// LabelsService manages project labels.
type LabelsService = gitlab.LabelsServiceInterface

// GroupLabelsService manages group labels.
type GroupLabelsService = gitlab.GroupLabelsServiceInterface

// IssuesService lists project and group issues (used to count label usage).
type IssuesService = gitlab.IssuesServiceInterface
