package license

import (
	"fmt"
	"strings"

	liblicense "github.com/divmora/license-go/pkg/license"
)

// FreeTierMaxProjects defines the maximum number of cumulative managed GitLab projects
// permitted in production environments free of charge under the Business Source License 1.1.
const FreeTierMaxProjects = 25

// FeatureMultiInstance is the feature required to govern or audit more than
// one GitLab instance in a single run (Enterprise).
const FeatureMultiInstance = "platform.multi_instance"

// FeatureWebhookReceiver is the feature required to run the GitLab system
// hook / webhook receiver (`serve`, or GitLab events on the Lambda API
// Gateway path) and the event-scoped runs it starts (Enterprise).
const FeatureWebhookReceiver = "runtime.webhook_receiver"

// FeatureExternalSecrets is the feature required to resolve secret
// references (aws-secrets://, aws-ssm://, vault://) in policy fields
// (Enterprise).
const FeatureExternalSecrets = "secrets.external"

// DefaultGracePeriodDays defines the default grace period duration (in days) after license
// expiration during which warning notices are emitted before hard-blocking execution.
const DefaultGracePeriodDays = 14

// Customer encapsulates customer identification metadata within a license token.
type Customer = liblicense.Customer

// Claims encapsulates the canonical cryptographic claims embedded in a signed license token.
type Claims = liblicense.Claims

// Scope defines operational boundaries restricting where and on what infrastructure the license is authorized.
type Scope = liblicense.Scope

// VerificationResult encapsulates verified license claims alongside explicit grace period dynamics.
type VerificationResult = liblicense.VerificationResult

// ValidationStatus represents the outcome of validating a license token against the current environment.
type ValidationStatus struct {
	// Valid indicates whether the cryptographic signature is authentic and the license has not expired past grace period.
	Valid bool `json:"valid"`

	// InGracePeriod indicates whether the license is past its ExpiresAt date but within its grace period window.
	InGracePeriod bool `json:"in_grace_period"`

	// DaysRemaining indicates the number of days until ExpiresAt (positive) or days remaining in grace period (negative).
	DaysRemaining int `json:"days_remaining"`

	// Message contains a human-readable diagnostic description of the license status.
	Message string `json:"message"`

	// Claims contains the verified license claims.
	Claims *Claims `json:"claims,omitempty"`
}

// GetClaimsPlan returns the subscription plan/tier from Claims.
func GetClaimsPlan(c *Claims) string {
	if c == nil || c.Plan == "" {
		return "community"
	}
	return c.Plan
}

// GetClaimsMaxProjects returns the max projects limit from Claims, or 0 if unlimited.
func GetClaimsMaxProjects(c *Claims) int {
	if c == nil {
		return 0
	}
	if lim, ok := c.GetLimit("max_projects"); ok && lim > 0 {
		return int(lim)
	}
	return 0
}

// ExtractHost normalizes a GitLab Base URL or hostname string into a lowercase host string.
func ExtractHost(rawURL string) string {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return "gitlab.com"
	}
	return liblicense.NormalizeHost(raw)
}

// Plan names issued by the Divmora license portal for GitLab Fleet Governor.
const (
	PlanPro        = "pro"
	PlanEnterprise = "enterprise"
	// PlanAudit is the time-limited Audit Edition: the compliance audit suite
	// and its reports only. It never unlocks mutating governance features.
	PlanAudit = "audit"
	// PlanTrial is a time-limited evaluation with every Enterprise feature.
	PlanTrial = "trial"
)

// FeatureAuditDriftPrefix prefixes a governance feature to entitle checking
// that policy section in the read-only policy_drift audit without entitling
// the mutating governance feature itself (e.g. "audit.drift.governance.runners").
// "audit.*" matches every such feature.
const FeatureAuditDriftPrefix = "audit.drift."

// DefaultTierFeatures defines the first-class entitlement matrix mapping commercial plans
// ("pro", "enterprise", "audit", "trial") to feature flags for GitLab Fleet Governor.
var DefaultTierFeatures = liblicense.TierFeatures{
	PlanPro: {
		"governance.push_rules",
		"governance.protected_branches",
		"governance.project_settings",
		"governance.members",
		"governance.variables",
		"governance.approval_rules",
		"governance.target_branch_rules",
		"governance.runners",
		"governance.webhooks",
		"governance.pipeline_retention",
		"governance.protected_environments",
		"governance.protected_tags",
		"governance.group_settings",
		"governance.job_token_scope",
		"governance.secret_push_protection",
		"governance.deploy_keys",
		"governance.deploy_tokens",
		"governance.labels",
		"notify.*",
		"report.*",
	},
	PlanEnterprise: {
		"*",
	},
	PlanAudit: {
		"audit.*",
		"report.*",
	},
	PlanTrial: {
		"*",
	},
}

// IsCommunityFeature reports whether a feature belongs to the free Community Tier.
// Community features are inherently free and unencumbered; they completely bypass
// all license verification and feature assertion functions.
func IsCommunityFeature(feature string) bool {
	switch strings.TrimSpace(strings.ToLower(feature)) {
	case "governance.push_rules",
		"governance.protected_branches",
		"governance.branch_merges",
		"governance.project_settings",
		"governance.members",
		"governance.variables",
		"report.table", "report.json", "report.csv", "report.markdown", "report.summary",
		"report.*":
		return true
	default:
		return false
	}
}

// RequiredTierForFeature returns the minimum subscription tier ("community", "pro", or "enterprise")
// required to unlock the specified feature.
func RequiredTierForFeature(feature string) string {
	if IsCommunityFeature(feature) {
		return "community"
	}
	switch strings.TrimSpace(strings.ToLower(feature)) {
	case "governance.approval_rules",
		"governance.target_branch_rules",
		"governance.runners",
		"governance.webhooks",
		"governance.pipeline_retention",
		"governance.protected_environments",
		"governance.protected_tags",
		"governance.group_settings",
		"governance.job_token_scope",
		"governance.secret_push_protection",
		"governance.deploy_keys",
		"governance.deploy_tokens",
		"governance.labels":
		return "pro"
	}
	if strings.HasPrefix(strings.TrimSpace(strings.ToLower(feature)), "notify.") {
		return "pro"
	}
	return "enterprise"
}

// AssertFeature checks if a feature is authorized.
// If the feature belongs to the Community Tier, it returns nil immediately without invoking
// any license verification functions.
// Otherwise, it verifies that valid commercial claims are present and that the active plan tier
// or explicit feature grants entitle the feature.
func AssertFeature(status *ValidationStatus, feature string) error {
	if IsCommunityFeature(feature) {
		return nil
	}
	tierReq := RequiredTierForFeature(feature)
	if status == nil || status.Claims == nil {
		return fmt.Errorf("COMMERCIAL LICENSE REQUIRED: Feature %q requires a commercial %s or higher subscription. Visit https://divmora.com or contact licensing@divmora.com",
			feature, strings.ToUpper(tierReq))
	}
	if err := status.Claims.AssertFeature(feature); err != nil {
		return fmt.Errorf("FEATURE NOT ENTITLED: Feature %q is not authorized under your current license plan %q (%w). Please upgrade to %s at https://divmora.com or contact licensing@divmora.com",
			feature, status.Claims.Plan, err, strings.ToUpper(tierReq))
	}
	return nil
}

// AuditDriftEntitled reports whether the policy_drift audit may check the
// policy section gated by the given governance feature: either the feature
// itself is entitled, or the licence entitles auditing it read-only
// (FeatureAuditDriftPrefix + feature, which "audit.*" covers).
func AuditDriftEntitled(status *ValidationStatus, feature string) bool {
	return AssertFeature(status, feature) == nil || AssertFeature(status, FeatureAuditDriftPrefix+feature) == nil
}

// AssertFeature checks if a feature is authorized on this ValidationStatus instance.
func (v *ValidationStatus) AssertFeature(feature string) error {
	return AssertFeature(v, feature)
}
