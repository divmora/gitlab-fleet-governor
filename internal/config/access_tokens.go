package config

import "fmt"

// AccessTokensConfig sets the rules the read-only access_tokens audit
// module checks personal, project and group access tokens against. Tokens
// are never created, changed or revoked.
type AccessTokensConfig struct {
	// AllowedScopes lists the scopes tokens may have. A token with any
	// other scope is reported as HIGH. Without it, tokens with api or write
	// scopes are reported as MEDIUM.
	AllowedScopes []string `yaml:"allowed_scopes,omitempty" json:"allowed_scopes,omitempty"`

	// RequireExpiresAt reports tokens without an expiry date. Defaults to
	// true; set false to stop reporting them.
	RequireExpiresAt *bool `yaml:"require_expires_at,omitempty" json:"require_expires_at,omitempty"`

	// MaxExpirationDays reports tokens that expire more than this many days
	// from now.
	MaxExpirationDays *int `yaml:"max_expiration_days,omitempty" json:"max_expiration_days,omitempty"`

	// MaxUnusedDays reports tokens not used for this many days, and tokens
	// never used that are older than that. Defaults to 90; 0 turns the
	// check off.
	MaxUnusedDays *int `yaml:"max_unused_days,omitempty" json:"max_unused_days,omitempty"`

	// ExpiringWithinDays reports tokens that expire within this many days.
	// Defaults to 14; 0 turns the check off.
	ExpiringWithinDays *int `yaml:"expiring_within_days,omitempty" json:"expiring_within_days,omitempty"`
}

// AccessTokenScopes are the scopes GitLab accepts for personal, project and
// group access tokens.
var AccessTokenScopes = map[string]bool{
	"api":                    true,
	"read_api":               true,
	"read_user":              true,
	"read_repository":        true,
	"write_repository":       true,
	"read_registry":          true,
	"write_registry":         true,
	"read_virtual_registry":  true,
	"write_virtual_registry": true,
	"create_runner":          true,
	"manage_runner":          true,
	"k8s_proxy":              true,
	"ai_features":            true,
	"self_rotate":            true,
	"read_service_ping":      true,
	"sudo":                   true,
	"admin_mode":             true,
}

func validateAccessTokens(a *AccessTokensConfig, prefix string, errs *ValidationErrors) {
	if a == nil {
		return
	}
	add := func(field, msg string, value any) {
		*errs = append(*errs, ValidationError{Field: prefix + "." + field, Message: msg, Value: value})
	}
	for i, s := range a.AllowedScopes {
		if !AccessTokenScopes[s] {
			add(fmt.Sprintf("allowed_scopes[%d]", i), "unknown access token scope", s)
		}
	}
	if a.MaxExpirationDays != nil && *a.MaxExpirationDays <= 0 {
		add("max_expiration_days", "must be at least 1", *a.MaxExpirationDays)
	}
	if a.MaxUnusedDays != nil && *a.MaxUnusedDays < 0 {
		add("max_unused_days", "must be 0 or more", *a.MaxUnusedDays)
	}
	if a.ExpiringWithinDays != nil && *a.ExpiringWithinDays < 0 {
		add("expiring_within_days", "must be 0 or more", *a.ExpiringWithinDays)
	}
}
