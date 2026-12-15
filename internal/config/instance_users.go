package config

import (
	"fmt"
	"strings"
)

// InstanceUsersConfig configures the read-only instance_users audit
// module, which reviews the instance's administrators, external users and
// users without two-factor authentication. It needs an administrator token
// on a self-managed (or Dedicated) instance. No reconciler applies it.
type InstanceUsersConfig struct {
	// AllowedAdmins lists the usernames (or numeric user IDs) that may be
	// instance administrators. When set, any other administrator is
	// reported. Matching ignores case and a leading "@".
	AllowedAdmins []string `yaml:"allowed_admins,omitempty" json:"allowed_admins,omitempty"`

	// RequireTwoFactor reports active users and administrators without
	// two-factor authentication. Defaults to true. Set it to false where
	// people sign in through an identity provider that enforces 2FA, since
	// GitLab then shows two_factor_enabled: false for everyone.
	RequireTwoFactor *bool `yaml:"require_two_factor,omitempty" json:"require_two_factor,omitempty"`
}

// TwoFactorRequired reports whether the 2FA check is on (the default).
func (c *InstanceUsersConfig) TwoFactorRequired() bool {
	return c == nil || c.RequireTwoFactor == nil || *c.RequireTwoFactor
}

// AllowsAdmin reports whether the policy lists the administrator by
// username or ID. It is true for everyone when allowed_admins is empty.
func (c *InstanceUsersConfig) AllowsAdmin(username, id string) bool {
	if c == nil || len(c.AllowedAdmins) == 0 {
		return true
	}
	for _, a := range c.AllowedAdmins {
		a = strings.TrimPrefix(strings.TrimSpace(a), "@")
		if strings.EqualFold(a, username) || (id != "" && a == id) {
			return true
		}
	}
	return false
}

func validateInstanceUsers(c *InstanceUsersConfig, prefix string, errs *ValidationErrors) {
	if c == nil {
		return
	}
	seen := map[string]bool{}
	for i, a := range c.AllowedAdmins {
		name := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "@"))
		field := fmt.Sprintf("%s.allowed_admins[%d]", prefix, i)
		switch {
		case name == "":
			*errs = append(*errs, ValidationError{Field: field, Message: "must not be empty", Value: a})
		case seen[name]:
			*errs = append(*errs, ValidationError{Field: field, Message: fmt.Sprintf("duplicate administrator '%s'", a), Value: a})
		}
		seen[name] = true
	}
}
