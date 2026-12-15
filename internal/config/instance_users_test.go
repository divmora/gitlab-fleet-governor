package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstanceUsersConfig(t *testing.T) {
	var none *InstanceUsersConfig
	assert.True(t, none.TwoFactorRequired(), "2FA check is on by default")
	assert.True(t, none.AllowsAdmin("anyone", "1"), "no allowed_admins allows every admin")

	off := false
	c := &InstanceUsersConfig{AllowedAdmins: []string{"@Alice", "42"}, RequireTwoFactor: &off}
	assert.False(t, c.TwoFactorRequired())
	assert.True(t, c.AllowsAdmin("alice", "7"))
	assert.True(t, c.AllowsAdmin("bob", "42"))
	assert.False(t, c.AllowsAdmin("bob", "7"))
}

func TestInstanceUsersValidation(t *testing.T) {
	cfg := &PolicyConfig{Version: "v1", Policies: PoliciesConfig{InstanceUsers: &InstanceUsersConfig{AllowedAdmins: []string{"alice", " ", "@Alice"}}}}
	err := Validate(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "policies.instance_users.allowed_admins[1]")
	assert.Contains(t, err.Error(), "duplicate administrator '@Alice'")

	cfg.Policies.InstanceUsers.AllowedAdmins = []string{"alice", "bob"}
	require.NoError(t, Validate(cfg))
}
