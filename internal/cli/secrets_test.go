package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secretRefPolicy = `version: "v1"
settings:
  gitlab:
    token: aws-secrets://prod/gitlab#token
targets:
  group_selector:
    group_paths_include: [platform]
policies:
  variables:
    - key: NPM_TOKEN
      value: aws-ssm:///ci/npm
      masked: true
`

func writeSecretRefPolicy(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(p, []byte(secretRefPolicy), 0o600))
	return p
}

func TestValidate_ListsSecretReferencesWithoutFetching(t *testing.T) {
	stdout, stderr, err := executeCommand(context.Background(), "validate", "-c", writeSecretRefPolicy(t), "--json")
	require.NoError(t, err, "stderr: %s", stderr)
	var out ValidateJSONOutput
	require.NoError(t, json.Unmarshal([]byte(stdout), &out))
	assert.True(t, out.Valid)
	require.Len(t, out.SecretReferences, 2)
	assert.Equal(t, "settings.gitlab.token", out.SecretReferences[0].Field)
	assert.Equal(t, "aws-secrets://prod/gitlab#token", out.SecretReferences[0].Reference)
}

func TestSecretReferences_RequireEnterpriseLicence(t *testing.T) {
	t.Setenv("DIVMORA_LICENSE_KEY", "")
	t.Setenv("DIVMORA_LICENSE_FILE", "")
	t.Setenv("HOME", t.TempDir())
	path := writeSecretRefPolicy(t)

	_, _, err := executeCommand(context.Background(), "validate", "-c", path, "--resolve-secrets", "--quiet")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secrets.external")

	_, _, err = executeCommand(context.Background(), "run", "-c", path, "--dry-run")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secrets.external")
}
