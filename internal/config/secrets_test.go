package config_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
)

const secretPolicy = `
version: "v1"
settings:
  license:
    key: aws-ssm:///glfg/license
  notifications:
    google_chat:
      webhook_url: aws-secrets://prod/chat
instances:
  - name: saas
    base_url: https://gitlab.com/api/v4
    token: aws-secrets://prod/gitlab#saas_token
    policies:
      variables:
        - key: DEPLOY_KEY
          value: aws-secrets://prod/ci#deploy
          masked: true
  - name: self-managed
    base_url: https://gitlab.example.com/api/v4
    token: aws-secrets://prod/gitlab#token
policies:
  variables:
    - key: NPM_TOKEN
      value: aws-secrets://prod/ci#npm
      masked: true
    - key: PLAIN
      value: not-a-reference
  webhooks:
    - url: https://hooks.example.com/gitlab
      push_events: true
      secret_token: aws-ssm:///glfg/hook
`

// fakeStore returns a resolver over in-memory secrets, counting fetches
// and recording the order in which secrets were fetched.
func fakeStore(order *[]string) *secrets.Resolver {
	data := map[string]string{
		"aws-secrets://prod/gitlab": `{"token":"glpat-top-level-token","saas_token":"glpat-saas-instance-token"}`,
		"aws-secrets://prod/chat":   "https://chat.googleapis.com/v1/spaces/AAA/messages?key=k&token=t",
		"aws-secrets://prod/ci":     `{"npm":"npm_0123456789abcdef","deploy":"deploy-0123456789"}`,
		"aws-ssm:///glfg/license":   "LICENSE-FROM-SSM",
		"aws-ssm:///glfg/hook":      "hook-secret-0123456789",
	}
	backend := func(context.Context) (secrets.Backend, error) {
		return secrets.BackendFunc(func(_ context.Context, ref secrets.Ref) (string, error) {
			*order = append(*order, ref.Source())
			v, ok := data[ref.Source()]
			if !ok {
				return "", errors.New("ResourceNotFoundException")
			}
			return v, nil
		}), nil
	}
	return secrets.NewResolver(map[string]secrets.Factory{
		secrets.SchemeAWSSecretsManager: backend,
		secrets.SchemeAWSSSM:            backend,
	})
}

func loadSecretPolicy(t *testing.T) *config.PolicyConfig {
	t.Helper()
	cfg, _, err := config.LoadInline(context.Background(), []byte(secretPolicy), "test")
	require.NoError(t, err, "references must pass offline validation")
	return cfg
}

func TestSecretReferences_ListsCoveredFields(t *testing.T) {
	cfg := loadSecretPolicy(t)
	var fields []string
	for _, r := range cfg.SecretReferences() {
		fields = append(fields, r.Field)
	}
	assert.ElementsMatch(t, []string{
		"settings.license.key",
		"settings.notifications.google_chat.webhook_url",
		"policies.variables[0].value",
		"policies.webhooks[0].secret_token",
		"instances[0].token",
		"instances[0].policies.variables[0].value",
		"instances[1].token",
	}, fields)
}

func TestResolveSecrets_ResolvesAllFieldsAfterGate(t *testing.T) {
	t.Cleanup(secrets.Reset)
	cfg := loadSecretPolicy(t)
	var order []string
	gateCalls := 0
	err := config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{
		Resolver: fakeStore(&order),
		Gate: func(_ context.Context, c *config.PolicyConfig) error {
			gateCalls++
			// The licence key is resolved before the gate, and nothing else.
			assert.Equal(t, "LICENSE-FROM-SSM", c.Settings.License.Key)
			assert.Equal(t, []string{"aws-ssm:///glfg/license"}, order)
			return nil
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, gateCalls)

	assert.Equal(t, "glpat-top-level-token", cfg.Instances[1].Token)
	assert.Equal(t, "glpat-saas-instance-token", cfg.Instances[0].Token)
	assert.Equal(t, "npm_0123456789abcdef", cfg.Policies.Variables[0].Value)
	assert.Equal(t, "not-a-reference", cfg.Policies.Variables[1].Value)
	assert.Equal(t, "hook-secret-0123456789", cfg.Policies.Webhooks[0].SecretToken)
	assert.True(t, strings.HasPrefix(cfg.Settings.Notifications.GoogleChat.WebhookURL, "https://chat.googleapis.com/"))

	// Each secret is fetched once, however many keys are used.
	assert.Len(t, order, 5)
	require.NoError(t, cfg.Validate(), "resolved values must pass validation")

	// Instance override values are resolved before merging.
	runs, err := cfg.InstanceRuns()
	require.NoError(t, err)
	var deploy string
	for _, v := range runs[0].Config.Policies.Variables {
		if v.Key == "DEPLOY_KEY" {
			deploy = v.Value
		}
	}
	assert.Equal(t, "deploy-0123456789", deploy)

	// Resolved values are registered for masking.
	assert.True(t, secrets.IsSecret("glpat-top-level-token"))
	assert.Equal(t, "token ******", secrets.Mask("token glpat-top-level-token"))
	assert.Empty(t, cfg.SecretReferences())
}

func TestResolveSecrets_GateFailureStopsFetching(t *testing.T) {
	t.Cleanup(secrets.Reset)
	cfg := loadSecretPolicy(t)
	var order []string
	err := config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{
		Resolver: fakeStore(&order),
		Gate:     func(context.Context, *config.PolicyConfig) error { return errors.New("not enterprise") },
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), license.FeatureExternalSecrets)
	assert.Equal(t, []string{"aws-ssm:///glfg/license"}, order, "only the licence key may be fetched before the gate")
	assert.Equal(t, "aws-secrets://prod/gitlab#token", cfg.Instances[1].Token)
}

func TestResolveSecrets_NoReferencesNoGate(t *testing.T) {
	cfg := &config.PolicyConfig{}
	cfg.Settings.GitLab.Token = "glpat-plain"
	err := config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{
		Resolver: secrets.NewResolver(map[string]secrets.Factory{}),
		Gate: func(context.Context, *config.PolicyConfig) error {
			t.Fatal("gate must not run without references")
			return nil
		},
	})
	require.NoError(t, err)
}

func TestResolveSecrets_ErrorNamesFieldNotValue(t *testing.T) {
	t.Cleanup(secrets.Reset)
	cfg := &config.PolicyConfig{}
	cfg.Settings.GitLab.Token = "aws-secrets://prod/missing"
	var order []string
	err := config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{
		Resolver: fakeStore(&order),
		Gate:     func(context.Context, *config.PolicyConfig) error { return nil },
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "settings.gitlab.token")
	assert.Contains(t, err.Error(), "aws-secrets://prod/missing")
}

func TestResolveSecrets_Extra(t *testing.T) {
	t.Cleanup(secrets.Reset)
	cfg := &config.PolicyConfig{}
	pass := "aws-ssm:///glfg/hook"
	var order []string
	require.NoError(t, config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{
		Resolver: fakeStore(&order),
		Gate:     func(context.Context, *config.PolicyConfig) error { return nil },
		Extra:    []config.ExtraSecret{{Name: "--smtp-password", Value: &pass}},
	}))
	assert.Equal(t, "hook-secret-0123456789", pass)
}

func TestResolveSecrets_LicenseGate(t *testing.T) {
	t.Setenv("DIVMORA_LICENSE_KEY", "")
	t.Setenv("DIVMORA_LICENSE_FILE", "")
	t.Setenv("HOME", t.TempDir())
	assert.Equal(t, "enterprise", license.RequiredTierForFeature(license.FeatureExternalSecrets))

	cfg := &config.PolicyConfig{}
	cfg.Settings.GitLab.Token = "aws-secrets://prod/gitlab#token"
	cfg.Settings.DryRun = new(true) // no dry-run exemption
	var order []string
	err := config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{Resolver: fakeStore(&order)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "COMMERCIAL LICENSE REQUIRED")
	assert.Empty(t, order)

	license.SetVerificationPublicKey(testutil.GetTestPublicKey())
	defer license.ResetVerificationPublicKey()
	t.Cleanup(secrets.Reset)
	cfg.Settings.License.Key = testutil.CLITestToken
	require.NoError(t, config.ResolveSecrets(context.Background(), cfg, config.SecretOptions{Resolver: fakeStore(&order)}))
	assert.Equal(t, "glpat-top-level-token", cfg.Settings.GitLab.Token)
}

func TestSecretReferences_Validation(t *testing.T) {
	cfg := &config.PolicyConfig{Version: "v1"}
	cfg.SetDefaults()
	cfg.Settings.GitLab.Token = "aws-secrets://#key"
	_, err := cfg.ValidateWithWarnings()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "settings.gitlab.token")

	cfg.Settings.GitLab.Token = "vault://kv/gitlab#token"
	warns, err := cfg.ValidateWithWarnings()
	require.NoError(t, err)
	require.NotEmpty(t, warns)
	assert.Contains(t, warns[len(warns)-1].Message, "cannot resolve vault://")
}

func TestUntrusted_SecretReferencesRejected(t *testing.T) {
	ctx := context.Background()
	doc := []byte(`
version: "v1"
settings:
  gitlab:
    token: aws-secrets://prod/gitlab#token
policies:
  variables:
    - key: STOLEN
      value: aws-ssm:///prod/db-password
`)
	_, _, err := config.LoadInline(ctx, doc, "event", untrustedOpts(&MockS3Client{}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "settings.gitlab.token: secret references are not allowed")
	assert.Contains(t, err.Error(), "policies.variables[0].value: secret references are not allowed")

	// A parsed config marked untrusted is refused by ResolveSecrets too.
	cfg := &config.PolicyConfig{}
	cfg.Settings.GitLab.Token = "aws-secrets://prod/gitlab"
	cfg.Run.Untrusted = true
	err = config.ResolveSecrets(ctx, cfg, config.SecretOptions{Gate: func(context.Context, *config.PolicyConfig) error { return nil }})
	assert.ErrorIs(t, err, config.ErrUntrustedSecretReference)
}
