package config

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

// secretField is one policy field that may hold a secret reference.
type secretField struct {
	path string
	get  func() string
	set  func(string)
}

func strField(path string, p *string) secretField {
	return secretField{path: path, get: func() string { return *p }, set: func(v string) { *p = v }}
}

// secretFields lists every field that may hold a secret reference: GitLab
// tokens, the licence key, notification webhook URLs, CI/CD variable values
// and project webhook secret tokens, including those in instance policy
// overrides. Other fields are never resolved.
func (p *PolicyConfig) secretFields() []secretField {
	var out []secretField
	s := &p.Settings
	out = append(out,
		strField("settings.gitlab.token", &s.GitLab.Token),
		strField("settings.license.key", &s.License.Key),
	)
	if n := s.Notifications; n != nil {
		if n.Slack != nil {
			out = append(out, strField("settings.notifications.slack.webhook_url", &n.Slack.WebhookURL))
		}
		if n.Teams != nil {
			out = append(out, strField("settings.notifications.teams.webhook_url", &n.Teams.WebhookURL))
		}
		if n.GoogleChat != nil {
			out = append(out, strField("settings.notifications.google_chat.webhook_url", &n.GoogleChat.WebhookURL))
		}
		if n.Webhook != nil {
			out = append(out, strField("settings.notifications.webhook.url", &n.Webhook.URL))
		}
	}
	out = append(out, policySecretFields("policies", &p.Policies)...)
	for i := range p.Instances {
		inst := &p.Instances[i]
		prefix := fmt.Sprintf("instances[%d]", i)
		out = append(out, strField(prefix+".token", &inst.Token))
		out = append(out, overrideSecretFields(prefix+".policies", inst.Policies)...)
	}
	return out
}

func policySecretFields(prefix string, pol *PoliciesConfig) []secretField {
	var out []secretField
	for i := range pol.Variables {
		out = append(out, strField(fmt.Sprintf("%s.variables[%d].value", prefix, i), &pol.Variables[i].Value))
	}
	for i := range pol.Webhooks {
		out = append(out, strField(fmt.Sprintf("%s.webhooks[%d].secret_token", prefix, i), &pol.Webhooks[i].SecretToken))
	}
	return out
}

// overrideSecretFields finds variables[].value and webhooks[].secret_token
// in an instance's raw policy overrides, which are merged and decoded later.
func overrideSecretFields(prefix string, overrides map[string]any) []secretField {
	var out []secretField
	for list, key := range map[string]string{"variables": "value", "webhooks": "secret_token"} {
		raw, ok := overrides[list]
		if !ok || raw == nil {
			continue
		}
		if m, isMap := raw.(map[string]any); isMap {
			raw = m[ReplaceMarker] // {$replace: [...]}
		}
		items, ok := raw.([]any)
		if !ok {
			continue
		}
		for j, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if _, isString := entry[key].(string); !isString {
				continue
			}
			out = append(out, secretField{
				path: fmt.Sprintf("%s.%s[%d].%s", prefix, list, j, key),
				get:  func() string { v, _ := entry[key].(string); return v },
				set:  func(v string) { entry[key] = v },
			})
		}
	}
	return out
}

// SecretReference is a policy field whose whole value is a secret reference.
type SecretReference struct {
	// Field is the policy path, e.g. "settings.gitlab.token".
	Field string `json:"field"`
	// Reference is the reference text, e.g. "aws-secrets://prod/gitlab#token".
	// It names the secret; it is not the secret.
	Reference string `json:"reference"`
}

// SecretReferences returns the fields of p that hold secret references.
func (p *PolicyConfig) SecretReferences() []SecretReference {
	var out []SecretReference
	for _, f := range p.secretFields() {
		if v := f.get(); secrets.IsReference(v) {
			out = append(out, SecretReference{Field: f.path, Reference: strings.TrimSpace(v)})
		}
	}
	return out
}

// validateSecretReferences checks the syntax of every secret reference
// without fetching anything, and warns about schemes this build cannot
// resolve.
func validateSecretReferences(p *PolicyConfig, errs *ValidationErrors, warns *[]ValidationWarning) {
	for _, ref := range p.SecretReferences() {
		parsed, err := secrets.Parse(ref.Reference)
		if err == nil {
			err = secrets.Check(parsed)
		}
		if err != nil {
			*errs = append(*errs, ValidationError{Field: ref.Field, Message: err.Error(), Value: ref.Reference})
			continue
		}
		if warns != nil && !secrets.HasBackend(parsed.Scheme) {
			*warns = append(*warns, ValidationWarning{
				Field:   ref.Field,
				Message: fmt.Sprintf("this build cannot resolve %s:// references yet", parsed.Scheme),
				Value:   ref.Reference,
			})
		}
	}
}

// backendSettings converts settings.secrets to the backends' settings.
func (s SecretsSettingsConfig) backendSettings() secrets.Settings {
	var out secrets.Settings
	if v := s.Vault; v != nil {
		out.Vault = secrets.VaultSettings{
			Address:   v.Address,
			Namespace: v.Namespace,
			CACert:    v.CACert,
			Auth: secrets.VaultAuthSettings{
				Method:       v.Auth.Method,
				Mount:        v.Auth.Mount,
				Role:         v.Auth.Role,
				TokenFile:    v.Auth.TokenFile,
				JWTFile:      v.Auth.JWTFile,
				RoleID:       v.Auth.RoleID,
				SecretIDFile: v.Auth.SecretIDFile,
			},
		}
	}
	return out
}

// validateSecretsSettings checks settings.secrets offline. Empty fields are
// fine: they fall back to environment variables, checked when a vault://
// reference is resolved.
func validateSecretsSettings(s SecretsSettingsConfig, prefix string, errs *ValidationErrors, warns *[]ValidationWarning) {
	v := s.Vault
	if v == nil {
		return
	}
	prefix += ".secrets.vault"
	if addr := strings.TrimSpace(v.Address); addr != "" {
		u, err := url.Parse(addr)
		switch {
		case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
			*errs = append(*errs, ValidationError{Field: prefix + ".address", Message: "must be an http(s) URL such as https://vault.example.com:8200", Value: addr})
		case u.Scheme == "http" && warns != nil && !isLoopbackHost(u.Hostname()):
			*warns = append(*warns, ValidationWarning{Field: prefix + ".address", Message: "plain http sends the Vault token and secrets unencrypted; use https", Value: addr})
		}
	}
	method := strings.ToLower(strings.TrimSpace(v.Auth.Method))
	switch method {
	case "", "token", "kubernetes", "approle":
	default:
		*errs = append(*errs, ValidationError{Field: prefix + ".auth.method", Message: "must be token, kubernetes or approle", Value: v.Auth.Method})
	}
	if method == "kubernetes" && strings.TrimSpace(v.Auth.Role) == "" && os.Getenv("GLFG_VAULT_AUTH_ROLE") == "" {
		*errs = append(*errs, ValidationError{Field: prefix + ".auth.role", Message: "kubernetes auth needs the Vault role to log in as"})
	}
	if method == "approle" && strings.TrimSpace(v.Auth.RoleID) == "" && os.Getenv("VAULT_ROLE_ID") == "" {
		*errs = append(*errs, ValidationError{Field: prefix + ".auth.role_id", Message: "approle auth needs a role ID (or VAULT_ROLE_ID)"})
	}
	for _, f := range []struct{ field, val, method string }{
		{"role", v.Auth.Role, "kubernetes"},
		{"jwt_file", v.Auth.JWTFile, "kubernetes"},
		{"role_id", v.Auth.RoleID, "approle"},
		{"secret_id_file", v.Auth.SecretIDFile, "approle"},
	} {
		if f.val != "" && method != f.method {
			*errs = append(*errs, ValidationError{Field: prefix + ".auth." + f.field, Message: "only used with auth.method " + f.method, Value: f.val})
		}
	}
	if v.Auth.TokenFile != "" && method != "" && method != "token" {
		*errs = append(*errs, ValidationError{Field: prefix + ".auth.token_file", Message: "only used with auth.method token", Value: v.Auth.TokenFile})
	}
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// SecretGate decides whether a policy may resolve secret references. It
// runs after the licence key (if it is itself a reference) is resolved and
// before any other secret is fetched.
type SecretGate func(ctx context.Context, cfg *PolicyConfig) error

// LicenseSecretGate requires a licence that entitles the Enterprise feature
// secrets.external. Like the webhook receiver, it takes no dry-run
// exemption: resolving secrets is an integration, not a preview.
func LicenseSecretGate(_ context.Context, cfg *PolicyConfig) error {
	baseURL := cfg.Settings.GitLab.BaseURL
	if cfg.IsMultiInstance() {
		baseURL = cfg.Instances[0].BaseURL
	}
	_, err := license.Enforce(license.EnforcementOptions{
		IsDryRun:         false,
		GitLabBaseURL:    baseURL,
		LicenseKey:       cfg.Settings.License.Key,
		LicenseFile:      cfg.Settings.License.File,
		CRL:              cfg.Settings.License.CRL,
		CRLFile:          cfg.Settings.License.CRLFile,
		CRLURL:           cfg.Settings.License.CRLURL,
		Command:          "secrets",
		RequiredFeatures: []string{license.FeatureExternalSecrets},
	})
	return err
}

// SecretOptions configures ResolveSecrets.
type SecretOptions struct {
	// Resolver fetches and caches secrets. Nil uses a new resolver with the
	// backends compiled into this build. Either way the policy's
	// settings.secrets is passed to its backends.
	Resolver *secrets.Resolver
	// Gate is the licence check. Nil uses LicenseSecretGate.
	Gate SecretGate
	// Extra lists values from outside the policy file (CLI flags or
	// environment variables, such as the SMTP password or the webhook
	// receiver secret) that may also be secret references. They are
	// resolved in place, under the same licence check.
	Extra []ExtraSecret
}

// ExtraSecret is a value from outside the policy that may be a secret
// reference. Name labels it in errors (e.g. "--smtp-password").
type ExtraSecret struct {
	Name  string
	Value *string
}

// ErrUntrustedSecretReference is returned when a configuration from an
// untrusted source holds a secret reference.
var ErrUntrustedSecretReference = errors.New("secret references are not allowed in event-supplied configurations")

// ResolveSecrets replaces every secret reference in cfg with the value it
// points to. With no references it does nothing: no licence check, no
// backend client. Otherwise the licence key is resolved first when it is a
// reference (the licence check needs it), then the gate runs, then the other
// references are fetched, each secret once. Resolved values are registered
// for masking. Untrusted configurations are refused.
//
// Call it after CLI flag overrides are applied, and validate again afterwards
// so the resolved values get the usual checks.
func ResolveSecrets(ctx context.Context, cfg *PolicyConfig, opt SecretOptions) error {
	if cfg == nil {
		return nil
	}
	fields := cfg.secretFields()
	for _, e := range opt.Extra {
		if e.Value != nil {
			fields = append(fields, strField(e.Name, e.Value))
		}
	}
	var refs []secretField
	for _, f := range fields {
		if secrets.IsReference(f.get()) {
			refs = append(refs, f)
		}
	}
	if len(refs) == 0 {
		return nil
	}
	if cfg.Run.Untrusted {
		return ErrUntrustedSecretReference
	}
	var problems []string
	for _, f := range refs {
		if _, err := secrets.Parse(f.get()); err != nil {
			problems = append(problems, f.path+": "+err.Error())
		}
	}
	if len(problems) > 0 {
		return errors.New("invalid secret reference: " + strings.Join(problems, "; "))
	}

	res := opt.Resolver
	if res == nil {
		res = secrets.NewResolver(nil)
	}
	res.WithSettings(cfg.Settings.Secrets.backendSettings())
	gate := opt.Gate
	if gate == nil {
		gate = LicenseSecretGate
	}

	resolve := func(f secretField) error {
		v, err := res.Resolve(ctx, f.get())
		if err != nil {
			return fmt.Errorf("%s: %w", f.path, err)
		}
		f.set(v)
		return nil
	}

	rest := refs[:0:0]
	for _, f := range refs {
		if f.path == "settings.license.key" {
			if err := resolve(f); err != nil {
				return err
			}
			continue
		}
		rest = append(rest, f)
	}
	if err := gate(ctx, cfg); err != nil {
		return fmt.Errorf("secret references need the Enterprise feature %q: %w", license.FeatureExternalSecrets, err)
	}
	for _, f := range rest {
		if err := resolve(f); err != nil {
			return err
		}
	}
	return nil
}
