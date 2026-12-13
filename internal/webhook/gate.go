package webhook

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
)

// TokenMatches compares the X-Gitlab-Token header with the configured secret
// in constant time. An empty secret never matches.
func TokenMatches(got, want string) bool {
	if want == "" {
		return false
	}
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}

// CheckLicense verifies that the active licence entitles the webhook
// receiver. The receiver is an Enterprise feature whether or not the policy
// is in dry-run mode, so the check never takes the dry-run exemption.
func CheckLicense(cfg *config.PolicyConfig) error {
	if cfg == nil {
		return fmt.Errorf("nil policy config")
	}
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
		Command:          "serve",
		RequiredFeatures: []string{license.FeatureWebhookReceiver},
	})
	return err
}

// ResolveInstance picks the policy instance an event belongs to. For a
// single-instance policy it returns "". For a multi-instance policy the
// requested name (the ?instance= query parameter) wins; otherwise the
// X-Gitlab-Instance header is matched against each instance's base_url host.
func ResolveInstance(cfg *config.PolicyConfig, requested, gitlabInstance string) (string, error) {
	if cfg == nil || !cfg.IsMultiInstance() {
		if requested != "" {
			return "", fmt.Errorf("instance %q requested, but the policy has no instances block", requested)
		}
		return "", nil
	}
	if requested != "" {
		for _, inst := range cfg.Instances {
			if inst.Name == requested {
				return inst.Name, nil
			}
		}
		return "", fmt.Errorf("unknown instance %q", requested)
	}
	if gitlabInstance != "" {
		host := license.ExtractHost(gitlabInstance)
		var match []string
		for _, inst := range cfg.Instances {
			if strings.EqualFold(license.ExtractHost(inst.BaseURL), host) {
				match = append(match, inst.Name)
			}
		}
		if len(match) == 1 {
			return match[0], nil
		}
		if len(match) > 1 {
			return "", fmt.Errorf("several instances use GitLab host %q (%s); add ?instance=<name> to the hook URL", host, strings.Join(match, ", "))
		}
		return "", fmt.Errorf("no instance uses GitLab host %q; add ?instance=<name> to the hook URL", host)
	}
	return "", fmt.Errorf("cannot tell which instance sent the event; add ?instance=<name> to the hook URL")
}

// ApplyScope prepares cfg for an event-scoped run: it keeps only the named
// instance (when the policy has several) and sets the run scope.
func ApplyScope(cfg *config.PolicyConfig, instance string, scope *config.TargetScope) error {
	if cfg.IsMultiInstance() {
		if instance == "" {
			return fmt.Errorf("multi-instance policy: an instance name is required")
		}
		var keep []config.InstanceConfig
		for _, inst := range cfg.Instances {
			if inst.Name == instance {
				keep = append(keep, inst)
			}
		}
		if len(keep) == 0 {
			return fmt.Errorf("instance %q is no longer in the policy", instance)
		}
		cfg.Instances = keep
	}
	cfg.Run.Scope = scope
	return nil
}
