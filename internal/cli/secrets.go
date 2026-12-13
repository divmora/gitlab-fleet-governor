package cli

import (
	"context"
	"fmt"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// resolvePolicySecrets resolves the secret references in cfg (and in any
// extra CLI or environment values) once the CLI flag overrides are applied,
// then validates the policy again with the resolved values.
func resolvePolicySecrets(ctx context.Context, cfg *config.PolicyConfig, extra ...config.ExtraSecret) error {
	if cfg == nil {
		return nil
	}
	hadRefs := len(cfg.SecretReferences()) > 0
	if err := config.ResolveSecrets(ctx, cfg, config.SecretOptions{Extra: extra}); err != nil {
		return fmt.Errorf("failed to resolve secret references: %w", err)
	}
	if hadRefs {
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("config validation error after resolving secret references: %w", err)
		}
	}
	return nil
}
