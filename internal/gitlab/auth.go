package gitlab

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// TokenType represents supported GitLab authentication token types.
type TokenType string

const (
	TokenTypePrivate TokenType = "private_token"
	TokenTypeOAuth   TokenType = "oauth"
	TokenTypeJob     TokenType = "job_token"

	DefaultGitLabBaseURL = "https://gitlab.com/api/v4"
)

// EnvLookupFunc abstracts environment variable lookup for isolated testing.
type EnvLookupFunc = config.EnvLookupFunc

// ResolvedAuth contains resolved credentials and connection endpoint.
type ResolvedAuth struct {
	BaseURL       string
	Token         string
	TokenType     TokenType
	SourceToken   string
	SourceBaseURL string
}

// ResolveAuth resolves the GitLab token, token type, and base URL based on
// deterministic precedence rules:
//
// Token precedence:
//  1. Config file (settings.gitlab.token)
//  2. PRIVATE_TOKEN env var
//  3. GITLAB_TOKEN env var
//  4. OAUTH_TOKEN / GITLAB_OAUTH_TOKEN env var
//  5. CI_JOB_TOKEN env var
//
// Base URL precedence:
//  1. Config file (settings.gitlab.base_url, if non-empty and non-default)
//  2. GITLAB_BASE_URL env var
//  3. CI_API_V4_URL env var
//  4. Config file default / DefaultGitLabBaseURL ("https://gitlab.com/api/v4")
func ResolveAuth(cfg *config.GitLabSettingsConfig, lookup ...EnvLookupFunc) (*ResolvedAuth, error) {
	lookupFn := os.LookupEnv
	if len(lookup) > 0 && lookup[0] != nil {
		lookupFn = lookup[0]
	}

	res := &ResolvedAuth{
		TokenType: TokenTypePrivate,
	}

	// 1. Resolve Base URL
	res.BaseURL, res.SourceBaseURL = resolveBaseURL(cfg, lookupFn)

	// Validate Base URL
	parsedURL, err := url.ParseRequestURI(res.BaseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return nil, fmt.Errorf("invalid GitLab base URL '%s': must be a valid http or https URL", res.BaseURL)
	}

	// 2. Resolve Token and Token Type
	if cfg != nil && strings.TrimSpace(cfg.Token) != "" {
		res.Token = strings.TrimSpace(cfg.Token)
		res.SourceToken = "config"
		if cfg.TokenType != "" {
			res.TokenType = TokenType(strings.ToLower(cfg.TokenType))
		}
	} else if val, ok := lookupFn("PRIVATE_TOKEN"); ok && strings.TrimSpace(val) != "" {
		res.Token = strings.TrimSpace(val)
		res.TokenType = TokenTypePrivate
		res.SourceToken = "PRIVATE_TOKEN"
	} else if val, ok := lookupFn("GITLAB_TOKEN"); ok && strings.TrimSpace(val) != "" {
		res.Token = strings.TrimSpace(val)
		res.TokenType = TokenTypePrivate
		res.SourceToken = "GITLAB_TOKEN"
	} else if val, ok := lookupFn("OAUTH_TOKEN"); ok && strings.TrimSpace(val) != "" {
		res.Token = strings.TrimSpace(val)
		res.TokenType = TokenTypeOAuth
		res.SourceToken = "OAUTH_TOKEN"
	} else if val, ok := lookupFn("GITLAB_OAUTH_TOKEN"); ok && strings.TrimSpace(val) != "" {
		res.Token = strings.TrimSpace(val)
		res.TokenType = TokenTypeOAuth
		res.SourceToken = "GITLAB_OAUTH_TOKEN"
	} else if val, ok := lookupFn("CI_JOB_TOKEN"); ok && strings.TrimSpace(val) != "" {
		res.Token = strings.TrimSpace(val)
		res.TokenType = TokenTypeJob
		res.SourceToken = "CI_JOB_TOKEN"
	}

	// Validate token presence
	if res.Token == "" {
		return nil, errors.New("no GitLab authentication token found: please set settings.gitlab.token in config, or export PRIVATE_TOKEN, GITLAB_TOKEN, OAUTH_TOKEN, or CI_JOB_TOKEN")
	}

	// Override token type from config if explicitly specified
	if cfg != nil && cfg.TokenType != "" {
		res.TokenType = TokenType(strings.ToLower(cfg.TokenType))
	}

	// Validate token type value
	switch res.TokenType {
	case TokenTypePrivate, TokenTypeOAuth, TokenTypeJob:
		// Valid
	default:
		return nil, fmt.Errorf("unsupported token type '%s': must be 'private_token', 'oauth', or 'job_token'", res.TokenType)
	}

	return res, nil
}

// resolveBaseURL applies the base URL precedence documented on ResolveAuth
// and returns the URL, without trailing slashes, and where it came from.
func resolveBaseURL(cfg *config.GitLabSettingsConfig, lookup EnvLookupFunc) (baseURL, source string) {
	configured := ""
	if cfg != nil {
		configured = cfg.BaseURL
	}
	baseURL, source = DefaultGitLabBaseURL, "default"
	if configured != "" && configured != DefaultGitLabBaseURL {
		baseURL, source = configured, "config"
	} else if val, ok := lookup("GITLAB_BASE_URL"); ok && strings.TrimSpace(val) != "" {
		baseURL, source = strings.TrimSpace(val), "GITLAB_BASE_URL"
	} else if val, ok := lookup("CI_API_V4_URL"); ok && strings.TrimSpace(val) != "" {
		baseURL, source = strings.TrimSpace(val), "CI_API_V4_URL"
	} else if configured != "" {
		source = "config_default"
	}
	return strings.TrimRight(baseURL, "/"), source
}

// BaseURLForRun returns the GitLab API URL a run of cfg talks to, resolved
// like NewClientForRun does but without needing a token. Use it for licence
// checks made outside a client, so they see the same host. For a
// multi-instance policy it is the first instance's base_url.
func BaseURLForRun(cfg *config.PolicyConfig, lookup ...EnvLookupFunc) string {
	if cfg != nil && cfg.IsMultiInstance() {
		return cfg.Instances[0].BaseURL
	}
	var settings *config.GitLabSettingsConfig
	if cfg != nil {
		settings = &cfg.Settings.GitLab
	}
	baseURL, _ := resolveBaseURL(settings, RunEnvLookup(cfg, lookup...))
	return baseURL
}

// NewClientForRun builds the client for one instance of a policy run. For a
// multi-instance policy (cfg.Run.Instance set) it ignores GITLAB_BASE_URL,
// CI_API_V4_URL and the token environment variables, so each instance talks
// only to its own base_url with its own token. A single-instance policy keeps
// the usual environment fallbacks.
func NewClientForRun(cfg *config.PolicyConfig, lookup ...EnvLookupFunc) (*Client, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil policy config")
	}
	return NewClientFromConfig(&cfg.Settings.GitLab, RunEnvLookup(cfg, lookup...))
}

// RunEnvLookup returns the environment lookup to use when building the client
// for cfg: no environment at all for an instance of a multi-instance policy,
// otherwise the given lookup (or the process environment).
func RunEnvLookup(cfg *config.PolicyConfig, lookup ...EnvLookupFunc) EnvLookupFunc {
	if cfg != nil && cfg.Run.Instance != "" {
		return func(string) (string, bool) { return "", false }
	}
	if len(lookup) > 0 && lookup[0] != nil {
		return lookup[0]
	}
	return os.LookupEnv
}
