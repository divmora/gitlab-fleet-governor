// Package vault resolves vault:// secret references from HashiCorp Vault
// KV version 2 secrets engines.
//
// Importing the package registers the backend with the secrets package.
//
//	vault://<mount>/<path>#<key>[?version=<n>]
//	vault://<path>?mount=<nested/mount>#<key>
//
// The first path segment is the KV mount, the rest is the secret's path in
// that mount: vault://secret/gitlab/prod#token reads key "token" of
// secret/data/gitlab/prod. For a mount whose own path has slashes, give it
// with ?mount= and write only the secret's path.
//
// It talks to Vault's HTTP API with a small client instead of the Vault SDK,
// which keeps the binary and dependency tree small. It logs in once per run
// with a token, Kubernetes service account or AppRole (see
// secrets.VaultAuthSettings), and every token it gets is masked.
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

// Auth methods.
const (
	MethodToken      = "token"
	MethodKubernetes = "kubernetes"
	MethodAppRole    = "approle"
)

// Methods lists the supported auth methods.
var Methods = []string{MethodToken, MethodKubernetes, MethodAppRole}

// DefaultJWTFile is the service account token Kubernetes mounts in pods.
const DefaultJWTFile = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // a path, not a credential

// Environment variables read when the matching setting is empty.
const (
	EnvAddress      = "VAULT_ADDR"
	EnvNamespace    = "VAULT_NAMESPACE"
	EnvCACert       = "VAULT_CACERT"
	EnvToken        = "VAULT_TOKEN"
	EnvAuthMethod   = "GLFG_VAULT_AUTH_METHOD"
	EnvAuthMount    = "GLFG_VAULT_AUTH_MOUNT"
	EnvAuthRole     = "GLFG_VAULT_AUTH_ROLE"
	EnvRoleID       = "VAULT_ROLE_ID"
	EnvSecretID     = "VAULT_SECRET_ID"
	requestTimeout  = 30 * time.Second
	maxResponseSize = 1 << 20
)

func init() {
	secrets.RegisterBackend(secrets.SchemeVault, func(_ context.Context, s secrets.Settings) (secrets.Backend, error) {
		return New(s.Vault, os.Getenv)
	})
	secrets.RegisterRefChecker(secrets.SchemeVault, CheckRef)
}

// CheckRef checks a vault:// reference offline: a key after '#', a mount
// and a path, and the ?version= and ?mount= options.
func CheckRef(ref secrets.Ref) error {
	for k, vs := range ref.Query {
		if k != "version" && k != "mount" {
			return fmt.Errorf("unknown option %q (allowed: version, mount)", k)
		}
		if len(vs) != 1 || strings.TrimSpace(vs[0]) == "" {
			return fmt.Errorf("option %q needs exactly one non-empty value", k)
		}
	}
	if v := ref.Query.Get("version"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err != nil || n == 0 {
			return fmt.Errorf("version must be a positive number, got %q", v)
		}
	}
	if _, _, err := splitPath(ref); err != nil {
		return err
	}
	if ref.JSONKey == "" {
		return errors.New("name the key to read after '#', e.g. vault://secret/gitlab#token (a Vault secret holds key/value pairs)")
	}
	return nil
}

// splitPath returns the KV mount and the secret's path in it.
func splitPath(ref secrets.Ref) (mount, path string, err error) {
	segments := func(s, what string) error {
		for seg := range strings.SplitSeq(s, "/") {
			switch seg {
			case "":
				return fmt.Errorf("empty segment in the %s %q (no leading, trailing or double slashes)", what, s)
			case ".", "..":
				return fmt.Errorf("%q is not allowed in the %s", seg, what)
			}
		}
		return nil
	}
	path = ref.Path
	if m := ref.Query.Get("mount"); m != "" {
		mount = m
	} else {
		var ok bool
		mount, path, ok = strings.Cut(ref.Path, "/")
		if !ok || path == "" {
			return "", "", errors.New("want vault://<mount>/<path>, e.g. vault://secret/gitlab#token")
		}
	}
	if err := segments(mount, "mount"); err != nil {
		return "", "", err
	}
	if err := segments(path, "secret path"); err != nil {
		return "", "", err
	}
	return mount, path, nil
}

func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

// config is VaultSettings with the environment fallbacks applied.
type config struct {
	address, namespace, caCert string
	method, mount, role        string
	tokenFile, jwtFile         string
	roleID, secretIDFile       string
	getenv                     func(string) string
}

func resolveConfig(s secrets.VaultSettings, getenv func(string) string) (config, error) {
	or := func(v, env string) string {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
		return strings.TrimSpace(getenv(env))
	}
	c := config{
		address:      strings.TrimRight(or(s.Address, EnvAddress), "/"),
		namespace:    or(s.Namespace, EnvNamespace),
		caCert:       or(s.CACert, EnvCACert),
		method:       strings.ToLower(or(s.Auth.Method, EnvAuthMethod)),
		mount:        strings.Trim(or(s.Auth.Mount, EnvAuthMount), "/"),
		role:         or(s.Auth.Role, EnvAuthRole),
		tokenFile:    strings.TrimSpace(s.Auth.TokenFile),
		jwtFile:      strings.TrimSpace(s.Auth.JWTFile),
		roleID:       or(s.Auth.RoleID, EnvRoleID),
		secretIDFile: strings.TrimSpace(s.Auth.SecretIDFile),
		getenv:       getenv,
	}
	if c.address == "" {
		return c, fmt.Errorf("no Vault address: set settings.secrets.vault.address or %s", EnvAddress)
	}
	u, err := url.Parse(c.address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return c, fmt.Errorf("vault address %q must be an http(s) URL such as https://vault.example.com:8200", c.address)
	}
	if c.method == "" {
		c.method = MethodToken
	}
	switch c.method {
	case MethodToken:
	case MethodKubernetes:
		if c.role == "" {
			return c, fmt.Errorf("kubernetes auth needs a role: set settings.secrets.vault.auth.role or %s", EnvAuthRole)
		}
		if c.jwtFile == "" {
			c.jwtFile = DefaultJWTFile
		}
	case MethodAppRole:
		if c.roleID == "" {
			return c, fmt.Errorf("approle auth needs a role ID: set settings.secrets.vault.auth.role_id or %s", EnvRoleID)
		}
	default:
		return c, fmt.Errorf("unknown Vault auth method %q (want %s)", c.method, strings.Join(Methods, ", "))
	}
	if c.mount == "" && c.method != MethodToken {
		c.mount = c.method
	}
	return c, nil
}

// Backend reads KV v2 secrets. It logs in on the first Fetch and reuses the
// token for the rest of the run.
type Backend struct {
	cfg  config
	http *http.Client

	mu    sync.Mutex
	token string
}

// New returns a Vault backend. getenv supplies the environment fallbacks
// (os.Getenv in production). Nothing is sent to Vault until the first Fetch.
func New(s secrets.VaultSettings, getenv func(string) string) (*Backend, error) {
	cfg, err := resolveConfig(s, getenv)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.caCert != "" {
		pem, err := os.ReadFile(cfg.caCert)
		if err != nil {
			return nil, fmt.Errorf("read Vault CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("vault CA certificate %s holds no PEM certificates", cfg.caCert)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &Backend{cfg: cfg, http: &http.Client{Transport: transport, Timeout: requestTimeout}}, nil
}

// Fetch implements secrets.Backend. It returns the secret's key/value data
// as a JSON object; the resolver picks the key named after '#'.
func (b *Backend) Fetch(ctx context.Context, ref secrets.Ref) (string, error) {
	if err := CheckRef(ref); err != nil {
		return "", err
	}
	mount, path, _ := splitPath(ref)
	token, err := b.login(ctx)
	if err != nil {
		return "", err
	}
	apiPath := escapePath(mount) + "/data/" + escapePath(path)
	q := url.Values{}
	if v := ref.Query.Get("version"); v != "" {
		q.Set("version", v)
	}
	status, body, err := b.do(ctx, http.MethodGet, apiPath, q, token, nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Data *struct {
			Data     map[string]json.RawMessage `json:"data"`
			Metadata struct {
				DeletionTime string `json:"deletion_time"`
				Destroyed    bool   `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	_ = json.Unmarshal(body, &resp)
	if resp.Data != nil && resp.Data.Data == nil && (resp.Data.Metadata.Destroyed || resp.Data.Metadata.DeletionTime != "") {
		return "", fmt.Errorf("this version of %s/%s is deleted or destroyed in Vault", mount, path)
	}
	switch {
	case status == http.StatusNotFound:
		return "", fmt.Errorf("not found: no secret at %s/data/%s (is %q a KV version 2 mount?)", mount, path, mount)
	case status == http.StatusForbidden:
		return "", fmt.Errorf("permission denied: the Vault token's policy needs \"read\" on %s/data/%s%s", mount, path, vaultErrors(body))
	case status != http.StatusOK:
		return "", fmt.Errorf("vault returned HTTP %d reading %s/data/%s%s", status, mount, path, vaultErrors(body))
	}
	if resp.Data == nil || resp.Data.Data == nil {
		return "", fmt.Errorf("vault returned no data for %s/data/%s", mount, path)
	}
	doc, err := json.Marshal(resp.Data.Data)
	if err != nil {
		return "", err
	}
	return string(doc), nil
}

// login returns the run's Vault token, logging in on first use.
func (b *Backend) login(ctx context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.token != "" {
		return b.token, nil
	}
	var (
		token string
		err   error
	)
	switch b.cfg.method {
	case MethodToken:
		token, err = b.staticToken()
	case MethodKubernetes:
		var jwt string
		if jwt, err = readFile(b.cfg.jwtFile, "Kubernetes service account token"); err == nil {
			token, err = b.authLogin(ctx, map[string]string{"role": b.cfg.role, "jwt": jwt})
		}
	case MethodAppRole:
		var secretID string
		if secretID, err = b.secretID(); err == nil {
			body := map[string]string{"role_id": b.cfg.roleID}
			if secretID != "" {
				body["secret_id"] = secretID
			}
			token, err = b.authLogin(ctx, body)
		}
	}
	if err != nil {
		return "", fmt.Errorf("vault %s login: %w", b.cfg.method, err)
	}
	secrets.Register(token)
	b.token = token
	return token, nil
}

func (b *Backend) staticToken() (string, error) {
	if b.cfg.tokenFile != "" {
		return readFile(b.cfg.tokenFile, "Vault token")
	}
	if t := strings.TrimSpace(b.cfg.getenv(EnvToken)); t != "" {
		return t, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		if t, err := readFile(filepath.Join(home, ".vault-token"), "Vault token"); err == nil {
			return t, nil
		}
	}
	return "", fmt.Errorf("no Vault token: set %s or settings.secrets.vault.auth.token_file, or use kubernetes or approle auth", EnvToken)
}

func (b *Backend) secretID() (string, error) {
	if b.cfg.secretIDFile != "" {
		return readFile(b.cfg.secretIDFile, "AppRole secret ID")
	}
	return strings.TrimSpace(b.cfg.getenv(EnvSecretID)), nil
}

func (b *Backend) authLogin(ctx context.Context, payload map[string]string) (string, error) {
	// The JWT and the secret ID are credentials; the role and role ID are not
	// (masking them would hide ordinary names in logs).
	secrets.Register(payload["jwt"])
	secrets.Register(payload["secret_id"])
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	path := "auth/" + escapePath(b.cfg.mount) + "/login"
	status, resp, err := b.do(ctx, http.MethodPost, path, nil, "", body)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		hint := ""
		if b.cfg.method == MethodKubernetes {
			hint = fmt.Sprintf(" (check that role %q exists on auth/%s and binds this service account and namespace)", b.cfg.role, b.cfg.mount)
		}
		return "", fmt.Errorf("HTTP %d from %s%s%s", status, path, hint, vaultErrors(resp))
	}
	var out struct {
		Auth *struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(resp, &out); err != nil || out.Auth == nil || out.Auth.ClientToken == "" {
		return "", fmt.Errorf("no client token in the response from %s", path)
	}
	return out.Auth.ClientToken, nil
}

// do sends one request to /v1/<path> and returns the status and body.
func (b *Backend) do(ctx context.Context, method, path string, q url.Values, token string, body []byte) (int, []byte, error) {
	u := b.cfg.address + "/v1/" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Request", "true")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if b.cfg.namespace != "" {
		req.Header.Set("X-Vault-Namespace", b.cfg.namespace)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("vault request to %s: %w", b.cfg.address, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return 0, nil, fmt.Errorf("read Vault response: %w", err)
	}
	return resp.StatusCode, data, nil
}

// vaultErrors formats the "errors" list of a Vault error response. Vault
// errors describe the request, never a secret value.
func vaultErrors(body []byte) string {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Errors) == 0 {
		return ""
	}
	msg := strings.Join(e.Errors, "; ")
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return ": " + secrets.Mask(msg)
}

func readFile(path, what string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from the operator's own settings
	if err != nil {
		return "", fmt.Errorf("read %s: %w", what, err)
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "", fmt.Errorf("%s file %s is empty", what, path)
	}
	return v, nil
}
