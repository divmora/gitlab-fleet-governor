package vault

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

// fakeVault is a minimal Vault HTTP API: token, Kubernetes and AppRole
// login, and KV v2 reads.
type fakeVault struct {
	t         *testing.T
	namespace string
	token     string // the only token allowed to read
	kv        map[string]map[string]any
	versions  map[string]map[string]any // "<path>@<version>"
	deleted   map[string]bool
	logins    atomic.Int32
	reads     atomic.Int32
	mu        sync.Mutex
	lastLogin map[string]string
}

func newFakeVault(t *testing.T) *fakeVault {
	return &fakeVault{
		t:     t,
		token: "hvs.run-token-0123456789",
		kv: map[string]map[string]any{
			"secret/gitlab/prod": {"token": "glpat-from-vault-0123456789", "port": 587, "nested": map[string]any{"a": 1}},
			"kv/team-a/ci/sonar": {"token": "sonar-from-vault-abcdef"},
		},
		versions: map[string]map[string]any{"secret/gitlab/prod@2": {"token": "glpat-old-version-987654"}},
		deleted:  map[string]bool{"secret/gitlab/prod@1": true},
	}
}

func (f *fakeVault) handler(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Request") != "true" {
		f.t.Errorf("missing X-Vault-Request header on %s", r.URL.Path)
	}
	if got := r.Header.Get("X-Vault-Namespace"); got != f.namespace {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["wrong namespace"]}`))
		return
	}
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/auth/"):
		f.logins.Add(1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.lastLogin = body
		f.mu.Unlock()
		ok := false
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login", "/v1/auth/k8s-prod/login":
			ok = body["role"] == "governor" && body["jwt"] == "eyJ.sa-jwt.sig"
		case "/v1/auth/approle/login":
			ok = body["role_id"] == "role-123" && body["secret_id"] == "secret-id-456789"
		}
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid role or credentials"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": f.token}})
	case r.Method == http.MethodGet:
		f.reads.Add(1)
		if r.Header.Get("X-Vault-Token") != f.token {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
			return
		}
		mount, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/"), "/data/")
		key := mount + "/" + rest
		if v := r.URL.Query().Get("version"); v != "" {
			if f.deleted[key+"@"+v] {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": nil, "metadata": map[string]any{"deletion_time": "2026-01-01T00:00:00Z"}}})
				return
			}
			key += "@" + v
			if d, ok := f.versions[key]; ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": d}})
				return
			}
		}
		d, ok := f.kv[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": d, "metadata": map[string]any{"version": 3}}})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func resolver(t *testing.T, s secrets.VaultSettings, getenv func(string) string) *secrets.Resolver {
	t.Helper()
	return secrets.NewResolver(map[string]secrets.Factory{
		secrets.SchemeVault: func(_ context.Context, st secrets.Settings) (secrets.Backend, error) {
			return New(st.Vault, getenv)
		},
	}).WithSettings(secrets.Settings{Vault: s})
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckRef(t *testing.T) {
	good := []string{
		"vault://secret/gitlab#token",
		"vault://secret/gitlab/prod#token",
		"vault://secret/gitlab?version=3#token",
		"vault://ci/sonar?mount=kv/team-a#token",
		"vault://gitlab?mount=secret#token",
	}
	for _, v := range good {
		r, err := secrets.Parse(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckRef(r); err != nil {
			t.Errorf("CheckRef(%q) = %v", v, err)
		}
	}
	bad := map[string]string{
		"vault://secret/gitlab":              "key to read",
		"vault://gitlab#token":               "<mount>/<path>",
		"vault:///secret/gitlab#token":       "empty segment",
		"vault://secret//gitlab#token":       "empty segment",
		"vault://secret/gitlab/#token":       "empty segment",
		"vault://secret/../sys/x#token":      "not allowed",
		"vault://secret/x?version=0#token":   "positive",
		"vault://secret/x?version=abc#token": "positive",
		"vault://secret/x?stage=a#token":     "unknown option",
		"vault://x?mount=#token":             "non-empty",
	}
	for v, want := range bad {
		r, err := secrets.Parse(v)
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if err := secrets.Check(r); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Check(%q) = %v, want error containing %q", v, err, want)
		}
	}
	if !secrets.HasBackend(secrets.SchemeVault) {
		t.Fatal("init should register the vault backend")
	}
}

func TestTokenAuthKVRead(t *testing.T) {
	t.Cleanup(secrets.Reset)
	fv := newFakeVault(t)
	srv := httptest.NewServer(http.HandlerFunc(fv.handler))
	defer srv.Close()

	r := resolver(t, secrets.VaultSettings{}, env(map[string]string{EnvAddress: srv.URL + "/", EnvToken: fv.token}))
	ctx := context.Background()
	for range 3 {
		v, err := r.Resolve(ctx, "vault://secret/gitlab/prod#token")
		if err != nil || v != "glpat-from-vault-0123456789" {
			t.Fatalf("%q %v", v, err)
		}
	}
	if v, err := r.Resolve(ctx, "vault://secret/gitlab/prod#port"); err != nil || v != "587" {
		t.Fatalf("number key: %q %v", v, err)
	}
	if fv.reads.Load() != 1 {
		t.Fatalf("KV read %d times, want 1 (cached per run)", fv.reads.Load())
	}
	if v, err := r.Resolve(ctx, "vault://secret/gitlab/prod?version=2#token"); err != nil || v != "glpat-old-version-987654" {
		t.Fatalf("version: %q %v", v, err)
	}
	if v, err := r.Resolve(ctx, "vault://ci/sonar?mount=kv/team-a#token"); err != nil || v != "sonar-from-vault-abcdef" {
		t.Fatalf("nested mount: %q %v", v, err)
	}
	if fv.logins.Load() != 0 {
		t.Fatal("token auth must not call a login endpoint")
	}
	if !secrets.IsSecret(fv.token) {
		t.Fatal("the Vault token must be masked")
	}

	_, err := r.Resolve(ctx, "vault://secret/gitlab/prod?version=1#token")
	if err == nil || !strings.Contains(err.Error(), "deleted or destroyed") {
		t.Fatalf("deleted version: %v", err)
	}
	_, err = r.Resolve(ctx, "vault://secret/missing#token")
	if err == nil || !strings.Contains(err.Error(), "not found") || !strings.Contains(err.Error(), "KV version 2") {
		t.Fatalf("missing: %v", err)
	}
	_, err = r.Resolve(ctx, "vault://secret/gitlab/prod#nope")
	if err == nil || strings.Contains(err.Error(), "glpat") {
		t.Fatalf("missing key must not echo the secret: %v", err)
	}
	_, err = r.Resolve(ctx, "vault://secret/gitlab/prod#nested")
	if err == nil {
		t.Fatal("a nested object is not a usable value")
	}
}

func TestPermissionDenied(t *testing.T) {
	t.Cleanup(secrets.Reset)
	fv := newFakeVault(t)
	srv := httptest.NewServer(http.HandlerFunc(fv.handler))
	defer srv.Close()
	tokenFile := writeFile(t, "token", "hvs.other-token-without-policy\n")
	r := resolver(t, secrets.VaultSettings{Address: srv.URL, Auth: secrets.VaultAuthSettings{TokenFile: tokenFile}}, env(nil))
	_, err := r.Resolve(context.Background(), "vault://secret/gitlab/prod#token")
	if err == nil || !strings.Contains(err.Error(), `needs "read" on secret/data/gitlab/prod`) || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("want permission hint, got %v", err)
	}
	if strings.Contains(err.Error(), "hvs.other") {
		t.Fatalf("error leaks the token: %v", err)
	}
}

func TestKubernetesAuthWithNamespace(t *testing.T) {
	t.Cleanup(secrets.Reset)
	fv := newFakeVault(t)
	fv.namespace = "admin/platform"
	srv := httptest.NewServer(http.HandlerFunc(fv.handler))
	defer srv.Close()
	jwt := writeFile(t, "jwt", "eyJ.sa-jwt.sig\n")

	s := secrets.VaultSettings{
		Address:   srv.URL,
		Namespace: "admin/platform",
		Auth:      secrets.VaultAuthSettings{Method: "kubernetes", Role: "governor", Mount: "/k8s-prod/", JWTFile: jwt},
	}
	r := resolver(t, s, env(nil))
	for _, ref := range []string{"vault://secret/gitlab/prod#token", "vault://ci/sonar?mount=kv/team-a#token"} {
		if _, err := r.Resolve(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
	}
	if fv.logins.Load() != 1 {
		t.Fatalf("logged in %d times, want 1 per run", fv.logins.Load())
	}
	if !secrets.IsSecret("eyJ.sa-jwt.sig") || secrets.IsSecret("governor") {
		t.Fatal("the JWT must be masked, the role name must not")
	}

	// Wrong role: the login error names the role and mount.
	secrets.Reset()
	s.Auth.Role = "other"
	_, err := resolver(t, s, env(nil)).Resolve(context.Background(), "vault://secret/gitlab/prod#token")
	if err == nil || !strings.Contains(err.Error(), "kubernetes login") || !strings.Contains(err.Error(), `role "other"`) || !strings.Contains(err.Error(), "invalid role") {
		t.Fatalf("login error: %v", err)
	}

	// Namespace from the environment.
	secrets.Reset()
	s.Namespace, s.Auth.Role = "", "governor"
	if _, err := resolver(t, s, env(map[string]string{EnvNamespace: "admin/platform"})).Resolve(context.Background(), "vault://secret/gitlab/prod#token"); err != nil {
		t.Fatalf("VAULT_NAMESPACE fallback: %v", err)
	}
}

func TestAppRoleAuthFromEnv(t *testing.T) {
	t.Cleanup(secrets.Reset)
	fv := newFakeVault(t)
	srv := httptest.NewServer(http.HandlerFunc(fv.handler))
	defer srv.Close()
	e := env(map[string]string{
		EnvAddress: srv.URL, EnvAuthMethod: "AppRole", EnvRoleID: "role-123", EnvSecretID: "secret-id-456789",
	})
	r := resolver(t, secrets.VaultSettings{}, e)
	if v, err := r.Resolve(context.Background(), "vault://secret/gitlab/prod#token"); err != nil || v != "glpat-from-vault-0123456789" {
		t.Fatalf("%q %v", v, err)
	}
	if !secrets.IsSecret("secret-id-456789") || secrets.IsSecret("role-123") {
		t.Fatal("the secret ID must be masked, the role ID must not")
	}

	// secret_id_file wins over VAULT_SECRET_ID.
	secrets.Reset()
	sid := writeFile(t, "sid", "secret-id-456789")
	s := secrets.VaultSettings{Auth: secrets.VaultAuthSettings{SecretIDFile: sid}}
	e2 := env(map[string]string{EnvAddress: srv.URL, EnvAuthMethod: "approle", EnvRoleID: "role-123", EnvSecretID: "wrong"})
	if _, err := resolver(t, s, e2).Resolve(context.Background(), "vault://secret/gitlab/prod#token"); err != nil {
		t.Fatalf("secret_id_file: %v", err)
	}
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if fv.lastLogin["secret_id"] != "secret-id-456789" {
		t.Fatalf("login body %v", fv.lastLogin)
	}
}

func TestCACert(t *testing.T) {
	t.Cleanup(secrets.Reset)
	fv := newFakeVault(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(fv.handler))
	defer srv.Close()

	// Without the CA the TLS handshake fails.
	r := resolver(t, secrets.VaultSettings{Address: srv.URL}, env(map[string]string{EnvToken: fv.token}))
	if _, err := r.Resolve(context.Background(), "vault://secret/gitlab/prod#token"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("want TLS error, got %v", err)
	}

	ca := writeFile(t, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	secrets.Reset()
	r = resolver(t, secrets.VaultSettings{Address: srv.URL}, env(map[string]string{EnvToken: fv.token, EnvCACert: ca}))
	if _, err := r.Resolve(context.Background(), "vault://secret/gitlab/prod#token"); err != nil {
		t.Fatalf("VAULT_CACERT: %v", err)
	}

	if _, err := New(secrets.VaultSettings{Address: srv.URL, CACert: writeFile(t, "bad.pem", "nope")}, env(nil)); err == nil {
		t.Fatal("a CA file without certificates must fail")
	}
}

func TestConfigErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cases := []struct {
		s    secrets.VaultSettings
		env  map[string]string
		want string
	}{
		{secrets.VaultSettings{}, nil, "no Vault address"},
		{secrets.VaultSettings{Address: "vault.example.com"}, nil, "http(s) URL"},
		{secrets.VaultSettings{Address: "https://v", Auth: secrets.VaultAuthSettings{Method: "ldap"}}, nil, "unknown Vault auth method"},
		{secrets.VaultSettings{Address: "https://v", Auth: secrets.VaultAuthSettings{Method: "kubernetes"}}, nil, "needs a role"},
		{secrets.VaultSettings{Address: "https://v", Auth: secrets.VaultAuthSettings{Method: "approle"}}, nil, "needs a role ID"},
		{secrets.VaultSettings{Address: "https://v", CACert: "/nonexistent/ca.pem"}, nil, "CA certificate"},
	}
	for _, c := range cases {
		if _, err := New(c.s, env(c.env)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("New(%+v) = %v, want %q", c.s, err, c.want)
		}
	}

	// Token method with no token anywhere fails at login, naming the options.
	b, err := New(secrets.VaultSettings{Address: "https://v"}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := secrets.Parse("vault://secret/x#k")
	if _, err := b.Fetch(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "no Vault token") {
		t.Fatalf("want no-token error, got %v", err)
	}

	// ~/.vault-token is the last fallback.
	if err := os.WriteFile(filepath.Join(home, ".vault-token"), []byte("hvs.from-home\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := b.staticToken(); err != nil || tok != "hvs.from-home" {
		t.Fatalf("%q %v", tok, err)
	}
}
