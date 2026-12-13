package webhook

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
)

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func TestParseEvent(t *testing.T) {
	sys := hdr(HeaderEvent, "System Hook")
	tests := []struct {
		name        string
		h           http.Header
		body        string
		wantIgnored bool
		wantErr     bool
		wantName    string
		wantPIDs    []int64
		wantGIDs    []int64
		wantGPaths  []string
	}{
		{name: "project_create", h: sys, body: `{"event_name":"project_create","project_id":74,"path_with_namespace":"acme/api"}`, wantName: "project_create", wantPIDs: []int64{74}},
		{name: "project_transfer", h: sys, body: `{"event_name":"project_transfer","project_id":74,"path_with_namespace":"acme/new/api","old_path_with_namespace":"other/api"}`, wantName: "project_transfer", wantPIDs: []int64{74}},
		{name: "user_add_to_team", h: sys, body: `{"event_name":"user_add_to_team","project_id":5,"project_path_with_namespace":"acme/web"}`, wantName: "user_add_to_team", wantPIDs: []int64{5}},
		{name: "group_create", h: sys, body: `{"event_name":"group_create","group_id":78,"full_path":"acme/team"}`, wantName: "group_create", wantGIDs: []int64{78}, wantGPaths: []string{"acme/team"}},
		{name: "member hook", h: hdr(HeaderEvent, "Member Hook"), body: `{"event_name":"user_add_to_group","group_id":9,"group_path":"acme"}`, wantName: "user_add_to_group", wantGIDs: []int64{9}},
		{name: "subgroup_create", h: hdr(HeaderEvent, "Subgroup Hook"), body: `{"event_name":"subgroup_create","group_id":12,"full_path":"acme/sub"}`, wantName: "subgroup_create", wantGIDs: []int64{12}},
		{name: "branch creation push", h: hdr(HeaderEvent, "Push Hook"), body: `{"object_kind":"push","before":"0000000000000000000000000000000000000000","ref":"refs/heads/main","project":{"id":3,"path_with_namespace":"acme/x"}}`, wantName: "push", wantPIDs: []int64{3}},
		{name: "push to existing branch", h: hdr(HeaderEvent, "Push Hook"), body: `{"object_kind":"push","before":"abc123","ref":"refs/heads/main","project_id":3}`, wantIgnored: true},
		{name: "tag push", h: hdr(HeaderEvent, "Tag Push Hook"), body: `{"object_kind":"tag_push","project_id":3}`, wantIgnored: true},
		{name: "project_destroy", h: sys, body: `{"event_name":"project_destroy","project_id":74}`, wantIgnored: true},
		{name: "merge request", h: hdr(HeaderEvent, "Merge Request Hook"), body: `{"object_kind":"merge_request"}`, wantIgnored: true},
		{name: "missing header", h: http.Header{}, body: `{"event_name":"project_create","project_id":1}`, wantErr: true},
		{name: "bad json", h: sys, body: `{`, wantErr: true},
		{name: "no ids", h: sys, body: `{"event_name":"project_create"}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := ParseEvent(tt.h, []byte(tt.body))
			switch {
			case tt.wantIgnored:
				if !errors.Is(err, ErrIgnored) {
					t.Fatalf("want ErrIgnored, got %v", err)
				}
				return
			case tt.wantErr:
				if err == nil || errors.Is(err, ErrIgnored) {
					t.Fatalf("want error, got %v", err)
				}
				return
			case err != nil:
				t.Fatal(err)
			}
			if ev.Name != tt.wantName {
				t.Errorf("name %q, want %q", ev.Name, tt.wantName)
			}
			if !equal(ev.Scope.ProjectIDs, tt.wantPIDs) || !equal(ev.Scope.GroupIDs, tt.wantGIDs) {
				t.Errorf("scope %+v", ev.Scope)
			}
			if tt.wantGPaths != nil && !equal(ev.Scope.GroupPaths, tt.wantGPaths) {
				t.Errorf("group paths %v, want %v", ev.Scope.GroupPaths, tt.wantGPaths)
			}
		})
	}
}

func equal[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTokenMatches(t *testing.T) {
	if !TokenMatches("s3cret-value", "s3cret-value") {
		t.Error("equal tokens should match")
	}
	for _, got := range []string{"", "s3cret", "s3cret-value2"} {
		if TokenMatches(got, "s3cret-value") {
			t.Errorf("%q should not match", got)
		}
	}
	if TokenMatches("", "") {
		t.Error("empty secret must never match")
	}
}

func TestParseEventFilter(t *testing.T) {
	f, err := ParseEventFilter([]string{"Project_Create", " group_create "})
	if err != nil || !f["project_create"] || !f["group_create"] || len(f) != 2 {
		t.Fatalf("filter %v err %v", f, err)
	}
	if f, err := ParseEventFilter(nil); err != nil || f != nil {
		t.Fatalf("empty list should allow all: %v %v", f, err)
	}
	if _, err := ParseEventFilter([]string{"merge_request"}); err == nil {
		t.Fatal("unsupported event should fail")
	}
}

func multiPolicy() *config.PolicyConfig {
	return &config.PolicyConfig{Instances: []config.InstanceConfig{
		{Name: "saas", GitLabSettingsConfig: config.GitLabSettingsConfig{BaseURL: "https://gitlab.com/api/v4"}},
		{Name: "onprem", GitLabSettingsConfig: config.GitLabSettingsConfig{BaseURL: "https://git.example.com/api/v4"}},
	}}
}

func TestResolveInstance(t *testing.T) {
	single := &config.PolicyConfig{}
	if n, err := ResolveInstance(single, "", "https://gitlab.com"); err != nil || n != "" {
		t.Fatalf("single: %q %v", n, err)
	}
	if _, err := ResolveInstance(single, "saas", ""); err == nil {
		t.Fatal("instance param on single-instance policy should fail")
	}
	multi := multiPolicy()
	if n, err := ResolveInstance(multi, "onprem", "https://gitlab.com"); err != nil || n != "onprem" {
		t.Fatalf("explicit: %q %v", n, err)
	}
	if n, err := ResolveInstance(multi, "", "https://git.example.com"); err != nil || n != "onprem" {
		t.Fatalf("by header: %q %v", n, err)
	}
	if _, err := ResolveInstance(multi, "", ""); err == nil {
		t.Fatal("no hint should fail")
	}
	if _, err := ResolveInstance(multi, "nope", ""); err == nil {
		t.Fatal("unknown name should fail")
	}
}

func TestApplyScope(t *testing.T) {
	cfg := multiPolicy()
	scope := &config.TargetScope{ProjectIDs: []int64{1}}
	if err := ApplyScope(cfg, "onprem", scope); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Instances) != 1 || cfg.Instances[0].Name != "onprem" || cfg.Run.Scope != scope {
		t.Fatalf("cfg not narrowed: %+v", cfg.Instances)
	}
	runs, err := cfg.InstanceRuns()
	if err != nil || runs[0].Config.Run.Scope != scope {
		t.Fatalf("scope not propagated to instance runs: %v", err)
	}
	if err := ApplyScope(multiPolicy(), "", scope); err == nil {
		t.Fatal("multi-instance without name should fail")
	}
}

func TestCheckLicenseRequiresEnterprise(t *testing.T) {
	t.Setenv("DIVMORA_LICENSE_KEY", "")
	t.Setenv("DIVMORA_LICENSE_FILE", "")
	t.Setenv("HOME", t.TempDir())
	err := CheckLicense(&config.PolicyConfig{})
	if err == nil || !strings.Contains(err.Error(), "runtime.webhook_receiver") {
		t.Fatalf("want licence error naming the feature, got %v", err)
	}
}

type recorder struct {
	mu    sync.Mutex
	calls []call
	done  chan struct{}
}

type call struct {
	instance string
	scope    *config.TargetScope
}

func (r *recorder) run(_ context.Context, instance string, scope *config.TargetScope) error {
	r.mu.Lock()
	r.calls = append(r.calls, call{instance, scope})
	r.mu.Unlock()
	r.done <- struct{}{}
	return nil
}

func waitCall(t *testing.T, r *recorder) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("run not started")
	}
}

func TestDispatcherBatchesBursts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &recorder{done: make(chan struct{}, 10)}
	d := NewDispatcher(ctx, r.run, DispatcherOptions{Debounce: 50 * time.Millisecond, MaxDelay: time.Second}, nil)

	d.Enqueue("", &config.TargetScope{ProjectIDs: []int64{1}, Reason: "a"})
	d.Enqueue("", &config.TargetScope{ProjectIDs: []int64{2}, Reason: "b"})
	d.Enqueue("", &config.TargetScope{ProjectIDs: []int64{1}, Reason: "a"})
	d.Enqueue("other", &config.TargetScope{GroupIDs: []int64{7}})
	waitCall(t, r)
	waitCall(t, r)

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) != 2 {
		t.Fatalf("want 2 runs (one per instance), got %d", len(r.calls))
	}
	for _, c := range r.calls {
		switch c.instance {
		case "":
			if !equal(c.scope.ProjectIDs, []int64{1, 2}) || c.scope.Reason != "a, b (+1 more events)" {
				t.Errorf("merged scope %+v", c.scope)
			}
		case "other":
			if !equal(c.scope.GroupIDs, []int64{7}) {
				t.Errorf("other scope %+v", c.scope)
			}
		}
	}
}

func TestDispatcherOverflowRunsFullFleet(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &recorder{done: make(chan struct{}, 10)}
	d := NewDispatcher(ctx, r.run, DispatcherOptions{Debounce: 20 * time.Millisecond, MaxScope: 2}, nil)
	for i := int64(1); i <= 3; i++ {
		d.Enqueue("", &config.TargetScope{ProjectIDs: []int64{i}})
	}
	waitCall(t, r)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls[0].scope != nil {
		t.Fatalf("overflow should run the full fleet (nil scope), got %+v", r.calls[0].scope)
	}
}

func newTestServer(t *testing.T, r *recorder, mod func(*ServerOptions)) http.Handler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	opts := ServerOptions{
		Secret:     "test-secret-0123456789",
		Dispatcher: NewDispatcher(ctx, r.run, DispatcherOptions{Debounce: 10 * time.Millisecond}, nil),
		Metrics:    NewMetrics(),
	}
	if mod != nil {
		mod(&opts)
	}
	return NewHandler(opts)
}

func post(h http.Handler, token, event, body string, extra ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, HookPath, strings.NewReader(body))
	if token != "" {
		req.Header.Set(HeaderToken, token)
	}
	if event != "" {
		req.Header.Set(HeaderEvent, event)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServer(t *testing.T) {
	r := &recorder{done: make(chan struct{}, 10)}
	h := newTestServer(t, r, nil)
	body := `{"event_name":"project_create","project_id":74,"path_with_namespace":"acme/api"}`

	if rec := post(h, "wrong", "System Hook", body); rec.Code != http.StatusUnauthorized {
		t.Errorf("bad token: %d", rec.Code)
	}
	if rec := post(h, "test-secret-0123456789", "", body); rec.Code != http.StatusBadRequest {
		t.Errorf("missing event header: %d", rec.Code)
	}
	if rec := post(h, "test-secret-0123456789", "System Hook", `{"event_name":"project_destroy","project_id":1}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ignored") {
		t.Errorf("ignored event: %d %s", rec.Code, rec.Body)
	}
	rec := post(h, "test-secret-0123456789", "System Hook", body, HeaderIdempotencyKey, "k1")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"queued"`) {
		t.Fatalf("accepted: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h, "test-secret-0123456789", "System Hook", body, HeaderIdempotencyKey, "k1"); !strings.Contains(rec.Body.String(), "duplicate") {
		t.Errorf("duplicate delivery: %d %s", rec.Code, rec.Body)
	}
	waitCall(t, r)

	req := httptest.NewRequest(http.MethodGet, HookPath, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET hook: %d", rr.Code)
	}
	for _, p := range []string{"/healthz", "/readyz", "/metrics"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusOK {
			t.Errorf("%s: %d", p, rr.Code)
		}
		if p == "/metrics" && !strings.Contains(rr.Body.String(), `glfg_webhook_requests_total{result="accepted"} 1`) {
			t.Errorf("metrics missing accepted counter:\n%s", rr.Body)
		}
	}
}

func TestServerEventFilterAndRateLimit(t *testing.T) {
	r := &recorder{done: make(chan struct{}, 10)}
	h := newTestServer(t, r, func(o *ServerOptions) {
		o.Events = map[string]bool{"group_create": true}
		o.RequestsPerSecond = 0.001
		o.Burst = 1
	})
	body := `{"event_name":"project_create","project_id":74}`
	if rec := post(h, "test-secret-0123456789", "System Hook", body); !strings.Contains(rec.Body.String(), "not enabled") {
		t.Errorf("filtered event: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h, "test-secret-0123456789", "System Hook", body); rec.Code != http.StatusTooManyRequests {
		t.Errorf("rate limit: %d", rec.Code)
	}
}

func TestServerRoutesMultiInstance(t *testing.T) {
	r := &recorder{done: make(chan struct{}, 10)}
	h := newTestServer(t, r, func(o *ServerOptions) { o.Policy = multiPolicy })
	body := `{"event_name":"project_create","project_id":74}`
	if rec := post(h, "test-secret-0123456789", "System Hook", body); rec.Code != http.StatusBadRequest {
		t.Errorf("unroutable event: %d %s", rec.Code, rec.Body)
	}
	rec := post(h, "test-secret-0123456789", "System Hook", body, HeaderInstance, "https://git.example.com")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"instance":"onprem"`) {
		t.Fatalf("routed: %d %s", rec.Code, rec.Body)
	}
	waitCall(t, r)
}

func TestCheckLicenseEnterprise(t *testing.T) {
	license.SetVerificationPublicKey(testutil.GetTestPublicKey())
	defer license.ResetVerificationPublicKey()
	cfg := &config.PolicyConfig{}
	cfg.Settings.License.Key = testutil.CLITestToken
	if err := CheckLicense(cfg); err != nil {
		t.Fatalf("enterprise licence should entitle the receiver: %v", err)
	}
}
