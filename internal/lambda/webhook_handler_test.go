package lambda_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/engine"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/lambda"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
)

type countingExecutor struct {
	calls int
	scope *config.TargetScope
}

func (c *countingExecutor) Execute(_ context.Context, cfg *config.PolicyConfig) (*engine.ExecutionResult, error) {
	c.calls++
	c.scope = cfg.Run.Scope
	return &engine.ExecutionResult{Success: true, Metrics: &engine.SummaryMetricsSnapshot{}}, nil
}

func gitlabAPIGWEvent(t *testing.T, headers map[string]string, body string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"httpMethod": "POST",
		"path":       "/hooks/gitlab",
		"headers":    headers,
		"body":       body,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHandler_GitLabWebhook(t *testing.T) {
	t.Setenv("DIVMORA_LICENSE_KEY", "")
	t.Setenv("DIVMORA_LICENSE_FILE", "")
	t.Setenv("HOME", t.TempDir())

	const secret = "lambda-secret-0123456789"
	projectCreate := `{"event_name":"project_create","project_id":74,"path_with_namespace":"acme/api"}`
	policy := "version: v1\nsettings:\n  gitlab:\n    base_url: https://gitlab.example.com/api/v4\n    token: x\ntargets:\n  group_selector:\n    group_paths_include: [acme]\n"

	tests := []struct {
		name       string
		env        map[string]string
		headers    map[string]string
		body       string
		wantStatus int
		wantRuns   int
	}{
		{"receiver not configured", map[string]string{}, map[string]string{"x-gitlab-event": "System Hook", "x-gitlab-token": secret}, projectCreate, http.StatusServiceUnavailable, 0},
		{"wrong token", map[string]string{"GLFG_WEBHOOK_SECRET": secret}, map[string]string{"X-Gitlab-Event": "System Hook", "X-Gitlab-Token": "nope"}, projectCreate, http.StatusUnauthorized, 0},
		{"ignored event", map[string]string{"GLFG_WEBHOOK_SECRET": secret}, map[string]string{"X-Gitlab-Event": "System Hook", "X-Gitlab-Token": secret}, `{"event_name":"project_destroy","project_id":1}`, http.StatusOK, 0},
		{"licensed scoped run", map[string]string{"GLFG_WEBHOOK_SECRET": secret, "CONFIG_YAML": policy, "DIVMORA_LICENSE_KEY": testutil.CLITestToken}, map[string]string{"X-Gitlab-Event": "System Hook", "X-Gitlab-Token": secret}, projectCreate, http.StatusOK, 1},
		{"unlicensed", map[string]string{"GLFG_WEBHOOK_SECRET": secret, "CONFIG_YAML": policy}, map[string]string{"X-Gitlab-Event": "System Hook", "X-Gitlab-Token": secret}, projectCreate, http.StatusForbidden, 0},
	}
	license.SetVerificationPublicKey(testutil.GetTestPublicKey())
	defer license.ResetVerificationPublicKey()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DIVMORA_LICENSE_KEY", tt.env["DIVMORA_LICENSE_KEY"])
			exec := &countingExecutor{}
			h := lambda.NewHandler(
				lambda.WithEnvLookup(func(k string) (string, bool) { v, ok := tt.env[k]; return v, ok }),
				lambda.WithClientFactory(func(*config.GitLabSettingsConfig, ...config.EnvLookupFunc) (gitlab.GitLabClient, error) {
					return &mockGitLabClientStub{}, nil
				}),
				lambda.WithEngineFactory(func(gitlab.GitLabClient, *config.PolicyConfig) lambda.EngineExecutor { return exec }),
			)
			respAny, err := h.HandleRequest(context.Background(), gitlabAPIGWEvent(t, tt.headers, tt.body))
			if err != nil {
				t.Fatal(err)
			}
			resp, ok := respAny.(*lambda.APIGatewayProxyResponse)
			if !ok {
				t.Fatalf("got %T", respAny)
			}
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status %d, want %d: %s", resp.StatusCode, tt.wantStatus, resp.Body)
			}
			var body lambda.LambdaResponse
			if err := json.Unmarshal([]byte(resp.Body), &body); err != nil {
				t.Fatal(err)
			}
			if body.EventType != lambda.EventTypeGitLabWebhook {
				t.Errorf("event type %q", body.EventType)
			}
			if exec.calls != tt.wantRuns {
				t.Errorf("engine ran %d times, want %d", exec.calls, tt.wantRuns)
			}
			if exec.calls > 0 && (exec.scope == nil || len(exec.scope.ProjectIDs) != 1 || exec.scope.ProjectIDs[0] != 74) {
				t.Errorf("engine scope %+v, want project 74", exec.scope)
			}
		})
	}
}
