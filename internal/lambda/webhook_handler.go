package lambda

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/webhook"
)

// handleGitLabWebhook runs a reconciliation scoped to the project or group a
// GitLab event touched. The token is checked against GLFG_WEBHOOK_SECRET
// from the function's environment, and the policy comes from the
// function's own CONFIG_* settings, never from the request.
//
// Lambda has no state between invocations, so events are neither batched
// nor de-duplicated here; each accepted event runs synchronously.
func (h *Handler) handleGitLabWebhook(ctx context.Context, headers http.Header, instanceParam string, body []byte, startTime time.Time) *APIGatewayProxyResponse {
	secret := ""
	if h.lookupEnv != nil {
		if v, ok := h.lookupEnv(webhook.EnvSecret); ok {
			secret = strings.TrimSpace(v)
		}
	}
	if secret == "" {
		return webhookError(http.StatusServiceUnavailable, fmt.Errorf("GitLab webhook receiver is not configured: set %s on the function", webhook.EnvSecret), startTime)
	}
	if !webhook.TokenMatches(headers.Get(webhook.HeaderToken), secret) {
		return webhookError(http.StatusUnauthorized, fmt.Errorf("invalid or missing %s", webhook.HeaderToken), startTime)
	}

	ev, err := webhook.ParseEvent(headers, body)
	if err != nil {
		if errors.Is(err, webhook.ErrIgnored) {
			resp := &LambdaResponse{
				StatusCode: http.StatusOK,
				Status:     "IGNORED",
				EventType:  EventTypeGitLabWebhook,
				Errors:     []string{err.Error()},
			}
			resp.ExecutionDurationMS = time.Since(startTime).Milliseconds()
			return apigwResponse(resp)
		}
		return webhookError(http.StatusBadRequest, err, startTime)
	}

	cfg, sourceDesc, err := h.resolver.ResolveFromDirectPayload(ctx, nil)
	if err != nil {
		return webhookError(http.StatusInternalServerError, fmt.Errorf("failed to resolve policy config: %w", err), startTime)
	}
	if err := webhook.CheckLicense(cfg); err != nil {
		return webhookError(http.StatusForbidden, fmt.Errorf("webhook receiver not licensed: %w", err), startTime)
	}
	instance, err := webhook.ResolveInstance(cfg, instanceParam, ev.Instance)
	if err != nil {
		return webhookError(http.StatusBadRequest, err, startTime)
	}
	if err := webhook.ApplyScope(cfg, instance, &ev.Scope); err != nil {
		return webhookError(http.StatusBadRequest, err, startTime)
	}

	dryRun := cfg.Settings.DryRun == nil || *cfg.Settings.DryRun
	execRes, execErr := h.executeEngine(ctx, cfg)
	resp := BuildLambdaResponse(EventTypeGitLabWebhook, sourceDesc, dryRun, execRes, execErr, startTime)
	return apigwResponse(resp)
}

func webhookError(status int, err error, startTime time.Time) *APIGatewayProxyResponse {
	return apigwResponse(BuildErrorResponse(EventTypeGitLabWebhook, status, err, startTime))
}

func apigwResponse(resp *LambdaResponse) *APIGatewayProxyResponse {
	body, _ := json.Marshal(resp)
	return &APIGatewayProxyResponse{
		StatusCode: resp.StatusCode,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       string(body),
	}
}

// canonicalHeaders converts API Gateway headers (whose case varies by
// gateway type) into an http.Header.
func canonicalHeaders(in map[string]string) http.Header {
	out := make(http.Header, len(in))
	for k, v := range in {
		out.Set(k, v)
	}
	return out
}
