package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/engine"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/notify"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
)

func runResult() *engine.ExecutionResult {
	return &engine.ExecutionResult{
		DryRun:  true,
		Metrics: &engine.SummaryMetricsSnapshot{TotalScanned: 3, TotalChanged: 1, TotalFailed: 1},
		TargetResults: []*engine.TargetResult{
			{TargetPath: "team/clean", Operations: []*engine.OperationResult{{OperationName: "push_rules", Success: true}}},
			{TargetPath: "team/drift", Operations: []*engine.OperationResult{{OperationName: "protected_branches", Success: true, HasChanges: true}}},
			{Instance: "onprem", TargetPath: "team/broken", Operations: []*engine.OperationResult{{OperationName: "variables", Error: errors.New("403 Forbidden")}}},
		},
		Instances: []*engine.InstanceSummary{{Name: "saas"}, {Name: "onprem"}},
	}
}

func TestFromExecution(t *testing.T) {
	s := notify.FromExecution(runResult(), nil)
	assert.Equal(t, "run", s.Command)
	assert.Equal(t, "plan", s.Mode)
	assert.Equal(t, config.NotifyCritical, s.Severity)
	assert.Equal(t, map[string]int{"critical": 1, "warning": 1, "changed": 0, "info": 0}, s.Counts)
	require.Len(t, s.Items, 2)
	assert.Equal(t, notify.Item{Severity: "critical", Target: "onprem:team/broken", Source: "variables", Message: "403 Forbidden"}, s.Items[0], "most severe first")
	assert.Equal(t, "drift detected (0 field(s))", s.Items[1].Message)
	assert.Equal(t, []string{"saas", "onprem"}, s.Instances)
	assert.Contains(t, s.Headline(), "governance plan found 2 issue(s) (1 critical, 1 warning)")

	clean := notify.FromExecution(&engine.ExecutionResult{Metrics: &engine.SummaryMetricsSnapshot{}}, nil)
	assert.Equal(t, config.NotifyInfo, clean.Severity)
	assert.Contains(t, clean.Headline(), "governance run found no issues")

	failed := notify.FromExecution(nil, errors.New("fleet discovery failed"))
	assert.Equal(t, config.NotifyCritical, failed.Severity)
	assert.Equal(t, "fleet discovery failed", failed.Items[0].Message)
}

func TestFromAudit(t *testing.T) {
	rep := &audit.AuditReport{
		GovernorVersion:         "0.21.0",
		Summary:                 audit.SummaryMetrics{TotalProjectsScanned: 4, TotalViolations: 3},
		GroupSettingFindings:    []audit.GroupSettingFinding{{GroupPath: "fleet", Severity: audit.SeverityHigh, Details: "Two-factor authentication is not required"}},
		DeployKeyFindings:       []audit.DeployKeyFinding{{ProjectPath: "fleet/app", KeyTitle: "ci", Severity: audit.SeverityMedium, Details: "write access"}},
		ProtectedBranchFindings: []audit.ProtectedBranchFinding{{ProjectPath: "fleet/app", BranchName: "main", Severity: audit.SeverityPass}, {ProjectPath: "fleet/lib", BranchName: "main", Severity: audit.SeverityLow, Details: "x"}},
	}
	s := notify.FromAudit(rep, "fleet-audit.xlsx")
	assert.Equal(t, config.NotifyCritical, s.Severity)
	assert.Equal(t, map[string]int{"critical": 1, "warning": 2, "changed": 0, "info": 0}, s.Counts, "PASS findings are left out")
	assert.Equal(t, "group_settings", s.Items[0].Source)
	assert.Equal(t, "fleet-audit.xlsx", s.ReportPath)
	assert.Equal(t, "0.21.0", s.Version)
}

func TestFromAuditIncomplete(t *testing.T) {
	rep := &audit.AuditReport{
		Summary: audit.SummaryMetrics{TotalProjectsScanned: 2, IncompleteProjectsCount: 1, IncompleteGroupsCount: 1, AuditErrorCount: 2},
		AuditErrors: []audit.AuditError{
			{ResourceType: "project", ResourcePath: "fleet/app", Module: "user_access", Error: "503 Service Unavailable"},
			{ResourceType: "group", ResourcePath: "fleet", Module: "group_settings", Error: "403 Forbidden"},
		},
	}
	s := notify.FromAudit(rep, "")
	assert.Equal(t, 2, s.Failed)
	assert.Equal(t, 2, s.Counts[config.NotifyWarning])
	assert.Equal(t, "user_access", s.Items[0].Source)
	assert.Contains(t, s.Items[0].Message, "findings missing")
}

func TestForChannel(t *testing.T) {
	s := notify.FromExecution(runResult(), nil)
	crit := s.ForChannel("critical")
	assert.Len(t, crit.Items, 1)
	assert.Equal(t, 1, crit.TotalItems)
	assert.Len(t, s.Items, 2, "the original is not modified")
}

type capture struct {
	mu      sync.Mutex
	bodies  map[string][]byte
	queries map[string]string
}

func (c *capture) handler(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies[r.URL.Path] = b
		c.queries[r.URL.Path] = r.URL.RawQuery
		c.mu.Unlock()
		w.WriteHeader(status)
	}
}

func newServer(t *testing.T, status int) (*httptest.Server, *capture) {
	t.Helper()
	c := &capture{bodies: map[string][]byte{}, queries: map[string]string{}}
	srv := httptest.NewTLSServer(c.handler(status))
	t.Cleanup(srv.Close)
	return srv, c
}

func dispatcherFor(srv *httptest.Server, pub notify.SNSPublisher) *notify.Dispatcher {
	d := notify.NewDispatcher()
	client := srv.Client()
	client.CheckRedirect = d.HTTP.CheckRedirect
	client.Timeout = notify.Timeout
	d.HTTP = client
	d.NewSNS = func(context.Context, string) (notify.SNSPublisher, error) { return pub, nil }
	return d
}

type fakeSNS struct {
	in *sns.PublishInput
}

func (f *fakeSNS) Publish(_ context.Context, in *sns.PublishInput, _ ...func(*sns.Options)) (*sns.PublishOutput, error) {
	f.in = in
	return &sns.PublishOutput{}, nil
}

func TestDispatch_AllChannels(t *testing.T) {
	srv, got := newServer(t, http.StatusOK)
	pub := &fakeSNS{}
	d := dispatcherFor(srv, pub)
	var region string
	d.NewSNS = func(_ context.Context, r string) (notify.SNSPublisher, error) { region = r; return pub, nil }

	res := runResult()
	res.TargetResults[1].TargetPath = "team/<!channel>"
	s := notify.FromExecution(res, nil)

	n := &config.NotificationsConfig{
		Slack:   &config.SlackNotifyConfig{WebhookURL: srv.URL + "/slack", Channel: "#sec"},
		Teams:   &config.TeamsNotifyConfig{WebhookURL: srv.URL + "/teams"},
		Webhook: &config.WebhookNotifyConfig{URL: srv.URL + "/hook"},
		SNS:     &config.SNSNotifyConfig{TopicARN: "arn:aws:sns:eu-west-1:123456789012:alerts"},
	}
	results := d.Dispatch(context.Background(), n, s)
	require.Len(t, results, 4)
	for _, r := range results {
		assert.True(t, r.Sent, "%s: %v %s", r.Channel, r.Err, r.Skipped)
	}

	var slack map[string]any
	require.NoError(t, json.Unmarshal(got.bodies["/slack"], &slack))
	assert.Equal(t, "#sec", slack["channel"])
	assert.Contains(t, slack["text"], "1 critical, 1 warning")
	raw := string(got.bodies["/slack"])
	assert.NotContains(t, raw, "<!channel>", "GitLab text can't trigger mentions")
	assert.Contains(t, raw, "\\u0026lt;!channel\\u0026gt;")
	assert.Contains(t, raw, "#D93025")

	var teams map[string]any
	require.NoError(t, json.Unmarshal(got.bodies["/teams"], &teams))
	att := teams["attachments"].([]any)[0].(map[string]any)
	assert.Equal(t, "application/vnd.microsoft.card.adaptive", att["contentType"])
	assert.Equal(t, "AdaptiveCard", att["content"].(map[string]any)["type"])

	var hook notify.Summary
	require.NoError(t, json.Unmarshal(got.bodies["/hook"], &hook))
	assert.Equal(t, "run", hook.Command)
	assert.Len(t, hook.Items, 2)

	assert.Equal(t, "eu-west-1", region)
	require.NotNil(t, pub.in)
	assert.Equal(t, "arn:aws:sns:eu-west-1:123456789012:alerts", *pub.in.TopicArn)
	assert.LessOrEqual(t, len(*pub.in.Subject), 100)
	var msg notify.Summary
	require.NoError(t, json.Unmarshal([]byte(*pub.in.Message), &msg))
	assert.Equal(t, config.NotifyCritical, msg.Severity)
}

func TestDispatch_MinSeverityAndFailures(t *testing.T) {
	srv, got := newServer(t, http.StatusInternalServerError)
	d := dispatcherFor(srv, &fakeSNS{})
	warn := notify.FromExecution(&engine.ExecutionResult{TargetResults: []*engine.TargetResult{{TargetPath: "a", Operations: []*engine.OperationResult{{Success: true, HasChanges: true}}}}}, nil)

	results := d.Dispatch(context.Background(), &config.NotificationsConfig{
		Slack:   &config.SlackNotifyConfig{WebhookURL: srv.URL + "/secret-token-path", MinSeverity: "critical"},
		Webhook: &config.WebhookNotifyConfig{URL: srv.URL + "/secret-token-path"},
	}, warn)
	require.Len(t, results, 2)
	assert.Contains(t, results[0].Skipped, "below min_severity critical")
	assert.Error(t, results[1].Err)
	assert.Contains(t, results[1].Err.Error(), "HTTP 500")
	assert.NotContains(t, results[1].Err.Error(), "secret-token-path", "errors never contain the webhook path")
	_, slackCalled := got.bodies["/slack"]
	assert.False(t, slackCalled)
}

func TestDispatch_DoesNotFollowRedirects(t *testing.T) {
	var hits int
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	t.Cleanup(target.Close)
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)

	d := dispatcherFor(redirect, nil)
	s := notify.FromExecution(nil, errors.New("boom"))
	results := d.Dispatch(context.Background(), &config.NotificationsConfig{Webhook: &config.WebhookNotifyConfig{URL: redirect.URL}}, s)
	require.Len(t, results, 1)
	assert.ErrorContains(t, results[0].Err, "HTTP 307")
	assert.Zero(t, hits, "the payload must not follow the redirect")
}

func TestResolve(t *testing.T) {
	env := map[string]string{
		notify.EnvSlackWebhook: "https://env.example/slack",
		notify.EnvTeamsWebhook: "https://env.example/teams",
		notify.EnvMinSeverity:  "critical",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	policy := &config.NotificationsConfig{Slack: &config.SlackNotifyConfig{WebhookURL: "https://policy.example/slack", MinSeverity: "info"}}

	n := notify.Resolve(policy, notify.Overrides{}, lookup)
	assert.Equal(t, "https://policy.example/slack", n.Slack.WebhookURL, "policy wins over env")
	assert.Equal(t, "info", n.Slack.MinSeverity, "a channel's own min_severity wins over env")
	assert.Equal(t, "https://env.example/teams", n.Teams.WebhookURL, "env fills a channel the policy doesn't set")
	assert.Equal(t, "critical", n.Teams.MinSeverity)
	assert.Equal(t, "https://policy.example/slack", policy.Slack.WebhookURL, "the policy is not modified")

	n = notify.Resolve(policy, notify.Overrides{SlackWebhook: "https://flag.example/slack", MinSeverity: "warning"}, lookup)
	assert.Equal(t, "https://flag.example/slack", n.Slack.WebhookURL, "flags win")
	assert.Equal(t, "warning", n.Slack.MinSeverity, "the flag overrides every channel")
	assert.Equal(t, "warning", n.Teams.MinSeverity)

	assert.Nil(t, notify.Resolve(nil, notify.Overrides{}, func(string) (string, bool) { return "", false }))
	assert.Equal(t, []string{"notify.slack", "notify.teams"}, notify.Features(n))
}

func TestSend_ValidationAndLicence(t *testing.T) {
	license.SetVerificationPublicKey(testutil.GetTestPublicKey())
	defer license.ResetVerificationPublicKey()
	t.Setenv("DIVMORA_LICENSE_KEY", "")

	srv, got := newServer(t, http.StatusOK)
	d := dispatcherFor(srv, nil)
	s := notify.FromExecution(nil, errors.New("boom"))
	n := &config.NotificationsConfig{Webhook: &config.WebhookNotifyConfig{URL: srv.URL + "/hook"}}

	assert.Nil(t, notify.Send(context.Background(), d, &config.NotificationsConfig{Webhook: &config.WebhookNotifyConfig{URL: "http://insecure.example"}}, s, notify.Gate{LicenseKey: testutil.CLITestToken}), "http:// is rejected")

	assert.Nil(t, notify.Send(context.Background(), d, n, s, notify.Gate{}), "without a Pro licence nothing is sent, whatever the run mode")
	assert.Empty(t, got.bodies)

	results := notify.Send(context.Background(), d, n, s, notify.Gate{LicenseKey: testutil.CLITestToken})
	require.Len(t, results, 1)
	assert.True(t, results[0].Sent)
	assert.NotEmpty(t, got.bodies["/hook"])
}

func TestDispatch_GoogleChat(t *testing.T) {
	srv, got := newServer(t, http.StatusOK)
	d := dispatcherFor(srv, nil)

	res := runResult()
	res.TargetResults[1].TargetPath = `team/<a href="https://evil.example">x</a>`
	res.TargetResults[2].Operations[0].Error = errors.New(strings.Repeat("e", 300))
	s := notify.FromExecution(res, nil)

	results := d.Dispatch(context.Background(), &config.NotificationsConfig{
		GoogleChat: &config.GoogleChatNotifyConfig{WebhookURL: srv.URL + "/v1/spaces/AAA/messages?key=k1&token=t1", ThreadKey: "fleet-governor"},
	}, s)
	require.Len(t, results, 1)
	require.True(t, results[0].Sent, "%v", results[0].Err)
	assert.Equal(t, "google_chat", results[0].Channel)

	q := got.queries["/v1/spaces/AAA/messages"]
	assert.Contains(t, q, "key=k1")
	assert.Contains(t, q, "token=t1")
	assert.Contains(t, q, "messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD")

	var msg struct {
		FallbackText string `json:"fallbackText"`
		Thread       struct {
			ThreadKey string `json:"threadKey"`
		} `json:"thread"`
		CardsV2 []struct {
			CardID string `json:"cardId"`
			Card   struct {
				Header struct {
					Title    string `json:"title"`
					Subtitle string `json:"subtitle"`
				} `json:"header"`
				Sections []struct {
					Header  string `json:"header"`
					Widgets []struct {
						TextParagraph struct {
							Text string `json:"text"`
						} `json:"textParagraph"`
					} `json:"widgets"`
				} `json:"sections"`
			} `json:"card"`
		} `json:"cardsV2"`
	}
	require.NoError(t, json.Unmarshal(got.bodies["/v1/spaces/AAA/messages"], &msg))
	assert.Equal(t, s.Headline(), msg.FallbackText)
	assert.Equal(t, "fleet-governor", msg.Thread.ThreadKey)
	require.Len(t, msg.CardsV2, 1)
	card := msg.CardsV2[0].Card
	assert.Equal(t, "glfg-summary", msg.CardsV2[0].CardID)
	assert.True(t, strings.HasPrefix(card.Header.Title, "🔴 "), card.Header.Title)
	assert.Contains(t, card.Header.Title, "1 critical, 1 warning")
	assert.Equal(t, "Severity: CRITICAL", card.Header.Subtitle)

	require.Len(t, card.Sections, 3, "counts, findings, footer")
	assert.Contains(t, card.Sections[0].Widgets[0].TextParagraph.Text, "<b>Scanned</b>: 3")
	assert.Equal(t, "Findings", card.Sections[1].Header)
	findings := card.Sections[1].Widgets[0].TextParagraph.Text
	assert.Contains(t, findings, `<font color="#D93025"><b>CRITICAL</b></font> variables · onprem:team/broken: `)
	assert.Contains(t, findings, strings.Repeat("e", 199)+"…", "long messages are truncated")
	assert.NotContains(t, findings, "<a href", "GitLab text can't add links")
	assert.Contains(t, findings, "&lt;a href=")
	footer := card.Sections[2].Widgets[0].TextParagraph.Text
	assert.Contains(t, footer, "Command run | Mode plan | Instances: saas, onprem")
	assert.Contains(t, footer, " UTC")
}

func TestDispatch_GoogleChatWithoutThread(t *testing.T) {
	srv, got := newServer(t, http.StatusForbidden)
	d := dispatcherFor(srv, nil)
	clean := notify.FromExecution(&engine.ExecutionResult{Metrics: &engine.SummaryMetricsSnapshot{TotalScanned: 2}}, nil)

	results := d.Dispatch(context.Background(), &config.NotificationsConfig{
		GoogleChat: &config.GoogleChatNotifyConfig{WebhookURL: srv.URL + "/v1/spaces/B/messages?key=k&token=secret-token", MinSeverity: "info"},
	}, clean)
	require.Len(t, results, 1)
	require.Error(t, results[0].Err)
	assert.Contains(t, results[0].Err.Error(), "HTTP 403")
	assert.NotContains(t, results[0].Err.Error(), "secret-token", "errors never contain the webhook key or token")

	assert.NotContains(t, got.queries["/v1/spaces/B/messages"], "messageReplyOption")
	var msg map[string]any
	require.NoError(t, json.Unmarshal(got.bodies["/v1/spaces/B/messages"], &msg))
	assert.NotContains(t, msg, "thread")
	card := msg["cardsV2"].([]any)[0].(map[string]any)["card"].(map[string]any)
	assert.Len(t, card["sections"], 2, "no findings section when there is nothing to report")
	assert.True(t, strings.HasPrefix(card["header"].(map[string]any)["title"].(string), "🟢 "))
}

func TestResolve_GoogleChat(t *testing.T) {
	env := map[string]string{
		notify.EnvGoogleChatWebhook:   "https://chat.googleapis.com/v1/spaces/ENV/messages?key=k&token=t",
		notify.EnvGoogleChatThreadKey: "env-thread",
		notify.EnvMinSeverity:         "critical",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	n := notify.Resolve(nil, notify.Overrides{}, lookup)
	require.NotNil(t, n.GoogleChat)
	assert.Equal(t, env[notify.EnvGoogleChatWebhook], n.GoogleChat.WebhookURL)
	assert.Equal(t, "env-thread", n.GoogleChat.ThreadKey)
	assert.Equal(t, "critical", n.GoogleChat.MinSeverity)
	assert.Equal(t, []string{"notify.google_chat"}, notify.Features(n))

	policy := &config.NotificationsConfig{GoogleChat: &config.GoogleChatNotifyConfig{WebhookURL: "https://chat.googleapis.com/v1/spaces/POL/messages", ThreadKey: "policy-thread"}}
	n = notify.Resolve(policy, notify.Overrides{}, lookup)
	assert.Equal(t, "https://chat.googleapis.com/v1/spaces/POL/messages", n.GoogleChat.WebhookURL, "policy wins over env")
	assert.Equal(t, "policy-thread", n.GoogleChat.ThreadKey, "policy thread key wins over env")

	n = notify.Resolve(policy, notify.Overrides{GoogleChatWebhook: "https://chat.googleapis.com/v1/spaces/FLAG/messages", GoogleChatThreadKey: "flag-thread", MinSeverity: "info"}, lookup)
	assert.Equal(t, "https://chat.googleapis.com/v1/spaces/FLAG/messages", n.GoogleChat.WebhookURL, "flags win")
	assert.Equal(t, "flag-thread", n.GoogleChat.ThreadKey)
	assert.Equal(t, "info", n.GoogleChat.MinSeverity)
	assert.Equal(t, "policy-thread", policy.GoogleChat.ThreadKey, "the policy is not modified")
}

// TestChatChannels_SameLayout checks that Slack, Teams and Google Chat all
// carry the same title, severity line, stats, findings and footer.
func TestChatChannels_SameLayout(t *testing.T) {
	srv, got := newServer(t, http.StatusOK)
	d := dispatcherFor(srv, nil)

	res := runResult()
	res.DryRun = false // apply: stats include Changed
	s := notify.FromExecution(res, nil)
	s.Version = "9.9.9"

	results := d.Dispatch(context.Background(), &config.NotificationsConfig{
		Slack:      &config.SlackNotifyConfig{WebhookURL: srv.URL + "/slack"},
		Teams:      &config.TeamsNotifyConfig{WebhookURL: srv.URL + "/teams"},
		GoogleChat: &config.GoogleChatNotifyConfig{WebhookURL: srv.URL + "/v1/spaces/X/messages?key=k&token=t"},
	}, s)
	require.Len(t, results, 3)
	for _, r := range results {
		require.True(t, r.Sent, "%s: %v", r.Channel, r.Err)
	}

	for _, path := range []string{"/slack", "/teams", "/v1/spaces/X/messages"} {
		var body any
		require.NoError(t, json.Unmarshal(got.bodies[path], &body))
		text := strings.Join(collectStrings(body), "\n")
		if path == "/teams" {
			text = strings.ReplaceAll(text, `\`, "") // undo Adaptive Card markdown escaping
		}
		assert.Contains(t, text, "🔴 GitLab Fleet Governor: governance run found 1 issue(s) (1 critical, 0 warning) and applied changes to 1 project(s)", path)
		assert.Contains(t, text, "Severity: CRITICAL", path)
		for _, stat := range []string{"Critical", "Warning", "Scanned", "Changed", "Mode", "Findings"} {
			assert.Contains(t, text, stat, path)
		}
		assert.Contains(t, text, "CHANGED", path)
		assert.Contains(t, text, "variables · onprem:team/broken: 403 Forbidden", path)
		assert.Contains(t, text, "protected_branches · team/drift: changes applied (0 field(s))", path)
		assert.Contains(t, text, "Command run | Mode apply | Instances: saas, onprem | Version 9.9.9 | ", path)
		assert.Contains(t, text, " UTC", path)
	}
}

func TestFromExecution_SetsVersion(t *testing.T) {
	assert.NotEmpty(t, notify.FromExecution(runResult(), nil).Version, "runs carry the governor version like audits do")
}

func collectStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, collectStrings(e)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, e := range x {
			out = append(out, collectStrings(e)...)
		}
		return out
	}
	return nil
}

func TestApplyRun_ChangesAreSuccess(t *testing.T) {
	res := &engine.ExecutionResult{
		Metrics: &engine.SummaryMetricsSnapshot{TotalScanned: 9, TotalChanged: 2},
		TargetResults: []*engine.TargetResult{
			{TargetPath: "team/a", Operations: []*engine.OperationResult{
				{OperationName: "approval_rules", Success: true, HasChanges: true},
				{OperationName: "push_rules", Success: true, HasChanges: true},
			}},
			{TargetPath: "team/b", Operations: []*engine.OperationResult{{OperationName: "approval_rules", Success: true, HasChanges: true}}},
		},
	}
	s := notify.FromExecution(res, nil)
	assert.Equal(t, config.NotifyChanged, s.Severity)
	assert.Equal(t, 3, s.Counts[config.NotifyChanged])
	assert.Equal(t, 0, s.Counts[config.NotifyWarning], "applied changes are not issues")
	assert.Equal(t, "GitLab Fleet Governor: governance run applied changes to 2 project(s)", s.Headline())

	plan := runResult()
	assert.Equal(t, 1, notify.FromExecution(plan, nil).Counts[config.NotifyWarning], "plan drift stays a warning")

	srv, got := newServer(t, http.StatusOK)
	d := dispatcherFor(srv, nil)
	results := d.Dispatch(context.Background(), &config.NotificationsConfig{
		GoogleChat: &config.GoogleChatNotifyConfig{WebhookURL: srv.URL + "/v1/spaces/X/messages?key=k&token=t"},
		Slack:      &config.SlackNotifyConfig{WebhookURL: srv.URL + "/slack", MinSeverity: config.NotifyCritical},
	}, s)
	require.Len(t, results, 2)
	assert.True(t, results[1].Sent || results[0].Sent, "the default min_severity (warning) still reports apply runs")
	for _, r := range results {
		if r.Channel == "slack" {
			assert.Contains(t, r.Skipped, "below min_severity critical", "min_severity critical only reports failures")
		}
	}
	var body any
	require.NoError(t, json.Unmarshal(got.bodies["/v1/spaces/X/messages"], &body))
	text := strings.Join(collectStrings(body), "\n")
	assert.Contains(t, text, "✅ GitLab Fleet Governor: governance run applied changes to 2 project(s)")
	assert.Contains(t, text, "Result: CHANGES APPLIED")
	assert.Contains(t, text, `<font color="#2E7D32"><b>CHANGED</b></font> approval_rules · team/a: changes applied`)
	assert.NotContains(t, text, "WARNING</b>")
}

func TestAddEmailFailure_ComesFirst(t *testing.T) {
	rep := &audit.AuditReport{}
	for i := range notify.MaxItems + 1 {
		rep.ProtectedBranchFindings = append(rep.ProtectedBranchFindings, audit.ProtectedBranchFinding{
			ProjectPath: fmt.Sprintf("g/p%d", i), BranchName: "main", Severity: audit.SeverityCritical, Details: "unprotected"})
	}
	s := notify.FromAudit(rep, "")
	s.AddEmailFailure(nil)
	assert.Equal(t, notify.MaxItems+1, s.TotalItems)

	s.AddEmailFailure(errors.New("smtp dispatch failed: connection refused"))
	assert.Equal(t, notify.MaxItems+2, s.TotalItems)
	assert.Equal(t, notify.MaxItems+2, s.Counts[config.NotifyCritical])
	sent := s.ForChannel(config.NotifyCritical)
	require.Len(t, sent.Items, notify.MaxItems)
	assert.Equal(t, "smtp", sent.Items[0].Source)
	assert.Equal(t, "smtp dispatch failed: connection refused", sent.Items[0].Message)
	assert.Equal(t, "g/p0", sent.Items[1].Target, "the findings keep their order")
}
