package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/jobsummary"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/internal/notify"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil"
)

// closedPort returns a local TCP port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

// useHostBoundLicense activates an enterprise licence valid only for host.
func useHostBoundLicense(t *testing.T, host string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]any{
		"id":         "lic_host_bound",
		"customer":   map[string]any{"name": "Host Bound Corp"},
		"product":    "gitlab-fleet-governor",
		"plan":       "enterprise",
		"issued_at":  time.Now().Add(-time.Hour).UTC(),
		"expires_at": time.Now().Add(24 * time.Hour).UTC(),
		"features":   []string{"all"},
		"limits":     map[string]any{"max_projects": 100},
		"scope":      map[string]any{"hosts": []string{host}},
	})
	require.NoError(t, err)
	signed := "DIV1." + base64.RawURLEncoding.EncodeToString(payload)
	token := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signed)))

	license.SetVerificationPublicKey(pub)
	t.Cleanup(license.ResetVerificationPublicKey)
	t.Setenv("DIVMORA_LICENSE_KEY", token)
}

const noBaseURLPolicy = `
settings:
  gitlab: { token: mock-token }
targets:
  project_selector: { namespaces_include: ["compliance"] }
`

// A failed report email is reported by the notification, and the command
// still fails (#225).
func TestAudit_NotifiesWhenEmailFails(t *testing.T) {
	srv, received := notifyEndpoint(t)
	gl := compliantAuditServer(t)
	license.SetVerificationPublicKey(testutil.GetTestPublicKey())
	t.Cleanup(license.ResetVerificationPublicKey)
	t.Setenv("DIVMORA_LICENSE_KEY", testutil.CLITestToken)
	t.Setenv("GITLAB_BASE_URL", gl.BaseURL())
	policy := writePolicy(t, noBaseURLPolicy)

	dir := t.TempDir()
	summaryFile := filepath.Join(dir, "summary.json")
	_, _, err := executeCommand(context.Background(), "audit", "-c", policy,
		"--format=json", "-o", filepath.Join(dir, "a.json"), "--summary-file", summaryFile,
		"--smtp-host=127.0.0.1", fmt.Sprintf("--smtp-port=%d", closedPort(t)),
		"--smtp-from=audit@example.com", "--smtp-to=team@example.com", "--smtp-password=s3cret-pw",
		"--notify-webhook-url", srv.URL+"/hook", "--notify-min-severity", "critical")
	require.ErrorContains(t, err, "smtp dispatch failed")
	assert.FileExists(t, filepath.Join(dir, "a.json"))

	got := received()
	require.Len(t, got, 1)
	assert.Equal(t, "critical", got[0].Severity)
	require.NotEmpty(t, got[0].Items)
	assert.Equal(t, "smtp", got[0].Items[0].Source)
	assert.Contains(t, got[0].Items[0].Message, "failed to dial SMTP server")
	assert.NotContains(t, got[0].Items[0].Message, "s3cret-pw")

	raw, err := os.ReadFile(summaryFile)
	require.NoError(t, err)
	js, err := jobsummary.Parse(string(raw))
	require.NoError(t, err)
	assert.False(t, js.Success)
	assert.Contains(t, js.Error, "smtp dispatch failed")
	assert.Equal(t, 1, js.Projects, "the audit itself finished")
}

// The notification licence check uses the host the audit talks to, also when
// it comes from the environment (#225).
func TestAudit_NotificationLicenceUsesEnvBaseURL(t *testing.T) {
	for _, env := range []string{"GITLAB_BASE_URL", "CI_API_V4_URL"} {
		t.Run(env, func(t *testing.T) {
			srv, received := notifyEndpoint(t)
			gl := compliantAuditServer(t)
			useHostBoundLicense(t, license.ExtractHost(gl.BaseURL()))
			t.Setenv("GITLAB_BASE_URL", "")
			t.Setenv("CI_API_V4_URL", "")
			t.Setenv(env, gl.BaseURL())
			t.Setenv(notify.EnvWebhookURL, srv.URL+"/hook")

			_, _, err := executeCommand(context.Background(), "audit", "-c", writePolicy(t, noBaseURLPolicy),
				"--format=json", "-o", filepath.Join(t.TempDir(), "a.json"), "--notify-min-severity", "info")
			var violations auditViolationsError
			if err != nil {
				require.ErrorAs(t, err, &violations)
			}
			assert.Len(t, received(), 1)
		})
	}
}
