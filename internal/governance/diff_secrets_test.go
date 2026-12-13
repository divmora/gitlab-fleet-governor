package governance

import (
	"strings"
	"testing"

	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

func TestDiffBuilderMasksResolvedSecrets(t *testing.T) {
	t.Cleanup(secrets.Reset)
	const secret = "hook-secret-0123456789"
	secrets.Register(secret)

	d := NewDiffBuilder().
		AddField("token", "old-value", secret, ActionUpdate).
		AddField("url", nil, "https://x/?t="+secret, ActionCreate).
		AddField("enabled", false, true, ActionUpdate).
		SetDetails("rotating "+secret).
		Build("hook", ActionUpdate)
	if strings.Contains(d.String(), secret) || strings.Contains(d.Details, secret) {
		t.Fatalf("diff leaks the secret: %s", d.String())
	}
	if d.Fields[2].NewValue != true || d.Fields[0].OldValue != "old-value" {
		t.Fatalf("non-secret values must be kept: %+v", d.Fields)
	}

	if got := sanitizeValue("PLAIN", secret, false); got != "******" {
		t.Fatalf("variable value from a secret reference must be masked, got %q", got)
	}
}
