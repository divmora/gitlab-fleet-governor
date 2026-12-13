package logging_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/divmora/gitlab-fleet-governor/internal/logging"
	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

func TestLoggerMasksResolvedSecrets(t *testing.T) {
	t.Cleanup(secrets.Reset)
	const secret = "glpat-resolved-0123456789"
	secrets.Register(secret)

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{Level: "debug", Format: format, Output: &buf, NoColor: true})
		logger = logger.With("bound", "pre "+secret)
		logger.Info("calling with "+secret,
			"token", secret,
			"err", errors.New("401 for "+secret),
			slog.Group("req", "auth", "Bearer "+secret),
			"count", 3,
		)
		out := buf.String()
		if strings.Contains(out, secret) {
			t.Fatalf("%s log leaks the secret: %s", format, out)
		}
		if !strings.Contains(out, secrets.Masked) || !strings.Contains(out, "3") {
			t.Fatalf("%s log should keep other fields and show the mask: %s", format, out)
		}
	}
}
