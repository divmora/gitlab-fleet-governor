package audit

import (
	"bytes"
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestBotClassifier_UnmatchedEntries(t *testing.T) {
	c := NewBotClassifier([]string{"deploy-bot", "CI@Example.com", "42", "typo-user", "deploy-bot"}, nil)

	assert.Equal(t, []string{"ci@example.com"}, c.EmailEntries())
	assert.Equal(t, int64(0), c.UsersSeen())

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			c.IsBot(1, "deploy-bot", "Deploy", "")
			c.IsBot(42, "someone", "Someone", "")
			c.IsBot(7, "alice", "Alice", "") // email hidden from a non-admin token
		})
	}
	wg.Wait()

	assert.Equal(t, int64(24), c.UsersSeen())
	assert.Equal(t, []string{"ci@example.com", "typo-user"}, c.UnmatchedEntries())

	assert.True(t, c.IsBot(7, "alice", "Alice", "ci@example.com"))
	assert.Equal(t, []string{"typo-user"}, c.UnmatchedEntries())

	var nilClassifier *BotClassifier
	assert.Nil(t, nilClassifier.UnmatchedEntries())
	assert.Nil(t, nilClassifier.EmailEntries())
}

func TestWarnInvisibleEmailServiceAccounts(t *testing.T) {
	a := &Auditor{classifier: NewBotClassifier([]string{"deploy-bot", "ci@example.com", "me@example.com"}, nil)}

	t.Run("non-admin token warns, skipping its own email", func(t *testing.T) {
		buf := captureWarnings(t)
		a.warnInvisibleEmailServiceAccounts(false, "Me@Example.com")
		assert.Contains(t, buf.String(), "not a GitLab administrator")
		assert.Contains(t, buf.String(), "entries=ci@example.com")
		assert.NotContains(t, buf.String(), "me@example.com")
	})

	t.Run("admin token does not warn", func(t *testing.T) {
		buf := captureWarnings(t)
		a.warnInvisibleEmailServiceAccounts(true, "")
		assert.Empty(t, buf.String())
	})

	t.Run("no email entries does not warn", func(t *testing.T) {
		buf := captureWarnings(t)
		(&Auditor{classifier: NewBotClassifier([]string{"deploy-bot"}, nil)}).warnInvisibleEmailServiceAccounts(false, "")
		assert.Empty(t, buf.String())
	})
}

func TestWarnUnmatchedServiceAccounts(t *testing.T) {
	t.Run("no users classified does not warn", func(t *testing.T) {
		buf := captureWarnings(t)
		(&Auditor{classifier: NewBotClassifier([]string{"typo-user"}, nil)}).warnUnmatchedServiceAccounts()
		assert.Empty(t, buf.String())
	})

	t.Run("lists entries that matched no user", func(t *testing.T) {
		a := &Auditor{classifier: NewBotClassifier([]string{"deploy-bot", "typo-user"}, nil)}
		a.classifier.IsBot(1, "deploy-bot", "Deploy", "")
		buf := captureWarnings(t)
		a.warnUnmatchedServiceAccounts()
		assert.Contains(t, buf.String(), "matched no user")
		assert.Contains(t, buf.String(), "entries=typo-user")
	})

	t.Run("all matched does not warn", func(t *testing.T) {
		a := &Auditor{classifier: NewBotClassifier([]string{"deploy-bot"}, nil)}
		a.classifier.IsBot(1, "deploy-bot", "Deploy", "")
		buf := captureWarnings(t)
		a.warnUnmatchedServiceAccounts()
		assert.Empty(t, buf.String())
	})
}
