package jobsummary

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/notify"
)

func TestWriteAndParseRoundTrip(t *testing.T) {
	n := &notify.Summary{Command: "run", Mode: "plan", Severity: "warning", Scanned: 12, Changed: 3, Failed: 1}
	s := FromNotify(n, 10, 3, nil)
	path := filepath.Join(t.TempDir(), "termination-log")
	require.NoError(t, Write(path, s))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	got, err := Parse(string(data))
	require.NoError(t, err)
	assert.Equal(t, "run", got.Command)
	assert.Equal(t, "plan", got.Mode)
	assert.True(t, got.Success)
	assert.Equal(t, 10, got.Projects)
	assert.Equal(t, 3, got.Changed)
	assert.Equal(t, 3, got.Drift)
	assert.Equal(t, 1, got.Failed)
}

func TestFromNotifyRecordsError(t *testing.T) {
	s := FromNotify(nil, 0, 0, errors.New("boom"))
	assert.False(t, s.Success)
	assert.Equal(t, "boom", s.Error)
}

func TestMarshalFitsTerminationMessage(t *testing.T) {
	s := FromNotify(&notify.Summary{Command: "audit", Mode: "audit"}, 1, 0, errors.New(strings.Repeat("é", 5000)))
	data, err := Marshal(s)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(data), MaxBytes)
	_, err = Parse(string(data))
	require.NoError(t, err)
}

func TestWriteEmptyPathIsNoop(t *testing.T) {
	require.NoError(t, Write("", &Summary{}))
}

func TestParseRejectsLogs(t *testing.T) {
	_, err := Parse("level=error msg=failed to load configuration")
	require.Error(t, err)
	_, err = Parse(`{"foo":1}`)
	require.Error(t, err)
}
