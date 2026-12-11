package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

func TestHelpAndVersionExitCleanly(t *testing.T) {
	require.NoError(t, run([]string{"-h"}))
	require.NoError(t, run([]string{"--version"}))
}

func TestRejectsBadLogLevel(t *testing.T) {
	require.Error(t, run([]string{"--log-level=loud"}))
}

func TestDefaultJobImage(t *testing.T) {
	orig := version.Version
	t.Cleanup(func() { version.Version = orig })

	version.Version = "0.24.0"
	assert.Equal(t, "ghcr.io/divmora/gitlab-fleet-governor:0.24.0", defaultJobImage())
	version.Version = "v0.23.0-5-gabc123"
	assert.Equal(t, "ghcr.io/divmora/gitlab-fleet-governor:latest", defaultJobImage())
}
