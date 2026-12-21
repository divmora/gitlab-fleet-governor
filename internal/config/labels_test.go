package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

func TestLabels_Validation(t *testing.T) {
	valid := `
version: v1
policies:
  labels:
    groups:
      - match: ["platform", "apps/*"]
        ensure:
          - name: "type::bug"
            color: "#CC0000"
            description: "Something that worked is broken"
          - name: "type::feature"
            color: "#1f75cb"
        managed_scopes: ["type", "bug"]
        project_labels: promote
        prune_unmanaged: false
`
	cfg, err := config.Unmarshal([]byte(valid))
	require.NoError(t, err)
	cfg.SetDefaults()
	require.NoError(t, cfg.Validate())
	g := cfg.Policies.Labels.Groups[0]
	assert.Equal(t, "Something that worked is broken", *g.Ensure[0].Description)
	assert.Nil(t, g.Ensure[1].Description)
	assert.Equal(t, config.ProjectLabelsPromote, g.ProjectLabelsMode())

	invalid := `
version: v1
policies:
  labels:
    groups:
      - match: []
        ensure:
          - name: "type::bug"
            color: "red"
          - name: "Type::Bug"
            color: "#CC0000"
          - name: ""
            color: "#CC0000"
        managed_scopes: ["type::", ""]
        project_labels: delete
      - match: ["["]
`
	cfg, err = config.Unmarshal([]byte(invalid))
	require.NoError(t, err)
	cfg.SetDefaults()
	err = cfg.Validate()
	require.Error(t, err)
	for _, field := range []string{
		"policies.labels.groups[0].match",
		"policies.labels.groups[0].ensure[0].color",
		"policies.labels.groups[0].ensure[1].name",
		"policies.labels.groups[0].ensure[2].name",
		"policies.labels.groups[0].managed_scopes[0]",
		"policies.labels.groups[0].managed_scopes[1]",
		"policies.labels.groups[0].project_labels",
		"policies.labels.groups[1].match[0]",
	} {
		assert.Contains(t, err.Error(), field)
	}
}

func TestLabels_GoverningPolicy(t *testing.T) {
	l := &config.LabelsConfig{Groups: []config.LabelGroupPolicy{
		{Match: []string{"apps/*"}, ManagedScopes: []string{"a"}},
		{Match: []string{"Platform"}, ManagedScopes: []string{"b"}},
	}}
	cases := map[string]string{
		"platform":                "platform",
		"platform/core":           "platform",
		"platform/core/deep":      "platform",
		"apps/web":                "apps/web",
		"apps/web/frontend":       "apps/web",
		"apps":                    "",
		"security/security-tools": "",
	}
	for path, want := range cases {
		pol, matched := l.GoverningLabelPolicy(path)
		assert.Equal(t, want, matched, path)
		assert.Equal(t, want == "", pol == nil, path)
	}
	var nilCfg *config.LabelsConfig
	pol, _ := nilCfg.GoverningLabelPolicy("platform")
	assert.Nil(t, pol)
}

func TestLabels_ScopeAndColor(t *testing.T) {
	assert.Equal(t, "type", config.LabelScope("type::bug"))
	assert.Equal(t, "a::b", config.LabelScope("a::b::c"))
	assert.Equal(t, "workflow", config.LabelScope("workflow::in review"))
	assert.Equal(t, "", config.LabelScope("frontend"))
	assert.Equal(t, "", config.LabelScope("::x"))
	assert.Equal(t, "#aabbcc", config.NormalizeLabelColor("#ABC"))
	assert.Equal(t, "#cc0000", config.NormalizeLabelColor(" #CC0000 "))
}
