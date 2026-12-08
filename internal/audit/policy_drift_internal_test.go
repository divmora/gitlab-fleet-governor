package audit

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/governance"
)

// Every reconciler must be either checked by policy_drift or excluded with
// a reason, so a new reconciler can't silently miss the audit.
func TestDriftSectionsCoverEveryReconciler(t *testing.T) {
	listed := map[string]bool{}
	for _, s := range driftSections {
		assert.False(t, listed[s.name], "%s listed twice", s.name)
		listed[s.name] = true
		_, excluded := driftExcluded[s.name]
		assert.False(t, excluded, "%s is both checked and excluded", s.name)
		assert.NotEmpty(t, s.feature, s.name)
	}
	for _, op := range governance.NewDefaultRegistry(nil).OrderedOperations() {
		_, excluded := driftExcluded[op.Name()]
		assert.True(t, listed[op.Name()] || excluded, "reconciler %s is neither checked by policy_drift nor excluded", op.Name())
	}
	for name := range driftGroupSections {
		assert.True(t, listed[name], "group section %s isn't a drift section", name)
	}
}

func TestDriftSections_Entitlement(t *testing.T) {
	cfg := &config.PolicyConfig{Policies: config.PoliciesConfig{
		PushRules: &config.PushRulesConfig{},
		Runners:   &config.RunnersConfig{},
	}}
	a := NewPolicyDriftAuditor()

	active, skipped := a.Sections(cfg, func(f string) bool { return f == "governance.push_rules" })
	if assert.Len(t, active, 1) {
		assert.Equal(t, "push_rules", active[0].name)
	}
	if assert.Len(t, skipped, 1) {
		assert.Equal(t, "runners", skipped[0].Section)
	}

	active, skipped = a.Sections(cfg, func(string) bool { return true })
	assert.Len(t, active, 2)
	assert.Empty(t, skipped)

	active, skipped = a.Sections(nil, nil)
	assert.Empty(t, active)
	assert.Empty(t, skipped)
}

func TestRedactText(t *testing.T) {
	cases := map[string]string{
		"webhook:https://hooks.slack.com/services/T0/B0/XYZ": "webhook:https://hooks.slack.com/…",
		"url: <nil> -> https://example.com":                  "url: <nil> -> https://example.com",
		"https://example.com/?token=abc":                     "https://example.com/…",
		"https://user:pass@example.com:8443/hook done":       "https://example.com/… done",
		"no urls here": "no urls here",
		"two https://a.example/x and http://b.example/y paths": "two https://a.example/… and http://b.example/… paths",
	}
	for in, want := range cases {
		assert.Equal(t, want, redactText(in), in)
	}
}

func TestDriftChanges_RedactsSecrets(t *testing.T) {
	diffs := []governance.Diff{
		{Resource: "variable:API_TOKEN", Action: governance.ActionUpdate, Fields: []governance.FieldDiff{
			{Field: "value", OldValue: "old-secret", NewValue: "new-secret", Action: governance.ActionUpdate},
			{Field: "protected", OldValue: false, NewValue: true, Action: governance.ActionUpdate},
		}},
		{Resource: "webhook:https://hooks.example.com/abc/def", Action: governance.ActionCreate},
	}
	lines := driftChanges(diffs)
	joined := ""
	for _, l := range lines {
		joined += l + "\n"
	}
	assert.NotContains(t, joined, "old-secret")
	assert.NotContains(t, joined, "new-secret")
	assert.NotContains(t, joined, "abc/def")
	assert.Contains(t, joined, "variable:API_TOKEN ~ value: (redacted) -> (redacted)")
	assert.Contains(t, joined, "variable:API_TOKEN ~ protected: false -> true")
	assert.Contains(t, joined, "create webhook:https://hooks.example.com/…")
}

func TestDriftFinding_AuditOnlyNeedsReview(t *testing.T) {
	s := driftSection{name: "members", severity: SeverityMedium}
	plan := governance.NewPlanResult("members", governance.ResourceTypeProject, 1, "a/b", governance.ActionAudit, []governance.Diff{
		{Resource: "member:alice", Action: governance.ActionAudit, Fields: []governance.FieldDiff{{Field: "access_level", OldValue: 50, NewValue: 40, Action: governance.ActionAudit}}},
	})
	f, ok := driftFinding(PolicyDriftFinding{}, s, plan, nil)
	assert.True(t, ok)
	assert.Equal(t, SeverityMedium, f.Severity)
	assert.Contains(t, f.Remediation, "Review by hand")

	skipped := governance.NewSkippedPlanResult("members", governance.ResourceTypeProject, 1, "a/b", "n/a")
	_, ok = driftFinding(PolicyDriftFinding{}, s, skipped, nil)
	assert.False(t, ok, "a section that doesn't apply gives no finding")

	f, ok = driftFinding(PolicyDriftFinding{}, s, nil, assertErr("GET https://gitlab.example.com/api/v4/projects/1/x?private_token=abc: 403"))
	assert.True(t, ok)
	assert.Equal(t, SeverityInfo, f.Severity, "an error is recorded but not counted")
	assert.NotContains(t, f.Details, "private_token")
}

type assertErr string

func (e assertErr) Error() string { return string(e) }
