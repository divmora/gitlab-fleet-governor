package engine_test

import (
	"context"
	"testing"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/engine"
	"github.com/divmora/gitlab-fleet-governor/internal/testutil/mockserver"
)

func TestGovernanceEngine_ScopedRun(t *testing.T) {
	server := mockserver.NewMockGitLabServer()
	server.Seed()
	defer server.Close()

	client, err := server.GovernorClient()
	if err != nil {
		t.Fatal(err)
	}
	newCfg := func() *config.PolicyConfig {
		return &config.PolicyConfig{
			Version:  "v1",
			Settings: config.SettingsConfig{DryRun: new(true), Concurrency: 2},
			Targets: config.TargetSelectors{GroupSelector: &config.GroupSelector{
				GroupIDsInclude: []int64{10},
				Recursive:       new(true),
			}},
			Policies: config.PoliciesConfig{PushRules: &config.PushRulesConfig{PreventSecrets: new(true)}},
		}
	}
	eng := engine.NewEngine(client, engine.WithDryRun(true))

	full, err := eng.Execute(context.Background(), newCfg())
	if err != nil {
		t.Fatal(err)
	}
	if len(full.ProjectResults) < 2 {
		t.Fatalf("seed has %d projects under group 10; need at least 2", len(full.ProjectResults))
	}
	target := full.ProjectResults[0]

	cfg := newCfg()
	cfg.Run.Scope = &config.TargetScope{ProjectIDs: []int64{target.TargetID}, Reason: "test"}
	scoped, err := eng.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped.ProjectResults) != 1 || scoped.ProjectResults[0].TargetID != target.TargetID {
		t.Fatalf("scoped run reconciled %d projects, want only %d", len(scoped.ProjectResults), target.TargetID)
	}
	if len(scoped.GroupResults) != 0 {
		t.Errorf("project-scoped run reconciled %d groups, want 0", len(scoped.GroupResults))
	}
	if scoped.Metrics.TargetedProjects != 1 {
		t.Errorf("TargetedProjects = %d, want 1", scoped.Metrics.TargetedProjects)
	}

	// A project the policy does not target is never reconciled.
	cfg = newCfg()
	cfg.Run.Scope = &config.TargetScope{ProjectIDs: []int64{999999}}
	none, err := eng.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(none.ProjectResults) != 0 {
		t.Errorf("untargeted project reconciled: %d results", len(none.ProjectResults))
	}
}
