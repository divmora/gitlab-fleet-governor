package discovery

import (
	"testing"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

func scopeTestFleet() *TargetFleet {
	f := NewTargetFleet()
	f.Groups[1] = &TargetGroup{ID: 1, FullPath: "acme"}
	f.Groups[2] = &TargetGroup{ID: 2, FullPath: "acme/platform"}
	f.Groups[3] = &TargetGroup{ID: 3, FullPath: "acme/platform-tools"}
	f.Projects[10] = &TargetProject{ID: 10, PathWithNamespace: "acme/web", NamespaceFullPath: "acme"}
	f.Projects[11] = &TargetProject{ID: 11, PathWithNamespace: "acme/platform/api", NamespaceFullPath: "acme/platform"}
	f.Projects[12] = &TargetProject{ID: 12, PathWithNamespace: "acme/platform/deep/svc", NamespaceFullPath: "acme/platform/deep"}
	f.Projects[13] = &TargetProject{ID: 13, PathWithNamespace: "acme/platform-tools/cli"}
	f.ScannedProjectsCount = 4
	return f
}

func ids[T any](m map[int64]T) map[int64]bool {
	out := map[int64]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func TestScoped(t *testing.T) {
	tests := []struct {
		name         string
		scope        *config.TargetScope
		wantProjects []int64
		wantGroups   []int64
	}{
		{"nil scope keeps fleet", nil, []int64{10, 11, 12, 13}, []int64{1, 2, 3}},
		{"empty scope keeps nothing", &config.TargetScope{}, nil, nil},
		{"project by id", &config.TargetScope{ProjectIDs: []int64{11}}, []int64{11}, nil},
		{"project by path, case-insensitive", &config.TargetScope{ProjectPaths: []string{"ACME/Web"}}, []int64{10}, nil},
		{"group by id includes nested projects but not sibling prefix", &config.TargetScope{GroupIDs: []int64{2}}, []int64{11, 12}, []int64{2}},
		{"group by path", &config.TargetScope{GroupPaths: []string{"acme/platform-tools/"}}, []int64{13}, []int64{3}},
		{"unknown project", &config.TargetScope{ProjectIDs: []int64{99}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scopeTestFleet().Scoped(tt.scope)
			gp, gg := ids(got.Projects), ids(got.Groups)
			if len(gp) != len(tt.wantProjects) || len(gg) != len(tt.wantGroups) {
				t.Fatalf("projects %v groups %v, want %v %v", gp, gg, tt.wantProjects, tt.wantGroups)
			}
			for _, id := range tt.wantProjects {
				if !gp[id] {
					t.Errorf("missing project %d", id)
				}
			}
			for _, id := range tt.wantGroups {
				if !gg[id] {
					t.Errorf("missing group %d", id)
				}
			}
			if tt.scope != nil && (got.MatchedProjectsCount != len(gp) || got.ScannedProjectsCount != 4) {
				t.Errorf("counts: matched %d scanned %d", got.MatchedProjectsCount, got.ScannedProjectsCount)
			}
		})
	}
}
