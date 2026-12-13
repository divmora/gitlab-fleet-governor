package discovery

import (
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// Scoped returns a copy of the fleet that keeps only the groups and projects
// in scope. A nil scope returns the fleet unchanged. Scanned counts are kept;
// matched counts describe the scoped fleet.
//
// A project is kept when its ID or path is listed, or when its namespace is a
// listed group or lies below one. A group is kept when its ID or full path is
// listed. Group IDs are resolved to paths through the fleet itself, so a
// listed group that the policy does not target still scopes the projects
// below it when its path is also given.
func (f *TargetFleet) Scoped(scope *config.TargetScope) *TargetFleet {
	if f == nil || scope == nil {
		return f
	}

	projectIDs := make(map[int64]bool, len(scope.ProjectIDs))
	for _, id := range scope.ProjectIDs {
		projectIDs[id] = true
	}
	projectPaths := make(map[string]bool, len(scope.ProjectPaths))
	for _, p := range scope.ProjectPaths {
		if p = normalizeScopePath(p); p != "" {
			projectPaths[p] = true
		}
	}
	groupIDs := make(map[int64]bool, len(scope.GroupIDs))
	for _, id := range scope.GroupIDs {
		groupIDs[id] = true
	}
	groupPaths := make(map[string]bool, len(scope.GroupPaths))
	for _, p := range scope.GroupPaths {
		if p = normalizeScopePath(p); p != "" {
			groupPaths[p] = true
		}
	}
	for id := range groupIDs {
		if g, ok := f.Groups[id]; ok && g.FullPath != "" {
			groupPaths[normalizeScopePath(g.FullPath)] = true
		}
	}

	underGroup := func(ns string) bool {
		ns = normalizeScopePath(ns)
		for ns != "" {
			if groupPaths[ns] {
				return true
			}
			i := strings.LastIndexByte(ns, '/')
			if i < 0 {
				return false
			}
			ns = ns[:i]
		}
		return false
	}

	out := &TargetFleet{
		Projects:             make(map[int64]*TargetProject),
		Groups:               make(map[int64]*TargetGroup),
		ScannedProjectsCount: f.ScannedProjectsCount,
		ScannedGroupsCount:   f.ScannedGroupsCount,
		Duration:             f.Duration,
	}
	for id, p := range f.Projects {
		ns := p.NamespaceFullPath
		if ns == "" {
			if i := strings.LastIndexByte(p.PathWithNamespace, '/'); i > 0 {
				ns = p.PathWithNamespace[:i]
			}
		}
		if projectIDs[id] || projectPaths[normalizeScopePath(p.PathWithNamespace)] || underGroup(ns) {
			out.Projects[id] = p
		}
	}
	for id, g := range f.Groups {
		if groupIDs[id] || groupPaths[normalizeScopePath(g.FullPath)] {
			out.Groups[id] = g
		}
	}
	out.MatchedProjectsCount = len(out.Projects)
	out.MatchedGroupsCount = len(out.Groups)
	return out
}

func normalizeScopePath(p string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(p), "/"))
}
