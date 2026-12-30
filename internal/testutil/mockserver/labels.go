package mockserver

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

// labelState keeps project and group labels, and how many issues and
// merge requests carry each label title, for the labels reconciler.
type labelState struct {
	nextID int64
	labels map[string][]*gitlab.Label // by "project:<id>" or "group:<id>"
	// usage is keyed by owner key then label title: {issues, merge requests}.
	usage map[string]map[string][2]int
}

func (s *State) labelsLocked() *labelState {
	if s.labelData == nil {
		s.labelData = &labelState{nextID: 5000, labels: map[string][]*gitlab.Label{}, usage: map[string]map[string][2]int{}}
	}
	return s.labelData
}

func ownerKey(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }

// AddLabel seeds a label on "project" or "group" ownerID and returns it.
func (s *State) AddLabel(kind string, ownerID int64, l gitlab.Label) *gitlab.Label {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addLabelLocked(kind, ownerID, l)
}

func (s *State) addLabelLocked(kind string, ownerID int64, l gitlab.Label) *gitlab.Label {
	d := s.labelsLocked()
	if l.ID == 0 {
		d.nextID++
		l.ID = d.nextID
	}
	l.IsProjectLabel = kind == "project"
	key := ownerKey(kind, ownerID)
	d.labels[key] = append(d.labels[key], &l)
	cp := l
	return &cp
}

// Labels returns a copy of the labels of "project" or "group" ownerID, sorted by name.
func (s *State) Labels(kind string, ownerID int64) []gitlab.Label {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []gitlab.Label
	if s.labelData != nil {
		for _, l := range s.labelData.labels[ownerKey(kind, ownerID)] {
			out = append(out, *l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SetLabelUsage sets how many issues and merge requests of "project" or
// "group" ownerID carry the label title. Group counts include subgroups
// and projects, as the group issues and merge requests APIs do.
func (s *State) SetLabelUsage(kind string, ownerID int64, title string, issues, mergeRequests int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.labelsLocked()
	key := ownerKey(kind, ownerID)
	if d.usage[key] == nil {
		d.usage[key] = map[string][2]int{}
	}
	d.usage[key][title] = [2]int{issues, mergeRequests}
}

// labelUsageCount returns the seeded count for the `labels` filter of a
// list request: index 0 for issues, 1 for merge requests.
func (s *State) labelUsageCount(kind string, ownerID int64, title string, idx int) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.labelData == nil {
		return 0
	}
	return s.labelData.usage[ownerKey(kind, ownerID)][title][idx]
}

// serveLabelUsage answers an issues or merge requests list filtered by
// one label with the seeded number of placeholder items.
func (rt *Router) serveLabelUsage(w http.ResponseWriter, r *http.Request, kind string, ownerID int64, idx int) {
	n := rt.state.labelUsageCount(kind, ownerID, r.URL.Query().Get("labels"), idx)
	rt.paginate(w, r, n, func(i int) any { return map[string]any{"id": i + 1, "iid": i + 1} })
}

func (rt *Router) labelOwnerID(w http.ResponseWriter, kind, idOrPath string) (int64, bool) {
	if kind == "group" {
		g, ok := rt.state.GetGroup(idOrPath)
		if !ok {
			http.Error(w, `{"message":"404 Group Not Found"}`, http.StatusNotFound)
			return 0, false
		}
		return g.ID, true
	}
	p, ok := rt.state.GetProject(idOrPath)
	if !ok {
		http.Error(w, `{"message":"404 Project Not Found"}`, http.StatusNotFound)
		return 0, false
	}
	return p.ID, true
}

type labelBody struct {
	Name        *string `json:"name"`
	NewName     *string `json:"new_name"`
	Color       *string `json:"color"`
	Description *string `json:"description"`
}

// handleLabels serves /projects/:id/labels[/:label_id[/promote]] and
// /groups/:id/labels[/:label_id].
func (rt *Router) handleLabels(w http.ResponseWriter, r *http.Request, kind, idOrPath string, rest []string) {
	ownerID, ok := rt.labelOwnerID(w, kind, idOrPath)
	if !ok {
		return
	}
	key := ownerKey(kind, ownerID)

	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			labels := rt.state.Labels(kind, ownerID)
			if kind == "group" && r.URL.Query().Get("include_ancestor_groups") != "false" {
				labels = append(labels, rt.ancestorGroupLabels(ownerID)...)
			}
			if kind == "project" {
				labels = append(labels, rt.inheritedProjectLabels(ownerID, r.URL.Query().Get("include_ancestor_groups") != "false")...)
			}
			rt.paginate(w, r, len(labels), func(i int) any { return labels[i] })
		case http.MethodPost:
			var body labelBody
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == nil || body.Color == nil {
				http.Error(w, `{"message":"400 name and color are required"}`, http.StatusBadRequest)
				return
			}
			for _, l := range rt.state.Labels(kind, ownerID) {
				if l.Name == *body.Name {
					http.Error(w, `{"message":"409 Label already exists"}`, http.StatusConflict)
					return
				}
			}
			l := gitlab.Label{Name: *body.Name, Color: strings.ToUpper(*body.Color)}
			if body.Description != nil {
				l.Description = *body.Description
			}
			created := rt.state.AddLabel(kind, ownerID, l)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(created)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
		return
	}

	labelID, err := strconv.ParseInt(rest[0], 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rt.state.mu.Lock()
	defer rt.state.mu.Unlock()
	d := rt.state.labelsLocked()
	labels := d.labels[key]
	idx := -1
	for i, l := range labels {
		if l.ID == labelID {
			idx = i
		}
	}
	if idx < 0 {
		http.Error(w, `{"message":"404 Label Not Found"}`, http.StatusNotFound)
		return
	}

	if len(rest) > 1 && rest[1] == "promote" && kind == "project" && r.Method == http.MethodPut {
		rt.promoteLabelLocked(w, ownerID, labels[idx])
		return
	}

	switch r.Method {
	case http.MethodDelete:
		d.labels[key] = append(labels[:idx:idx], labels[idx+1:]...)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPut:
		var body labelBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
			return
		}
		if body.Color != nil {
			labels[idx].Color = strings.ToUpper(*body.Color)
		}
		if body.Description != nil {
			labels[idx].Description = *body.Description
		}
		if body.NewName != nil {
			labels[idx].Name = *body.NewName
		}
		_ = json.NewEncoder(w).Encode(*labels[idx])
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

// ancestorGroupLabels returns the labels of a group's ancestors.
func (rt *Router) ancestorGroupLabels(groupID int64) []gitlab.Label {
	var out []gitlab.Label
	g, ok := rt.state.GetGroup(groupID)
	for ok && g.ParentID != 0 {
		out = append(out, rt.state.Labels("group", g.ParentID)...)
		g, ok = rt.state.GetGroup(g.ParentID)
	}
	return out
}

// inheritedProjectLabels returns the group labels GitLab lists for a
// project. The labels of the project's own group are always there;
// include_ancestor_groups only adds those of the groups above it.
func (rt *Router) inheritedProjectLabels(projectID int64, ancestors bool) []gitlab.Label {
	p, ok := rt.state.GetProject(projectID)
	if !ok {
		return nil
	}
	g, ok := rt.state.GetGroup(p.PathWithNamespace[:max(strings.LastIndex(p.PathWithNamespace, "/"), 0)])
	if !ok {
		return nil
	}
	out := rt.state.Labels("group", g.ID)
	if ancestors {
		out = append(out, rt.ancestorGroupLabels(g.ID)...)
	}
	return out
}

// promoteLabelLocked mirrors GitLab's promote: the label moves to the
// project's own group (merging into a group label of the same title), and
// same-titled labels of the group's other projects are removed.
func (rt *Router) promoteLabelLocked(w http.ResponseWriter, projectID int64, label *gitlab.Label) {
	p := rt.state.projects[projectID]
	if p == nil {
		http.Error(w, `{"message":"404 Project Not Found"}`, http.StatusNotFound)
		return
	}
	ns := p.PathWithNamespace[:max(strings.LastIndex(p.PathWithNamespace, "/"), 0)]
	var group *gitlab.Group
	for _, g := range rt.state.groups {
		if g.FullPath == ns {
			group = g
		}
	}
	if group == nil {
		http.Error(w, `{"message":"400 Project is not in a group"}`, http.StatusBadRequest)
		return
	}
	d := rt.state.labelsLocked()
	gkey := ownerKey("group", group.ID)
	var target *gitlab.Label
	for _, l := range d.labels[gkey] {
		if l.Name == label.Name {
			target = l
		}
	}
	if target == nil {
		target = rt.state.addLabelLocked("group", group.ID, gitlab.Label{Name: label.Name, Color: label.Color, Description: label.Description})
	}
	for _, proj := range rt.state.projects {
		if !strings.HasPrefix(proj.PathWithNamespace, ns+"/") || strings.Contains(strings.TrimPrefix(proj.PathWithNamespace, ns+"/"), "/") {
			continue
		}
		pkey := ownerKey("project", proj.ID)
		kept := d.labels[pkey][:0]
		for _, l := range d.labels[pkey] {
			if l.Name != label.Name {
				kept = append(kept, l)
			}
		}
		d.labels[pkey] = kept
	}
	_ = json.NewEncoder(w).Encode(target)
}
