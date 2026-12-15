package mockserver

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

// accessToken is one personal, project or group access token. Project and
// group tokens belong to a bot user and, as in GitLab, also appear in the
// administrator's personal access token list.
type accessToken struct {
	kind    string // "personal", "project" or "group"
	ownerID int64  // project or group ID; 0 for personal tokens
	token   gitlab.PersonalAccessToken
	level   gitlab.AccessLevelValue
}

type accessTokenState struct {
	nextID int64
	tokens []*accessToken
}

func (s *State) accessTokensLocked() *accessTokenState {
	if s.accessTokens == nil {
		s.accessTokens = &accessTokenState{nextID: 5000}
	}
	return s.accessTokens
}

// SetCurrentUser makes GET /user return the user with this ID.
func (s *State) SetCurrentUser(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentUserID = id
}

// CurrentUser returns the user set with SetCurrentUser.
func (s *State) CurrentUser() (*gitlab.User, bool) {
	s.mu.RLock()
	id := s.currentUserID
	s.mu.RUnlock()
	if id == 0 {
		return nil, false
	}
	return s.GetUser(id)
}

func activeToken(t gitlab.PersonalAccessToken) bool {
	if t.Revoked {
		return false
	}
	if t.ExpiresAt != nil && !time.Time(*t.ExpiresAt).After(time.Now()) {
		return false
	}
	return true
}

// AddPersonalAccessToken seeds a personal access token for t.UserID.
// Active is derived from Revoked and ExpiresAt.
func (s *State) AddPersonalAccessToken(t gitlab.PersonalAccessToken) gitlab.PersonalAccessToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.accessTokensLocked()
	if t.ID == 0 {
		d.nextID++
		t.ID = d.nextID
	}
	if t.CreatedAt == nil {
		now := time.Now()
		t.CreatedAt = &now
	}
	t.Active = activeToken(t)
	d.tokens = append(d.tokens, &accessToken{kind: "personal", token: t})
	return t
}

// AddResourceAccessToken seeds a "project" or "group" access token on
// ownerID. Without t.UserID a bot user named like GitLab's
// (project_<id>_bot_<n>) is created for it.
func (s *State) AddResourceAccessToken(kind string, ownerID int64, t gitlab.PersonalAccessToken, level gitlab.AccessLevelValue) gitlab.PersonalAccessToken {
	if t.UserID == 0 {
		s.mu.RLock()
		n := len(s.accessTokensLocked().tokens)
		s.mu.RUnlock()
		bot := s.AddUser(&gitlab.User{
			Username: fmt.Sprintf("%s_%d_bot_%d", kind, ownerID, n),
			Name:     t.Name,
			State:    "active",
			Bot:      true,
		})
		t.UserID = bot.ID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.accessTokensLocked()
	if t.ID == 0 {
		d.nextID++
		t.ID = d.nextID
	}
	if t.CreatedAt == nil {
		now := time.Now()
		t.CreatedAt = &now
	}
	t.Active = activeToken(t)
	d.tokens = append(d.tokens, &accessToken{kind: kind, ownerID: ownerID, token: t, level: level})
	return t
}

func (s *State) listAccessTokens(match func(*accessToken) bool) []*accessToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*accessToken
	for _, t := range s.accessTokensLocked().tokens {
		if match(t) {
			cp := *t
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].token.ID < out[j].token.ID })
	return out
}

func wantState(r *http.Request, t gitlab.PersonalAccessToken) bool {
	switch r.URL.Query().Get("state") {
	case "active":
		return t.Active
	case "inactive":
		return !t.Active
	}
	return true
}

func (rt *Router) handleResourceAccessTokens(w http.ResponseWriter, r *http.Request, kind, idOrPath string) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var ownerID int64
	if kind == "group" {
		g, ok := rt.state.GetGroup(idOrPath)
		if !ok {
			http.Error(w, `{"message":"404 Group Not Found"}`, http.StatusNotFound)
			return
		}
		ownerID = g.ID
	} else {
		p, ok := rt.state.GetProject(idOrPath)
		if !ok {
			http.Error(w, `{"message":"404 Project Not Found"}`, http.StatusNotFound)
			return
		}
		ownerID = p.ID
	}
	tokens := rt.state.listAccessTokens(func(t *accessToken) bool {
		return t.kind == kind && t.ownerID == ownerID && wantState(r, t.token)
	})
	rt.paginate(w, r, len(tokens), func(i int) any {
		return gitlab.ProjectAccessToken{PersonalAccessToken: tokens[i].token, AccessLevel: tokens[i].level}
	})
}

// handlePersonalAccessTokens lists every user's tokens for an administrator
// and only the caller's own tokens otherwise, like GitLab.
func (rt *Router) handlePersonalAccessTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	me, ok := rt.state.CurrentUser()
	admin := ok && me.IsAdmin
	userFilter := int64(0)
	if v := r.URL.Query().Get("user_id"); v != "" {
		userFilter, _ = strconv.ParseInt(v, 10, 64)
	}
	tokens := rt.state.listAccessTokens(func(t *accessToken) bool {
		if !admin && (!ok || t.token.UserID != me.ID) {
			return false
		}
		if userFilter != 0 && t.token.UserID != userFilter {
			return false
		}
		return wantState(r, t.token)
	})
	rt.paginate(w, r, len(tokens), func(i int) any { return tokens[i].token })
}
