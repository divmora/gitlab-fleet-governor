package webhook

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/time/rate"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// HookPath is the URL path GitLab posts hook deliveries to.
const HookPath = "/hooks/gitlab"

// DefaultMaxBodyBytes caps a delivery's body. Push events with many commits
// are the largest GitLab sends; GitLab itself truncates commit lists at 20.
const DefaultMaxBodyBytes = 5 << 20

// ServerOptions configures the HTTP handler.
type ServerOptions struct {
	// Secret is the token GitLab sends as X-Gitlab-Token. Required.
	Secret string
	// Events limits the accepted event names; nil accepts every supported event.
	Events map[string]bool
	// RequestsPerSecond and Burst rate-limit authenticated hook deliveries
	// (0 disables).
	RequestsPerSecond float64
	Burst             int
	// MaxBodyBytes caps the request body (default DefaultMaxBodyBytes).
	MaxBodyBytes int64
	// Policy returns the current policy, used to route events of a
	// multi-instance policy. It may return nil.
	Policy func() *config.PolicyConfig
	// Ready reports readiness for /readyz (nil means always ready).
	Ready func() bool
	// Dispatcher receives accepted events.
	Dispatcher *Dispatcher
	// Metrics may be nil; /metrics is then not served.
	Metrics *Metrics
	// DedupeTTL is how long a delivery ID is remembered (default 1h).
	DedupeTTL time.Duration
}

type server struct {
	opts    ServerOptions
	limiter *rate.Limiter
	dedupe  *dedupeCache
}

// NewHandler returns the receiver's HTTP handler: POST /hooks/gitlab,
// GET /healthz, GET /readyz and GET /metrics.
func NewHandler(opts ServerOptions) http.Handler {
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if opts.DedupeTTL <= 0 {
		opts.DedupeTTL = time.Hour
	}
	s := &server{opts: opts, dedupe: newDedupeCache(opts.DedupeTTL, 10000)}
	if opts.RequestsPerSecond > 0 {
		burst := opts.Burst
		if burst <= 0 {
			burst = int(opts.RequestsPerSecond * 2)
		}
		s.limiter = rate.NewLimiter(rate.Limit(opts.RequestsPerSecond), max(burst, 1))
	}

	mux := http.NewServeMux()
	mux.HandleFunc(HookPath, s.handleHook)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if opts.Ready != nil && !opts.Ready() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	if opts.Metrics != nil {
		mux.Handle("/metrics", promhttp.HandlerFor(opts.Metrics.Registry, promhttp.HandlerOpts{}))
	}
	return mux
}

// Response is the JSON body returned for a hook delivery.
type Response struct {
	Status   string  `json:"status"`
	Event    string  `json:"event,omitempty"`
	Instance string  `json:"instance,omitempty"`
	Projects []int64 `json:"projects,omitempty"`
	Groups   []int64 `json:"groups,omitempty"`
	Message  string  `json:"message,omitempty"`
}

func (s *server) handleHook(w http.ResponseWriter, r *http.Request) {
	m := s.opts.Metrics
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, Response{Status: "error", Message: "use POST"})
		return
	}
	// Check the token before reading the body. Rejecting a bad token is
	// cheap, and doing it before the rate limit keeps unauthenticated
	// traffic from using up GitLab's share.
	if !TokenMatches(r.Header.Get(HeaderToken), s.opts.Secret) {
		m.request("unauthorized")
		writeJSON(w, http.StatusUnauthorized, Response{Status: "unauthorized", Message: "invalid or missing " + HeaderToken})
		return
	}
	if s.limiter != nil && !s.limiter.Allow() {
		m.request("rate_limited")
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, Response{Status: "rate_limited"})
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.opts.MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			m.request("too_large")
			writeJSON(w, http.StatusRequestEntityTooLarge, Response{Status: "error", Message: "body too large"})
			return
		}
		m.request("bad_request")
		writeJSON(w, http.StatusBadRequest, Response{Status: "error", Message: "failed to read body"})
		return
	}

	ev, err := ParseEvent(r.Header, body)
	resp, status := s.accept(ev, err, r.URL.Query().Get("instance"))
	writeJSON(w, status, resp)
}

// accept routes a parsed event and returns the response to send.
func (s *server) accept(ev *Event, parseErr error, requestedInstance string) (Response, int) {
	m := s.opts.Metrics
	if parseErr != nil {
		if errors.Is(parseErr, ErrIgnored) {
			m.request("ignored")
			name := ""
			if ev != nil {
				name = ev.Name
			}
			return Response{Status: "ignored", Event: name, Message: parseErr.Error()}, http.StatusOK
		}
		m.request("bad_request")
		return Response{Status: "error", Message: parseErr.Error()}, http.StatusBadRequest
	}
	if s.opts.Events != nil && !s.opts.Events[ev.Name] {
		m.request("ignored")
		return Response{Status: "ignored", Event: ev.Name, Message: "event not enabled"}, http.StatusOK
	}
	if ev.DeliveryID != "" && s.dedupe.seen(ev.DeliveryID) {
		m.request("duplicate")
		return Response{Status: "duplicate", Event: ev.Name}, http.StatusOK
	}

	var policy *config.PolicyConfig
	if s.opts.Policy != nil {
		policy = s.opts.Policy()
	}
	instance, err := ResolveInstance(policy, requestedInstance, ev.Instance)
	if err != nil {
		m.request("bad_request")
		return Response{Status: "error", Event: ev.Name, Message: err.Error()}, http.StatusBadRequest
	}

	m.request("accepted")
	m.event(ev.Name)
	slog.Info("GitLab event accepted",
		"event", ev.Name, "hook", ev.HookType, "instance", instance, "reason", ev.Scope.Reason)
	s.opts.Dispatcher.Enqueue(instance, &ev.Scope)
	return Response{
		Status:   "queued",
		Event:    ev.Name,
		Instance: instance,
		Projects: ev.Scope.ProjectIDs,
		Groups:   ev.Scope.GroupIDs,
	}, http.StatusAccepted
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// dedupeCache remembers delivery IDs for a while, so a delivery GitLab
// retries (or one resent from the hook's Recent events page) runs once.
type dedupeCache struct {
	mu  sync.Mutex
	ttl time.Duration
	max int
	ids map[string]time.Time
}

func newDedupeCache(ttl time.Duration, maxEntries int) *dedupeCache {
	return &dedupeCache{ttl: ttl, max: maxEntries, ids: map[string]time.Time{}}
}

// seen records id and reports whether it was already recorded.
func (c *dedupeCache) seen(id string) bool {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.ids[id]; ok && now.Sub(t) < c.ttl {
		return true
	}
	if len(c.ids) >= c.max {
		for k, t := range c.ids {
			if now.Sub(t) >= c.ttl {
				delete(c.ids, k)
			}
		}
		if len(c.ids) >= c.max {
			c.ids = map[string]time.Time{}
		}
	}
	c.ids[id] = now
	return false
}
