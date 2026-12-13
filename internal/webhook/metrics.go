package webhook

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics holds the receiver's Prometheus metrics. A nil *Metrics is valid
// and records nothing.
type Metrics struct {
	Registry *prometheus.Registry

	requests    *prometheus.CounterVec
	events      *prometheus.CounterVec
	runs        *prometheus.CounterVec
	runDuration *prometheus.HistogramVec
	pending     *prometheus.GaugeVec
	lastRun     *prometheus.GaugeVec
}

// NewMetrics registers the receiver metrics, plus Go and process
// collectors, on a new registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "glfg_webhook_requests_total",
			Help: "Hook deliveries received, by result (accepted, ignored, duplicate, unauthorized, bad_request, rate_limited, too_large).",
		}, []string{"result"}),
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "glfg_webhook_events_total",
			Help: "Accepted GitLab events, by event name.",
		}, []string{"event"}),
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "glfg_webhook_runs_total",
			Help: "Event-driven reconciliation runs, by instance and status.",
		}, []string{"instance", "status"}),
		runDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "glfg_webhook_run_duration_seconds",
			Help:    "Duration of event-driven reconciliation runs.",
			Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 600, 1800},
		}, []string{"instance"}),
		pending: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "glfg_webhook_pending_targets",
			Help: "Distinct projects and groups waiting for the next run.",
		}, []string{"instance"}),
		lastRun: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "glfg_webhook_last_run_timestamp_seconds",
			Help: "Unix time the last event-driven run finished, by instance and status.",
		}, []string{"instance", "status"}),
	}
	reg.MustRegister(m.requests, m.events, m.runs, m.runDuration, m.pending, m.lastRun,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

func (m *Metrics) request(result string) {
	if m != nil {
		m.requests.WithLabelValues(result).Inc()
	}
}

func (m *Metrics) event(name string) {
	if m != nil {
		m.events.WithLabelValues(name).Inc()
	}
}

func (m *Metrics) setPending(instance string, n int) {
	if m != nil {
		m.pending.WithLabelValues(instance).Set(float64(n))
	}
}

func (m *Metrics) observeRun(instance string, err error, d time.Duration) {
	if m == nil {
		return
	}
	status := "success"
	if err != nil {
		status = "failed"
	}
	m.runs.WithLabelValues(instance, status).Inc()
	m.runDuration.WithLabelValues(instance).Observe(d.Seconds())
	m.lastRun.WithLabelValues(instance, status).SetToCurrentTime()
}
