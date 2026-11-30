// Package observability provides structured logging and Prometheus metrics.
// Every *Metrics method is safe to call on a nil receiver, so components
// run, and are tested, without metrics.
package observability

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
)

const namespace = "spiffebroker"

var latencyBuckets = []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5}

// Metrics holds the broker's collectors on a private registry.
type Metrics struct {
	reg *prometheus.Registry

	rpcRequests   *prometheus.CounterVec
	rpcDuration   *prometheus.HistogramVec
	rpcInFlight   prometheus.Gauge
	svidsIssued   *prometheus.CounterVec
	svidsRenewed  prometheus.Counter
	validations   *prometheus.CounterVec
	replays       *prometheus.CounterVec
	denials       *prometheus.CounterVec
	revocations   *prometheus.CounterVec
	revSyncs      *prometheus.CounterVec
	revSetSize    prometheus.Gauge
	revHead       prometheus.Gauge
	keyChanges    *prometheus.CounterVec
	purgedRecords *prometheus.CounterVec
}

var _ service.Metrics = (*Metrics)(nil)

// NewMetrics registers all collectors, plus Go runtime and process
// metrics, on a new registry.
func NewMetrics() *Metrics {
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: name, Help: help}, labels)
	}
	m := &Metrics{
		reg:         prometheus.NewRegistry(),
		rpcRequests: counter("rpc_requests_total", "RPCs and HTTP requests by procedure and status code.", "procedure", "code"),
		rpcDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: namespace, Name: "rpc_duration_seconds",
			Help: "Latency of RPCs and HTTP requests by procedure.", Buckets: latencyBuckets}, []string{"procedure"}),
		rpcInFlight:   prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "rpc_in_flight", Help: "Requests being served."}),
		svidsIssued:   counter("svids_issued_total", "SVIDs issued by kind (jwt, x509) and attestation method.", "kind", "method"),
		svidsRenewed:  prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Name: "svids_renewed_total", Help: "JWT-SVIDs renewed."}),
		validations:   counter("validations_total", "JWT-SVID validations by result: valid, or the rejection reason.", "result"),
		replays:       counter("replays_detected_total", "Refused replays by kind: renewal, join_token, attestation.", "kind"),
		denials:       counter("denials_total", "Requests refused for authentication or authorization, by reason.", "reason"),
		revocations:   counter("revocations_total", "Revocations created by kind.", "kind"),
		revSyncs:      counter("revocation_syncs_total", "Revocation synchronisations with the database by result.", "result"),
		revSetSize:    prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "revocation_set_size", Help: "Unexpired revocations held by the replica."}),
		revHead:       prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "revocation_feed_head", Help: "Sequence number of the newest revocation the replica has applied."}),
		keyChanges:    counter("key_changes_total", "Signing key lifecycle transitions by kind and new status.", "kind", "status"),
		purgedRecords: counter("purged_records_total", "Expired records deleted by table.", "table"),
	}
	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.rpcRequests, m.rpcDuration, m.rpcInFlight, m.svidsIssued, m.svidsRenewed, m.validations, m.replays,
		m.denials, m.revocations, m.revSyncs, m.revSetSize, m.revHead, m.keyChanges, m.purgedRecords,
	)
	return m
}

// Register adds collectors, such as gauges over the broker's state.
func (m *Metrics) Register(cs ...prometheus.Collector) {
	if m != nil {
		m.reg.MustRegister(cs...)
	}
}

// GaugeFunc registers a gauge whose value fn computes at scrape time.
func (m *Metrics) GaugeFunc(name, help string, fn func() float64) {
	m.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: namespace, Name: name, Help: help}, fn))
}

// BuildInfo registers the constant build_info gauge labelled with version.
func (m *Metrics) BuildInfo(version string) {
	m.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: namespace, Name: "build_info",
		Help: "Build information.", ConstLabels: prometheus.Labels{"version": version}}, func() float64 { return 1 }))
}

// Handler serves the metrics in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg})
}

// RPCStarted counts an in-flight request; call the result when it ends.
func (m *Metrics) RPCStarted() func(procedure, code string, d time.Duration) {
	if m == nil {
		return func(string, string, time.Duration) {}
	}
	m.rpcInFlight.Inc()
	return func(procedure, code string, d time.Duration) {
		m.rpcInFlight.Dec()
		m.rpcRequests.WithLabelValues(procedure, code).Inc()
		m.rpcDuration.WithLabelValues(procedure).Observe(d.Seconds())
	}
}

// SVIDIssued implements service.Metrics.
func (m *Metrics) SVIDIssued(kind, method string) {
	if m != nil {
		m.svidsIssued.WithLabelValues(kind, method).Inc()
	}
}

// SVIDRenewed implements service.Metrics.
func (m *Metrics) SVIDRenewed() {
	if m != nil {
		m.svidsRenewed.Inc()
	}
}

// Validation implements service.Metrics.
func (m *Metrics) Validation(result string) {
	if m != nil {
		m.validations.WithLabelValues(result).Inc()
	}
}

// ReplayDetected implements service.Metrics.
func (m *Metrics) ReplayDetected(kind string) {
	if m != nil {
		m.replays.WithLabelValues(kind).Inc()
	}
}

// Denied implements service.Metrics.
func (m *Metrics) Denied(reason string) {
	if m != nil {
		m.denials.WithLabelValues(reason).Inc()
	}
}

// Revoked implements service.Metrics.
func (m *Metrics) Revoked(kind string) {
	if m != nil {
		m.revocations.WithLabelValues(kind).Inc()
	}
}

// RevocationSync implements service.Metrics.
func (m *Metrics) RevocationSync(ok bool, size int, head int64) {
	if m == nil {
		return
	}
	result := "ok"
	if !ok {
		result = "error"
	}
	m.revSyncs.WithLabelValues(result).Inc()
	m.revSetSize.Set(float64(size))
	m.revHead.Set(float64(head))
}

// KeyRotation implements service.Metrics.
func (m *Metrics) KeyRotation(kind, status string) {
	if m != nil {
		m.keyChanges.WithLabelValues(kind, status).Inc()
	}
}

// Purged implements service.Metrics.
func (m *Metrics) Purged(res store.PurgeResult) {
	if m == nil {
		return
	}
	for table, n := range res {
		m.purgedRecords.WithLabelValues(table).Add(float64(n))
	}
}

// NewLogger returns a JSON logger whose records carry the service identity
// and, when logged with a context, the request ID.
func NewLogger(w io.Writer, level slog.Leveler, name, version string) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(contextHandler{h}).With(slog.String("service", name), slog.String("version", version))
}

// ParseLevel parses debug, info, warn or error (case-insensitive).
func ParseLevel(s string) (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(strings.TrimSpace(s))); err != nil {
		return 0, fmt.Errorf("invalid log level %q", s)
	}
	return l, nil
}

type contextHandler struct{ slog.Handler }

func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := service.RequestID(ctx); id != "" {
		r.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return contextHandler{h.Handler.WithAttrs(attrs)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{h.Handler.WithGroup(name)}
}
