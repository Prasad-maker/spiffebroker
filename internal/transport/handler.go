package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/grpchealth"
	"connectrpc.com/grpcreflect"

	"github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1/brokerv1connect"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/service"
)

// Options configures the API handler.
type Options struct {
	Logger  *slog.Logger
	Metrics *observability.Metrics
	// MaxRequestBytes bounds request messages; default 1 MiB.
	MaxRequestBytes int
	// Shutdown, when closed, ends watch streams so clients reconnect to
	// another replica instead of holding up the shutdown.
	Shutdown <-chan struct{}
}

// NewHandler returns the broker's API: the Connect services (gRPC,
// gRPC-Web and HTTP/JSON), gRPC health and reflection, and the per trust
// domain HTTP endpoints.
func NewHandler(b *service.Broker, opts Options) http.Handler {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = 1 << 20
	}
	log := opts.Logger
	handlerOpts := []connect.HandlerOption{
		connect.WithInterceptors(&interceptor{broker: b, log: log, metrics: opts.Metrics}),
		connect.WithReadMaxBytes(opts.MaxRequestBytes),
		connect.WithRecover(func(ctx context.Context, spec connect.Spec, _ http.Header, p any) error {
			log.ErrorContext(ctx, "panic in handler", "procedure", spec.Procedure, "panic", fmt.Sprint(p))
			return connect.NewError(connect.CodeInternal, errors.New("internal error"))
		}),
	}
	mux := http.NewServeMux()
	mux.Handle(brokerv1connect.NewWorkloadServiceHandler(&workloadServer{b: b}, handlerOpts...))
	mux.Handle(brokerv1connect.NewTrustServiceHandler(&trustServer{b: b, shutdown: opts.Shutdown}, handlerOpts...))
	mux.Handle(brokerv1connect.NewAdminServiceHandler(&adminServer{b: b}, handlerOpts...))
	mux.Handle(grpchealth.NewHandler(healthChecker{b}))
	reflector := grpcreflect.NewStaticReflector(brokerv1connect.WorkloadServiceName, brokerv1connect.TrustServiceName,
		brokerv1connect.AdminServiceName, grpchealth.HealthV1ServiceName)
	mux.Handle(grpcreflect.NewHandlerV1(reflector))
	mux.Handle(grpcreflect.NewHandlerV1Alpha(reflector))

	api := &httpAPI{b: b, log: log, metrics: opts.Metrics}
	mux.Handle("GET /td/{td}/.well-known/openid-configuration", api.instrument("/td/{td}/.well-known/openid-configuration", api.discovery))
	mux.Handle("GET /td/{td}/jwks", api.instrument("/td/{td}/jwks", api.jwks))
	mux.Handle("GET /td/{td}/bundle", api.instrument("/td/{td}/bundle", api.bundle))
	mux.Handle("POST /td/{td}/token", api.instrument("/td/{td}/token", api.token))
	return recoverer(log, securityHeaders(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler { //nolint:errorlint // sentinel panic value, not an error chain.
					panic(p)
				}
				log.ErrorContext(r.Context(), "panic in handler", "path", r.URL.Path, "panic", fmt.Sprint(p))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type healthChecker struct{ b *service.Broker }

// Check implements grpchealth.Checker: SERVING while revocation data is
// fresh enough to validate credentials.
func (c healthChecker) Check(_ context.Context, req *grpchealth.CheckRequest) (*grpchealth.CheckResponse, error) {
	switch req.Service {
	case "", brokerv1connect.WorkloadServiceName, brokerv1connect.TrustServiceName, brokerv1connect.AdminServiceName:
	default:
		return nil, connect.NewError(connect.CodeNotFound, errors.New("unknown service"))
	}
	if c.b.Ready() != nil {
		return &grpchealth.CheckResponse{Status: grpchealth.StatusNotServing}, nil
	}
	return &grpchealth.CheckResponse{Status: grpchealth.StatusServing}, nil
}

// Pinger checks a dependency for readiness.
type Pinger interface {
	Ping(ctx context.Context) error
}

// AdminHandler serves liveness, readiness and metrics on the admin port.
type AdminHandler struct {
	broker   *service.Broker
	db       Pinger
	metrics  *observability.Metrics
	draining atomic.Bool
}

// NewAdminHandler returns the admin endpoints.
func NewAdminHandler(b *service.Broker, db Pinger, m *observability.Metrics) *AdminHandler {
	return &AdminHandler{broker: b, db: db, metrics: m}
}

// Drain makes readiness fail, so load balancers stop routing to the
// replica before it shuts down.
func (a *AdminHandler) Drain() { a.draining.Store(true) }

// ServeHTTP implements http.Handler.
func (a *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/healthz":
		_, _ = w.Write([]byte("ok\n"))
	case "/readyz":
		if err := a.ready(r.Context()); err != nil {
			http.Error(w, "not ready: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	case "/metrics":
		if a.metrics == nil {
			http.NotFound(w, r)
			return
		}
		a.metrics.Handler().ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (a *AdminHandler) ready(ctx context.Context) error {
	if a.draining.Load() {
		return errors.New("draining")
	}
	if err := a.broker.Ready(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := a.db.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	return nil
}
