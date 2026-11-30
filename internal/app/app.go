// Package app assembles the broker process from its configuration and runs
// it with graceful shutdown. cmd/spiffebroker only loads configuration and
// handles signals, so tests can run the real process in-process.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/config"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/internal/store/memstore"
	"github.com/Prasad-maker/spiffebroker/internal/store/postgres"
	"github.com/Prasad-maker/spiffebroker/internal/transport"
)

// Main runs fn with a context that SIGINT or SIGTERM cancels; a second
// signal terminates the process at once. It returns the exit code.
func Main(fn func(ctx context.Context) error) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()
	if err := fn(ctx); err != nil {
		slog.Error("exiting", slog.Any("err", err))
		return 1
	}
	return 0
}

// Broker is a running broker process.
type Broker struct {
	cfg     config.Serve
	log     *slog.Logger
	broker  *service.Broker
	store   store.Store
	closeDB func()
	metrics *observability.Metrics
	api     *http.Server
	admin   *http.Server
	adminH  *transport.AdminHandler
	apiLn   net.Listener
	adminLn net.Listener
	streams chan struct{}
}

// gcPercent replaces the default GOGC of 100 once a memory limit bounds the
// heap: signing and validation allocate briskly while the live heap stays
// small, so the default collects so often that it costs a large share of
// the CPU (docs/benchmarks.md).
const gcPercent = 400

// New opens the store and binds the listeners; Run serves.
func New(ctx context.Context, cfg config.Serve, logger *slog.Logger, version string) (*Broker, error) {
	limited := os.Getenv("GOMEMLIMIT") != ""
	if cfg.MemoryLimit > 0 && !limited {
		// Leave 10% for memory the Go runtime does not track.
		debug.SetMemoryLimit(cfg.MemoryLimit - cfg.MemoryLimit/10)
		limited = true
	}
	if limited && os.Getenv("GOGC") == "" {
		debug.SetGCPercent(gcPercent)
	}
	a := &Broker{cfg: cfg, log: logger, metrics: observability.NewMetrics(), streams: make(chan struct{}), closeDB: func() {}}
	switch cfg.Store {
	case config.StoreMemory:
		logger.Warn("using the in-memory store: data is lost on restart and replicas cannot share it; for development only")
		a.store = memstore.New(nil)
	default:
		pg, err := postgres.Open(ctx, cfg.DB)
		if err != nil {
			return nil, err
		}
		a.store, a.closeDB = pg, pg.Close
		pool := pg.Pool()
		a.metrics.GaugeFunc("db_pool_acquired_connections", "Connections in use.", func() float64 { return float64(pool.Stat().AcquiredConns()) })
		a.metrics.GaugeFunc("db_pool_idle_connections", "Idle connections.", func() float64 { return float64(pool.Stat().IdleConns()) })
		a.metrics.GaugeFunc("db_pool_max_connections", "Maximum connections.", func() float64 { return float64(pool.Stat().MaxConns()) })
		a.metrics.GaugeFunc("db_pool_empty_acquire_wait_seconds", "Total time spent waiting for a connection.",
			func() float64 { return pool.Stat().EmptyAcquireWaitTime().Seconds() })
	}
	sealer, err := keys.NewSealer(cfg.KEK, cfg.PreviousKEKs...)
	if err != nil {
		a.closeDB()
		return nil, err
	}
	opts := cfg.Service
	opts.Logger, opts.Metrics = logger, a.metrics
	a.broker = service.New(a.store, sealer, opts)
	a.metrics.GaugeFunc("revocation_data_age_seconds", "Time since the replica last synchronised revocations.",
		func() float64 { return min(a.broker.RevocationAge().Seconds(), math.MaxInt32) })
	a.metrics.GaugeFunc("notifications_connected", "1 while the replica receives change notifications.", func() float64 {
		if a.broker.Listening() {
			return 1
		}
		return 0
	})
	a.metrics.BuildInfo(version)
	if opts.PlatformAdminToken == "" {
		logger.Warn("no platform administrator token: tenants can only be managed by their own administrators")
	}

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	if cfg.TLSCertFile != "" {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetUnencryptedHTTP2(true)
	}
	a.api = &http.Server{
		Handler: transport.NewHandler(a.broker, transport.Options{Logger: logger, Metrics: a.metrics,
			MaxRequestBytes: cfg.MaxRequestBytes, Shutdown: a.streams}),
		Protocols:         &protocols,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	if cfg.TLSCertFile != "" {
		// Re-read on every handshake, so a renewed certificate is picked up
		// without a restart.
		a.api.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
			return &c, err
		}}
	}
	a.adminH = transport.NewAdminHandler(a.broker, a.store, a.metrics)
	a.admin = &http.Server{Handler: a.adminH, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}

	lc := net.ListenConfig{}
	if a.apiLn, err = lc.Listen(ctx, "tcp", cfg.HTTPAddr); err != nil {
		a.closeDB()
		return nil, fmt.Errorf("listen on %s: %w", cfg.HTTPAddr, err)
	}
	if a.adminLn, err = lc.Listen(ctx, "tcp", cfg.AdminAddr); err != nil {
		_ = a.apiLn.Close()
		a.closeDB()
		return nil, fmt.Errorf("listen on %s: %w", cfg.AdminAddr, err)
	}
	logger.Info("broker starting", slog.String("api_addr", a.apiLn.Addr().String()),
		slog.String("admin_addr", a.adminLn.Addr().String()), slog.String("store", cfg.Store), slog.Bool("tls", cfg.TLSCertFile != ""),
		slog.String("public_url", opts.PublicURL))
	return a, nil
}

// APIAddr returns the API listener's address.
func (a *Broker) APIAddr() string { return a.apiLn.Addr().String() }

// AdminAddr returns the admin listener's address.
func (a *Broker) AdminAddr() string { return a.adminLn.Addr().String() }

// Service returns the broker service.
func (a *Broker) Service() *service.Broker { return a.broker }

// Run serves until ctx ends, then drains: readiness fails, watch streams
// end, in-flight requests finish within the shutdown timeout, and the
// background loops stop.
func (a *Broker) Run(ctx context.Context) error {
	loops, stopLoops := context.WithCancel(context.WithoutCancel(ctx))
	var wg sync.WaitGroup
	wg.Go(func() { a.broker.Run(loops) })

	errc := make(chan error, 2)
	serve := func(name string, srv *http.Server, ln net.Listener, tlsOn bool) {
		go func() {
			var err error
			if tlsOn {
				err = srv.ServeTLS(ln, "", "")
			} else {
				err = srv.Serve(ln)
			}
			if !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s server: %w", name, err)
			}
		}()
	}
	serve("admin", a.admin, a.adminLn, false)
	serve("api", a.api, a.apiLn, a.cfg.TLSCertFile != "")

	var runErr error
	select {
	case <-ctx.Done():
		a.log.Info("shutting down")
	case runErr = <-errc:
	}

	a.adminH.Drain()
	if a.cfg.DrainDelay > 0 && runErr == nil {
		time.Sleep(a.cfg.DrainDelay)
	}
	close(a.streams)
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.ShutdownTimeout)
	defer cancel()
	var errs []error
	if err := a.api.Shutdown(sctx); err != nil {
		_ = a.api.Close()
		errs = append(errs, fmt.Errorf("api server did not drain: %w", err))
	}
	stopLoops()
	wg.Wait()
	if err := a.admin.Shutdown(sctx); err != nil {
		errs = append(errs, err)
	}
	a.closeDB()
	a.log.Info("stopped")
	return errors.Join(append([]error{runErr}, errs...)...)
}
