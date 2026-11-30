// Command devissuer is a DEVELOPMENT-ONLY OpenID Connect issuer that mints
// Kubernetes-style service account tokens and generic OIDC tokens for any
// workload. It stands in for a cluster or a CI system in the local stack.
// Never expose it outside a development environment.
//
//	DEVISSUER_ADDR     listen address (default :8081)
//	DEVISSUER_ISSUER   issuer URL put in tokens (default http://localhost:8081)
//	DEVISSUER_SECRET   bearer secret required to mint tokens (required)
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/devissuer"
)

func main() {
	if err := run(); err != nil {
		slog.Error("devissuer", "err", err)
		os.Exit(1)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func run() error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "devissuer")
	secret := os.Getenv("DEVISSUER_SECRET")
	if secret == "" {
		return errors.New("DEVISSUER_SECRET is required")
	}
	iss, err := devissuer.New(env("DEVISSUER_ISSUER", "http://localhost:8081"), secret)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Addr: env("DEVISSUER_ADDR", ":8081"), Handler: iss.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	logger.Warn("DEVELOPMENT-ONLY token issuer: it mints tokens for any workload", "addr", srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
