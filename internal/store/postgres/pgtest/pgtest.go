// Package pgtest connects integration tests to the disposable database that
// scripts/test-db.sh starts.
package pgtest

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Prasad-maker/spiffebroker/internal/store/postgres"
)

// Defaults match scripts/test-db.sh.
const (
	defaultOwnerDSN  = "postgres://spiffebroker_owner:owner@127.0.0.1:55433/spiffebroker?sslmode=disable"
	defaultBrokerDSN = "postgres://spiffebroker_broker:broker@127.0.0.1:55433/spiffebroker?sslmode=disable"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// OwnerDSN connects as the schema owner.
func OwnerDSN() string { return env("SPIFFEBROKER_TEST_OWNER_DSN", defaultOwnerDSN) }

// BrokerDSN connects as the broker's least-privilege role.
func BrokerDSN() string { return env("SPIFFEBROKER_TEST_BROKER_DSN", defaultBrokerDSN) }

var (
	migrateOnce sync.Once
	migrateErr  error
)

// Migrate applies the migrations once per test binary.
func Migrate(ctx context.Context) error {
	migrateOnce.Do(func() {
		var mg *postgres.Migrator
		if mg, migrateErr = postgres.NewMigrator(OwnerDSN(), slog.New(slog.DiscardHandler)); migrateErr != nil {
			return
		}
		defer mg.Close()
		_, migrateErr = mg.Up(ctx)
	})
	return migrateErr
}

// Open migrates the database and opens a store as the broker role.
func Open(t testing.TB) *postgres.Store {
	t.Helper()
	ctx := context.Background()
	if err := Migrate(ctx); err != nil {
		t.Fatalf("migrate (did you run scripts/test-db.sh?): %v", err)
	}
	s, err := postgres.Open(ctx, postgres.Config{URL: BrokerDSN(), MaxConns: 32, ConnectAttempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// OwnerPool opens a pool as the schema owner.
func OwnerPool(t testing.TB) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), OwnerDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}
