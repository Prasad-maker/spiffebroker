package postgres

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/Prasad-maker/spiffebroker/migrations"
)

// Migrator applies the embedded schema migrations. It must connect as the
// schema owner role, never as the broker's role.
type Migrator struct {
	m *migrate.Migrate
}

// NewMigrator connects to databaseURL and prepares the migrations.
func NewMigrator(databaseURL string, logger *slog.Logger) (*Migrator, error) {
	cc, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("migrate: parse %s: %w", Redact(databaseURL), err)
	}
	db := stdlib.OpenDB(*cc)
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("migrate: source: %w", err), db.Close())
	}
	drv, err := migratepgx.WithInstance(db, &migratepgx.Config{StatementTimeout: 5 * time.Minute})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("migrate: driver: %w", err), db.Close())
	}
	m, err := migrate.NewWithInstance("iofs", src, "postgres", drv)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("migrate: init: %w", err), db.Close())
	}
	m.Log = migrateLogger{logger}
	m.LockTimeout = time.Minute
	return &Migrator{m: m}, nil
}

// Up applies all pending migrations and returns the resulting version.
func (mg *Migrator) Up(ctx context.Context) (uint, error) { return mg.run(ctx, mg.m.Up) }

// Down rolls back steps migrations.
func (mg *Migrator) Down(ctx context.Context, steps int) (uint, error) {
	if steps <= 0 {
		return 0, errors.New("migrate: steps must be positive")
	}
	return mg.run(ctx, func() error { return mg.m.Steps(-steps) })
}

// Force records version as clean after a failed migration was repaired.
func (mg *Migrator) Force(version int) error { return mg.m.Force(version) }

// Version reports the schema version and whether it is dirty.
func (mg *Migrator) Version() (uint, bool, error) {
	v, dirty, err := mg.m.Version()
	if errors.Is(err, migrate.ErrNilVersion) {
		return 0, false, nil
	}
	return v, dirty, err
}

// Close releases the migrator and its connection.
func (mg *Migrator) Close() error {
	srcErr, dbErr := mg.m.Close()
	return errors.Join(srcErr, dbErr)
}

func (mg *Migrator) run(ctx context.Context, fn func() error) (uint, error) {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		// Stop after the current migration; the advisory lock is released.
		mg.m.GracefulStop <- true
		err = errors.Join(ctx.Err(), <-done)
	}
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return 0, fmt.Errorf("migrate: %w", err)
	}
	v, _, verr := mg.Version()
	return v, verr
}

type migrateLogger struct{ l *slog.Logger }

func (m migrateLogger) Printf(format string, v ...any) {
	m.l.Info("migrate: " + strings.TrimRight(fmt.Sprintf(format, v...), "\r\n"))
}

func (m migrateLogger) Verbose() bool { return false }
