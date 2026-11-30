// Package postgres implements the store port on PostgreSQL with pgx.
//
// Every tenant-scoped statement runs in a transaction bound to the tenant
// with set_config('spiffebroker.tenant_id', ..., true), so row-level
// security confines the broker's database role to that tenant's rows even
// if a query forgot its tenant_id predicate. State changes and their audit
// events commit atomically.
//
// Round trips are kept low with pipelining: a tenant-scoped read is one
// round trip (the binding and the query form one implicit transaction),
// and issuing or renewing an SVID is two (begin, bind and checks; then
// writes and commit).
package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/store"
)

// Config configures the connection pool.
type Config struct {
	URL             string
	MaxConns        int32
	MinConns        int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
	// StatementTimeout bounds every statement on the server; 0 disables.
	StatementTimeout time.Duration
	// ConnectAttempts bounds start-up pings, so the broker can start before
	// the database is ready.
	ConnectAttempts int
}

// Store implements store.Store.
type Store struct {
	pool      *pgxpool.Pool
	listenCfg *pgx.ConnConfig
}

var _ store.Store = (*Store)(nil)

// Open connects and pings the database.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if cfg.URL == "" {
		return nil, errors.New("postgres: empty database url")
	}
	pc, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("postgres: parse %s: %w", Redact(cfg.URL), err)
	}
	if cfg.MaxConns > 0 {
		pc.MaxConns = cfg.MaxConns
	}
	if cfg.MinConns > 0 {
		pc.MinConns = cfg.MinConns
	}
	if cfg.MaxConnLifetime > 0 {
		pc.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		pc.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	if _, ok := pc.ConnConfig.RuntimeParams["application_name"]; !ok {
		pc.ConnConfig.RuntimeParams["application_name"] = "spiffebroker"
	}
	if cfg.StatementTimeout > 0 {
		pc.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10)
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	attempts := max(cfg.ConnectAttempts, 1)
	backoff := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = pool.Ping(pctx)
		cancel()
		if err == nil {
			break
		}
		if attempt >= attempts {
			pool.Close()
			return nil, fmt.Errorf("postgres: ping %s: %w", Redact(cfg.URL), err)
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(backoff):
			backoff = min(2*backoff, 5*time.Second)
		}
	}
	return &Store{pool: pool, listenCfg: pc.ConnConfig.Copy()}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Pool returns the connection pool, for metrics.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Redact removes the password from a connection URL for logging.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid database url>"
	}
	return u.Redacted()
}

// Ping implements store.Store.
func (s *Store) Ping(ctx context.Context) error { return mapErr(s.pool.Ping(ctx)) }

const bindTenant = `SELECT set_config('spiffebroker.tenant_id', $1, true)`

// query runs one tenant-bound statement in a single round trip.
func (s *Store) query(ctx context.Context, tenantID uuid.UUID, sql string, args []any, scan func(pgx.Rows) error) error {
	if tenantID == uuid.Nil {
		return errors.New("postgres: tenant-scoped query without tenant")
	}
	b := &pgx.Batch{}
	b.Queue(bindTenant, tenantID.String())
	b.Queue(sql, args...)
	br := s.pool.SendBatch(ctx, b)
	err := func() error {
		if _, err := br.Exec(); err != nil {
			return err
		}
		rows, err := br.Query()
		if err != nil {
			return err
		}
		defer rows.Close()
		if err := scan(rows); err != nil {
			return err
		}
		return rows.Err()
	}()
	if cerr := br.Close(); err == nil {
		err = cerr
	}
	return mapErr(err)
}

// tx runs fn in a tenant-bound transaction.
func (s *Store) tx(ctx context.Context, tenantID uuid.UUID, fn func(pgx.Tx) error) error {
	if tenantID == uuid.Nil {
		return errors.New("postgres: tenant-scoped transaction without tenant")
	}
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, bindTenant, tenantID.String()); err != nil {
			return err
		}
		return fn(tx)
	}))
}

// pipelineTx runs a tenant-bound transaction in two round trips. The first
// batch begins the transaction, binds the tenant and runs the checks that
// prepare queues; inspect reads their results in order and may refuse. The
// second batch runs the writes and commits. Row locks the checks take are
// held until the commit.
func (s *Store) pipelineTx(ctx context.Context, tenantID uuid.UUID, prepare func(*pgx.Batch), inspect func(pgx.BatchResults) error, writes func(*pgx.Batch)) (err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return mapErr(err)
	}
	defer func() {
		if conn.Conn().PgConn().TxStatus() != 'I' {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			// If this fails too, Release discards the connection, which is
			// still inside a transaction.
			_, _ = conn.Exec(rctx, "ROLLBACK")
			cancel()
		}
		conn.Release()
	}()
	first := &pgx.Batch{}
	first.Queue("BEGIN")
	first.Queue(bindTenant, tenantID.String())
	prepare(first)
	br := conn.SendBatch(ctx, first)
	err = func() error {
		for range 2 {
			if _, err := br.Exec(); err != nil {
				return err
			}
		}
		return inspect(br)
	}()
	if cerr := br.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return mapErr(err)
	}
	second := &pgx.Batch{}
	writes(second)
	second.Queue("COMMIT")
	return mapErr(conn.SendBatch(ctx, second).Close())
}

const (
	pgUniqueViolation          = "23505"
	pgForeignKeyViolation      = "23503"
	pgCheckViolation           = "23514"
	pgInsufficientPrivilege    = "42501"
	pgSerializationFailure     = "40001"
	pgDeadlockDetected         = "40P01"
	pgQueryCanceled            = "57014"
	pgAdminShutdown            = "57P01"
	pgCannotConnectNow         = "57P03"
	pgTooManyConnections       = "53300"
	pgUntranslatableCharacter  = "22P05"
	pgCharacterNotInRepertoire = "22021"
)

// conflicts maps unique constraints to domain conflicts.
var conflicts = map[string]*domain.Error{
	"tenants_pkey":                       domain.Conflict("tenant_exists", "tenant ID already in use"),
	"tenants_trust_domain_key":           domain.Conflict("tenant_exists", "a tenant already owns this trust domain"),
	"trust_sources_name_key":             domain.Conflict("trust_source_exists", "a trust source with this name already exists"),
	"trust_sources_issuer_key":           domain.Conflict("trust_source_issuer_exists", "a trust source for this issuer already exists"),
	"entries_identity_key":               domain.Conflict("entry_exists", "an identical registration entry already exists"),
	"entries_pkey":                       domain.Conflict("entry_exists", "entry ID already in use"),
	"join_tokens_hash_key":               domain.Conflict("join_token_exists", "join token collision"),
	"svids_pkey":                         domain.Conflict("svid_exists", "SVID ID already in use"),
	"signing_keys_pkey":                  domain.Conflict("signing_key_exists", "signing key ID already in use"),
	"signing_keys_one_active_idx":        domain.Conflict("signing_key_invariant", "at most one active key per kind"),
	"signing_keys_one_staged_idx":        domain.Conflict("signing_key_invariant", "at most one staged key per kind"),
	"sessions_pkey":                      domain.Conflict("session_exists", "session ID already in use"),
	"revocations_pkey":                   domain.Conflict("revocation_exists", "revocation ID already in use"),
	"audit_events_pkey":                  domain.Conflict("audit_event_exists", "audit event ID already in use"),
	"attestation_replays_pkey":           domain.Unauthenticated(store.ReasonReplayed, "the attestation token has already been used", nil),
	"join_tokens_entry_fkey":             domain.NotFound("entry"),
	"entries_trust_source_fkey":          domain.FailedPrecondition(store.ReasonTrustSourceInUse, "registration entries still use the trust source; delete them first"),
	"signing_keys_private_key_destroyed": domain.Conflict("signing_key_invariant", "retired and expired keys have no private key, others must"),
}

// mapErr converts driver errors into domain errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var de *domain.Error
	if errors.As(err, &de) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if c, ok := conflicts[pgErr.ConstraintName]; ok {
			cp := *c
			cp.Err = err
			return &cp
		}
		switch pgErr.Code {
		case pgSerializationFailure, pgDeadlockDetected, pgQueryCanceled, pgAdminShutdown, pgCannotConnectNow, pgTooManyConnections:
			return domain.Unavailable("database temporarily unavailable", err)
		case pgUntranslatableCharacter, pgCharacterNotInRepertoire:
			return domain.Invalid("invalid_characters", "input contains characters that cannot be stored")
		case pgForeignKeyViolation:
			if len(pgErr.ConstraintName) > 15 && pgErr.ConstraintName[len(pgErr.ConstraintName)-15:] == "_tenant_id_fkey" {
				return domain.NotFound("tenant")
			}
		}
		return err
	}
	if pgconn.Timeout(err) || pgconn.SafeToRetry(err) {
		return domain.Unavailable("database unavailable", err)
	}
	var connErr *pgconn.ConnectError
	if errors.As(err, &connErr) {
		return domain.Unavailable("database unavailable", err)
	}
	return err
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

func timeOf(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func nullUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func uuidOf(u pgtype.UUID) uuid.UUID {
	if !u.Valid {
		return uuid.Nil
	}
	return u.Bytes
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// keyset pagination: the token is the last ID of the previous page.
func pageAfter(page store.PageRequest) (any, error) {
	if page.Token == "" {
		return nil, nil
	}
	id, err := uuid.Parse(page.Token)
	if err != nil {
		return nil, domain.Invalid("invalid_page_token", "invalid page token")
	}
	return id, nil
}

func paged[T any](items []T, size int, id func(T) uuid.UUID) domain.Page[T] {
	p := domain.Page[T]{Items: items}
	if len(items) > size {
		p.Items = items[:size]
		p.NextPageToken = id(items[size-1]).String()
	}
	return p
}

// CreateTenant implements store.Store.
func (s *Store) CreateTenant(ctx context.Context, t domain.Tenant, ks []domain.SigningKey, audit []domain.AuditEvent) error {
	if t.BundleSeq == 0 {
		t.BundleSeq = 1
	}
	return s.tx(ctx, t.ID, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		b.Queue(`INSERT INTO tenants (id, name, trust_domain, bundle_seq, created_at, created_by) VALUES ($1, $2, $3, $4, $5, $6)`,
			t.ID, t.Name, t.TrustDomain.String(), t.BundleSeq, t.CreatedAt, t.CreatedBy)
		for _, k := range ks {
			queueInsertKey(b, k)
		}
		queueAudit(b, audit)
		return tx.SendBatch(ctx, b).Close()
	})
}

const tenantColumns = `id, name, trust_domain, bundle_seq, created_at, created_by`

func scanTenant(row pgx.Row) (domain.Tenant, error) {
	var t domain.Tenant
	var td string
	if err := row.Scan(&t.ID, &t.Name, &td, &t.BundleSeq, &t.CreatedAt, &t.CreatedBy); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return t, domain.NotFound("tenant")
		}
		return t, err
	}
	t.CreatedAt = t.CreatedAt.UTC()
	return t, t.TrustDomain.UnmarshalText([]byte(td))
}

// Tenant implements store.Store.
func (s *Store) Tenant(ctx context.Context, id uuid.UUID) (domain.Tenant, error) {
	t, err := scanTenant(s.pool.QueryRow(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE id = $1`, id))
	return t, mapErr(err)
}

// TenantByTrustDomain implements store.Store.
func (s *Store) TenantByTrustDomain(ctx context.Context, trustDomain string) (domain.Tenant, error) {
	t, err := scanTenant(s.pool.QueryRow(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE trust_domain = $1`, trustDomain))
	return t, mapErr(err)
}

// ListTenants implements store.Store.
func (s *Store) ListTenants(ctx context.Context, page store.PageRequest) (domain.Page[domain.Tenant], error) {
	after, err := pageAfter(page)
	if err != nil {
		return domain.Page[domain.Tenant]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+tenantColumns+` FROM tenants
		WHERE $1::uuid IS NULL OR id > $1 ORDER BY id LIMIT $2`, after, page.Size()+1)
	if err != nil {
		return domain.Page[domain.Tenant]{}, mapErr(err)
	}
	defer rows.Close()
	var items []domain.Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return domain.Page[domain.Tenant]{}, mapErr(err)
		}
		items = append(items, t)
	}
	if err := rows.Err(); err != nil {
		return domain.Page[domain.Tenant]{}, mapErr(err)
	}
	return paged(items, page.Size(), func(t domain.Tenant) uuid.UUID { return t.ID }), nil
}
