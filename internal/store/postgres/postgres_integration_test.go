//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/internal/store/postgres"
	"github.com/Prasad-maker/spiffebroker/internal/store/postgres/pgtest"
	"github.com/Prasad-maker/spiffebroker/internal/store/storetest"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// Run with: eval "$(scripts/test-db.sh)" && go test -race -tags integration ./internal/store/...

func TestMain(m *testing.M) {
	// The down migration must undo the up migration completely.
	ctx := context.Background()
	if err := func() error {
		mg, err := postgres.NewMigrator(pgtest.OwnerDSN(), slog.New(slog.DiscardHandler))
		if err != nil {
			return err
		}
		defer mg.Close()
		if _, err := mg.Up(ctx); err != nil {
			return err
		}
		if _, err := mg.Down(ctx, 1); err != nil {
			return err
		}
		v, err := mg.Up(ctx)
		if err == nil && v != 1 {
			err = fmt.Errorf("schema version %d after up, want 1", v)
		}
		return err
	}(); err != nil {
		fmt.Fprintln(os.Stderr, "migrations:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestContract(t *testing.T) {
	s := pgtest.Open(t)
	storetest.Run(t, func(*testing.T) store.Store { return s })
}

func newTenant(t *testing.T, s store.Store) domain.Tenant {
	t.Helper()
	td := spiffeid.RequireTrustDomain("rls-" + uuid.NewString()[:8] + ".test")
	tenant := domain.Tenant{ID: domain.NewID(), Name: td.String(), TrustDomain: td, CreatedAt: time.Now(), CreatedBy: "test"}
	if err := s.CreateTenant(context.Background(), tenant, nil, nil); err != nil {
		t.Fatal(err)
	}
	return tenant
}

func entry(tenant domain.Tenant) domain.Entry {
	return domain.Entry{TenantID: tenant.ID, ID: domain.NewID(), SPIFFEID: spiffeid.RequireFromString(tenant.TrustDomain.IDString() + "/w"),
		Selectors: []string{}, Grants: []domain.Grant{}, JWTTTL: time.Minute, X509TTL: time.Hour, SessionTTL: time.Hour,
		CreatedAt: time.Now(), CreatedBy: "test"}
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// bound runs fn in a transaction bound to tenantID, as the broker does, and
// rolls it back.
func bound(t *testing.T, s *postgres.Store, tenantID uuid.UUID, fn func(tx pgx.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('spiffebroker.tenant_id', $1, true)`, tenantID.String()); err != nil {
		t.Fatal(err)
	}
	return fn(tx)
}

func TestRowLevelSecurity(t *testing.T) {
	s := pgtest.Open(t)
	ctx := context.Background()
	a, b := newTenant(t, s), newTenant(t, s)
	for _, tenant := range []domain.Tenant{a, b} {
		if err := s.CreateEntry(ctx, entry(tenant), domain.AuditEvent{TenantID: tenant.ID, ID: domain.NewID(), OccurredAt: time.Now(),
			Actor: "test", Action: "entry.created", Subject: "x", Details: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}

	// Unbound, the broker's role sees no tenant data at all.
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM entries`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("unbound connection sees %d entries (%v)", n, err)
	}
	// Bound to A, even a query for B's rows returns nothing...
	err := bound(t, s, a.ID, func(tx pgx.Tx) error {
		var mine, theirs int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM entries WHERE tenant_id = $1`, b.ID).Scan(&theirs); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM entries`).Scan(&mine); err != nil {
			return err
		}
		if theirs != 0 || mine != 1 {
			return fmt.Errorf("bound to A: %d of A's entries, %d of B's", mine, theirs)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// ...writing into B is refused...
	err = bound(t, s, a.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sessions (tenant_id, id, entry_id, spiffe_id, attestation, created_at, expires_at)
			VALUES ($1, $2, $2, 'spiffe://x/y', 'x', now(), now())`, b.ID, uuid.New())
		return err
	})
	if pgCode(err) != "42501" {
		t.Fatalf("insert into another tenant: %v", err)
	}
	// ...and B's tenant row cannot be updated.
	err = bound(t, s, a.ID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tenants SET bundle_seq = bundle_seq + 1 WHERE id = $1`, b.ID)
		if err == nil && tag.RowsAffected() != 0 {
			return errors.New("updated another tenant's row")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestColumnGrantsAndAppendOnlyTables(t *testing.T) {
	s := pgtest.Open(t)
	owner := pgtest.OwnerPool(t)
	ctx := context.Background()
	tenant := newTenant(t, s)
	if err := s.AppendAudit(ctx, tenant.ID, []domain.AuditEvent{{TenantID: tenant.ID, ID: domain.NewID(), OccurredAt: time.Now(),
		Actor: "test", Action: "x", Subject: "x", Details: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}

	for name, sql := range map[string]string{
		"rewrite an audit event":       `UPDATE audit_events SET actor = 'someone else'`,
		"delete audit events":          `DELETE FROM audit_events`,
		"delete revocations":           `DELETE FROM revocations`,
		"shorten a revocation":         `UPDATE revocations SET expires_at = now()`,
		"change whom an SVID names":    `UPDATE svids SET spiffe_id = 'spiffe://x/admin'`,
		"swap a public key":            `UPDATE signing_keys SET public_key = '\x00'`,
		"rename a tenant":              `UPDATE tenants SET trust_domain = 'evil.test'`,
		"un-revoke a session":          `DELETE FROM sessions`,
		"truncate the SVID records":    `TRUNCATE svids`,
		"forget single-use tokens":     `DELETE FROM attestation_replays`,
		"reuse a join token by update": `UPDATE join_tokens SET expires_at = now() + interval '1 year'`,
	} {
		t.Run("broker may not "+name, func(t *testing.T) {
			err := bound(t, s, tenant.ID, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql); return err })
			if pgCode(err) != "42501" {
				t.Fatalf("err = %v, want insufficient_privilege", err)
			}
		})
	}
	// The mutations the broker needs are allowed.
	for _, sql := range []string{
		`UPDATE svids SET renewed_at = now() WHERE false`,
		`UPDATE sessions SET revoked_at = now() WHERE false`,
		`UPDATE join_tokens SET used_at = now() WHERE false`,
	} {
		if err := bound(t, s, tenant.ID, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql); return err }); err != nil {
			t.Errorf("%s: %v", sql, err)
		}
	}
	// Even the owner cannot rewrite or truncate the audit trail.
	for _, sql := range []string{`UPDATE audit_events SET actor = 'x' WHERE tenant_id = $1`, `TRUNCATE audit_events`} {
		args := []any{}
		if sql[0] == 'U' {
			args = append(args, tenant.ID)
		}
		if _, err := owner.Exec(ctx, sql, args...); pgCode(err) != "42501" {
			t.Errorf("owner %q: err = %v, want the append-only trigger", sql, err)
		}
	}
}

func TestPurgeFloors(t *testing.T) {
	s := pgtest.Open(t)
	ctx := context.Background()
	tenant := newTenant(t, s)
	rev := domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "test", Revocation: revocation.Revocation{
		Kind: revocation.KindSVID, Value: "just-expired", RevokedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(-30 * time.Second)}}
	if _, err := s.Revoke(ctx, rev, nil); err != nil {
		t.Fatal(err)
	}
	old := domain.AuditEvent{TenantID: tenant.ID, ID: domain.NewID(), OccurredAt: time.Now().Add(-2 * time.Hour), Actor: "t", Action: "old", Subject: "x"}
	if err := s.AppendAudit(ctx, tenant.ID, []domain.AuditEvent{old}); err != nil {
		t.Fatal(err)
	}
	// A broker asking for no margin and no retention still cannot delete a
	// revocation that expired seconds ago, or a two-hour-old audit event.
	if _, err := s.Purge(ctx, store.PurgeRequest{Margin: 0, AuditRetention: time.Millisecond, Limit: 50000}); err != nil {
		t.Fatal(err)
	}
	var revs, events int
	if err := bound(t, s, tenant.ID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM revocations WHERE value = 'just-expired'`).Scan(&revs); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'old'`).Scan(&events)
	}); err != nil {
		t.Fatal(err)
	}
	if revs != 1 || events != 1 {
		t.Fatalf("purge floors not enforced: %d revocations, %d audit events left", revs, events)
	}
}

func TestListenReceivesNotificationsFromOtherConnections(t *testing.T) {
	s := pgtest.Open(t)
	other, err := postgres.Open(context.Background(), postgres.Config{URL: pgtest.BrokerDSN()})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	got := make(chan store.Event, 8)
	go func() { _ = s.Listen(ctx, func() { close(ready) }, func(ev store.Event) { got <- ev }) }()
	<-ready
	tenant := newTenant(t, other)
	began := time.Now()
	if _, err := other.Revoke(ctx, domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "t", Revocation: revocation.Revocation{
		Kind: revocation.KindSVID, Value: "x", RevokedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}}, nil); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case ev := <-got:
			if ev.Revocations {
				t.Logf("notification delivered %s after the commit returned", time.Since(began))
				return
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no notification")
		}
	}
}
