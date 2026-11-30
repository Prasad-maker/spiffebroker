package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/store"
)

const keyColumns = `k.tenant_id, k.id, k.kind, k.algorithm, k.status, k.public_key, k.sealed_private_key, k.certificate,
	k.not_after, k.created_at, k.activated_at, k.retired_at, k.publish_until`

func scanKey(row pgx.Row, extra ...any) (domain.SigningKey, error) {
	var k domain.SigningKey
	var kind, status string
	var notAfter, activated, retired, publishUntil pgtype.Timestamptz
	dest := append([]any{&k.TenantID, &k.ID, &kind, &k.Algorithm, &status, &k.PublicKey, &k.SealedPrivateKey, &k.Certificate,
		&notAfter, &k.CreatedAt, &activated, &retired, &publishUntil}, extra...)
	if err := row.Scan(dest...); err != nil {
		return k, err
	}
	k.Kind, k.Status = domain.KeyKind(kind), domain.KeyStatus(status)
	k.NotAfter, k.ActivatedAt, k.RetiredAt, k.PublishUntil = timeOf(notAfter), timeOf(activated), timeOf(retired), timeOf(publishUntil)
	k.CreatedAt = k.CreatedAt.UTC()
	return k, nil
}

func queueInsertKey(b *pgx.Batch, k domain.SigningKey) {
	var sealed, cert any
	if len(k.SealedPrivateKey) > 0 {
		sealed = k.SealedPrivateKey
	}
	if len(k.Certificate) > 0 {
		cert = k.Certificate
	}
	b.Queue(`INSERT INTO signing_keys (tenant_id, id, kind, algorithm, status, public_key, sealed_private_key, certificate,
		not_after, created_at, activated_at, retired_at, publish_until)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		k.TenantID, k.ID, string(k.Kind), k.Algorithm, string(k.Status), k.PublicKey, sealed, cert,
		nullTime(k.NotAfter), k.CreatedAt, nullTime(k.ActivatedAt), nullTime(k.RetiredAt), nullTime(k.PublishUntil))
}

// Keys implements keys.KeyStore. The bundle sequence and the keys come from
// one statement, so they are consistent.
func (s *Store) Keys(ctx context.Context, tenantID uuid.UUID) (keys.KeySet, error) {
	var set keys.KeySet
	found := false
	err := s.query(ctx, tenantID, `SELECT t.bundle_seq, k.id IS NOT NULL, `+keyColumns+`
		FROM tenants t LEFT JOIN signing_keys k ON k.tenant_id = t.id AND k.status <> 'expired'
		WHERE t.id = $1 ORDER BY k.created_at`, []any{tenantID}, func(rows pgx.Rows) error {
		for rows.Next() {
			found = true
			var seq int64
			var present bool
			var tid pgtype.UUID
			var id, kind, alg, status pgtype.Text
			var pub, sealed, cert []byte
			var notAfter, created, activated, retired, publishUntil pgtype.Timestamptz
			if err := rows.Scan(&seq, &present, &tid, &id, &kind, &alg, &status, &pub, &sealed, &cert,
				&notAfter, &created, &activated, &retired, &publishUntil); err != nil {
				return err
			}
			set.BundleSeq = seq
			if !present {
				continue
			}
			set.Keys = append(set.Keys, domain.SigningKey{
				TenantID: uuidOf(tid), ID: id.String, Kind: domain.KeyKind(kind.String), Algorithm: alg.String,
				Status: domain.KeyStatus(status.String), PublicKey: pub, SealedPrivateKey: sealed, Certificate: cert,
				NotAfter: timeOf(notAfter), CreatedAt: timeOf(created), ActivatedAt: timeOf(activated),
				RetiredAt: timeOf(retired), PublishUntil: timeOf(publishUntil),
			})
		}
		return nil
	})
	if err == nil && !found {
		err = domain.NotFound("tenant")
	}
	return set, err
}

// UpdateKeys implements store.Store. Locking the tenant row serialises key
// changes of the tenant across replicas; the planner sees the result of the
// previous change.
func (s *Store) UpdateKeys(ctx context.Context, tenantID uuid.UUID, plan store.KeyPlanner) (store.KeyChange, error) {
	var change store.KeyChange
	err := s.tx(ctx, tenantID, func(tx pgx.Tx) error {
		var locked uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM tenants WHERE id = $1 FOR UPDATE`, tenantID).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.NotFound("tenant")
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+keyColumns+` FROM signing_keys k WHERE k.tenant_id = $1 ORDER BY k.created_at`, tenantID)
		if err != nil {
			return err
		}
		current, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.SigningKey, error) { return scanKey(row) })
		if err != nil {
			return err
		}
		if change, err = plan(current); err != nil || change.Empty() {
			return err
		}
		b := &pgx.Batch{}
		// In order, so the partial unique indexes hold after every statement.
		for _, k := range change.Updates {
			var sealed any
			if len(k.SealedPrivateKey) > 0 {
				sealed = k.SealedPrivateKey
			}
			b.Queue(`UPDATE signing_keys SET status = $3, sealed_private_key = $4, activated_at = $5, retired_at = $6, publish_until = $7
				WHERE tenant_id = $1 AND id = $2`, tenantID, k.ID, string(k.Status), sealed,
				nullTime(k.ActivatedAt), nullTime(k.RetiredAt), nullTime(k.PublishUntil))
		}
		for _, k := range change.Inserts {
			queueInsertKey(b, k)
		}
		if len(change.Updates)+len(change.Inserts) > 0 {
			b.Queue(`UPDATE tenants SET bundle_seq = bundle_seq + 1 WHERE id = $1`, tenantID)
			b.Queue(`SELECT pg_notify('spiffebroker_keys', $1)`, tenantID.String())
		}
		br := tx.SendBatch(ctx, b)
		for _, k := range change.Updates {
			tag, err := br.Exec()
			if err == nil && tag.RowsAffected() == 0 {
				err = fmt.Errorf("signing key %s: %w", k.ID, domain.NotFound("signing_key"))
			}
			if err != nil {
				_ = br.Close()
				return err
			}
		}
		if err := br.Close(); err != nil {
			return err
		}
		if len(change.Revocations) > 0 {
			if change.Revocations, err = insertRevocations(ctx, tx, change.Revocations); err != nil {
				return err
			}
		}
		return insertAudit(ctx, tx, change.Audit)
	})
	if err != nil {
		return store.KeyChange{}, err
	}
	return change, nil
}

func queueAudit(b *pgx.Batch, events []domain.AuditEvent) {
	for _, e := range events {
		details := []byte(e.Details)
		if len(details) == 0 {
			details = []byte(`{}`)
		}
		b.Queue(`INSERT INTO audit_events (tenant_id, id, occurred_at, actor, action, subject, details, request_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, e.TenantID, e.ID, e.OccurredAt, e.Actor, e.Action, e.Subject, details, e.RequestID)
	}
}

func insertAudit(ctx context.Context, tx pgx.Tx, events []domain.AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	b := &pgx.Batch{}
	queueAudit(b, events)
	return tx.SendBatch(ctx, b).Close()
}

// AppendAudit implements store.Store.
func (s *Store) AppendAudit(ctx context.Context, tenantID uuid.UUID, events []domain.AuditEvent) error {
	return s.tx(ctx, tenantID, func(tx pgx.Tx) error { return insertAudit(ctx, tx, events) })
}

// ListAuditEvents implements store.Store.
func (s *Store) ListAuditEvents(ctx context.Context, tenantID uuid.UUID, action string, page store.PageRequest) (domain.Page[domain.AuditEvent], error) {
	before, err := pageAfter(page)
	if err != nil {
		return domain.Page[domain.AuditEvent]{}, err
	}
	var items []domain.AuditEvent
	err = s.query(ctx, tenantID, `SELECT tenant_id, id, occurred_at, actor, action, subject, details, request_id
		FROM audit_events WHERE tenant_id = $1 AND ($2 = '' OR action = $2) AND ($3::uuid IS NULL OR id < $3)
		ORDER BY id DESC LIMIT $4`, []any{tenantID, action, before, page.Size() + 1}, func(rows pgx.Rows) error {
		for rows.Next() {
			var e domain.AuditEvent
			if err := rows.Scan(&e.TenantID, &e.ID, &e.OccurredAt, &e.Actor, &e.Action, &e.Subject, &e.Details, &e.RequestID); err != nil {
				return err
			}
			e.OccurredAt = e.OccurredAt.UTC()
			items = append(items, e)
		}
		return nil
	})
	if err != nil {
		return domain.Page[domain.AuditEvent]{}, err
	}
	return paged(items, page.Size(), func(e domain.AuditEvent) uuid.UUID { return e.ID }), nil
}

// Purge implements store.Store. The database clock decides what is old.
func (s *Store) Purge(ctx context.Context, req store.PurgeRequest) (store.PurgeResult, error) {
	var retention any
	if req.AuditRetention > 0 {
		retention = req.AuditRetention.Milliseconds()
	}
	rows, err := s.pool.Query(ctx, `SELECT target, deleted FROM spiffebroker_purge($1 * interval '1 millisecond',
		$2 * interval '1 millisecond', $3)`, req.Margin.Milliseconds(), retention, max(req.Limit, 1))
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	res := store.PurgeResult{}
	for rows.Next() {
		var target string
		var n int64
		if err := rows.Scan(&target, &n); err != nil {
			return nil, mapErr(err)
		}
		res[target] = n
	}
	return res, mapErr(rows.Err())
}

const (
	channelRevocations = "spiffebroker_revocations"
	channelKeys        = "spiffebroker_keys"
	listenHealthCheck  = 30 * time.Second
)

// Listen implements store.Store with LISTEN/NOTIFY on a dedicated
// connection outside the pool. Notifications are sent by the committing
// transaction, so they are delivered only if it commits.
func (s *Store) Listen(ctx context.Context, ready func(), fn func(store.Event)) error {
	conn, err := pgx.ConnectConfig(ctx, s.listenCfg)
	if err != nil {
		return mapErr(err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = conn.Close(cctx)
		cancel()
	}()
	for _, ch := range []string{channelRevocations, channelKeys} {
		if _, err := conn.Exec(ctx, "LISTEN "+ch); err != nil {
			return mapErr(err)
		}
	}
	if ready != nil {
		ready()
	}
	for {
		// Wake up periodically to check the connection: a silently dropped
		// connection would otherwise wait forever.
		wctx, cancel := context.WithTimeout(ctx, listenHealthCheck)
		n, err := conn.WaitForNotification(wctx)
		timedOut := wctx.Err() != nil
		cancel()
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil && timedOut:
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = conn.Ping(pctx)
			cancel()
			if err != nil {
				return fmt.Errorf("postgres: listen connection: %w", err)
			}
			continue
		case err != nil:
			return fmt.Errorf("postgres: listen: %w", err)
		}
		switch n.Channel {
		case channelRevocations:
			fn(store.Event{Revocations: true})
		case channelKeys:
			if id, err := uuid.Parse(n.Payload); err == nil {
				fn(store.Event{KeysChanged: id})
			}
		}
	}
}
