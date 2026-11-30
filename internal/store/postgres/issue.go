package postgres

import (
	"context"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

// Session implements store.Store.
func (s *Store) Session(ctx context.Context, tenantID, id uuid.UUID) (domain.Session, error) {
	var sess domain.Session
	found := false
	err := s.query(ctx, tenantID, `SELECT tenant_id, id, entry_id, spiffe_id, attestation, created_at, expires_at, revoked_at
		FROM sessions WHERE tenant_id = $1 AND id = $2`, []any{tenantID, id}, func(rows pgx.Rows) error {
		for rows.Next() {
			var revoked pgtype.Timestamptz
			if err := rows.Scan(&sess.TenantID, &sess.ID, &sess.EntryID, &sess.SPIFFEID, &sess.Attestation, &sess.CreatedAt, &sess.ExpiresAt, &revoked); err != nil {
				return err
			}
			sess.RevokedAt, sess.CreatedAt, sess.ExpiresAt = timeOf(revoked), sess.CreatedAt.UTC(), sess.ExpiresAt.UTC()
			found = true
		}
		return nil
	})
	if err == nil && !found {
		err = domain.NotFound("session")
	}
	return sess, err
}

// SVID implements store.Store.
func (s *Store) SVID(ctx context.Context, tenantID uuid.UUID, id string) (domain.SVID, error) {
	var sv domain.SVID
	found := false
	err := s.query(ctx, tenantID, `SELECT tenant_id, id, kind, session_id, entry_id, spiffe_id, audience, scopes, key_id,
		COALESCE(parent_id, ''), issued_at, expires_at, renewed_at FROM svids WHERE tenant_id = $1 AND id = $2`,
		[]any{tenantID, id}, func(rows pgx.Rows) error {
			for rows.Next() {
				var kind string
				var renewed pgtype.Timestamptz
				if err := rows.Scan(&sv.TenantID, &sv.ID, &kind, &sv.SessionID, &sv.EntryID, &sv.SPIFFEID, &sv.Audience, &sv.Scopes,
					&sv.KeyID, &sv.ParentID, &sv.IssuedAt, &sv.ExpiresAt, &renewed); err != nil {
					return err
				}
				sv.Kind, sv.RenewedAt = domain.SVIDKind(kind), timeOf(renewed)
				sv.IssuedAt, sv.ExpiresAt = sv.IssuedAt.UTC(), sv.ExpiresAt.UTC()
				found = true
			}
			return nil
		})
	if err == nil && !found {
		err = domain.NotFound("svid")
	}
	return sv, err
}

// queueRevokedCheck queues a query returning whether any stored revocation
// matches c.
func queueRevokedCheck(b *pgx.Batch, tenantID uuid.UUID, c *revocation.Credential) {
	b.Queue(`SELECT EXISTS (SELECT 1 FROM revocations WHERE tenant_id = $1 AND (
		   (kind = 'svid' AND value = $2) OR (kind = 'session' AND value = $3) OR (kind = 'key' AND value = $4)
		OR (kind = 'spiffe_id' AND value = $5 AND revoked_at >= $6)))`,
		tenantID, c.ID, c.SessionID, c.KeyID, c.SPIFFEID, c.IssuedAt)
}

func checkNotRevoked(br pgx.BatchResults) error {
	var revoked bool
	if err := br.QueryRow().Scan(&revoked); err != nil {
		return err
	}
	if revoked {
		return domain.Unauthenticated(store.ReasonCredentialRevoked, "the credential has been revoked", nil)
	}
	return nil
}

func queueSessionCheck(b *pgx.Batch, tenantID, sessionID uuid.UUID) {
	b.Queue(`SELECT revoked_at, expires_at FROM sessions WHERE tenant_id = $1 AND id = $2`, tenantID, sessionID)
}

func checkSession(br pgx.BatchResults, now pgtype.Timestamptz) error {
	var revoked, expires pgtype.Timestamptz
	err := br.QueryRow().Scan(&revoked, &expires)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (revoked.Valid || !now.Time.Before(expires.Time)) {
		return domain.Unauthenticated(store.ReasonSessionInactive, "the session has been revoked or has expired", nil)
	}
	return err
}

func queueInsertSVID(b *pgx.Batch, sv domain.SVID) {
	audience, scopes := sv.Audience, sv.Scopes
	if audience == nil {
		audience = []string{}
	}
	if scopes == nil {
		scopes = []string{}
	}
	b.Queue(`INSERT INTO svids (tenant_id, id, kind, session_id, entry_id, spiffe_id, audience, scopes, key_id, parent_id, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		sv.TenantID, sv.ID, string(sv.Kind), sv.SessionID, sv.EntryID, sv.SPIFFEID, audience, scopes, sv.KeyID,
		nullString(sv.ParentID), sv.IssuedAt, sv.ExpiresAt)
}

// Issue implements store.Store in two round trips. The checks are race
// safe: the join token is consumed with a conditional update, which waits
// for a concurrent consumer and then sees its result; the replay key is
// inserted with ON CONFLICT DO NOTHING, which does the same.
func (s *Store) Issue(ctx context.Context, req store.IssueRequest) error {
	now := pgtype.Timestamptz{Time: req.Now, Valid: true}
	return s.pipelineTx(ctx, req.TenantID, func(b *pgx.Batch) {
		if req.JoinTokenID != uuid.Nil {
			b.Queue(`UPDATE join_tokens SET used_at = $3 WHERE tenant_id = $1 AND id = $2 AND used_at IS NULL AND expires_at > $3 RETURNING id`,
				req.TenantID, req.JoinTokenID, req.Now)
			// Runs after the update, so it sees a concurrent consumer's commit.
			b.Queue(`SELECT used_at IS NOT NULL FROM join_tokens WHERE tenant_id = $1 AND id = $2`, req.TenantID, req.JoinTokenID)
		}
		if req.ReplayKey != nil {
			b.Queue(`INSERT INTO attestation_replays (tenant_id, source_id, token_id, expires_at) VALUES ($1, $2, $3, $4)
				ON CONFLICT DO NOTHING RETURNING true`, req.TenantID, req.ReplayKey.SourceID, req.ReplayKey.TokenID, req.ReplayKey.ExpiresAt)
		}
		if req.NewSession == nil {
			queueSessionCheck(b, req.TenantID, req.SVID.SessionID)
		}
		if req.NotRevoked != nil {
			queueRevokedCheck(b, req.TenantID, req.NotRevoked)
		}
	}, func(br pgx.BatchResults) error {
		if req.JoinTokenID != uuid.Nil {
			var consumed uuid.UUID
			updateErr := br.QueryRow().Scan(&consumed)
			var used bool
			usedErr := br.QueryRow().Scan(&used)
			switch {
			case updateErr == nil:
			case !errors.Is(updateErr, pgx.ErrNoRows):
				return updateErr
			case usedErr == nil && used:
				return domain.Unauthenticated(store.ReasonReplayed, "the join token has already been used", nil)
			case usedErr == nil || errors.Is(usedErr, pgx.ErrNoRows):
				return domain.Unauthenticated("join_token_invalid", "the join token is invalid or has expired", nil)
			default:
				return usedErr
			}
		}
		if req.ReplayKey != nil {
			var inserted bool
			err := br.QueryRow().Scan(&inserted)
			if errors.Is(err, pgx.ErrNoRows) {
				return domain.Unauthenticated(store.ReasonReplayed, "the attestation token has already been used", nil)
			}
			if err != nil {
				return err
			}
		}
		if req.NewSession == nil {
			if err := checkSession(br, now); err != nil {
				return err
			}
		}
		if req.NotRevoked != nil {
			return checkNotRevoked(br)
		}
		return nil
	}, func(b *pgx.Batch) {
		if ns := req.NewSession; ns != nil {
			b.Queue(`INSERT INTO sessions (tenant_id, id, entry_id, spiffe_id, attestation, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				ns.TenantID, ns.ID, ns.EntryID, ns.SPIFFEID, ns.Attestation, ns.CreatedAt, ns.ExpiresAt)
		}
		queueInsertSVID(b, req.SVID)
		queueAudit(b, req.Audit)
	})
}

// Renew implements store.Store in two round trips. The conditional update
// locks the parent row, so of two concurrent renewals the second waits and
// then finds the parent renewed.
func (s *Store) Renew(ctx context.Context, req store.RenewRequest) error {
	now := pgtype.Timestamptz{Time: req.Now, Valid: true}
	return s.pipelineTx(ctx, req.TenantID, func(b *pgx.Batch) {
		b.Queue(`UPDATE svids SET renewed_at = $3 WHERE tenant_id = $1 AND id = $2 AND renewed_at IS NULL RETURNING session_id`,
			req.TenantID, req.ParentID, req.Now)
		b.Queue(`SELECT renewed_at IS NOT NULL FROM svids WHERE tenant_id = $1 AND id = $2`, req.TenantID, req.ParentID)
		queueSessionCheck(b, req.TenantID, req.SVID.SessionID)
		if req.NotRevoked != nil {
			queueRevokedCheck(b, req.TenantID, req.NotRevoked)
		}
	}, func(br pgx.BatchResults) error {
		var session uuid.UUID
		updateErr := br.QueryRow().Scan(&session)
		var renewed bool
		renewedErr := br.QueryRow().Scan(&renewed)
		switch {
		case updateErr == nil:
		case !errors.Is(updateErr, pgx.ErrNoRows):
			return updateErr
		case errors.Is(renewedErr, pgx.ErrNoRows):
			return domain.NotFound("svid")
		case renewedErr != nil:
			return renewedErr
		default:
			return domain.Unauthenticated(store.ReasonAlreadyRenewed, "the SVID has already been renewed", nil)
		}
		if err := checkSession(br, now); err != nil {
			return err
		}
		if req.NotRevoked != nil {
			return checkNotRevoked(br)
		}
		return nil
	}, func(b *pgx.Batch) {
		queueInsertSVID(b, req.SVID)
		queueAudit(b, req.Audit)
	})
}

// insertRevocations takes the next sequence numbers of the feed and stores
// the revocations. The feed row stays locked until the transaction ends,
// which serialises revocations: sequence order is commit order.
func insertRevocations(ctx context.Context, tx pgx.Tx, revs []domain.Revocation) ([]domain.Revocation, error) {
	var head int64
	if err := tx.QueryRow(ctx, `UPDATE revocation_feed SET head = head + $1 RETURNING head`, len(revs)).Scan(&head); err != nil {
		return nil, err
	}
	b := &pgx.Batch{}
	out := make([]domain.Revocation, len(revs))
	for i, r := range revs {
		r.Seq = head - int64(len(revs)) + int64(i) + 1
		b.Queue(`INSERT INTO revocations (tenant_id, id, seq, trust_domain, kind, value, reason, revoked_at, expires_at, revoked_by)
			SELECT $1, $2, $3, t.trust_domain, $4, $5, $6, $7, $8, $9 FROM tenants t WHERE t.id = $1 RETURNING trust_domain`,
			r.TenantID, r.ID, r.Seq, string(r.Kind), r.Value, r.Reason, r.RevokedAt, r.ExpiresAt, r.RevokedBy)
		if r.Kind == revocation.KindSession {
			if sid, err := uuid.Parse(r.Value); err == nil {
				b.Queue(`UPDATE sessions SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`, r.TenantID, sid, r.RevokedAt)
			}
		}
		out[i] = r
	}
	b.Queue(`SELECT pg_notify('spiffebroker_revocations', $1)`, strconv.FormatInt(head, 10))
	br := tx.SendBatch(ctx, b)
	defer br.Close()
	for i, r := range out {
		if err := br.QueryRow().Scan(&out[i].TrustDomain); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, domain.NotFound("tenant")
			}
			return nil, err
		}
		if r.Kind == revocation.KindSession {
			if _, err := uuid.Parse(r.Value); err == nil {
				if _, err := br.Exec(); err != nil {
					return nil, err
				}
			}
		}
	}
	if _, err := br.Exec(); err != nil {
		return nil, err
	}
	return out, br.Close()
}

// Revoke implements store.Store.
func (s *Store) Revoke(ctx context.Context, rev domain.Revocation, audit []domain.AuditEvent) (domain.Revocation, error) {
	var stored domain.Revocation
	err := s.tx(ctx, rev.TenantID, func(tx pgx.Tx) error {
		rs, err := insertRevocations(ctx, tx, []domain.Revocation{rev})
		if err != nil {
			return err
		}
		stored = rs[0]
		return insertAudit(ctx, tx, audit)
	})
	return stored, err
}

// maxRevocationPage is the page size spiffebroker_revocations_since caps.
const maxRevocationPage = 10000

// RevocationsSince implements store.Store. The head and the rows come from
// one statement, so from one snapshot: every revocation up to the head is
// visible in it, because sequence numbers follow commit order.
func (s *Store) RevocationsSince(ctx context.Context, since int64, limit int) ([]revocation.Revocation, int64, error) {
	// The page size must match what the function returns, or a full page
	// would look like the last one and the head would skip revocations.
	limit = min(max(limit, 1), maxRevocationPage)
	rows, err := s.pool.Query(ctx, `SELECT f.head, r.seq, r.trust_domain, r.kind, r.value, r.reason, r.revoked_at, r.expires_at
		FROM revocation_feed f LEFT JOIN LATERAL spiffebroker_revocations_since($1, f.head, $2) r ON true`, since, limit)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	var out []revocation.Revocation
	var head int64
	for rows.Next() {
		var seq pgtype.Int8
		var td, kind, value, reason pgtype.Text
		var revokedAt, expiresAt pgtype.Timestamptz
		if err := rows.Scan(&head, &seq, &td, &kind, &value, &reason, &revokedAt, &expiresAt); err != nil {
			return nil, 0, mapErr(err)
		}
		if !seq.Valid {
			continue
		}
		out = append(out, revocation.Revocation{Seq: seq.Int64, TrustDomain: td.String, Kind: revocation.Kind(kind.String),
			Value: value.String, Reason: reason.String, RevokedAt: timeOf(revokedAt), ExpiresAt: timeOf(expiresAt)})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, mapErr(err)
	}
	if len(out) == limit {
		head = out[len(out)-1].Seq
	}
	return out, head, nil
}
