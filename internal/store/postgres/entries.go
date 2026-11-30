package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/store"
)

func isConstraint(err error, name string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.ConstraintName == name
}

const sourceColumns = `tenant_id, id, name, kind, issuer, audience, jwks_url, jwks, selector_claims, single_use, created_at, created_by`

func scanSource(row pgx.Row) (domain.TrustSource, error) {
	var src domain.TrustSource
	var kind string
	var jwks []byte
	err := row.Scan(&src.TenantID, &src.ID, &src.Name, &kind, &src.Issuer, &src.Audience, &src.JWKSURL, &jwks,
		&src.SelectorClaims, &src.SingleUse, &src.CreatedAt, &src.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return src, domain.NotFound("trust_source")
	}
	src.Kind, src.CreatedAt = domain.TrustSourceKind(kind), src.CreatedAt.UTC()
	if len(jwks) > 0 {
		src.JWKS = jwks
	}
	if src.SelectorClaims == nil {
		src.SelectorClaims = []string{}
	}
	return src, err
}

// CreateTrustSource implements store.Store.
func (s *Store) CreateTrustSource(ctx context.Context, src domain.TrustSource, audit domain.AuditEvent) error {
	var jwks any
	if len(src.JWKS) > 0 {
		jwks = []byte(src.JWKS)
	}
	claims := src.SelectorClaims
	if claims == nil {
		claims = []string{}
	}
	return s.tx(ctx, src.TenantID, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		b.Queue(`INSERT INTO trust_sources (`+sourceColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			src.TenantID, src.ID, src.Name, string(src.Kind), src.Issuer, src.Audience, src.JWKSURL, jwks, claims,
			src.SingleUse, src.CreatedAt, src.CreatedBy)
		queueAudit(b, []domain.AuditEvent{audit})
		return tx.SendBatch(ctx, b).Close()
	})
}

func (s *Store) sources(ctx context.Context, tenantID uuid.UUID, where string, args ...any) ([]domain.TrustSource, error) {
	var out []domain.TrustSource
	err := s.query(ctx, tenantID, `SELECT `+sourceColumns+` FROM trust_sources WHERE tenant_id = $1 `+where+` ORDER BY name`,
		append([]any{tenantID}, args...), func(rows pgx.Rows) error {
			for rows.Next() {
				src, err := scanSource(rows)
				if err != nil {
					return err
				}
				out = append(out, src)
			}
			return nil
		})
	return out, err
}

func (s *Store) source(ctx context.Context, tenantID uuid.UUID, where string, arg any) (domain.TrustSource, error) {
	all, err := s.sources(ctx, tenantID, where, arg)
	if err != nil {
		return domain.TrustSource{}, err
	}
	if len(all) == 0 {
		return domain.TrustSource{}, domain.NotFound("trust_source")
	}
	return all[0], nil
}

// TrustSources implements store.Store.
func (s *Store) TrustSources(ctx context.Context, tenantID uuid.UUID) ([]domain.TrustSource, error) {
	return s.sources(ctx, tenantID, "")
}

// TrustSourceByIssuer implements store.Store.
func (s *Store) TrustSourceByIssuer(ctx context.Context, tenantID uuid.UUID, issuer string) (domain.TrustSource, error) {
	return s.source(ctx, tenantID, "AND issuer = $2", issuer)
}

// TrustSourceByName implements store.Store.
func (s *Store) TrustSourceByName(ctx context.Context, tenantID uuid.UUID, name string) (domain.TrustSource, error) {
	return s.source(ctx, tenantID, "AND name = $2", name)
}

// DeleteTrustSource implements store.Store.
func (s *Store) DeleteTrustSource(ctx context.Context, tenantID, id uuid.UUID, audit domain.AuditEvent) error {
	return s.tx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM trust_sources WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return domain.NotFound("trust_source")
		}
		return insertAudit(ctx, tx, []domain.AuditEvent{audit})
	})
}

const entryColumns = `e.tenant_id, e.id, e.spiffe_id, e.trust_source_id, COALESCE(s.name, ''), e.selectors, e.grants,
	e.jwt_ttl_ms, e.x509_ttl_ms, e.session_ttl_ms, e.created_at, e.created_by`

const entryFrom = ` FROM entries e LEFT JOIN trust_sources s ON s.tenant_id = e.tenant_id AND s.id = e.trust_source_id `

func scanEntry(row pgx.Row) (domain.Entry, error) {
	var e domain.Entry
	var id string
	var source pgtype.UUID
	var grants []byte
	var jwtMS, x509MS, sessionMS int64
	err := row.Scan(&e.TenantID, &e.ID, &id, &source, &e.TrustSource, &e.Selectors, &grants, &jwtMS, &x509MS, &sessionMS, &e.CreatedAt, &e.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, domain.NotFound("entry")
	}
	if err != nil {
		return e, err
	}
	if err := e.SPIFFEID.UnmarshalText([]byte(id)); err != nil {
		return e, fmt.Errorf("entry %s: %w", e.ID, err)
	}
	if err := json.Unmarshal(grants, &e.Grants); err != nil {
		return e, fmt.Errorf("entry %s: grants: %w", e.ID, err)
	}
	for i := range e.Grants {
		if e.Grants[i].Scopes == nil {
			e.Grants[i].Scopes = []string{}
		}
	}
	if e.Selectors == nil {
		e.Selectors = []string{}
	}
	e.TrustSourceID = uuidOf(source)
	e.JWTTTL, e.X509TTL, e.SessionTTL = time.Duration(jwtMS)*time.Millisecond, time.Duration(x509MS)*time.Millisecond, time.Duration(sessionMS)*time.Millisecond
	e.CreatedAt = e.CreatedAt.UTC()
	return e, nil
}

// CreateEntry implements store.Store.
func (s *Store) CreateEntry(ctx context.Context, e domain.Entry, audit domain.AuditEvent) error {
	grants, err := json.Marshal(e.Grants)
	if err != nil {
		return err
	}
	selectors := e.Selectors
	if selectors == nil {
		selectors = []string{}
	}
	return s.tx(ctx, e.TenantID, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		b.Queue(`INSERT INTO entries (tenant_id, id, spiffe_id, trust_source_id, selectors, grants, jwt_ttl_ms, x509_ttl_ms, session_ttl_ms, created_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			e.TenantID, e.ID, e.SPIFFEID.String(), nullUUID(e.TrustSourceID), selectors, grants,
			e.JWTTTL.Milliseconds(), e.X509TTL.Milliseconds(), e.SessionTTL.Milliseconds(), e.CreatedAt, e.CreatedBy)
		queueAudit(b, []domain.AuditEvent{audit})
		err := tx.SendBatch(ctx, b).Close()
		if isConstraint(err, "entries_trust_source_fkey") {
			return domain.NotFound("trust_source")
		}
		return err
	})
}

func (s *Store) entries(ctx context.Context, tenantID uuid.UUID, where string, args ...any) ([]domain.Entry, error) {
	var out []domain.Entry
	err := s.query(ctx, tenantID, `SELECT `+entryColumns+entryFrom+`WHERE e.tenant_id = $1 `+where,
		append([]any{tenantID}, args...), func(rows pgx.Rows) error {
			for rows.Next() {
				e, err := scanEntry(rows)
				if err != nil {
					return err
				}
				out = append(out, e)
			}
			return nil
		})
	return out, err
}

// Entry implements store.Store.
func (s *Store) Entry(ctx context.Context, tenantID, id uuid.UUID) (domain.Entry, error) {
	es, err := s.entries(ctx, tenantID, "AND e.id = $2", id)
	if err != nil {
		return domain.Entry{}, err
	}
	if len(es) == 0 {
		return domain.Entry{}, domain.NotFound("entry")
	}
	return es[0], nil
}

// ListEntries implements store.Store.
func (s *Store) ListEntries(ctx context.Context, tenantID uuid.UUID, page store.PageRequest) (domain.Page[domain.Entry], error) {
	after, err := pageAfter(page)
	if err != nil {
		return domain.Page[domain.Entry]{}, err
	}
	es, err := s.entries(ctx, tenantID, "AND ($2::uuid IS NULL OR e.id > $2) ORDER BY e.id LIMIT $3", after, page.Size()+1)
	if err != nil {
		return domain.Page[domain.Entry]{}, err
	}
	return paged(es, page.Size(), func(e domain.Entry) uuid.UUID { return e.ID }), nil
}

// MatchEntries implements store.Store.
func (s *Store) MatchEntries(ctx context.Context, tenantID, sourceID uuid.UUID, selectors []string) ([]domain.Entry, error) {
	if sourceID == uuid.Nil {
		return nil, nil
	}
	if selectors == nil {
		selectors = []string{}
	}
	return s.entries(ctx, tenantID, `AND e.trust_source_id = $2 AND cardinality(e.selectors) > 0
		AND e.selectors <@ $3::text[] ORDER BY e.id`, sourceID, selectors)
}

// DeleteEntry implements store.Store.
func (s *Store) DeleteEntry(ctx context.Context, tenantID, id uuid.UUID, rev *domain.Revocation, audit []domain.AuditEvent) (*domain.Revocation, error) {
	var stored *domain.Revocation
	err := s.tx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM entries WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return domain.NotFound("entry")
		}
		if rev != nil {
			rs, err := insertRevocations(ctx, tx, []domain.Revocation{*rev})
			if err != nil {
				return err
			}
			stored = &rs[0]
		}
		return insertAudit(ctx, tx, audit)
	})
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// CreateJoinToken implements store.Store.
func (s *Store) CreateJoinToken(ctx context.Context, jt domain.JoinToken, audit domain.AuditEvent) error {
	return s.tx(ctx, jt.TenantID, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		b.Queue(`INSERT INTO join_tokens (tenant_id, id, token_hash, entry_id, expires_at, created_at, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			jt.TenantID, jt.ID, jt.Hash, jt.EntryID, jt.ExpiresAt, jt.CreatedAt, jt.CreatedBy)
		queueAudit(b, []domain.AuditEvent{audit})
		return tx.SendBatch(ctx, b).Close()
	})
}

// JoinTokenByHash implements store.Store.
func (s *Store) JoinTokenByHash(ctx context.Context, tenantID uuid.UUID, hash []byte) (domain.JoinToken, error) {
	var jt domain.JoinToken
	found := false
	err := s.query(ctx, tenantID, `SELECT tenant_id, id, token_hash, entry_id, expires_at, used_at, created_at, created_by
		FROM join_tokens WHERE tenant_id = $1 AND token_hash = $2`, []any{tenantID, hash}, func(rows pgx.Rows) error {
		for rows.Next() {
			var used pgtype.Timestamptz
			if err := rows.Scan(&jt.TenantID, &jt.ID, &jt.Hash, &jt.EntryID, &jt.ExpiresAt, &used, &jt.CreatedAt, &jt.CreatedBy); err != nil {
				return err
			}
			jt.UsedAt, jt.ExpiresAt, jt.CreatedAt = timeOf(used), jt.ExpiresAt.UTC(), jt.CreatedAt.UTC()
			found = true
		}
		return nil
	})
	if err == nil && !found {
		err = domain.NotFound("join_token")
	}
	return jt, err
}
