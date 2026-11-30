// Package store defines SpiffeBroker's persistence port. Two adapters
// implement it: postgres (production) and memstore (tests and local
// development). The storetest package holds the contract tests both pass.
//
// Every state change is committed together with its audit events: an
// issuance, renewal or revocation either happens and is audited, or
// neither.
package store

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

// Reasons of the domain errors the store returns for broken invariants.
const (
	ReasonReplayed          = "token_replayed"
	ReasonAlreadyRenewed    = "already_renewed"
	ReasonSessionInactive   = "session_inactive"
	ReasonCredentialRevoked = "credential_revoked"
	ReasonTrustSourceInUse  = "trust_source_in_use"
)

// PageRequest asks for one page of a listing.
type PageRequest struct {
	// Limit is clamped to [1, 1000]; 0 selects 100.
	Limit int
	// Token is the NextPageToken of the previous page.
	Token string
}

// Size returns the effective page size.
func (p PageRequest) Size() int {
	switch {
	case p.Limit <= 0:
		return 100
	case p.Limit > 1000:
		return 1000
	}
	return p.Limit
}

// IssueRequest records a new SVID. All of its parts commit together.
type IssueRequest struct {
	TenantID uuid.UUID
	Now      time.Time
	// JoinTokenID, when set, consumes the join token: it must be unused and
	// unexpired, or the request fails with ReasonReplayed.
	JoinTokenID uuid.UUID
	// ReplayKey, when set, records a single-use attestation token; a second
	// use fails with ReasonReplayed.
	ReplayKey *domain.ReplayKey
	// NewSession, when set, starts the session the SVID belongs to.
	// Otherwise the SVID's session must exist and be active at Now.
	NewSession *domain.Session
	// NotRevoked, when set, must match no stored revocation; it guards
	// exchanges against revocations a replica has not yet synchronised.
	NotRevoked *revocation.Credential
	SVID       domain.SVID
	Audit      []domain.AuditEvent
}

// RenewRequest marks SVID ParentID as renewed and records its successor.
// A parent that was already renewed fails with ReasonAlreadyRenewed and
// nothing is written.
type RenewRequest struct {
	TenantID   uuid.UUID
	Now        time.Time
	ParentID   string
	NotRevoked *revocation.Credential
	SVID       domain.SVID
	Audit      []domain.AuditEvent
}

// KeyChange is a set of signing key changes for one tenant, applied in
// order: updates (expirations, retirements, then promotions) before
// inserts, so at most one key per kind is ever active or staged.
type KeyChange struct {
	Updates     []domain.SigningKey
	Inserts     []domain.SigningKey
	Revocations []domain.Revocation
	Audit       []domain.AuditEvent
}

// Empty reports whether the change does nothing.
func (c KeyChange) Empty() bool {
	return len(c.Updates) == 0 && len(c.Inserts) == 0 && len(c.Revocations) == 0
}

// KeyPlanner decides a key change from a tenant's current keys (including
// expired ones). It runs under a lock that serialises key changes of the
// tenant across replicas, and may be called again if the store retries.
type KeyPlanner func(current []domain.SigningKey) (KeyChange, error)

// PurgeRequest bounds a maintenance purge. Ages are measured on the store's
// clock (the database's, for PostgreSQL), and floors apply, so a
// compromised caller cannot purge live replay records, revocations or
// recent audit events.
type PurgeRequest struct {
	// Now is the memstore's clock; PostgreSQL uses its own.
	Now time.Time
	// Margin keeps rows this long past their expiry; at least MinPurgeMargin.
	Margin time.Duration
	// AuditRetention deletes older audit events; zero keeps them all,
	// otherwise at least MinAuditRetention.
	AuditRetention time.Duration
	// Limit bounds the rows deleted per table.
	Limit int
}

// Purge floors.
const (
	MinPurgeMargin    = time.Minute
	MinAuditRetention = 24 * time.Hour
)

// PurgeResult counts deleted rows by table.
type PurgeResult map[string]int64

// Event is a change notification for other replicas.
type Event struct {
	// Revocations is set when revocations were committed.
	Revocations bool
	// KeysChanged is set to the tenant whose signing keys changed.
	KeysChanged uuid.UUID
}

// Store is the persistence port.
type Store interface {
	keys.KeyStore

	Ping(ctx context.Context) error

	// CreateTenant creates a tenant with its first signing keys.
	CreateTenant(ctx context.Context, t domain.Tenant, keys []domain.SigningKey, audit []domain.AuditEvent) error
	Tenant(ctx context.Context, id uuid.UUID) (domain.Tenant, error)
	TenantByTrustDomain(ctx context.Context, trustDomain string) (domain.Tenant, error)
	ListTenants(ctx context.Context, page PageRequest) (domain.Page[domain.Tenant], error)

	CreateTrustSource(ctx context.Context, s domain.TrustSource, audit domain.AuditEvent) error
	TrustSources(ctx context.Context, tenantID uuid.UUID) ([]domain.TrustSource, error)
	TrustSourceByIssuer(ctx context.Context, tenantID uuid.UUID, issuer string) (domain.TrustSource, error)
	TrustSourceByName(ctx context.Context, tenantID uuid.UUID, name string) (domain.TrustSource, error)
	// DeleteTrustSource fails with ReasonTrustSourceInUse while entries
	// reference the source.
	DeleteTrustSource(ctx context.Context, tenantID, id uuid.UUID, audit domain.AuditEvent) error

	CreateEntry(ctx context.Context, e domain.Entry, audit domain.AuditEvent) error
	Entry(ctx context.Context, tenantID, id uuid.UUID) (domain.Entry, error)
	ListEntries(ctx context.Context, tenantID uuid.UUID, page PageRequest) (domain.Page[domain.Entry], error)
	// MatchEntries returns the entries attested by the trust source whose
	// selectors are all in selectors.
	MatchEntries(ctx context.Context, tenantID, sourceID uuid.UUID, selectors []string) ([]domain.Entry, error)
	// DeleteEntry deletes the entry and its join tokens, and records rev
	// when it is not nil.
	DeleteEntry(ctx context.Context, tenantID, id uuid.UUID, rev *domain.Revocation, audit []domain.AuditEvent) (*domain.Revocation, error)

	CreateJoinToken(ctx context.Context, jt domain.JoinToken, audit domain.AuditEvent) error
	JoinTokenByHash(ctx context.Context, tenantID uuid.UUID, hash []byte) (domain.JoinToken, error)

	Session(ctx context.Context, tenantID, id uuid.UUID) (domain.Session, error)
	SVID(ctx context.Context, tenantID uuid.UUID, id string) (domain.SVID, error)
	Issue(ctx context.Context, req IssueRequest) error
	Renew(ctx context.Context, req RenewRequest) error

	// Revoke stores a revocation, assigning its feed sequence number, and
	// marks a revoked session as such.
	Revoke(ctx context.Context, rev domain.Revocation, audit []domain.AuditEvent) (domain.Revocation, error)
	// RevocationsSince returns unexpired revocations of every tenant with
	// since < Seq <= head, in Seq order, at most limit of them; head is then
	// the Seq of the last one returned. Seq order is commit order, so a
	// reader that resumes from head never misses a revocation.
	RevocationsSince(ctx context.Context, since int64, limit int) (revs []revocation.Revocation, head int64, err error)

	// UpdateKeys applies the planner's change to the tenant's keys, bumps
	// the bundle sequence when keys changed, and notifies other replicas.
	UpdateKeys(ctx context.Context, tenantID uuid.UUID, plan KeyPlanner) (KeyChange, error)

	// ListAuditEvents lists the tenant's audit events, newest first.
	ListAuditEvents(ctx context.Context, tenantID uuid.UUID, action string, page PageRequest) (domain.Page[domain.AuditEvent], error)
	// AppendAudit records events that accompany no other change, such as
	// a refused replay.
	AppendAudit(ctx context.Context, tenantID uuid.UUID, events []domain.AuditEvent) error

	Purge(ctx context.Context, req PurgeRequest) (PurgeResult, error)

	// Listen delivers change notifications, from this and other replicas,
	// until ctx ends or the subscription breaks; it then returns, and the
	// caller resynchronises and listens again. ready is called once the
	// subscription is established.
	Listen(ctx context.Context, ready func(), fn func(Event)) error
}
