package domain

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// NewID returns a time-ordered (version 7) UUID.
func NewID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

// Tenant owns one SPIFFE trust domain: its own signing keys, CA,
// registration entries, sessions, revocations and audit log.
type Tenant struct {
	ID          uuid.UUID
	Name        string
	TrustDomain spiffeid.TrustDomain
	CreatedAt   time.Time
	CreatedBy   string
	// BundleSeq increases with every change to the trust bundle.
	BundleSeq int64
}

// TrustSourceKind selects how attestation tokens become selectors.
type TrustSourceKind string

const (
	TrustSourceKubernetes TrustSourceKind = "kubernetes"
	TrustSourceOIDC       TrustSourceKind = "oidc"
)

// TrustSource is an external token issuer whose tokens attest workloads.
type TrustSource struct {
	TenantID uuid.UUID
	ID       uuid.UUID
	Name     string
	Kind     TrustSourceKind
	Issuer   string
	Audience string
	// Exactly one of JWKSURL and JWKS is set.
	JWKSURL        string
	JWKS           json.RawMessage
	SelectorClaims []string
	SingleUse      bool
	CreatedAt      time.Time
	CreatedBy      string
}

// Grant allows requesting tokens for Audience with at most Scopes.
type Grant struct {
	Audience string   `json:"audience"`
	Scopes   []string `json:"scopes"`
}

// Entry registers a workload identity.
type Entry struct {
	TenantID uuid.UUID
	ID       uuid.UUID
	SPIFFEID spiffeid.ID
	// TrustSourceID is uuid.Nil for entries reachable only with join tokens.
	TrustSourceID uuid.UUID
	// TrustSource is the source's name, for display.
	TrustSource string
	Selectors   []string
	Grants      []Grant
	JWTTTL      time.Duration
	X509TTL     time.Duration
	SessionTTL  time.Duration
	CreatedAt   time.Time
	CreatedBy   string
}

// Grant returns the grant for audience.
func (e Entry) Grant(audience string) (Grant, bool) {
	i := slices.IndexFunc(e.Grants, func(g Grant) bool { return g.Audience == audience })
	if i < 0 {
		return Grant{}, false
	}
	return e.Grants[i], true
}

// JoinToken is a single-use bootstrap credential bound to one entry. Only
// the SHA-256 digest of the secret is stored.
type JoinToken struct {
	TenantID  uuid.UUID
	ID        uuid.UUID
	Hash      []byte
	EntryID   uuid.UUID
	ExpiresAt time.Time
	UsedAt    time.Time
	CreatedAt time.Time
	CreatedBy string
}

// Session links the SVIDs issued since one attestation. Renewals and
// exchanges continue it until ExpiresAt; revoking it revokes them all.
type Session struct {
	TenantID    uuid.UUID
	ID          uuid.UUID
	EntryID     uuid.UUID
	SPIFFEID    string
	Attestation string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   time.Time
}

// Active reports whether the session may still issue SVIDs at now.
func (s Session) Active(now time.Time) bool { return s.RevokedAt.IsZero() && now.Before(s.ExpiresAt) }

// SVIDKind distinguishes JWT-SVIDs from X.509-SVIDs.
type SVIDKind string

const (
	SVIDJWT  SVIDKind = "jwt"
	SVIDX509 SVIDKind = "x509"
)

// SVID records an issued credential (never the credential itself).
type SVID struct {
	TenantID uuid.UUID
	// ID is the JWT-SVID's jti or the X.509-SVID's hex serial number.
	ID        string
	Kind      SVIDKind
	SessionID uuid.UUID
	EntryID   uuid.UUID
	SPIFFEID  string
	Audience  []string
	Scopes    []string
	KeyID     string
	// ParentID is the SVID this one renewed.
	ParentID  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// RenewedAt is set when the SVID is renewed; it renews at most once.
	RenewedAt time.Time
}

// KeyKind is what a signing key signs.
type KeyKind string

const (
	KeyJWT  KeyKind = "jwt"
	KeyX509 KeyKind = "x509"
)

// KeyKinds lists every key kind.
var KeyKinds = []KeyKind{KeyJWT, KeyX509}

// KeyStatus is a signing key's place in its rotation lifecycle:
// staged -> active -> retired -> expired.
type KeyStatus string

const (
	KeyStaged  KeyStatus = "staged"
	KeyActive  KeyStatus = "active"
	KeyRetired KeyStatus = "retired"
	KeyExpired KeyStatus = "expired"
)

// SigningKey is a tenant's JWT signing key or X.509 CA.
type SigningKey struct {
	TenantID  uuid.UUID
	ID        string
	Kind      KeyKind
	Algorithm string
	Status    KeyStatus
	// PublicKey is PKIX DER.
	PublicKey []byte
	// SealedPrivateKey is the PKCS #8 private key encrypted with the key
	// encryption key. Only staged and active keys have one: it is destroyed
	// when the key retires.
	SealedPrivateKey []byte
	// Certificate is the CA certificate (DER); X.509 keys only.
	Certificate  []byte
	NotAfter     time.Time
	CreatedAt    time.Time
	ActivatedAt  time.Time
	RetiredAt    time.Time
	PublishUntil time.Time
}

// Published reports whether relying parties should trust the key at now.
func (k SigningKey) Published(now time.Time) bool {
	switch k.Status {
	case KeyStaged, KeyActive:
		return true
	case KeyRetired:
		return now.Before(k.PublishUntil)
	}
	return false
}

// Revocation is a persisted revocation.
type Revocation struct {
	revocation.Revocation
	TenantID  uuid.UUID
	ID        uuid.UUID
	RevokedBy string
}

// AuditEvent is one entry of a tenant's append-only audit log. It is
// written in the same transaction as the change it records.
type AuditEvent struct {
	TenantID   uuid.UUID
	ID         uuid.UUID
	OccurredAt time.Time
	Actor      string
	Action     string
	Subject    string
	Details    json.RawMessage
	RequestID  string
}

// Audit actions.
const (
	ActionTenantCreated      = "tenant.created"
	ActionTrustSourceCreated = "trust_source.created"
	ActionTrustSourceDeleted = "trust_source.deleted"
	ActionEntryCreated       = "entry.created"
	ActionEntryDeleted       = "entry.deleted"
	ActionJoinTokenCreated   = "join_token.created"
	ActionSVIDIssued         = "svid.issued"
	ActionSVIDRenewed        = "svid.renewed"
	ActionRenewalReplayed    = "svid.renewal_replayed"
	// ActionAttestationReplayed records a refused second use of a join
	// token or single-use attestation token.
	ActionAttestationReplayed = "attestation.replayed"
	ActionRevocationCreated   = "revocation.created"
	ActionKeyStaged           = "key.staged"
	ActionKeyActivated        = "key.activated"
	ActionKeyRetired          = "key.retired"
	ActionKeyExpired          = "key.expired"
)

// ReplayKey records a single-use attestation token until it expires.
type ReplayKey struct {
	TenantID  uuid.UUID
	SourceID  uuid.UUID
	TokenID   string
	ExpiresAt time.Time
}

// Admin scopes, carried by broker JWT-SVIDs of tenant administrators.
const (
	ScopeEntriesRead  = "broker:entries:read"
	ScopeEntriesWrite = "broker:entries:write"
	ScopeRevoke       = "broker:revoke"
	ScopeKeysRotate   = "broker:keys:rotate"
	ScopeAuditRead    = "broker:audit:read"
)

// PlatformAdmin is the actor name of the platform administrator token.
const PlatformAdmin = "platform-admin"

// ActorSystem is the actor of automatic actions such as key rotation.
const ActorSystem = "system"

// Principal is an authenticated caller of the admin API.
type Principal struct {
	// Platform is true for the platform administrator, who may act on
	// every tenant.
	Platform    bool
	TenantID    uuid.UUID
	TrustDomain spiffeid.TrustDomain
	SPIFFEID    spiffeid.ID
	Scopes      []string
	SessionID   string
	TokenID     string
}

// Actor names the principal in audit events.
func (p Principal) Actor() string {
	if p.Platform {
		return PlatformAdmin
	}
	return p.SPIFFEID.String()
}

// Page is one page of a keyset-paginated listing.
type Page[T any] struct {
	Items         []T
	NextPageToken string
}
