package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/attest"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/policy"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return b
}

// Authenticate resolves an administrator's bearer token: the platform
// administrator token, or a broker JWT-SVID whose scopes say what its
// holder may do in its own trust domain.
func (b *Broker) Authenticate(ctx context.Context, token string) (domain.Principal, error) {
	if token == "" {
		return domain.Principal{}, domain.Unauthenticated("token_required", "a bearer token is required", nil)
	}
	if b.isPlatformToken(token) {
		return domain.Principal{Platform: true}, nil
	}
	if strings.Count(token, ".") != 2 {
		return domain.Principal{}, b.denied(domain.Unauthenticated("invalid_token", "invalid bearer token", nil))
	}
	claims, tenant, err := b.validateBrokerSVID(ctx, token)
	if err != nil {
		return domain.Principal{}, b.denied(err)
	}
	// The session must still be live: revoking it removes admin access at
	// once, even on replicas whose revocation set lags.
	if _, _, err := b.sessionOf(ctx, tenant, claims); err != nil {
		return domain.Principal{}, b.denied(err)
	}
	return domain.Principal{TenantID: tenant.ID, TrustDomain: tenant.TrustDomain, SPIFFEID: claims.SPIFFEID,
		Scopes: claims.Scopes, SessionID: claims.SessionID, TokenID: claims.ID}, nil
}

func requirePlatform(p domain.Principal) error {
	if !p.Platform {
		return domain.Forbidden("platform_admin_required", "only the platform administrator may do this")
	}
	return nil
}

// authorize checks that p may act on trustDomain with scope. Tenant
// principals are confined to their own trust domain.
func (b *Broker) authorize(ctx context.Context, p domain.Principal, trustDomain, scope string) (domain.Tenant, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return domain.Tenant{}, domain.Invalid("invalid_trust_domain", "trust_domain: "+err.Error())
	}
	if !p.Platform {
		if p.TrustDomain != td {
			return domain.Tenant{}, b.denied(domain.Forbidden("cross_tenant_request",
				fmt.Sprintf("an identity of %s may not act on trust domain %s", p.TrustDomain, td)))
		}
		if !slices.Contains(p.Scopes, scope) {
			return domain.Tenant{}, b.denied(domain.Forbidden("missing_scope", "this requires scope "+scope))
		}
	}
	return b.tenants.lookup(ctx, td.String())
}

// CreateTenant creates a tenant with its own trust domain, JWT signing key
// and X.509 CA.
func (b *Broker) CreateTenant(ctx context.Context, p domain.Principal, name, trustDomain string) (domain.Tenant, error) {
	if err := requirePlatform(p); err != nil {
		return domain.Tenant{}, err
	}
	var v domain.Validator
	td, tdErr := spiffeid.TrustDomainFromString(trustDomain)
	v.Check(tdErr == nil, "trust_domain", "must be a valid trust domain name such as example.org")
	name = strings.TrimSpace(name)
	v.Check(name != "" && len(name) <= 200, "name", "must be 1 to 200 characters")
	if err := v.Err("invalid tenant"); err != nil {
		return domain.Tenant{}, err
	}
	now := b.now()
	t := domain.Tenant{ID: domain.NewID(), Name: name, TrustDomain: td, CreatedAt: now, CreatedBy: p.Actor(), BundleSeq: 1}
	events := []domain.AuditEvent{b.event(ctx, t.ID, p.Actor(), domain.ActionTenantCreated, td.IDString(), map[string]any{"name": name})}
	var ks []domain.SigningKey
	for _, kind := range domain.KeyKinds {
		k, err := keys.Generate(t.ID, td, kind, now, b.rotationPolicy(kind).CAValidity(), b.sealer)
		if err != nil {
			return domain.Tenant{}, err
		}
		k.Status, k.ActivatedAt = domain.KeyActive, now
		ks = append(ks, k)
		events = append(events, b.keyEvent(ctx, t.ID, p.Actor(), domain.ActionKeyActivated, k, nil))
	}
	if err := b.store.CreateTenant(ctx, t, ks, events); err != nil {
		return domain.Tenant{}, err
	}
	b.tenants.forget(td.String())
	return t, nil
}

// GetTenant returns a tenant.
func (b *Broker) GetTenant(ctx context.Context, p domain.Principal, trustDomain string) (domain.Tenant, error) {
	t, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesRead)
	if err != nil {
		return domain.Tenant{}, err
	}
	return b.store.Tenant(ctx, t.ID)
}

// ListTenants lists every tenant.
func (b *Broker) ListTenants(ctx context.Context, p domain.Principal, page store.PageRequest) (domain.Page[domain.Tenant], error) {
	if err := requirePlatform(p); err != nil {
		return domain.Page[domain.Tenant]{}, err
	}
	return b.store.ListTenants(ctx, page)
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (i > 0 && i < len(s)-1 && (c == '-' || c == '_' || c == '.'))
		if !ok {
			return false
		}
	}
	return true
}

func validClaimName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// CreateTrustSource registers an issuer whose tokens attest workloads.
func (b *Broker) CreateTrustSource(ctx context.Context, p domain.Principal, trustDomain string, src domain.TrustSource) (domain.TrustSource, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesWrite)
	if err != nil {
		return domain.TrustSource{}, err
	}
	td := tenant.TrustDomain
	if src.Audience == "" {
		src.Audience = td.IDString()
	}
	var v domain.Validator
	v.Check(validName(src.Name), "name", "must be 1 to 64 lowercase letters, digits, '-', '_' or '.'")
	v.Check(src.Kind == domain.TrustSourceKubernetes || src.Kind == domain.TrustSourceOIDC, "kind", "must be kubernetes or oidc")
	v.Check(src.Issuer != "" && len(src.Issuer) <= 512 && !strings.ContainsAny(src.Issuer, " \t\r\n"), "issuer", "must be a non-empty issuer identifier")
	// Binding attestation tokens to one trust domain stops a token meant
	// for one tenant from being replayed to another that trusts the same
	// issuer.
	v.Check(src.Audience == td.IDString() || strings.HasPrefix(src.Audience, td.IDString()+"/"), "audience",
		"must be "+td.IDString()+" or a path under it, so attestation tokens are bound to this trust domain")
	switch {
	case (src.JWKSURL == "") == (len(src.JWKS) == 0):
		v.Check(false, "jwks", "set exactly one of jwks_url and jwks")
	case src.JWKSURL != "":
		err := attest.ValidateJWKSURL(src.JWKSURL, b.opts.AllowInsecureJWKS)
		v.Check(err == nil, "jwks_url", fmt.Sprint(err))
	default:
		err := attest.ValidateJWKS(src.JWKS)
		v.Check(err == nil && len(src.JWKS) <= 64<<10, "jwks", fmt.Sprintf("must be a JSON Web Key Set of at most 64 KiB with a public signing key: %v", err))
	}
	if src.Kind == domain.TrustSourceKubernetes {
		v.Check(len(src.SelectorClaims) == 0, "selector_claims", "kubernetes sources derive their selectors; leave empty")
	}
	v.Check(len(src.SelectorClaims) <= 16, "selector_claims", "at most 16 claims")
	for _, c := range src.SelectorClaims {
		v.Check(validClaimName(c), "selector_claims", fmt.Sprintf("%q is not a valid claim name", c))
	}
	if err := v.Err("invalid trust source"); err != nil {
		return domain.TrustSource{}, err
	}
	src.TenantID, src.ID, src.CreatedAt, src.CreatedBy = tenant.ID, domain.NewID(), b.now(), p.Actor()
	if src.SelectorClaims == nil {
		src.SelectorClaims = []string{}
	}
	ev := b.event(ctx, tenant.ID, p.Actor(), domain.ActionTrustSourceCreated, src.Name, map[string]any{
		"trust_source_id": src.ID, "kind": src.Kind, "issuer": src.Issuer, "audience": src.Audience,
		"jwks_url": src.JWKSURL, "single_use": src.SingleUse, "selector_claims": src.SelectorClaims})
	if err := b.store.CreateTrustSource(ctx, src, ev); err != nil {
		return domain.TrustSource{}, err
	}
	return src, nil
}

// ListTrustSources lists the trust domain's trust sources.
func (b *Broker) ListTrustSources(ctx context.Context, p domain.Principal, trustDomain string) ([]domain.TrustSource, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesRead)
	if err != nil {
		return nil, err
	}
	return b.store.TrustSources(ctx, tenant.ID)
}

// DeleteTrustSource deletes a trust source no entry uses.
func (b *Broker) DeleteTrustSource(ctx context.Context, p domain.Principal, trustDomain, name string) error {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesWrite)
	if err != nil {
		return err
	}
	src, err := b.store.TrustSourceByName(ctx, tenant.ID, name)
	if err != nil {
		return err
	}
	ev := b.event(ctx, tenant.ID, p.Actor(), domain.ActionTrustSourceDeleted, src.Name, map[string]any{"trust_source_id": src.ID, "issuer": src.Issuer})
	return b.store.DeleteTrustSource(ctx, tenant.ID, src.ID, ev)
}

// EntryInput describes a registration entry to create.
type EntryInput struct {
	SPIFFEID string
	// TrustSource names the attesting trust source; empty for entries that
	// only accept join tokens.
	TrustSource string
	Selectors   []string
	Grants      []domain.Grant
	JWTTTL      time.Duration
	X509TTL     time.Duration
	SessionTTL  time.Duration
}

// checkNoEscalation refuses to let a tenant principal hand out broker
// scopes it does not hold itself, through a new entry or a join token.
func (b *Broker) checkNoEscalation(p domain.Principal, e domain.Entry) error {
	if p.Platform {
		return nil
	}
	g, ok := e.Grant(b.opts.BrokerAudience)
	if !ok {
		return nil
	}
	for _, s := range g.Scopes {
		if !slices.Contains(p.Scopes, s) {
			return b.denied(domain.Forbidden("privilege_escalation",
				fmt.Sprintf("granting broker scope %q requires holding it", s)))
		}
	}
	return nil
}

// CreateEntry registers a workload identity.
func (b *Broker) CreateEntry(ctx context.Context, p domain.Principal, trustDomain string, in EntryInput) (domain.Entry, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesWrite)
	if err != nil {
		return domain.Entry{}, err
	}
	id, err := spiffeid.FromString(in.SPIFFEID)
	if err != nil {
		return domain.Entry{}, domain.Invalid("validation_failed", "invalid registration entry", domain.FieldError{Field: "spiffe_id", Message: err.Error()})
	}
	e := domain.Entry{TenantID: tenant.ID, ID: domain.NewID(), SPIFFEID: id, TrustSource: in.TrustSource,
		Selectors: slices.Clone(in.Selectors), Grants: slices.Clone(in.Grants),
		JWTTTL: in.JWTTTL, X509TTL: in.X509TTL, SessionTTL: in.SessionTTL, CreatedAt: b.now(), CreatedBy: p.Actor()}
	if e.Selectors == nil {
		e.Selectors = []string{}
	}
	if e.Grants == nil {
		e.Grants = []domain.Grant{}
	}
	if in.TrustSource != "" {
		src, err := b.store.TrustSourceByName(ctx, tenant.ID, in.TrustSource)
		if domain.KindOf(err) == domain.KindNotFound {
			return domain.Entry{}, domain.Invalid("validation_failed", "invalid registration entry",
				domain.FieldError{Field: "trust_source", Message: "no trust source named " + in.TrustSource})
		}
		if err != nil {
			return domain.Entry{}, err
		}
		e.TrustSourceID = src.ID
		prefix := "oidc:"
		if src.Kind == domain.TrustSourceKubernetes {
			prefix = "k8s:"
		}
		for _, s := range e.Selectors {
			if !strings.HasPrefix(s, prefix) {
				return domain.Entry{}, domain.Invalid("validation_failed", "invalid registration entry",
					domain.FieldError{Field: "selectors", Message: fmt.Sprintf("%q can never match: %s sources only produce %s selectors", s, src.Kind, prefix)})
			}
		}
	}
	if err := policy.ValidateEntry(&e, tenant.TrustDomain, b.opts.Limits); err != nil {
		return domain.Entry{}, err
	}
	if err := b.checkNoEscalation(p, e); err != nil {
		return domain.Entry{}, err
	}
	ev := b.event(ctx, tenant.ID, p.Actor(), domain.ActionEntryCreated, e.SPIFFEID.String(), map[string]any{
		"entry_id": e.ID, "trust_source": e.TrustSource, "selectors": e.Selectors, "grants": e.Grants,
		"jwt_ttl": e.JWTTTL.String(), "x509_ttl": e.X509TTL.String(), "session_ttl": e.SessionTTL.String()})
	if err := b.store.CreateEntry(ctx, e, ev); err != nil {
		return domain.Entry{}, err
	}
	return e, nil
}

func parseID(field, s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.Nil, domain.Invalid("validation_failed", "invalid "+field, domain.FieldError{Field: field, Message: "must be a UUID"})
	}
	return id, nil
}

// GetEntry returns a registration entry.
func (b *Broker) GetEntry(ctx context.Context, p domain.Principal, trustDomain, id string) (domain.Entry, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesRead)
	if err != nil {
		return domain.Entry{}, err
	}
	eid, err := parseID("id", id)
	if err != nil {
		return domain.Entry{}, err
	}
	return b.store.Entry(ctx, tenant.ID, eid)
}

// ListEntries lists registration entries.
func (b *Broker) ListEntries(ctx context.Context, p domain.Principal, trustDomain string, page store.PageRequest) (domain.Page[domain.Entry], error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesRead)
	if err != nil {
		return domain.Page[domain.Entry]{}, err
	}
	return b.store.ListEntries(ctx, tenant.ID, page)
}

// DeleteEntry deletes a registration entry; its sessions can no longer
// renew or exchange. With revokeIssued, every outstanding SVID of its
// SPIFFE ID is revoked too.
func (b *Broker) DeleteEntry(ctx context.Context, p domain.Principal, trustDomain, id string, revokeIssued bool) (*domain.Revocation, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesWrite)
	if err != nil {
		return nil, err
	}
	if revokeIssued {
		if _, err := b.authorize(ctx, p, trustDomain, domain.ScopeRevoke); err != nil {
			return nil, err
		}
	}
	eid, err := parseID("id", id)
	if err != nil {
		return nil, err
	}
	e, err := b.store.Entry(ctx, tenant.ID, eid)
	if err != nil {
		return nil, err
	}
	events := []domain.AuditEvent{b.event(ctx, tenant.ID, p.Actor(), domain.ActionEntryDeleted, e.SPIFFEID.String(),
		map[string]any{"entry_id": e.ID, "revoke_issued": revokeIssued})}
	var rev *domain.Revocation
	if revokeIssued {
		r := b.newRevocation(tenant, revocation.KindSPIFFEID, e.SPIFFEID.String(), "registration entry "+e.ID.String()+" deleted",
			p.Actor(), b.now().Add(b.maxCredentialTTL()+b.opts.Leeway+b.opts.KeyringTTL))
		rev = &r
		events = append(events, b.revocationEvent(ctx, p.Actor(), r))
	}
	stored, err := b.store.DeleteEntry(ctx, tenant.ID, eid, rev, events)
	if err != nil {
		return nil, err
	}
	if stored != nil {
		b.metrics.Revoked(string(stored.Kind))
		b.syncAfterWrite(ctx)
	}
	return stored, nil
}

// CreateJoinToken creates a single-use bootstrap token for an entry that
// is not attested by a trust source. The token is returned once; only its
// digest is stored.
func (b *Broker) CreateJoinToken(ctx context.Context, p domain.Principal, trustDomain, entryID string, ttl time.Duration) (domain.JoinToken, string, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesWrite)
	if err != nil {
		return domain.JoinToken{}, "", err
	}
	eid, err := parseID("entry_id", entryID)
	if err != nil {
		return domain.JoinToken{}, "", err
	}
	switch {
	case ttl == 0:
		ttl = DefaultJoinTokenTTL
	case ttl < time.Minute || ttl > MaxJoinTokenTTL:
		return domain.JoinToken{}, "", domain.Invalid("invalid_ttl", fmt.Sprintf("ttl must be between 1m and %s", MaxJoinTokenTTL))
	}
	e, err := b.store.Entry(ctx, tenant.ID, eid)
	if err != nil {
		return domain.JoinToken{}, "", err
	}
	if e.TrustSourceID != uuid.Nil {
		return domain.JoinToken{}, "", domain.FailedPrecondition("not_a_join_token_entry",
			"the entry is attested by trust source "+e.TrustSource+"; join tokens need an entry without one")
	}
	if err := b.checkNoEscalation(p, e); err != nil {
		return domain.JoinToken{}, "", err
	}
	secret, err := newJoinTokenSecret()
	if err != nil {
		return domain.JoinToken{}, "", err
	}
	now := b.now()
	jt := domain.JoinToken{TenantID: tenant.ID, ID: domain.NewID(), Hash: HashJoinToken(secret), EntryID: e.ID,
		ExpiresAt: now.Add(ttl), CreatedAt: now, CreatedBy: p.Actor()}
	ev := b.event(ctx, tenant.ID, p.Actor(), domain.ActionJoinTokenCreated, e.SPIFFEID.String(), map[string]any{
		"join_token_id": jt.ID, "entry_id": e.ID, "expires_at": jt.ExpiresAt})
	if err := b.store.CreateJoinToken(ctx, jt, ev); err != nil {
		return domain.JoinToken{}, "", err
	}
	return jt, secret, nil
}

// RevokeTarget names what to revoke.
type RevokeTarget struct {
	Kind  revocation.Kind
	Value string
}

func (b *Broker) newRevocation(tenant domain.Tenant, kind revocation.Kind, value, reason, actor string, expires time.Time) domain.Revocation {
	return domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: actor, Revocation: revocation.Revocation{
		TrustDomain: tenant.TrustDomain.String(), Kind: kind, Value: value, RevokedAt: b.now(), ExpiresAt: expires, Reason: reason}}
}

func (b *Broker) revocationEvent(ctx context.Context, actor string, r domain.Revocation) domain.AuditEvent {
	return b.event(ctx, r.TenantID, actor, domain.ActionRevocationCreated, string(r.Kind)+":"+r.Value, map[string]any{
		"revocation_id": r.ID, "kind": r.Kind, "value": r.Value, "reason": r.Reason, "expires_at": r.ExpiresAt})
}

// normalizeSVIDID accepts a JWT-SVID ID (a UUID in its canonical, dashed
// form) or an X.509 serial number in hex, with or without colons, leading
// zeros or a 0x prefix. A 128-bit serial is 32 hex digits, which uuid.Parse
// would also accept, so only the dashed form counts as a JWT-SVID ID.
func normalizeSVIDID(s string) (string, bool) {
	if len(s) == 36 && strings.Count(s, "-") == 4 {
		if id, err := uuid.Parse(s); err == nil {
			return id.String(), true
		}
	}
	h := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"), ":", ""))
	n, ok := new(big.Int).SetString(h, 16)
	if !ok || n.Sign() <= 0 || len(h) > 64 {
		return "", false
	}
	return hex.EncodeToString(n.Bytes()), true
}

// Revoke revokes one SVID, a session, every SVID of a SPIFFE ID, or every
// SVID a retired signing key signed. Replicas pick it up from the feed
// within a second (change notification) or one poll interval.
func (b *Broker) Revoke(ctx context.Context, p domain.Principal, trustDomain string, target RevokeTarget, reason string) (domain.Revocation, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeRevoke)
	if err != nil {
		return domain.Revocation{}, err
	}
	if len(reason) > 256 {
		return domain.Revocation{}, domain.Invalid("invalid_reason", "reason must be at most 256 bytes")
	}
	broad := b.now().Add(b.maxCredentialTTL() + b.opts.Leeway + b.opts.KeyringTTL)
	var value string
	var expires time.Time
	switch target.Kind {
	case revocation.KindSVID:
		id, ok := normalizeSVIDID(target.Value)
		if !ok {
			return domain.Revocation{}, domain.Invalid("invalid_svid_id", "svid_id must be a JWT-SVID ID or an X.509-SVID serial number")
		}
		rec, err := b.store.SVID(ctx, tenant.ID, id)
		if err != nil {
			return domain.Revocation{}, err
		}
		value, expires = rec.ID, rec.ExpiresAt.Add(b.opts.Leeway)
	case revocation.KindSession:
		sid, err := parseID("session_id", target.Value)
		if err != nil {
			return domain.Revocation{}, err
		}
		sess, err := b.store.Session(ctx, tenant.ID, sid)
		if err != nil {
			return domain.Revocation{}, err
		}
		value, expires = sess.ID.String(), sess.ExpiresAt.Add(b.opts.Leeway)
	case revocation.KindSPIFFEID:
		id, err := spiffeid.FromString(target.Value)
		if err != nil || !id.MemberOf(tenant.TrustDomain) {
			return domain.Revocation{}, domain.Invalid("invalid_spiffe_id", "spiffe_id must be a SPIFFE ID in "+tenant.TrustDomain.String())
		}
		value, expires = id.String(), broad
	case revocation.KindKey:
		snap, err := b.keyring.Refresh(ctx, tenant.ID)
		if err != nil {
			return domain.Revocation{}, err
		}
		k, ok := snap.Lookup(domain.KeyJWT, target.Value)
		if !ok {
			k, ok = snap.Lookup(domain.KeyX509, target.Value)
		}
		if !ok {
			return domain.Revocation{}, domain.NotFound("signing_key")
		}
		if k.Key.Status == domain.KeyActive {
			return domain.Revocation{}, domain.FailedPrecondition("key_active",
				"the key is still signing; rotate it with RotateKeys emergency=true, which also revokes it")
		}
		value, expires = k.Key.ID, broad
	default:
		return domain.Revocation{}, domain.Invalid("revocation_target_required", "set one of svid_id, session_id, spiffe_id and key_id")
	}
	rev := b.newRevocation(tenant, target.Kind, value, reason, p.Actor(), expires)
	stored, err := b.store.Revoke(ctx, rev, []domain.AuditEvent{b.revocationEvent(ctx, p.Actor(), rev)})
	if err != nil {
		return domain.Revocation{}, err
	}
	b.metrics.Revoked(string(stored.Kind))
	b.syncAfterWrite(ctx)
	return stored, nil
}

// ListKeys lists the trust domain's signing keys that have not expired.
func (b *Broker) ListKeys(ctx context.Context, p domain.Principal, trustDomain string) ([]domain.SigningKey, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeEntriesRead)
	if err != nil {
		return nil, err
	}
	set, err := b.store.Keys(ctx, tenant.ID)
	return set.Keys, err
}

// ListAuditEvents lists audit events, newest first.
func (b *Broker) ListAuditEvents(ctx context.Context, p domain.Principal, trustDomain, action string, page store.PageRequest) (domain.Page[domain.AuditEvent], error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeAuditRead)
	if err != nil {
		return domain.Page[domain.AuditEvent]{}, err
	}
	return b.store.ListAuditEvents(ctx, tenant.ID, action, page)
}
