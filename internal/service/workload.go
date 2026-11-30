package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/attest"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/policy"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

// JoinTokenPrefix starts every join token, so they are easy to recognise
// in logs and by secret scanners.
const JoinTokenPrefix = "sbjt_"

// Attestation methods, as recorded in audit events and metrics.
const (
	MethodKubernetes = "kubernetes"
	MethodOIDC       = "oidc"
	MethodJoinToken  = "join_token"
	MethodSVID       = "svid"
	MethodRenewal    = "renewal"
)

// Credential is how a workload authenticates a request; set exactly one.
type Credential struct {
	OIDCToken string
	JoinToken string
	SVID      string
}

// caller is an authenticated workload and the session its new SVID joins.
type caller struct {
	tenant domain.Tenant
	entry  domain.Entry
	method string
	// actor describes the evidence in audit events.
	actor string
	// Exactly one of newSession and sessionID is set.
	newSession     *domain.Session
	sessionID      uuid.UUID
	sessionExpires time.Time
	joinTokenID    uuid.UUID
	replayKey      *domain.ReplayKey
	// presented is the broker JWT-SVID the caller authenticated with.
	presented *jwtsvid.Claims
}

func (c *caller) session() uuid.UUID {
	if c.newSession != nil {
		return c.newSession.ID
	}
	return c.sessionID
}

func (c *caller) notRevoked() *revocation.Credential {
	if c.presented == nil {
		return nil
	}
	cred := c.presented.Credential()
	return &cred
}

func (b *Broker) resolveTenant(ctx context.Context, trustDomain string) (domain.Tenant, spiffeid.TrustDomain, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return domain.Tenant{}, td, domain.Invalid("invalid_trust_domain", "trust_domain: "+err.Error())
	}
	tenant, err := b.tenants.lookup(ctx, td.String())
	return tenant, td, err
}

// authenticate verifies the credential and selects the caller's
// registration entry.
func (b *Broker) authenticate(ctx context.Context, tenant domain.Tenant, cred Credential, spiffeID string) (*caller, error) {
	set := 0
	for _, s := range []string{cred.OIDCToken, cred.JoinToken, cred.SVID} {
		if s != "" {
			set++
		}
	}
	if set != 1 {
		return nil, domain.Invalid("credential_required", "set exactly one of oidc_token, join_token and svid")
	}
	switch {
	case cred.OIDCToken != "":
		return b.authenticateOIDC(ctx, tenant, cred.OIDCToken, spiffeID)
	case cred.JoinToken != "":
		return b.authenticateJoinToken(ctx, tenant, cred.JoinToken, spiffeID)
	}
	return b.authenticateSVID(ctx, tenant, cred.SVID, spiffeID)
}

func (b *Broker) newSession(tenant domain.Tenant, e domain.Entry, attestation string) *domain.Session {
	now := b.issuanceTime()
	return &domain.Session{TenantID: tenant.ID, ID: domain.NewID(), EntryID: e.ID, SPIFFEID: e.SPIFFEID.String(),
		Attestation: attestation, CreatedAt: now, ExpiresAt: now.Add(policy.EntrySessionTTL(e, b.opts.Limits))}
}

func (b *Broker) authenticateOIDC(ctx context.Context, tenant domain.Tenant, token, spiffeID string) (*caller, error) {
	issuer, err := attest.Issuer(token)
	if err != nil {
		return nil, err
	}
	src, err := b.store.TrustSourceByIssuer(ctx, tenant.ID, issuer)
	if domain.KindOf(err) == domain.KindNotFound {
		return nil, domain.Unauthenticated("untrusted_issuer", fmt.Sprintf("trust domain %s does not trust issuer %q", tenant.TrustDomain, issuer), nil)
	}
	if err != nil {
		return nil, err
	}
	ev, err := b.verifier.Verify(ctx, src, token)
	if err != nil {
		return nil, err
	}
	matches, err := b.store.MatchEntries(ctx, tenant.ID, src.ID, ev.Selectors)
	if err != nil {
		return nil, err
	}
	e, err := policy.SelectEntry(matches, spiffeID)
	if err != nil {
		return nil, err
	}
	method := MethodOIDC
	if src.Kind == domain.TrustSourceKubernetes {
		method = MethodKubernetes
	}
	actor := method + ":" + src.Name + "/" + ev.Subject
	c := &caller{tenant: tenant, entry: e, method: method, actor: actor, newSession: b.newSession(tenant, e, actor)}
	c.sessionExpires = c.newSession.ExpiresAt
	if src.SingleUse {
		c.replayKey = &domain.ReplayKey{TenantID: tenant.ID, SourceID: src.ID, TokenID: ev.TokenID, ExpiresAt: ev.Expiry.Add(b.opts.Leeway)}
	}
	return c, nil
}

// HashJoinToken returns the digest under which a join token is stored.
func HashJoinToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func (b *Broker) authenticateJoinToken(ctx context.Context, tenant domain.Tenant, token, spiffeID string) (*caller, error) {
	invalid := domain.Unauthenticated("join_token_invalid", "the join token is invalid", nil)
	if !strings.HasPrefix(token, JoinTokenPrefix) || len(token) > 128 {
		return nil, invalid
	}
	jt, err := b.store.JoinTokenByHash(ctx, tenant.ID, HashJoinToken(token))
	if domain.KindOf(err) == domain.KindNotFound {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	switch {
	case !jt.UsedAt.IsZero():
		b.replayDetected(ctx, tenant, "join_token", "join_token:"+jt.ID.String(), map[string]any{
			"join_token_id": jt.ID, "used_at": jt.UsedAt})
		return nil, domain.Unauthenticated(store.ReasonReplayed, "the join token has already been used", nil)
	case !b.now().Before(jt.ExpiresAt):
		return nil, domain.Unauthenticated("join_token_expired", "the join token has expired", nil)
	}
	e, err := b.store.Entry(ctx, tenant.ID, jt.EntryID)
	if domain.KindOf(err) == domain.KindNotFound {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	if spiffeID != "" && spiffeID != e.SPIFFEID.String() {
		return nil, domain.Forbidden("no_matching_entry", "the join token is for "+e.SPIFFEID.String())
	}
	actor := "join_token:" + jt.ID.String()
	c := &caller{tenant: tenant, entry: e, method: MethodJoinToken, actor: actor, newSession: b.newSession(tenant, e, actor), joinTokenID: jt.ID}
	c.sessionExpires = c.newSession.ExpiresAt
	return c, nil
}

// validateBrokerSVID validates a JWT-SVID meant for the broker itself.
func (b *Broker) validateBrokerSVID(ctx context.Context, token string) (*jwtsvid.Claims, domain.Tenant, error) {
	claims, err := b.validator().Validate(ctx, token, b.opts.BrokerAudience)
	if err != nil {
		return nil, domain.Tenant{}, validationError(err)
	}
	tenant, err := b.tenants.lookup(ctx, claims.SPIFFEID.TrustDomain().String())
	if err != nil {
		return nil, domain.Tenant{}, err
	}
	return claims, tenant, nil
}

// sessionOf loads the active session and entry a broker SVID belongs to.
func (b *Broker) sessionOf(ctx context.Context, tenant domain.Tenant, claims *jwtsvid.Claims) (domain.Session, domain.Entry, error) {
	inactive := domain.Unauthenticated(store.ReasonSessionInactive, "the session has been revoked or has expired; attest again", nil)
	sid, err := uuid.Parse(claims.SessionID)
	if err != nil {
		return domain.Session{}, domain.Entry{}, inactive
	}
	sess, err := b.store.Session(ctx, tenant.ID, sid)
	if domain.KindOf(err) == domain.KindNotFound {
		return domain.Session{}, domain.Entry{}, inactive
	}
	if err != nil {
		return domain.Session{}, domain.Entry{}, err
	}
	if !sess.Active(b.now()) || sess.SPIFFEID != claims.SPIFFEID.String() {
		return domain.Session{}, domain.Entry{}, inactive
	}
	e, err := b.store.Entry(ctx, tenant.ID, sess.EntryID)
	if domain.KindOf(err) == domain.KindNotFound {
		return domain.Session{}, domain.Entry{}, domain.Unauthenticated("identity_deregistered",
			"the registration entry of "+claims.SPIFFEID.String()+" was deleted", nil)
	}
	return sess, e, err
}

func (b *Broker) authenticateSVID(ctx context.Context, tenant domain.Tenant, token, spiffeID string) (*caller, error) {
	claims, owner, err := b.validateBrokerSVID(ctx, token)
	if err != nil {
		return nil, err
	}
	if owner.ID != tenant.ID {
		return nil, domain.Forbidden("trust_domain_mismatch",
			fmt.Sprintf("an SVID of trust domain %s cannot obtain credentials in %s", owner.TrustDomain, tenant.TrustDomain))
	}
	if spiffeID != "" && spiffeID != claims.SPIFFEID.String() {
		return nil, domain.Forbidden("spiffe_id_mismatch", "an SVID can only obtain credentials for its own SPIFFE ID")
	}
	sess, e, err := b.sessionOf(ctx, tenant, claims)
	if err != nil {
		return nil, err
	}
	return &caller{tenant: tenant, entry: e, method: MethodSVID, actor: claims.SPIFFEID.String(),
		sessionID: sess.ID, sessionExpires: sess.ExpiresAt, presented: claims}, nil
}

// expiry caps a credential's lifetime at its session's end.
func expiry(now time.Time, ttl time.Duration, sessionExpires time.Time) (time.Time, error) {
	exp := now.Add(ttl)
	if sessionExpires.Before(exp) {
		exp = sessionExpires
	}
	if exp.Sub(now) < policy.MinTTL {
		return time.Time{}, domain.FailedPrecondition("session_expiring", "the session ends in less than 30s; attest again")
	}
	return exp, nil
}

// issueError maps store refusals of an issuance and counts replays.
func (b *Broker) issueError(ctx context.Context, c *caller, err error) error {
	if domain.IsReason(err, store.ReasonReplayed) {
		kind, details := "attestation", map[string]any{"method": c.method}
		if c.joinTokenID != uuid.Nil {
			kind, details["join_token_id"] = "join_token", c.joinTokenID
		}
		if c.replayKey != nil {
			details["token_id"] = c.replayKey.TokenID
		}
		b.replayDetected(ctx, c.tenant, kind, c.actor, details)
	}
	return err
}

// replayDetected records a refused replay in the audit log.
func (b *Broker) replayDetected(ctx context.Context, tenant domain.Tenant, kind, actor string, details map[string]any) {
	b.metrics.ReplayDetected(kind)
	details["kind"] = kind
	ev := b.event(ctx, tenant.ID, actor, domain.ActionAttestationReplayed, actor, details)
	if err := b.store.AppendAudit(context.WithoutCancel(ctx), tenant.ID, []domain.AuditEvent{ev}); err != nil {
		b.log.ErrorContext(ctx, "recording a replay in the audit log failed", "err", err, "tenant_id", tenant.ID)
	}
	b.log.WarnContext(ctx, "credential replay refused", "kind", kind, "actor", actor, "tenant_id", tenant.ID)
}

// MintJWTRequest asks for a JWT-SVID.
type MintJWTRequest struct {
	TrustDomain string
	Credential  Credential
	Audience    []string
	Scopes      []string
	TTL         time.Duration
	// SPIFFEID selects the identity when several entries match.
	SPIFFEID string
}

// IssuedJWT is a signed JWT-SVID and its claims.
type IssuedJWT struct {
	Token  string
	Claims jwtsvid.Claims
}

// MintJWT issues a JWT-SVID after authenticating the caller and checking
// the request against its entry's grants.
func (b *Broker) MintJWT(ctx context.Context, req MintJWTRequest) (*IssuedJWT, error) {
	tenant, td, err := b.resolveTenant(ctx, req.TrustDomain)
	if err != nil {
		return nil, err
	}
	c, err := b.authenticate(ctx, tenant, req.Credential, req.SPIFFEID)
	if err != nil {
		return nil, b.denied(err)
	}
	decision, err := policy.AuthorizeJWT(c.entry, req.Audience, req.Scopes, req.TTL, b.opts.Limits)
	if err != nil {
		return nil, b.denied(err)
	}
	now := b.issuanceTime()
	exp, err := expiry(now, decision.TTL, c.sessionExpires)
	if err != nil {
		return nil, err
	}
	issued, rec, err := b.signJWT(ctx, td, c.entry, c.session(), decision, now, exp, "")
	if err != nil {
		return nil, err
	}
	err = b.store.Issue(ctx, store.IssueRequest{
		TenantID: tenant.ID, Now: b.now(), JoinTokenID: c.joinTokenID, ReplayKey: c.replayKey,
		NewSession: c.newSession, NotRevoked: c.notRevoked(), SVID: rec,
		Audit: []domain.AuditEvent{b.issuedEvent(ctx, c, rec)},
	})
	if err != nil {
		return nil, b.issueError(ctx, c, err)
	}
	b.metrics.SVIDIssued(string(domain.SVIDJWT), c.method)
	return issued, nil
}

func (b *Broker) signJWT(ctx context.Context, td spiffeid.TrustDomain, e domain.Entry, sessionID uuid.UUID,
	d policy.JWTDecision, now, exp time.Time, parent string,
) (*IssuedJWT, domain.SVID, error) {
	snap, err := b.keyring.Snapshot(ctx, e.TenantID)
	if err != nil {
		return nil, domain.SVID{}, err
	}
	if snap.ActiveJWT == nil {
		return nil, domain.SVID{}, domain.Unavailable("the trust domain has no active JWT signing key", keys.ErrNoActiveKey)
	}
	claims := jwtsvid.Claims{
		Issuer: b.Issuer(td.String()), SPIFFEID: e.SPIFFEID, Audience: d.Audience, Scopes: d.Scopes,
		ID: domain.NewID().String(), SessionID: sessionID.String(), IssuedAt: now, NotBefore: now, Expiry: exp,
		KeyID: snap.ActiveJWT.Key.ID,
	}
	token, err := snap.ActiveJWT.SignJWT(claims)
	if err != nil {
		return nil, domain.SVID{}, err
	}
	rec := domain.SVID{TenantID: e.TenantID, ID: claims.ID, Kind: domain.SVIDJWT, SessionID: sessionID, EntryID: e.ID,
		SPIFFEID: e.SPIFFEID.String(), Audience: d.Audience, Scopes: d.Scopes, KeyID: claims.KeyID, ParentID: parent,
		IssuedAt: now, ExpiresAt: exp}
	return &IssuedJWT{Token: token, Claims: claims}, rec, nil
}

func (b *Broker) issuedEvent(ctx context.Context, c *caller, rec domain.SVID) domain.AuditEvent {
	details := map[string]any{
		"svid_id": rec.ID, "kind": rec.Kind, "method": c.method, "session_id": rec.SessionID, "entry_id": rec.EntryID,
		"key_id": rec.KeyID, "issued_at": rec.IssuedAt, "expires_at": rec.ExpiresAt, "new_session": c.newSession != nil,
	}
	if rec.Kind == domain.SVIDJWT {
		details["audience"], details["scopes"] = rec.Audience, rec.Scopes
	}
	return b.event(ctx, c.tenant.ID, c.actor, domain.ActionSVIDIssued, rec.SPIFFEID, details)
}

func (b *Broker) denied(err error) error {
	switch domain.KindOf(err) {
	case domain.KindForbidden, domain.KindUnauthenticated:
		b.metrics.Denied(domain.ReasonOf(err))
	}
	return err
}

// RenewJWT exchanges a broker JWT-SVID for a fresh one in the same session.
// Each SVID renews at most once. Presenting one that was already renewed
// means two parties hold it, so the whole session is revoked: the thief
// and the legitimate workload both lose access, and the workload attests
// again.
func (b *Broker) RenewJWT(ctx context.Context, token string) (*IssuedJWT, error) {
	claims, tenant, err := b.validateBrokerSVID(ctx, token)
	if err != nil {
		return nil, b.denied(err)
	}
	sess, e, err := b.sessionOf(ctx, tenant, claims)
	if err != nil {
		return nil, b.denied(err)
	}
	// Re-authorise against the entry as it is now.
	decision, err := policy.AuthorizeJWT(e, claims.Audience, claims.Scopes, 0, b.opts.Limits)
	if err != nil {
		return nil, b.denied(err)
	}
	now := b.issuanceTime()
	exp, err := expiry(now, decision.TTL, sess.ExpiresAt)
	if err != nil {
		return nil, err
	}
	issued, rec, err := b.signJWT(ctx, claims.SPIFFEID.TrustDomain(), e, sess.ID, decision, now, exp, claims.ID)
	if err != nil {
		return nil, err
	}
	cred := claims.Credential()
	ev := b.event(ctx, tenant.ID, claims.SPIFFEID.String(), domain.ActionSVIDRenewed, claims.SPIFFEID.String(), map[string]any{
		"svid_id": rec.ID, "parent_id": claims.ID, "session_id": sess.ID, "key_id": rec.KeyID,
		"audience": rec.Audience, "scopes": rec.Scopes, "expires_at": rec.ExpiresAt,
	})
	err = b.store.Renew(ctx, store.RenewRequest{TenantID: tenant.ID, Now: b.now(), ParentID: claims.ID, NotRevoked: &cred, SVID: rec,
		Audit: []domain.AuditEvent{ev}})
	switch {
	case domain.IsReason(err, store.ReasonAlreadyRenewed):
		b.renewalReplayed(ctx, tenant, claims)
		return nil, b.denied(domain.Unauthenticated(store.ReasonReplayed,
			"token replay detected: the SVID was already renewed, so its session has been revoked; attest again", nil))
	case domain.KindOf(err) == domain.KindNotFound:
		return nil, b.denied(domain.Unauthenticated("unknown_svid", "the broker has no record of issuing this SVID", err))
	case err != nil:
		return nil, b.denied(err)
	}
	b.metrics.SVIDRenewed()
	return issued, nil
}

// renewalReplayed revokes the session of a replayed SVID.
func (b *Broker) renewalReplayed(ctx context.Context, tenant domain.Tenant, claims *jwtsvid.Claims) {
	b.metrics.ReplayDetected("renewal")
	ctx = context.WithoutCancel(ctx)
	sid := claims.SessionID
	expires := b.now().Add(b.maxCredentialTTL() + b.opts.Leeway)
	if id, err := uuid.Parse(sid); err == nil {
		if sess, err := b.store.Session(ctx, tenant.ID, id); err == nil {
			expires = sess.ExpiresAt.Add(b.opts.Leeway)
		}
	}
	rev := b.newRevocation(tenant, revocation.KindSession, sid, "renewal replay detected for SVID "+claims.ID, domain.ActorSystem, expires)
	events := []domain.AuditEvent{
		b.event(ctx, tenant.ID, claims.SPIFFEID.String(), domain.ActionRenewalReplayed, claims.SPIFFEID.String(), map[string]any{
			"svid_id": claims.ID, "session_id": sid, "action_taken": "session revoked"}),
		b.revocationEvent(ctx, domain.ActorSystem, rev),
	}
	if _, err := b.store.Revoke(ctx, rev, events); err != nil {
		b.log.ErrorContext(ctx, "revoking the session of a replayed SVID failed", "err", err, "session_id", sid)
		return
	}
	b.metrics.Revoked(string(revocation.KindSession))
	b.log.WarnContext(ctx, "renewal replay detected; session revoked", "spiffe_id", claims.SPIFFEID.String(), "session_id", sid)
	b.syncAfterWrite(ctx)
}

// MintX509Request asks for an X.509-SVID.
type MintX509Request struct {
	TrustDomain string
	Credential  Credential
	// CSR is a DER PKCS #10 request; only its public key is used.
	CSR      []byte
	TTL      time.Duration
	SPIFFEID string
}

// IssuedX509 is a signed X.509-SVID and the trust domain's authorities.
type IssuedX509 struct {
	Cert      *x509.Certificate
	SessionID uuid.UUID
	Bundle    []*x509.Certificate
}

// MintX509 issues an X.509-SVID for the CSR's public key.
func (b *Broker) MintX509(ctx context.Context, req MintX509Request) (*IssuedX509, error) {
	tenant, _, err := b.resolveTenant(ctx, req.TrustDomain)
	if err != nil {
		return nil, err
	}
	csr, err := keys.ParseCSR(req.CSR)
	if err != nil {
		return nil, domain.Invalid("invalid_csr", err.Error())
	}
	c, err := b.authenticate(ctx, tenant, req.Credential, req.SPIFFEID)
	if err != nil {
		return nil, b.denied(err)
	}
	ttl, err := policy.AuthorizeX509(c.entry, req.TTL, b.opts.Limits)
	if err != nil {
		return nil, err
	}
	now := b.issuanceTime()
	exp, err := expiry(now, ttl, c.sessionExpires)
	if err != nil {
		return nil, err
	}
	snap, err := b.keyring.Snapshot(ctx, tenant.ID)
	if err != nil {
		return nil, err
	}
	if snap.ActiveX509 == nil {
		return nil, domain.Unavailable("the trust domain has no active X.509 CA", keys.ErrNoActiveKey)
	}
	cert, err := snap.ActiveX509.IssueX509SVID(keys.X509Request{CSR: csr, SPIFFEID: c.entry.SPIFFEID,
		SessionID: c.session().String(), IssuedAt: now, ExpiresAt: exp})
	if err != nil {
		return nil, err
	}
	rec := domain.SVID{TenantID: tenant.ID, ID: x509svid.SerialHex(cert), Kind: domain.SVIDX509, SessionID: c.session(),
		EntryID: c.entry.ID, SPIFFEID: c.entry.SPIFFEID.String(), Audience: []string{}, Scopes: []string{},
		KeyID: snap.ActiveX509.Key.ID, IssuedAt: now, ExpiresAt: cert.NotAfter}
	err = b.store.Issue(ctx, store.IssueRequest{
		TenantID: tenant.ID, Now: b.now(), JoinTokenID: c.joinTokenID, ReplayKey: c.replayKey,
		NewSession: c.newSession, NotRevoked: c.notRevoked(), SVID: rec,
		Audit: []domain.AuditEvent{b.issuedEvent(ctx, c, rec)},
	})
	if err != nil {
		return nil, b.issueError(ctx, c, err)
	}
	b.metrics.SVIDIssued(string(domain.SVIDX509), c.method)
	return &IssuedX509{Cert: cert, SessionID: c.session(), Bundle: snap.X509Authorities(b.now())}, nil
}

// NewJoinTokenSecret returns a random join token.
func newJoinTokenSecret() (string, error) {
	return JoinTokenPrefix + base64.RawURLEncoding.EncodeToString(randomBytes(32)), nil
}
