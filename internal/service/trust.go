package service

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/pkg/bundle"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// keySource resolves JWT-SVID signing keys from the tenants' key rings.
type keySource struct{ b *Broker }

// JWTAuthority implements jwtsvid.KeySource. An unknown key ID triggers one
// rate-limited reload, which is how keys rotated in by another replica are
// found.
func (k keySource) JWTAuthority(ctx context.Context, td spiffeid.TrustDomain, kid string) (crypto.PublicKey, error) {
	tenant, err := k.b.tenants.lookup(ctx, td.String())
	switch {
	case domain.KindOf(err) == domain.KindNotFound:
		return nil, fmt.Errorf("%w: no trust domain %s", jwtsvid.ErrUnknownKey, td)
	case err != nil:
		return nil, err
	}
	snap, err := k.b.keyring.Snapshot(ctx, tenant.ID)
	if err != nil {
		return nil, err
	}
	if pub, ok := published(snap, kid, k.b.now()); ok {
		return pub, nil
	}
	if snap, err = k.b.keyring.Refresh(ctx, tenant.ID); err != nil {
		return nil, err
	}
	if pub, ok := published(snap, kid, k.b.now()); ok {
		return pub, nil
	}
	return nil, jwtsvid.ErrUnknownKey
}

func published(snap *keys.Snapshot, kid string, now time.Time) (crypto.PublicKey, bool) {
	m, ok := snap.Lookup(domain.KeyJWT, kid)
	if !ok || !m.Key.Published(now) {
		return nil, false
	}
	return m.Public, true
}

// Revoked implements jwtsvid.RevocationSource over the replica's revocation
// set. When the set has not been synchronised recently it refuses to
// answer, and validation fails closed.
func (b *Broker) Revoked(c revocation.Credential) (revocation.Revocation, bool, error) {
	if err := b.revocationFreshness(); err != nil {
		return revocation.Revocation{}, false, err
	}
	r, ok := b.revs.Check(c)
	return r, ok, nil
}

// RevocationAge returns how long ago revocations were last synchronised.
func (b *Broker) RevocationAge() time.Duration {
	if !b.synced.Load() {
		return time.Duration(1<<63 - 1)
	}
	return b.opts.Monotonic() - time.Duration(b.syncedMono.Load())
}

func (b *Broker) revocationFreshness() error {
	if !b.synced.Load() {
		return errors.New("revocations have not been synchronised yet")
	}
	if age := b.RevocationAge(); age > b.opts.RevocationMaxStaleness {
		return fmt.Errorf("revocations were last synchronised %s ago", age.Round(time.Second))
	}
	return nil
}

func (b *Broker) validator(trustDomains ...spiffeid.TrustDomain) *jwtsvid.Validator {
	return &jwtsvid.Validator{
		Keys:         keySource{b},
		Revocations:  b,
		TrustDomains: trustDomains,
		Leeway:       b.opts.Leeway,
		MaxLifetime:  b.opts.Limits.JWTMaxTTL,
		Now:          b.now,
	}
}

// validationError maps a jwtsvid error to a domain error whose reason is
// the jwtsvid reason. Missing keys or revocation data are transient.
func validationError(err error) error {
	reason := jwtsvid.Reason(err)
	switch {
	case errors.Is(err, jwtsvid.ErrKeysUnavailable), errors.Is(err, jwtsvid.ErrRevocationUnavailable):
		return &domain.Error{Kind: domain.KindUnavailable, Reason: reason, Message: "cannot validate tokens right now", Err: err}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return domain.Unauthenticated(reason, "invalid JWT-SVID: "+err.Error(), err)
}

// ValidateRequest asks whether a JWT-SVID is valid for a relying party.
type ValidateRequest struct {
	Token    string
	Audience string
	// TrustDomain restricts the accepted trust domain; empty accepts the
	// token's own.
	TrustDomain    string
	RequiredScopes []string
}

// ValidateJWT validates a JWT-SVID: signature against the trust domain's
// published keys, lifetime with clock-skew leeway, audience, revocation
// (failing closed on stale data) and required scopes.
func (b *Broker) ValidateJWT(ctx context.Context, req ValidateRequest) (*jwtsvid.Claims, error) {
	if req.Audience == "" {
		return nil, domain.Invalid("audience_required", "the expected audience is required")
	}
	var accept []spiffeid.TrustDomain
	if req.TrustDomain != "" {
		td, err := spiffeid.TrustDomainFromString(req.TrustDomain)
		if err != nil {
			return nil, domain.Invalid("invalid_trust_domain", err.Error())
		}
		accept = append(accept, td)
	}
	claims, err := b.validator(accept...).Validate(ctx, req.Token, req.Audience)
	if err != nil {
		err = validationError(err)
		b.metrics.Validation(domain.ReasonOf(err))
		return nil, err
	}
	if !claims.HasScopes(req.RequiredScopes...) {
		b.metrics.Validation("insufficient_scope")
		return nil, domain.Forbidden("insufficient_scope", "the token does not carry every required scope")
	}
	b.metrics.Validation("valid")
	return claims, nil
}

// Bundle returns the trust domain's published trust bundle.
func (b *Broker) Bundle(ctx context.Context, trustDomain string) (*bundle.Bundle, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return nil, domain.Invalid("invalid_trust_domain", err.Error())
	}
	tenant, err := b.tenants.lookup(ctx, td.String())
	if err != nil {
		return nil, err
	}
	snap, err := b.keyring.Snapshot(ctx, tenant.ID)
	if err != nil {
		return nil, err
	}
	now := b.now()
	return &bundle.Bundle{
		TrustDomain:     td,
		Sequence:        snap.BundleSeq,
		RefreshHint:     b.opts.BundleRefreshHint,
		X509Authorities: snap.X509Authorities(now),
		JWTAuthorities:  snap.JWTAuthorities(now),
	}, nil
}

// RevocationPage is a slice of a trust domain's revocation feed.
type RevocationPage struct {
	Revocations []revocation.Revocation
	// NextSince is the cursor for the next request.
	NextSince int64
	// SyncedAt is when this replica last synchronised with the database.
	SyncedAt time.Time
	// ServerTime lets clients measure SyncedAt's age on the broker's clock.
	ServerTime time.Time
}

// Revocations returns the trust domain's unexpired revocations after since.
func (b *Broker) Revocations(ctx context.Context, trustDomain string, since int64) (RevocationPage, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return RevocationPage{}, domain.Invalid("invalid_trust_domain", err.Error())
	}
	if since < 0 {
		return RevocationPage{}, domain.Invalid("invalid_cursor", "since must not be negative")
	}
	if _, err := b.tenants.lookup(ctx, td.String()); err != nil {
		return RevocationPage{}, err
	}
	revs, head, _ := b.revs.Since(td.String(), since)
	page := RevocationPage{Revocations: revs, NextSince: max(head, since), ServerTime: b.now()}
	if b.synced.Load() {
		// From the age on the monotonic clock, so a wall-clock step on this
		// replica does not skew the client's view of its staleness.
		page.SyncedAt = page.ServerTime.Add(-b.RevocationAge())
	}
	return page, nil
}

// RevocationsChanged returns a channel that is closed when new revocations
// arrive, for watch streams.
func (b *Broker) RevocationsChanged() <-chan struct{} { return b.revs.Changed() }

const revocationPageSize = 1000

// SyncRevocations reads new revocations from the store into the replica's
// revocation set and prunes expired ones.
func (b *Broker) SyncRevocations(ctx context.Context) error {
	b.syncMu.Lock()
	defer b.syncMu.Unlock()
	for {
		// The data is as fresh as the read of the last page, which found
		// nothing beyond its head.
		readAt := b.opts.Monotonic()
		revs, head, err := b.store.RevocationsSince(ctx, b.revs.Head(), revocationPageSize)
		if err != nil {
			b.metrics.RevocationSync(false, b.revs.Len(), b.revs.Head())
			return err
		}
		b.revs.Apply(revs, head, b.now())
		if len(revs) < revocationPageSize {
			b.syncedMono.Store(int64(readAt))
			b.synced.Store(true)
			break
		}
	}
	b.revs.Prune(b.now())
	b.metrics.RevocationSync(true, b.revs.Len(), b.revs.Head())
	return nil
}

// kickSync asks the sync loop for an immediate synchronisation.
func (b *Broker) kickSync() {
	select {
	case b.syncKick <- struct{}{}:
	default:
	}
}

// syncAfterWrite makes a revocation this replica just committed visible to
// its own validations before the request returns. Revocations are never
// applied out of order: one that skipped ahead of a concurrent revocation
// with a lower sequence number would make the set miss it.
func (b *Broker) syncAfterWrite(ctx context.Context) {
	if err := b.SyncRevocations(context.WithoutCancel(ctx)); err != nil {
		b.log.WarnContext(ctx, "revocation sync after write failed; the sync loop will retry", "err", err)
		b.kickSync()
	}
}
