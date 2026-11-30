package sdk

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"connectrpc.com/connect"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

// ErrInsufficientScope is returned when a valid token lacks a required scope.
var ErrInsufficientScope = errors.New("sdk: token lacks a required scope")

// ValidatorConfig configures a Validator.
type ValidatorConfig struct {
	Client *Client
	// TrustDomains are the trust domains whose SVIDs are accepted.
	TrustDomains []string
	// MaxStaleness fails validation closed when the revocation data is
	// older; default 2m.
	MaxStaleness time.Duration
	// Leeway is the clock skew tolerated on lifetimes; default 30s.
	Leeway time.Duration
	// MinBundleRefresh bounds bundle refreshes triggered by unknown key
	// IDs; default 5s.
	MinBundleRefresh time.Duration
	Logger           *slog.Logger
}

// Validator validates JWT-SVIDs and checks X.509-SVIDs locally, with no
// broker round trip per credential. It keeps each trust domain's bundle
// and a revocation set that a watch stream updates within milliseconds of
// a revocation; if the stream is down for longer than MaxStaleness,
// validation fails rather than accept a revoked credential.
type Validator struct {
	cfg     ValidatorConfig
	tds     []spiffeid.TrustDomain
	domains map[spiffeid.TrustDomain]*domainState
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

type domainState struct {
	td   spiffeid.TrustDomain
	revs *revocation.Set

	mu           sync.RWMutex
	keys         map[string]crypto.PublicKey
	authorities  []*x509.Certificate
	refreshHint  time.Duration
	lastRefresh  time.Time
	heardAt      time.Time     // when the last watch message arrived (local clock)
	brokerLag    time.Duration // broker's data age at that message (broker clock)
	refreshMutex sync.Mutex
}

// NewValidator fetches the bundles, subscribes to the revocation feeds and
// returns once each trust domain is synchronised.
func NewValidator(ctx context.Context, cfg ValidatorConfig) (*Validator, error) {
	if cfg.Client == nil || len(cfg.TrustDomains) == 0 {
		return nil, errors.New("sdk: Client and TrustDomains are required")
	}
	if cfg.MaxStaleness <= 0 {
		cfg.MaxStaleness = 2 * time.Minute
	}
	if cfg.Leeway <= 0 {
		cfg.Leeway = jwtsvid.DefaultLeeway
	}
	if cfg.MinBundleRefresh <= 0 {
		cfg.MinBundleRefresh = 5 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	v := &Validator{cfg: cfg, domains: map[spiffeid.TrustDomain]*domainState{}}
	for _, s := range cfg.TrustDomains {
		td, err := spiffeid.TrustDomainFromString(s)
		if err != nil {
			return nil, fmt.Errorf("sdk: %w", err)
		}
		ds := &domainState{td: td, revs: revocation.NewSet()}
		if err := v.refreshBundle(ctx, ds); err != nil {
			return nil, err
		}
		v.tds = append(v.tds, td)
		v.domains[td] = ds
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	v.cancel = cancel
	for _, ds := range v.domains {
		v.wg.Go(func() { v.watch(runCtx, ds) })
		v.wg.Go(func() { v.refreshLoop(runCtx, ds) })
	}
	for _, ds := range v.domains {
		for {
			ds.mu.RLock()
			heard := !ds.heardAt.IsZero()
			ds.mu.RUnlock()
			if heard {
				break
			}
			select {
			case <-ctx.Done():
				v.Close()
				return nil, fmt.Errorf("sdk: waiting for the revocation feed of %s: %w", ds.td, ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	return v, nil
}

// Close stops the background updates.
func (v *Validator) Close() {
	v.cancel()
	v.wg.Wait()
}

func (v *Validator) refreshBundle(ctx context.Context, ds *domainState) error {
	resp, err := v.cfg.Client.Trust.GetBundle(ctx, connect.NewRequest(&brokerv1.GetBundleRequest{TrustDomain: ds.td.String()}))
	if err != nil {
		return fmt.Errorf("sdk: bundle of %s: %w", ds.td, err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, a := range resp.Msg.GetJwtAuthorities() {
		if a.GetAlgorithm() != string(jwtsvid.Algorithm) {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(a.GetPublicKey())
		if err != nil {
			return fmt.Errorf("sdk: bundle of %s: key %s: %w", ds.td, a.GetKeyId(), err)
		}
		keys[a.GetKeyId()] = pub
	}
	var cas []*x509.Certificate
	for _, der := range resp.Msg.GetX509Authorities() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("sdk: bundle of %s: %w", ds.td, err)
		}
		cas = append(cas, c)
	}
	ds.mu.Lock()
	ds.keys, ds.authorities, ds.lastRefresh = keys, cas, time.Now()
	ds.refreshHint = resp.Msg.GetRefreshHint().AsDuration()
	ds.mu.Unlock()
	return nil
}

func (v *Validator) refreshLoop(ctx context.Context, ds *domainState) {
	for {
		ds.mu.RLock()
		wait := ds.refreshHint
		ds.mu.RUnlock()
		if wait <= 0 {
			wait = 5 * time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := v.refreshBundle(ctx, ds); err != nil && ctx.Err() == nil {
			v.cfg.Logger.WarnContext(ctx, "bundle refresh failed", "trust_domain", ds.td.String(), "err", err)
		}
	}
}

// watch follows the trust domain's revocation feed, reconnecting from its
// cursor after interruptions.
func (v *Validator) watch(ctx context.Context, ds *domainState) {
	var since int64
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		stream, err := v.cfg.Client.Trust.WatchRevocations(ctx, connect.NewRequest(&brokerv1.WatchRevocationsRequest{
			TrustDomain: ds.td.String(), Since: since}))
		if err == nil {
			for stream.Receive() {
				msg := stream.Msg()
				revs := make([]revocation.Revocation, 0, len(msg.GetRevocations()))
				for _, r := range msg.GetRevocations() {
					revs = append(revs, revocationOf(r))
				}
				now := time.Now()
				ds.revs.Apply(revs, msg.GetNextSince(), now)
				ds.revs.Prune(now)
				since = msg.GetNextSince()
				ds.mu.Lock()
				ds.heardAt = now
				ds.brokerLag = max(msg.GetServerTime().AsTime().Sub(msg.GetSyncedAt().AsTime()), 0)
				ds.mu.Unlock()
				backoff = 100 * time.Millisecond
			}
			err = errors.Join(stream.Err(), stream.Close())
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			v.cfg.Logger.WarnContext(ctx, "revocation feed interrupted", "trust_domain", ds.td.String(), "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			backoff = min(2*backoff, 10*time.Second)
		}
	}
}

var revocationKinds = map[brokerv1.RevocationKind]revocation.Kind{
	brokerv1.RevocationKind_REVOCATION_KIND_SVID:      revocation.KindSVID,
	brokerv1.RevocationKind_REVOCATION_KIND_SESSION:   revocation.KindSession,
	brokerv1.RevocationKind_REVOCATION_KIND_SPIFFE_ID: revocation.KindSPIFFEID,
	brokerv1.RevocationKind_REVOCATION_KIND_KEY:       revocation.KindKey,
}

func revocationOf(r *brokerv1.Revocation) revocation.Revocation {
	return revocation.Revocation{Seq: r.GetSeq(), TrustDomain: r.GetTrustDomain(), Kind: revocationKinds[r.GetKind()],
		Value: r.GetValue(), RevokedAt: r.GetRevokedAt().AsTime(), ExpiresAt: r.GetExpiresAt().AsTime(), Reason: r.GetReason()}
}

// JWTAuthority implements jwtsvid.KeySource. An unknown key ID triggers a
// bundle refresh, at most every five seconds per trust domain.
func (v *Validator) JWTAuthority(ctx context.Context, td spiffeid.TrustDomain, kid string) (crypto.PublicKey, error) {
	ds := v.domains[td]
	if ds == nil {
		return nil, jwtsvid.ErrUnknownKey
	}
	lookup := func() (crypto.PublicKey, bool, time.Time) {
		ds.mu.RLock()
		defer ds.mu.RUnlock()
		k, ok := ds.keys[kid]
		return k, ok, ds.lastRefresh
	}
	k, ok, last := lookup()
	if ok {
		return k, nil
	}
	ds.refreshMutex.Lock()
	defer ds.refreshMutex.Unlock()
	if k, ok, last2 := lookup(); ok || last2 != last || time.Since(last) < v.cfg.MinBundleRefresh {
		if ok {
			return k, nil
		}
		return nil, jwtsvid.ErrUnknownKey
	}
	if err := v.refreshBundle(ctx, ds); err != nil {
		return nil, err
	}
	if k, ok, _ := lookup(); ok {
		return k, nil
	}
	return nil, jwtsvid.ErrUnknownKey
}

// Revoked implements jwtsvid.RevocationSource, failing when the revocation
// data is too old to trust.
func (v *Validator) Revoked(c revocation.Credential) (revocation.Revocation, bool, error) {
	td, err := spiffeid.TrustDomainFromString(c.TrustDomain)
	if err != nil {
		return revocation.Revocation{}, false, err
	}
	ds := v.domains[td]
	if ds == nil {
		return revocation.Revocation{}, false, fmt.Errorf("no revocation feed for %s", td)
	}
	ds.mu.RLock()
	age := time.Since(ds.heardAt) + ds.brokerLag
	heard := !ds.heardAt.IsZero()
	ds.mu.RUnlock()
	if !heard || age > v.cfg.MaxStaleness {
		return revocation.Revocation{}, false, fmt.Errorf("revocation data of %s is %s old", td, age.Round(time.Second))
	}
	r, ok := ds.revs.Check(c)
	return r, ok, nil
}

// Validate validates a JWT-SVID for audience locally. Errors wrap the
// jwtsvid sentinel errors (jwtsvid.Reason names them) or
// ErrInsufficientScope.
func (v *Validator) Validate(ctx context.Context, token, audience string, requiredScopes ...string) (*jwtsvid.Claims, error) {
	val := jwtsvid.Validator{Keys: v, Revocations: v, TrustDomains: v.tds, Leeway: v.cfg.Leeway}
	c, err := val.Validate(ctx, token, audience)
	if err != nil {
		return nil, err
	}
	if !c.HasScopes(requiredScopes...) {
		return nil, ErrInsufficientScope
	}
	return c, nil
}

// X509Authorities returns the trust domain's X.509 authorities.
func (v *Validator) X509Authorities(td spiffeid.TrustDomain) []*x509.Certificate {
	ds := v.domains[td]
	if ds == nil {
		return nil
	}
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.authorities
}

// CheckX509 reports whether an X.509-SVID has been revoked.
func (v *Validator) CheckX509(id spiffeid.ID, leaf *x509.Certificate) error {
	r, revoked, err := v.Revoked(x509svid.Credential(id, leaf))
	if err != nil {
		return fmt.Errorf("%w: %w", jwtsvid.ErrRevocationUnavailable, err)
	}
	if revoked {
		return fmt.Errorf("%w: %s %s (%s)", jwtsvid.ErrRevoked, r.Kind, r.Value, r.Reason)
	}
	return nil
}
