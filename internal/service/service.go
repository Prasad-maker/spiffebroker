// Package service implements SpiffeBroker's use cases: attestation and
// credential issuance, renewal with replay detection, validation,
// revocation and its propagation between replicas, key rotation, and
// administration with least-privilege, tenant-scoped authorization.
package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/attest"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/policy"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

// Defaults for the zero values of Options.
const (
	DefaultBrokerAudience         = "spiffebroker"
	DefaultLeeway                 = 30 * time.Second
	DefaultKeyringTTL             = 30 * time.Second
	DefaultKeyringMinRefresh      = 5 * time.Second
	DefaultRevocationPoll         = 5 * time.Second
	DefaultRevocationMaxStaleness = time.Minute
	DefaultWatchHeartbeat         = 15 * time.Second
	DefaultBundleRefreshHint      = 5 * time.Minute
	DefaultKeyCheckInterval       = time.Minute
	DefaultPurgeInterval          = 10 * time.Minute
	DefaultPurgeMargin            = time.Hour
	DefaultJoinTokenTTL           = 15 * time.Minute
	MaxJoinTokenTTL               = 24 * time.Hour
)

// DefaultLimits are the credential lifetime bounds of Options.Limits.
var DefaultLimits = policy.Limits{
	JWTDefaultTTL:     5 * time.Minute,
	JWTMaxTTL:         time.Hour,
	X509DefaultTTL:    time.Hour,
	X509MaxTTL:        24 * time.Hour,
	SessionDefaultTTL: 24 * time.Hour,
	SessionMaxTTL:     30 * 24 * time.Hour,
}

// Options configures a Broker. Zero values select the defaults.
type Options struct {
	// BrokerAudience is the audience of broker JWT-SVIDs, which renew,
	// exchange and authenticate administrators.
	BrokerAudience string
	// PublicURL is the broker's external base URL; JWT-SVIDs of trust
	// domain td carry the issuer PublicURL/td/<td>.
	PublicURL string
	Limits    policy.Limits
	// Leeway is the clock skew tolerated on token lifetimes.
	Leeway time.Duration
	// JWTRotation and X509Rotation schedule key rotation. A zero Overlap is
	// derived from the maximum credential lifetime.
	JWTRotation  keys.Policy
	X509Rotation keys.Policy

	KeyringTTL             time.Duration
	KeyringMinRefresh      time.Duration
	KeyCheckInterval       time.Duration
	RevocationPollInterval time.Duration
	// RevocationMaxStaleness fails validation closed when the replica has
	// not synchronised revocations for longer.
	RevocationMaxStaleness time.Duration
	WatchHeartbeat         time.Duration
	BundleRefreshHint      time.Duration
	PurgeInterval          time.Duration
	PurgeMargin            time.Duration
	// AuditRetention deletes older audit events; zero keeps them forever.
	AuditRetention time.Duration

	// PlatformAdminToken authenticates the platform administrator; empty
	// disables it.
	PlatformAdminToken string
	// Attest configures attestation token verification.
	Attest attest.Options
	// AllowInsecureJWKS permits http:// and private-address JWKS URLs.
	// Development only.
	AllowInsecureJWKS bool

	// Now is the wall clock, for timestamps and expiry checks.
	Now func() time.Time
	// Monotonic reads a clock that never steps, such as the time since the
	// process started. The broker measures how old its revocation data is
	// on it: a wall-clock step must neither make fresh data look stale nor,
	// worse, stale data fresh. Default: Go's monotonic clock.
	Monotonic func() time.Duration
	Logger    *slog.Logger
	Metrics   Metrics
}

func (o *Options) applyDefaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if o.BrokerAudience == "" {
		o.BrokerAudience = DefaultBrokerAudience
	}
	o.PublicURL = strings.TrimSuffix(o.PublicURL, "/")
	l := &o.Limits
	def(&l.JWTDefaultTTL, DefaultLimits.JWTDefaultTTL)
	def(&l.JWTMaxTTL, DefaultLimits.JWTMaxTTL)
	def(&l.X509DefaultTTL, DefaultLimits.X509DefaultTTL)
	def(&l.X509MaxTTL, DefaultLimits.X509MaxTTL)
	def(&l.SessionDefaultTTL, DefaultLimits.SessionDefaultTTL)
	def(&l.SessionMaxTTL, DefaultLimits.SessionMaxTTL)
	l.JWTDefaultTTL = min(l.JWTDefaultTTL, l.JWTMaxTTL)
	l.X509DefaultTTL = min(l.X509DefaultTTL, l.X509MaxTTL)
	l.SessionDefaultTTL = min(l.SessionDefaultTTL, l.SessionMaxTTL)
	l.BrokerAudience = o.BrokerAudience
	def(&o.Leeway, DefaultLeeway)
	def(&o.KeyringTTL, DefaultKeyringTTL)
	def(&o.KeyringMinRefresh, DefaultKeyringMinRefresh)
	def(&o.KeyCheckInterval, DefaultKeyCheckInterval)
	def(&o.RevocationPollInterval, DefaultRevocationPoll)
	def(&o.RevocationMaxStaleness, DefaultRevocationMaxStaleness)
	def(&o.WatchHeartbeat, DefaultWatchHeartbeat)
	def(&o.BundleRefreshHint, DefaultBundleRefreshHint)
	def(&o.PurgeInterval, DefaultPurgeInterval)
	def(&o.PurgeMargin, DefaultPurgeMargin)
	def(&o.JWTRotation.Period, 24*time.Hour)
	def(&o.JWTRotation.Prepublish, time.Hour)
	def(&o.X509Rotation.Period, 7*24*time.Hour)
	def(&o.X509Rotation.Prepublish, 24*time.Hour)
	// A retired key stays published while anything it signed can still be
	// valid: the longest lifetime, the clock skew tolerated, and the time a
	// replica may keep signing with a cached key.
	def(&o.JWTRotation.Overlap, l.JWTMaxTTL+o.Leeway+o.KeyringTTL+time.Minute)
	def(&o.X509Rotation.Overlap, l.X509MaxTTL+o.Leeway+o.KeyringTTL+time.Minute)
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Monotonic == nil {
		start := time.Now()
		o.Monotonic = func() time.Duration { return time.Since(start) }
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Metrics == nil {
		o.Metrics = noopMetrics{}
	}
	if o.Attest.Leeway <= 0 {
		o.Attest.Leeway = o.Leeway
	}
	if o.Attest.Now == nil {
		o.Attest.Now = o.Now
	}
	if o.Attest.HTTPClient == nil {
		o.Attest.HTTPClient = attest.NewHTTPClient(o.AllowInsecureJWKS, 10*time.Second)
	}
}

// Metrics records the broker's business events. observability.Metrics
// implements it; every method must be safe for concurrent use.
type Metrics interface {
	SVIDIssued(kind, method string)
	SVIDRenewed()
	Validation(result string)
	ReplayDetected(kind string)
	Denied(reason string)
	Revoked(kind string)
	RevocationSync(ok bool, size int, head int64)
	KeyRotation(kind, step string)
	Purged(res store.PurgeResult)
}

type noopMetrics struct{}

func (noopMetrics) SVIDIssued(string, string)       {}
func (noopMetrics) SVIDRenewed()                    {}
func (noopMetrics) Validation(string)               {}
func (noopMetrics) ReplayDetected(string)           {}
func (noopMetrics) Denied(string)                   {}
func (noopMetrics) Revoked(string)                  {}
func (noopMetrics) RevocationSync(bool, int, int64) {}
func (noopMetrics) KeyRotation(string, string)      {}
func (noopMetrics) Purged(store.PurgeResult)        {}

// Broker is one replica of the broker. Replicas share only the store;
// each keeps its own caches, revocation set and key ring, which change
// notifications and polling keep current.
type Broker struct {
	store    store.Store
	sealer   *keys.Sealer
	keyring  *keys.Keyring
	verifier *attest.Verifier
	revs     *revocation.Set
	tenants  *tenantCache
	opts     Options
	log      *slog.Logger
	metrics  Metrics

	platformTokenHash [32]byte
	syncMu            sync.Mutex
	syncKick          chan struct{}
	listening         atomic.Bool
	// syncedMono is the Monotonic reading at the start of the last complete
	// revocation sync; synced reports whether there has been one.
	syncedMono atomic.Int64
	synced     atomic.Bool
}

// New returns a broker replica. Call Run to start its background loops
// (revocation synchronisation, key rotation, purging); until the first
// revocation synchronisation, validation fails closed.
func New(st store.Store, sealer *keys.Sealer, opts Options) *Broker {
	opts.applyDefaults()
	b := &Broker{
		store:    st,
		sealer:   sealer,
		keyring:  keys.NewKeyring(st, sealer, opts.KeyringTTL, opts.KeyringMinRefresh, opts.Now),
		verifier: attest.NewVerifier(opts.Attest),
		revs:     revocation.NewSet(),
		tenants:  newTenantCache(st, time.Minute, 5*time.Second, 10000, opts.Now),
		opts:     opts,
		log:      opts.Logger,
		metrics:  opts.Metrics,
		syncKick: make(chan struct{}, 1),
	}
	if opts.PlatformAdminToken != "" {
		b.platformTokenHash = sha256.Sum256([]byte(opts.PlatformAdminToken))
	}
	return b
}

// Options returns the effective options.
func (b *Broker) Options() Options { return b.opts }

func (b *Broker) now() time.Time { return b.opts.Now().UTC() }

// issuanceTime is the timestamp of a new credential: whole seconds, the
// precision of JWT and X.509 times, so records and credentials agree.
func (b *Broker) issuanceTime() time.Time { return b.now().Truncate(time.Second) }

// Issuer returns the issuer of the trust domain's JWT-SVIDs.
func (b *Broker) Issuer(trustDomain string) string {
	return b.opts.PublicURL + "/td/" + trustDomain
}

func (b *Broker) maxCredentialTTL() time.Duration {
	return max(b.opts.Limits.JWTMaxTTL, b.opts.Limits.X509MaxTTL)
}

type requestIDKey struct{}

// WithRequestID returns a context whose audit events carry id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestID returns the request ID attached with WithRequestID.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func (b *Broker) event(ctx context.Context, tenantID uuid.UUID, actor, action, subject string, details map[string]any) domain.AuditEvent {
	raw, err := json.Marshal(details)
	if err != nil {
		raw = []byte(`{}`)
	}
	return domain.AuditEvent{TenantID: tenantID, ID: domain.NewID(), OccurredAt: b.now(), Actor: actor,
		Action: action, Subject: subject, Details: raw, RequestID: RequestID(ctx)}
}

// isPlatformToken compares in constant time.
func (b *Broker) isPlatformToken(token string) bool {
	if b.opts.PlatformAdminToken == "" {
		return false
	}
	h := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(h[:], b.platformTokenHash[:]) == 1
}

// tenantCache resolves trust domains to tenants. Tenants never change their
// trust domain and are never deleted, so positive results are cached for a
// while; misses are cached briefly, so floods of requests for unknown trust
// domains do not reach the database.
type tenantCache struct {
	st          store.Store
	ttl, negTTL time.Duration
	maxEntries  int
	now         func() time.Time

	mu      sync.Mutex
	entries map[string]tenantCacheEntry
}

type tenantCacheEntry struct {
	tenant  domain.Tenant
	missing bool
	expires time.Time
}

func newTenantCache(st store.Store, ttl, negTTL time.Duration, maxEntries int, now func() time.Time) *tenantCache {
	return &tenantCache{st: st, ttl: ttl, negTTL: negTTL, maxEntries: maxEntries, now: now, entries: map[string]tenantCacheEntry{}}
}

func (c *tenantCache) lookup(ctx context.Context, trustDomain string) (domain.Tenant, error) {
	now := c.now()
	c.mu.Lock()
	e, ok := c.entries[trustDomain]
	c.mu.Unlock()
	if ok && now.Before(e.expires) {
		if e.missing {
			return domain.Tenant{}, domain.NotFound("trust_domain")
		}
		return e.tenant, nil
	}
	t, err := c.st.TenantByTrustDomain(ctx, trustDomain)
	switch {
	case domain.KindOf(err) == domain.KindNotFound:
		c.put(trustDomain, tenantCacheEntry{missing: true, expires: now.Add(c.negTTL)})
		return domain.Tenant{}, domain.NotFound("trust_domain")
	case err != nil:
		return domain.Tenant{}, err
	}
	c.put(trustDomain, tenantCacheEntry{tenant: t, expires: now.Add(c.ttl)})
	return t, nil
}

func (c *tenantCache) put(key string, e tenantCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.maxEntries {
		clear(c.entries)
	}
	c.entries[key] = e
}

func (c *tenantCache) forget(trustDomain string) {
	c.mu.Lock()
	delete(c.entries, trustDomain)
	c.mu.Unlock()
}
