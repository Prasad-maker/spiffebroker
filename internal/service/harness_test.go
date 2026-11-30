package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/internal/store/memstore"
)

const (
	platformToken = "platform-admin-test-token"
	brokerAud     = "spiffebroker"
)

var (
	platform   = domain.Principal{Platform: true}
	allScopes  = []string{domain.ScopeEntriesRead, domain.ScopeEntriesWrite, domain.ScopeRevoke, domain.ScopeKeysRotate, domain.ScopeAuditRead}
	start      = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	testSealer = func() *keys.Sealer {
		s, err := keys.NewSealer(make([]byte, 32))
		if err != nil {
			panic(err)
		}
		return s
	}()
)

// clock is a fake clock shared by the replicas of a test; a real clock
// follows time.Now.
type clock struct {
	mu   sync.Mutex
	t    time.Time
	real bool
}

func (c *clock) Now() time.Time {
	if c.real {
		return time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Monotonic reads a clock that never steps: the time the fake clock has
// advanced, or the process's monotonic clock.
func (c *clock) Monotonic() time.Duration {
	if c.real {
		return time.Since(processStart)
	}
	return c.Now().Sub(start)
}

var processStart = time.Now()

func (c *clock) Advance(d time.Duration) {
	if c.real {
		panic("cannot advance a real clock")
	}
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// cluster is a fake Kubernetes API server issuing projected service
// account tokens.
type cluster struct {
	issuer string
	key    *rsa.PrivateKey
}

func newCluster(t testing.TB, issuer string) *cluster {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &cluster{issuer: issuer, key: k}
}

func (c *cluster) jwks(t testing.TB) []byte {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: c.key.Public(), KeyID: "k8s-1", Algorithm: "RS256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// token returns a service account token for audience, valid from now.
func (c *cluster) token(t testing.TB, now time.Time, ns, sa, audience string, mutate ...func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss": c.issuer, "aud": []string{audience}, "sub": "system:serviceaccount:" + ns + ":" + sa,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      ns,
			"serviceaccount": map[string]any{"name": sa, "uid": "uid-" + sa},
			"pod":            map[string]any{"name": sa + "-pod", "uid": "pod-uid-" + sa},
		},
	}
	for _, m := range mutate {
		m(claims)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: c.key, KeyID: "k8s-1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// tenantFixture is a tenant with a cluster trust source, a workload entry
// (payments/api) and an administrator entry (platform/admin).
type tenantFixture struct {
	td      string
	tenant  domain.Tenant
	cluster *cluster
	api     domain.Entry
	admin   domain.Entry
}

type harness struct {
	t     testing.TB
	store store.Store
	// mem is the memstore behind store, or nil for other stores.
	mem    *memstore.Store
	clock  *clock
	opts   service.Options
	broker *service.Broker
	acme   *tenantFixture
	globex *tenantFixture
}

func defaultOptions(c *clock) service.Options {
	return service.Options{
		PublicURL:          "https://broker.test",
		PlatformAdminToken: platformToken,
		Now:                c.Now,
		Monotonic:          c.Monotonic,
	}
}

// newHarness returns a broker replica (not running its background loops)
// with two tenants. Its revocation set is synchronised.
func newHarness(t testing.TB, configure ...func(*service.Options)) *harness {
	t.Helper()
	c := &clock{t: start}
	mem := memstore.New(c.Now)
	return buildHarness(t, c, mem, mem, "", configure...)
}

// newRealTimeHarness is newHarness on the real clock, for tests that run
// the replicas' background loops.
func newRealTimeHarness(t *testing.T, configure ...func(*service.Options)) *harness {
	t.Helper()
	c := &clock{real: true}
	mem := memstore.New(c.Now)
	return buildHarness(t, c, mem, mem, "", configure...)
}

// buildHarness creates the tenants acme<suffix>.test and globex<suffix>.test.
func buildHarness(t testing.TB, c *clock, st store.Store, mem *memstore.Store, suffix string, configure ...func(*service.Options)) *harness {
	t.Helper()
	h := &harness{t: t, clock: c, store: st, mem: mem, opts: defaultOptions(c)}
	for _, f := range configure {
		f(&h.opts)
	}
	h.broker = h.replica()
	h.acme = h.newTenant("acme" + suffix + ".test")
	h.globex = h.newTenant("globex" + suffix + ".test")
	return h
}

// run starts the replicas' background loops until the test ends, and
// waits until each receives change notifications.
func (h *harness) run(replicas ...*service.Broker) {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	h.t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	for _, b := range replicas {
		wg.Go(func() { b.Run(ctx) })
	}
	deadline := time.Now().Add(10 * time.Second)
	for _, b := range replicas {
		for !b.Listening() || b.Ready() != nil {
			if time.Now().After(deadline) {
				h.t.Fatal("replicas never started listening for change notifications")
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// eventually polls cond until it returns nil or the timeout expires, and
// returns how long it took.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() error) time.Duration {
	t.Helper()
	began := time.Now()
	for {
		err := cond()
		if err == nil {
			return time.Since(began)
		}
		if time.Since(began) > timeout {
			t.Fatalf("%s: still failing after %s: %v", what, timeout, err)
		}
		time.Sleep(time.Millisecond)
	}
}

// replica returns another broker replica sharing the harness's store.
func (h *harness) replica() *service.Broker {
	h.t.Helper()
	b := service.New(h.store, testSealer, h.opts)
	if err := b.SyncRevocations(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	return b
}

func (h *harness) newTenant(td string) *tenantFixture {
	h.t.Helper()
	ctx := context.Background()
	f := &tenantFixture{td: td, cluster: newCluster(h.t, "https://k8s."+td)}
	var err error
	if f.tenant, err = h.broker.CreateTenant(ctx, platform, td+" Inc", td); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.broker.CreateTrustSource(ctx, platform, td, domain.TrustSource{
		Name: "prod", Kind: domain.TrustSourceKubernetes, Issuer: f.cluster.issuer, JWKS: f.cluster.jwks(h.t),
	}); err != nil {
		h.t.Fatal(err)
	}
	f.api = h.entry(platform, td, service.EntryInput{
		SPIFFEID: "spiffe://" + td + "/ns/payments/sa/api", TrustSource: "prod",
		Selectors: []string{"k8s:ns:payments", "k8s:sa:api"},
		Grants:    []domain.Grant{{Audience: "ledger-api", Scopes: []string{"ledger:read", "ledger:write"}}, {Audience: "audit-api", Scopes: []string{"ledger:read"}}},
	})
	f.admin = h.entry(platform, td, service.EntryInput{
		SPIFFEID: "spiffe://" + td + "/ns/platform/sa/admin", TrustSource: "prod",
		Selectors: []string{"k8s:ns:platform", "k8s:sa:admin"},
		Grants:    []domain.Grant{{Audience: brokerAud, Scopes: allScopes}},
	})
	return f
}

func (h *harness) entry(p domain.Principal, td string, in service.EntryInput) domain.Entry {
	h.t.Helper()
	e, err := h.broker.CreateEntry(context.Background(), p, td, in)
	if err != nil {
		h.t.Fatal(err)
	}
	return e
}

// attest returns a service account token of f's cluster bound to f's trust
// domain.
func (h *harness) attest(f *tenantFixture, ns, sa string) string {
	return f.cluster.token(h.t, h.clock.Now(), ns, sa, "spiffe://"+f.td)
}

// brokerSVID attests as payments/api and returns a broker JWT-SVID.
func (h *harness) brokerSVID(f *tenantFixture) *service.IssuedJWT {
	h.t.Helper()
	return h.mint(h.broker, f, service.Credential{OIDCToken: h.attest(f, "payments", "api")}, []string{brokerAud})
}

func (h *harness) adminSVID(f *tenantFixture, scopes ...string) *service.IssuedJWT {
	h.t.Helper()
	tok, err := h.broker.MintJWT(context.Background(), service.MintJWTRequest{TrustDomain: f.td,
		Credential: service.Credential{OIDCToken: h.attest(f, "platform", "admin")}, Audience: []string{brokerAud}, Scopes: scopes})
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func (h *harness) principal(token string) domain.Principal {
	h.t.Helper()
	p, err := h.broker.Authenticate(context.Background(), token)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *harness) mint(b *service.Broker, f *tenantFixture, cred service.Credential, audience []string, scopes ...string) *service.IssuedJWT {
	h.t.Helper()
	tok, err := b.MintJWT(context.Background(), service.MintJWTRequest{TrustDomain: f.td, Credential: cred, Audience: audience, Scopes: scopes})
	if err != nil {
		h.t.Fatalf("MintJWT: %v", err)
	}
	return tok
}

// exchange trades a broker SVID for one scoped to audience.
func (h *harness) exchange(svid string, f *tenantFixture, audience string, scopes ...string) *service.IssuedJWT {
	h.t.Helper()
	return h.mint(h.broker, f, service.Credential{SVID: svid}, []string{audience}, scopes...)
}

func (h *harness) validate(b *service.Broker, token, audience string) error {
	_, err := b.ValidateJWT(context.Background(), service.ValidateRequest{Token: token, Audience: audience})
	return err
}

// advance moves the clock and re-synchronises revocations, as the sync
// loop would.
func (h *harness) advance(d time.Duration, replicas ...*service.Broker) {
	h.t.Helper()
	h.clock.Advance(d)
	for _, b := range append([]*service.Broker{h.broker}, replicas...) {
		if err := b.SyncRevocations(context.Background()); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *harness) auditActions(f *tenantFixture) []string {
	h.t.Helper()
	p, err := h.store.ListAuditEvents(context.Background(), f.tenant.ID, "", storePage())
	if err != nil {
		h.t.Fatal(err)
	}
	out := make([]string, len(p.Items))
	for i, e := range p.Items {
		out[i] = e.Action
	}
	return out
}

func wantErr(t *testing.T, err error, kind domain.ErrorKind, reason string) {
	t.Helper()
	if domain.KindOf(err) != kind || domain.ReasonOf(err) != reason {
		t.Fatalf("err = %v (kind %v, reason %q), want kind %v reason %q", err, domain.KindOf(err), domain.ReasonOf(err), kind, reason)
	}
}
