// Package testenv starts a complete broker for tests: a memstore-backed
// replica running its background loops, served over HTTP/2 with TLS, with
// a tenant, a fake Kubernetes cluster trusted to attest workloads, a
// workload entry and an administrator entry.
package testenv

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store/memstore"
	"github.com/Prasad-maker/spiffebroker/internal/transport"
)

// Fixed names of the environment.
const (
	PlatformToken  = "testenv-platform-token"
	TrustDomain    = "acme.test"
	BrokerAudience = "spiffebroker"
	WorkloadID     = "spiffe://acme.test/ns/payments/sa/api"
	AdminID        = "spiffe://acme.test/ns/platform/sa/admin"
)

// AdminScopes are granted to the administrator entry.
var AdminScopes = []string{domain.ScopeEntriesRead, domain.ScopeEntriesWrite, domain.ScopeRevoke, domain.ScopeKeysRotate, domain.ScopeAuditRead}

// Env is a running broker.
type Env struct {
	Broker  *service.Broker
	Store   *memstore.Store
	Metrics *observability.Metrics
	Server  *httptest.Server
	Admin   *httptest.Server
	URL     string
	Cluster *Cluster
	Tenant  domain.Tenant
}

// Cluster is a fake Kubernetes API server issuing projected service
// account tokens.
type Cluster struct {
	Issuer string
	key    *rsa.PrivateKey
}

// JWKS returns the cluster's public key set.
func (c *Cluster) JWKS() []byte {
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: c.key.Public(), KeyID: "k8s", Algorithm: "RS256", Use: "sig"}}})
	return b
}

// Token returns a token for the service account, bound to the trust domain.
func (c *Cluster) Token(t testing.TB, ns, sa string) string {
	t.Helper()
	now := time.Now()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: c.key, KeyID: "k8s"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(map[string]any{
		"iss": c.Issuer, "aud": []string{"spiffe://" + TrustDomain}, "sub": "system:serviceaccount:" + ns + ":" + sa,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{"namespace": ns, "serviceaccount": map[string]any{"name": sa, "uid": "uid-" + sa}},
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// Option adjusts the broker options.
type Option func(*service.Options)

// New starts an environment that stops when the test ends.
func New(t testing.TB, opts ...Option) *Env {
	t.Helper()
	ctx := context.Background()
	st := memstore.New(nil)
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := keys.NewSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	o := service.Options{PlatformAdminToken: PlatformToken, RevocationPollInterval: 100 * time.Millisecond, WatchHeartbeat: 200 * time.Millisecond}
	for _, f := range opts {
		f(&o)
	}
	env := &Env{Store: st, Metrics: observability.NewMetrics()}
	o.Metrics = env.Metrics

	// The public URL is the server's, which is only known once it listens.
	srv := httptest.NewUnstartedServer(nil)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	env.Server, env.URL = srv, srv.URL
	o.PublicURL = srv.URL
	env.Broker = service.New(st, sealer, o)
	logger := slog.New(slog.DiscardHandler)
	srv.Config.Handler = transport.NewHandler(env.Broker, transport.Options{Logger: logger, Metrics: env.Metrics})
	env.Admin = httptest.NewServer(transport.NewAdminHandler(env.Broker, st, env.Metrics))

	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { env.Broker.Run(runCtx) })
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		srv.Close()
		env.Admin.Close()
	})
	for deadline := time.Now().Add(10 * time.Second); env.Broker.Ready() != nil || !env.Broker.Listening(); {
		if time.Now().After(deadline) {
			t.Fatal("broker never became ready")
		}
		time.Sleep(time.Millisecond)
	}

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	env.Cluster = &Cluster{Issuer: "https://k8s.acme.test", key: k}
	platform := domain.Principal{Platform: true}
	if env.Tenant, err = env.Broker.CreateTenant(ctx, platform, "Acme", TrustDomain); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Broker.CreateTrustSource(ctx, platform, TrustDomain, domain.TrustSource{Name: "prod",
		Kind: domain.TrustSourceKubernetes, Issuer: env.Cluster.Issuer, JWKS: env.Cluster.JWKS()}); err != nil {
		t.Fatal(err)
	}
	for _, in := range []service.EntryInput{
		{SPIFFEID: WorkloadID, TrustSource: "prod", Selectors: []string{"k8s:ns:payments", "k8s:sa:api"},
			Grants: []domain.Grant{{Audience: "ledger-api", Scopes: []string{"ledger:read", "ledger:write"}}}},
		{SPIFFEID: AdminID, TrustSource: "prod", Selectors: []string{"k8s:ns:platform", "k8s:sa:admin"},
			Grants: []domain.Grant{{Audience: BrokerAudience, Scopes: AdminScopes}}},
	} {
		if _, err := env.Broker.CreateEntry(ctx, platform, TrustDomain, in); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

// WorkloadToken returns an attestation token of the payments/api workload.
func (e *Env) WorkloadToken(t testing.TB) string { return e.Cluster.Token(t, "payments", "api") }

// AdminToken returns an attestation token of the platform/admin workload.
func (e *Env) AdminToken(t testing.TB) string { return e.Cluster.Token(t, "platform", "admin") }

// HTTPClient returns a client that trusts the server and speaks HTTP/2.
func (e *Env) HTTPClient() *http.Client { return e.Server.Client() }

// RootCAs returns a pool with the server's certificate.
func (e *Env) RootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(e.Server.Certificate())
	return pool
}

// TLSConfig returns a client TLS configuration trusting the server.
func (e *Env) TLSConfig() *tls.Config {
	return &tls.Config{RootCAs: e.RootCAs(), MinVersion: tls.VersionTLS12}
}
