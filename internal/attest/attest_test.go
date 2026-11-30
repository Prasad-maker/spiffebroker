package attest_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/attest"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

type issuer struct {
	key *rsa.PrivateKey
	kid string
}

func newIssuer(t *testing.T, kid string) issuer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{key: k, kid: kid}
}

func (i issuer) jwks(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: i.key.Public(), KeyID: i.kid, Algorithm: "RS256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (i issuer) token(t *testing.T, alg jose.SignatureAlgorithm, claims map[string]any) string {
	t.Helper()
	var key any = jose.JSONWebKey{Key: i.key, KeyID: i.kid}
	if alg == jose.HS256 {
		key = []byte("a-shared-secret-of-at-least-32-bytes!")
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func k8sClaims() map[string]any {
	return map[string]any{
		"iss": "https://kubernetes.default.svc.cluster.local",
		"aud": []string{"spiffebroker"},
		"sub": "system:serviceaccount:payments:api",
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      "payments",
			"serviceaccount": map[string]any{"name": "api", "uid": "sa-uid-1"},
			"pod":            map[string]any{"name": "api-7d9f", "uid": "pod-uid-1"},
			"node":           map[string]any{"name": "node-a", "uid": "node-uid-1"},
		},
	}
}

func k8sSource(jwks []byte) domain.TrustSource {
	return domain.TrustSource{ID: uuid.New(), Name: "prod-cluster", Kind: domain.TrustSourceKubernetes,
		Issuer: "https://kubernetes.default.svc.cluster.local", Audience: "spiffebroker", JWKS: jwks}
}

func verifier() *attest.Verifier {
	return attest.NewVerifier(attest.Options{Leeway: 30 * time.Second, Now: func() time.Time { return now }})
}

func TestKubernetesTokenYieldsSelectors(t *testing.T) {
	cluster := newIssuer(t, "k1")
	src := k8sSource(cluster.jwks(t))
	tok := cluster.token(t, jose.RS256, k8sClaims())
	if iss, err := attest.Issuer(tok); err != nil || iss != src.Issuer {
		t.Fatalf("Issuer = %q, %v", iss, err)
	}
	ev, err := verifier().Verify(context.Background(), src, tok)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"k8s:node-name:node-a", "k8s:ns:payments", "k8s:pod-name:api-7d9f", "k8s:pod-uid:pod-uid-1", "k8s:sa-uid:sa-uid-1", "k8s:sa:api"}
	if !slices.Equal(ev.Selectors, want) {
		t.Fatalf("selectors = %v, want %v", ev.Selectors, want)
	}
	if !attest.HasSelectors(ev.Selectors, []string{"k8s:ns:payments", "k8s:sa:api"}) || attest.HasSelectors(ev.Selectors, []string{"k8s:ns:ledger"}) {
		t.Fatal("HasSelectors is wrong")
	}
}

func TestAttestationFailures(t *testing.T) {
	cluster := newIssuer(t, "k1")
	stranger := newIssuer(t, "k1")
	src := k8sSource(cluster.jwks(t))
	tests := []struct {
		name   string
		signer issuer
		alg    jose.SignatureAlgorithm
		mutate func(map[string]any)
	}{
		{name: "expired beyond the leeway", mutate: func(c map[string]any) { c["exp"] = now.Add(-31 * time.Second).Unix() }},
		{name: "not yet valid", mutate: func(c map[string]any) { c["nbf"] = now.Add(time.Minute).Unix() }},
		{name: "meant for another audience", mutate: func(c map[string]any) { c["aud"] = []string{"vault"} }},
		{name: "from another issuer", mutate: func(c map[string]any) { c["iss"] = "https://evil.example" }},
		{name: "no expiry", mutate: func(c map[string]any) { delete(c, "exp") }},
		{name: "subject does not match the service account", mutate: func(c map[string]any) {
			c["sub"] = "system:serviceaccount:kube-system:admin"
		}},
		{name: "no kubernetes claims", mutate: func(c map[string]any) { delete(c, "kubernetes.io") }},
		{name: "signed by a key the cluster never published", signer: stranger},
		{name: "symmetric algorithm", alg: jose.HS256},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, alg := cluster, jose.RS256
			if tt.signer.key != nil {
				signer = tt.signer
			}
			if tt.alg != "" {
				alg = tt.alg
			}
			c := k8sClaims()
			if tt.mutate != nil {
				tt.mutate(c)
			}
			_, err := verifier().Verify(context.Background(), src, signer.token(t, alg, c))
			if domain.KindOf(err) != domain.KindUnauthenticated || domain.ReasonOf(err) != "attestation_failed" {
				t.Fatalf("err = %v (kind %v), want an attestation failure", err, domain.KindOf(err))
			}
		})
	}
}

func TestOIDCSelectorsAndSingleUse(t *testing.T) {
	gh := newIssuer(t, "gh1")
	src := domain.TrustSource{ID: uuid.New(), Name: "github", Kind: domain.TrustSourceOIDC,
		Issuer: "https://token.actions.githubusercontent.com", Audience: "spiffebroker",
		JWKS: gh.jwks(t), SelectorClaims: []string{"repository", "ref", "environment", "groups"}, SingleUse: true}
	claims := map[string]any{
		"iss": src.Issuer, "aud": "spiffebroker", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"sub": "repo:acme/app:environment:prod", "jti": "run-42", "repository": "acme/app",
		"ref": "refs/heads/main", "environment": "prod", "groups": []string{"deployers", "sre"}, "ignored": "x",
	}
	ev, err := verifier().Verify(context.Background(), src, gh.token(t, jose.RS256, claims))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"oidc:environment:prod", "oidc:groups:deployers", "oidc:groups:sre", "oidc:ref:refs/heads/main",
		"oidc:repository:acme/app", "oidc:sub:repo:acme/app:environment:prod"}
	if !slices.Equal(ev.Selectors, want) || ev.TokenID != "run-42" {
		t.Fatalf("evidence = %+v", ev)
	}
	delete(claims, "jti")
	if _, err := verifier().Verify(context.Background(), src, gh.token(t, jose.RS256, claims)); domain.ReasonOf(err) != "attestation_failed" {
		t.Fatalf("single-use source accepted a token without jti: %v", err)
	}
}

func TestRemoteJWKS(t *testing.T) {
	cluster := newIssuer(t, "k1")
	var body atomic.Value
	body.Store(cluster.jwks(t))
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write(body.Load().([]byte))
	}))
	defer srv.Close()
	src := k8sSource(nil)
	src.JWKSURL = srv.URL

	// The production client refuses loopback (and every other non-public)
	// address, so a tenant cannot aim the broker at internal services.
	guarded := attest.NewVerifier(attest.Options{Leeway: time.Second, Now: func() time.Time { return now }})
	_, err := guarded.Verify(context.Background(), src, cluster.token(t, jose.RS256, k8sClaims()))
	if domain.KindOf(err) != domain.KindUnavailable || !errors.Is(err, attest.ErrForbiddenAddress) {
		t.Fatalf("guarded client fetched from loopback: %v", err)
	}
	if fetches.Load() != 0 {
		t.Fatal("request reached the server")
	}

	clock := now
	v := attest.NewVerifier(attest.Options{Leeway: time.Second, HTTPClient: attest.NewHTTPClient(true, 5*time.Second),
		MinRefresh: 10 * time.Second, Now: func() time.Time { return clock }})
	if _, err := v.Verify(context.Background(), src, cluster.token(t, jose.RS256, k8sClaims())); err != nil {
		t.Fatal(err)
	}

	// The cluster rotates its signing key: the unknown kid triggers one
	// refresh once the rate limit allows it.
	rotated := newIssuer(t, "k2")
	body.Store(rotated.jwks(t))
	tok := rotated.token(t, jose.RS256, k8sClaims())
	if _, err := v.Verify(context.Background(), src, tok); domain.ReasonOf(err) != "attestation_failed" {
		t.Fatalf("refresh not rate limited: %v", err)
	}
	clock = clock.Add(11 * time.Second)
	if _, err := v.Verify(context.Background(), src, tok); err != nil {
		t.Fatalf("rotated key not picked up: %v", err)
	}
	if n := fetches.Load(); n != 2 {
		t.Errorf("fetches = %d, want 2", n)
	}
}

func TestPublicAddressGuardAndURLValidation(t *testing.T) {
	for _, tc := range []struct {
		addr   string
		public bool
	}{
		{"8.8.8.8", true}, {"2606:4700::1111", true},
		{"127.0.0.1", false}, {"10.0.0.7", false}, {"169.254.169.254", false}, {"100.64.0.1", false},
		{"::1", false}, {"fd00:ec2::254", false}, {"::ffff:10.0.0.1", false}, {"0.0.0.0", false},
	} {
		if got := attest.PublicAddrForTest(netip.MustParseAddr(tc.addr)); got != tc.public {
			t.Errorf("publicAddr(%s) = %v", tc.addr, got)
		}
	}
	for raw, ok := range map[string]bool{
		"https://oidc.eks.us-east-1.amazonaws.com/id/X/keys": true,
		"http://issuer.internal/keys":                        false,
		"https://user:pass@issuer.example/keys":              false,
		"/relative":                                          false,
	} {
		if err := attest.ValidateJWKSURL(raw, false); (err == nil) != ok {
			t.Errorf("ValidateJWKSURL(%q) = %v", raw, err)
		}
	}
	if err := attest.ValidateJWKSURL("http://devissuer:8081/jwks", true); err != nil {
		t.Errorf("http refused with allowInsecure: %v", err)
	}
}
