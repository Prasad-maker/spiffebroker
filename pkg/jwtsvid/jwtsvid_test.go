package jwtsvid_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

var (
	now     = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	acmeTD  = spiffeid.RequireTrustDomain("acme.test")
	otherTD = spiffeid.RequireTrustDomain("other.test")
	apiID   = spiffeid.RequireFromString("spiffe://acme.test/ns/payments/sa/api")
)

// bundles is a KeySource backed by a map.
type bundles map[spiffeid.TrustDomain]map[string]crypto.PublicKey

func (b bundles) JWTAuthority(_ context.Context, td spiffeid.TrustDomain, kid string) (crypto.PublicKey, error) {
	if k, ok := b[td][kid]; ok {
		return k, nil
	}
	return nil, jwtsvid.ErrUnknownKey
}

type keyPair struct {
	priv   *ecdsa.PrivateKey
	signer *jwtsvid.Signer
}

func newKey(t testing.TB, kid string) keyPair {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwtsvid.NewSigner(k, kid)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{priv: k, signer: s}
}

func validClaims() jwtsvid.Claims {
	return jwtsvid.Claims{
		Issuer:    "https://broker.example/td/acme.test",
		SPIFFEID:  apiID,
		Audience:  []string{"payments-api"},
		Scopes:    []string{"payments:read", "payments:write"},
		ID:        "jti-1",
		SessionID: "sess-1",
		IssuedAt:  now,
		NotBefore: now,
		Expiry:    now.Add(5 * time.Minute),
	}
}

type fixture struct {
	acme, other keyPair
	validator   *jwtsvid.Validator
	clock       time.Time
}

func newFixture(t testing.TB) *fixture {
	f := &fixture{acme: newKey(t, "acme-k1"), other: newKey(t, "other-k1"), clock: now}
	f.validator = &jwtsvid.Validator{
		Keys: bundles{
			acmeTD:  {"acme-k1": f.acme.priv.Public()},
			otherTD: {"other-k1": f.other.priv.Public()},
		},
		Leeway:      30 * time.Second,
		MaxLifetime: time.Hour,
		Now:         func() time.Time { return f.clock },
	}
	return f
}

func (f *fixture) sign(t testing.TB, c jwtsvid.Claims) string {
	t.Helper()
	tok, err := f.acme.signer.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestValidateAcceptsAValidToken(t *testing.T) {
	f := newFixture(t)
	c, err := f.validator.Validate(context.Background(), f.sign(t, validClaims()), "payments-api")
	if err != nil {
		t.Fatal(err)
	}
	if c.SPIFFEID != apiID || c.ID != "jti-1" || c.SessionID != "sess-1" || c.KeyID != "acme-k1" ||
		!c.HasScopes("payments:read", "payments:write") || c.HasScopes("payments:admin") ||
		!c.Expiry.Equal(now.Add(5*time.Minute)) || !c.IssuedAt.Equal(now) {
		t.Fatalf("claims = %+v", c)
	}
}

func TestValidateLifetimeAndClockSkew(t *testing.T) {
	tests := []struct {
		name    string
		claims  func(*jwtsvid.Claims)
		clock   time.Time
		wantErr error
	}{
		{name: "expired beyond the leeway", clock: now.Add(5*time.Minute + 31*time.Second), wantErr: jwtsvid.ErrExpired},
		{name: "expired within the leeway", clock: now.Add(5*time.Minute + 29*time.Second)},
		{name: "exactly at expiry plus leeway", clock: now.Add(5*time.Minute + 30*time.Second)},
		{name: "validator clock behind, within leeway", clock: now.Add(-29 * time.Second)},
		{name: "not yet valid beyond the leeway", clock: now.Add(-31 * time.Second), wantErr: jwtsvid.ErrNotYetValid},
		{name: "issued in the future", claims: func(c *jwtsvid.Claims) {
			c.NotBefore = time.Time{}
			c.IssuedAt, c.Expiry = now.Add(2*time.Minute), now.Add(7*time.Minute)
		}, clock: now, wantErr: jwtsvid.ErrNotYetValid},
		{name: "lifetime longer than the maximum", claims: func(c *jwtsvid.Claims) {
			c.Expiry = now.Add(61 * time.Minute)
		}, clock: now, wantErr: jwtsvid.ErrLifetime},
		{name: "no iat when a maximum lifetime is enforced", claims: func(c *jwtsvid.Claims) {
			c.IssuedAt = time.Time{}
		}, clock: now, wantErr: jwtsvid.ErrLifetime},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			c := validClaims()
			if tt.claims != nil {
				tt.claims(&c)
			}
			f.clock = tt.clock
			_, err := f.validator.Validate(context.Background(), f.sign(t, c), "payments-api")
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateRejectsWrongAudience(t *testing.T) {
	f := newFixture(t)
	// A token meant for one service is replayed against another.
	_, err := f.validator.Validate(context.Background(), f.sign(t, validClaims()), "ledger-api")
	if !errors.Is(err, jwtsvid.ErrAudience) {
		t.Fatalf("err = %v, want ErrAudience", err)
	}
	if got := jwtsvid.Reason(err); got != "audience_mismatch" {
		t.Errorf("Reason = %q", got)
	}
}

func TestValidateCrossTrustDomain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// other.test signs a token claiming an acme.test identity. Its key is
	// not in acme.test's bundle, so the token cannot validate.
	forged, err := f.other.signer.Sign(validClaims())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.validator.Validate(ctx, forged, "payments-api"); !errors.Is(err, jwtsvid.ErrUnknownKey) {
		t.Fatalf("foreign-key token: err = %v, want ErrUnknownKey", err)
	}

	// Same, but claiming the kid of acme.test's key: the signature fails.
	impostor, err := jwtsvid.NewSigner(f.other.priv, "acme-k1")
	if err != nil {
		t.Fatal(err)
	}
	forged, _ = impostor.Sign(validClaims())
	if _, err := f.validator.Validate(ctx, forged, "payments-api"); !errors.Is(err, jwtsvid.ErrSignature) {
		t.Fatalf("kid-spoofing token: err = %v, want ErrSignature", err)
	}

	// A relying party that only accepts other.test rejects acme.test tokens.
	f.validator.TrustDomains = []spiffeid.TrustDomain{otherTD}
	if _, err := f.validator.Validate(ctx, f.sign(t, validClaims()), "payments-api"); !errors.Is(err, jwtsvid.ErrUntrustedDomain) {
		t.Fatalf("err = %v, want ErrUntrustedDomain", err)
	}
}

func TestValidateRejectsAlgorithmConfusion(t *testing.T) {
	f := newFixture(t)
	// The classic attack: an HS256 token keyed with the (public) verification key.
	pub, err := x509.MarshalPKIXPublicKey(f.acme.priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	hs, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: jose.JSONWebKey{Key: pub, KeyID: "acme-k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"sub": apiID.String(), "aud": "payments-api", "exp": now.Add(time.Minute).Unix()})
	jws, err := hs.Sign(body)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := jws.CompactSerialize()
	if _, err := f.validator.Validate(context.Background(), tok, "payments-api"); !errors.Is(err, jwtsvid.ErrAlgorithm) {
		t.Fatalf("HS256 token: err = %v, want ErrAlgorithm", err)
	}

	// alg "none" with an empty signature.
	enc := base64.RawURLEncoding.EncodeToString
	none := enc([]byte(`{"alg":"none","kid":"acme-k1"}`)) + "." + enc(body) + "."
	if _, err := f.validator.Validate(context.Background(), none, "payments-api"); !errors.Is(err, jwtsvid.ErrMalformed) {
		t.Fatalf("alg none: err = %v, want ErrMalformed", err)
	}
}

func TestValidateRejectsTamperingAndMalformedTokens(t *testing.T) {
	f := newFixture(t)
	tok := f.sign(t, validClaims())
	parts := strings.Split(tok, ".")
	body, _ := base64.RawURLEncoding.DecodeString(parts[1])
	evil := strings.Replace(string(body), "/sa/api", "/sa/admin", 1)
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(evil)) + "." + parts[2]
	if _, err := f.validator.Validate(context.Background(), tampered, "payments-api"); !errors.Is(err, jwtsvid.ErrSignature) {
		t.Fatalf("tampered: err = %v, want ErrSignature", err)
	}

	for name, raw := range map[string]map[string]any{
		"no exp":              {"sub": apiID.String(), "aud": "payments-api"},
		"no aud":              {"sub": apiID.String(), "exp": now.Add(time.Minute).Unix()},
		"sub not a SPIFFE ID": {"sub": "alice", "aud": "payments-api", "exp": now.Add(time.Minute).Unix()},
		"sub a trust domain":  {"sub": "spiffe://acme.test", "aud": "payments-api", "exp": now.Add(time.Minute).Unix()},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: f.acme.priv, KeyID: "acme-k1"}}, nil)
			b, _ := json.Marshal(raw)
			jws, _ := s.Sign(b)
			tok, _ := jws.CompactSerialize()
			if _, err := f.validator.Validate(context.Background(), tok, "payments-api"); !errors.Is(err, jwtsvid.ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
	if _, err := f.validator.Validate(context.Background(), "not-a-jwt", "payments-api"); !errors.Is(err, jwtsvid.ErrMalformed) {
		t.Fatalf("garbage: err = %v", err)
	}
}

type revocations struct {
	set *revocation.Set
	err error
}

func (r revocations) Revoked(c revocation.Credential) (revocation.Revocation, bool, error) {
	if r.err != nil {
		return revocation.Revocation{}, false, r.err
	}
	rev, ok := r.set.Check(c)
	return rev, ok, nil
}

func TestValidateChecksRevocation(t *testing.T) {
	f := newFixture(t)
	set := revocation.NewSet()
	f.validator.Revocations = revocations{set: set}
	tok := f.sign(t, validClaims())
	ctx := context.Background()
	if _, err := f.validator.Validate(ctx, tok, "payments-api"); err != nil {
		t.Fatal(err)
	}
	set.Apply([]revocation.Revocation{{Seq: 1, TrustDomain: "acme.test", Kind: revocation.KindSession,
		Value: "sess-1", RevokedAt: now, ExpiresAt: now.Add(time.Hour), Reason: "compromised"}}, 1, now)
	if _, err := f.validator.Validate(ctx, tok, "payments-api"); !errors.Is(err, jwtsvid.ErrRevoked) {
		t.Fatalf("err = %v, want ErrRevoked", err)
	}

	// Stale revocation data fails closed.
	f.validator.Revocations = revocations{err: errors.New("revocation list is 5m old")}
	if _, err := f.validator.Validate(ctx, f.sign(t, validClaims()), "payments-api"); !errors.Is(err, jwtsvid.ErrRevocationUnavailable) {
		t.Fatalf("err = %v, want ErrRevocationUnavailable", err)
	}
}

func TestParseInsecureDoesNotVerify(t *testing.T) {
	f := newFixture(t)
	forged, _ := f.other.signer.Sign(validClaims())
	c, err := jwtsvid.ParseInsecure(forged)
	if err != nil || c.SPIFFEID != apiID || c.KeyID != "other-k1" {
		t.Fatalf("ParseInsecure = %+v, %v", c, err)
	}
}

func TestSignRejectsIncompleteClaims(t *testing.T) {
	k := newKey(t, "k")
	for name, mutate := range map[string]func(*jwtsvid.Claims){
		"no subject":  func(c *jwtsvid.Claims) { c.SPIFFEID = spiffeid.ID{} },
		"no audience": func(c *jwtsvid.Claims) { c.Audience = nil },
		"no expiry":   func(c *jwtsvid.Claims) { c.Expiry = time.Time{} },
	} {
		c := validClaims()
		mutate(&c)
		if _, err := k.signer.Sign(c); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := jwtsvid.NewSigner(p384, "k"); err == nil {
		t.Error("P-384 key accepted for ES256")
	}
}

func BenchmarkSign(b *testing.B) {
	f := newFixture(b)
	c := validClaims()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := f.acme.signer.Sign(c); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkValidate(b *testing.B) {
	f := newFixture(b)
	set := revocation.NewSet()
	for i := range 1000 {
		set.Apply([]revocation.Revocation{{Seq: int64(i + 1), TrustDomain: "acme.test", Kind: revocation.KindSVID,
			Value: fmt.Sprint("revoked-", i), RevokedAt: now, ExpiresAt: now.Add(time.Hour)}}, int64(i+1), now)
	}
	f.validator.Revocations = revocations{set: set}
	tok := f.sign(b, validClaims())
	ctx := context.Background()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := f.validator.Validate(ctx, tok, "payments-api"); err != nil {
				b.Fatal(err)
			}
		}
	})
}
