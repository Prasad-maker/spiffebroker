package bundle_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/pkg/bundle"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

var td = spiffeid.RequireTrustDomain("acme.test")

func fixture(t *testing.T) *bundle.Bundle {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "acme"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &bundle.Bundle{
		TrustDomain:     td,
		Sequence:        7,
		RefreshHint:     5 * time.Minute,
		X509Authorities: []*x509.Certificate{ca},
		JWTAuthorities:  map[string]crypto.PublicKey{"k1": k1.Public(), "k2": k2.Public()},
	}
}

func TestSPIFFERoundTrip(t *testing.T) {
	in := fixture(t)
	data, err := in.MarshalSPIFFE()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"use":"x509-svid"`, `"use":"jwt-svid"`, `"x5c":[`, `"spiffe_sequence":7`, `"spiffe_refresh_hint":300`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("bundle lacks %s: %s", want, data)
		}
	}
	out, err := bundle.ParseSPIFFE(td, data)
	if err != nil {
		t.Fatal(err)
	}
	if out.Sequence != 7 || out.RefreshHint != 5*time.Minute || len(out.X509Authorities) != 1 ||
		!out.X509Authorities[0].Equal(in.X509Authorities[0]) || len(out.JWTAuthorities) != 2 {
		t.Fatalf("round trip lost data: %+v", out)
	}
	k, ok := out.JWTAuthority("k1")
	if !ok || !k.(*ecdsa.PublicKey).Equal(in.JWTAuthorities["k1"]) {
		t.Fatal("jwt key k1 changed")
	}
}

func TestJWKSIsOIDCCompatible(t *testing.T) {
	data, err := fixture(t).MarshalJWKS("ES256")
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 2 {
		t.Fatalf("keys = %d, want only the 2 JWT keys", len(set.Keys))
	}
	for _, k := range set.Keys {
		if k["use"] != "sig" || k["alg"] != "ES256" || k["kid"] == "" || k["kty"] != "EC" || k["d"] != nil {
			t.Errorf("key %v is not an OIDC verification key", k)
		}
	}
}

func TestParseRejectsInvalidEntries(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":         `{`,
		"no keys member":   `{"spiffe_sequence":1}`,
		"jwt key, no kid":  `{"keys":[{"use":"jwt-svid","kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`,
		"x509 key, no x5c": `{"keys":[{"use":"x509-svid","kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`,
	} {
		if _, err := bundle.ParseSPIFFE(td, []byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// Unknown uses are ignored, not rejected.
	b, err := bundle.ParseSPIFFE(td, []byte(`{"keys":[{"use":"enc","kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`))
	if err != nil || len(b.JWTAuthorities) != 0 || len(b.X509Authorities) != 0 {
		t.Fatalf("unknown use: %v, %+v", err, b)
	}
}
