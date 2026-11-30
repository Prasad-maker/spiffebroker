package x509svid_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

var (
	now    = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	acme   = spiffeid.RequireTrustDomain("acme.test")
	other  = spiffeid.RequireTrustDomain("other.test")
	apiURI = "spiffe://acme.test/ns/payments/sa/api"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, td spiffeid.TrustDomain, constrain bool) ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"test"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs:                  []*url.URL{{Scheme: "spiffe", Host: td.String()}},
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	if constrain {
		tmpl.PermittedURIDomains = []string{td.String()}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return ca{cert: cert, key: key}
}

func (c ca) issue(t *testing.T, mutate func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(apiURI)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xabcdef),
		Subject:      pkix.Name{Organization: []string{"test"}, SerialNumber: "sess-1"},
		NotBefore:    now.Add(-x509svid.Backdate),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{u},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, key.Public(), c.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

func TestVerify(t *testing.T) {
	acmeCA := newCA(t, acme, true)
	otherCA := newCA(t, other, true)

	tests := []struct {
		name        string
		leaf        func(t *testing.T) *x509.Certificate
		td          spiffeid.TrustDomain
		authorities []*x509.Certificate
		at          time.Time
		wantErr     error
	}{
		{name: "valid", leaf: func(t *testing.T) *x509.Certificate { return acmeCA.issue(t, nil) }},
		{name: "signed by another trust domain's CA", wantErr: x509svid.ErrUntrusted,
			leaf: func(t *testing.T) *x509.Certificate { return otherCA.issue(t, nil) }},
		{name: "expired", at: now.Add(2 * time.Hour), wantErr: x509svid.ErrUntrusted,
			leaf: func(t *testing.T) *x509.Certificate { return acmeCA.issue(t, nil) }},
		{name: "ID outside the expected trust domain", wantErr: x509svid.ErrWrongDomain,
			leaf: func(t *testing.T) *x509.Certificate {
				return acmeCA.issue(t, func(c *x509.Certificate) { c.URIs[0], _ = url.Parse("spiffe://other.test/x") })
			}},
		{name: "CA name constraints stop a mis-issued foreign ID", td: other, wantErr: x509svid.ErrUntrusted,
			leaf: func(t *testing.T) *x509.Certificate {
				return acmeCA.issue(t, func(c *x509.Certificate) { c.URIs[0], _ = url.Parse("spiffe://other.test/x") })
			}},
		{name: "two URI SANs", wantErr: x509svid.ErrMultipleURIs,
			leaf: func(t *testing.T) *x509.Certificate {
				return acmeCA.issue(t, func(c *x509.Certificate) {
					u, _ := url.Parse("spiffe://acme.test/second")
					c.URIs = append(c.URIs, u)
				})
			}},
		{name: "no URI SAN", wantErr: x509svid.ErrNoSPIFFEID,
			leaf: func(t *testing.T) *x509.Certificate {
				return acmeCA.issue(t, func(c *x509.Certificate) { c.URIs = nil })
			}},
		{name: "a CA presented as a leaf", wantErr: x509svid.ErrNotLeaf,
			leaf: func(t *testing.T) *x509.Certificate {
				return acmeCA.issue(t, func(c *x509.Certificate) {
					c.IsCA, c.BasicConstraintsValid = true, true
					c.KeyUsage |= x509.KeyUsageCertSign
				})
			}},
		{name: "no digitalSignature usage", wantErr: x509svid.ErrNotLeaf,
			leaf: func(t *testing.T) *x509.Certificate {
				return acmeCA.issue(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment })
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			td, auths, at := acme, []*x509.Certificate{acmeCA.cert}, now
			if !tt.td.IsZero() {
				td = tt.td
			}
			if tt.authorities != nil {
				auths = tt.authorities
			}
			if !tt.at.IsZero() {
				at = tt.at
			}
			id, err := x509svid.Verify([]*x509.Certificate{tt.leaf(t)}, td, auths, at)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && id.String() != apiURI {
				t.Fatalf("id = %s", id)
			}
		})
	}
	if _, err := x509svid.Verify(nil, acme, []*x509.Certificate{acmeCA.cert}, now); !errors.Is(err, x509svid.ErrEmptyChain) {
		t.Errorf("empty chain: %v", err)
	}
	if _, err := x509svid.Verify([]*x509.Certificate{acmeCA.issue(t, nil)}, acme, nil, now); !errors.Is(err, x509svid.ErrNoAuthority) {
		t.Errorf("no authorities: %v", err)
	}
}

func TestCredential(t *testing.T) {
	acmeCA := newCA(t, acme, true)
	leaf := acmeCA.issue(t, nil)
	id, _ := x509svid.IDFromCert(leaf)
	c := x509svid.Credential(id, leaf)
	if c.ID != "abcdef" || c.SessionID != "sess-1" || c.KeyID != "AQIDBA" || c.TrustDomain != "acme.test" ||
		c.SPIFFEID != apiURI || !c.IssuedAt.Equal(now) {
		t.Fatalf("credential = %+v", c)
	}
}
