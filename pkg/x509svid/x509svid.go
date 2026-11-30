// Package x509svid verifies X.509-SVIDs, the certificate form of a SPIFFE
// identity used for mutual TLS: a leaf certificate whose only URI SAN is the
// workload's SPIFFE ID, chained to an authority in its trust domain's
// bundle.
package x509svid

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// Backdate is how far issuers set NotBefore before the issuing instant, so
// that peers whose clocks run slightly behind accept new certificates.
const Backdate = 30 * time.Second

var (
	ErrNoSPIFFEID   = errors.New("x509svid: certificate has no SPIFFE ID")
	ErrNotLeaf      = errors.New("x509svid: certificate is not a leaf SVID")
	ErrUntrusted    = errors.New("x509svid: certificate does not chain to the trust domain's authorities")
	ErrEmptyChain   = errors.New("x509svid: empty certificate chain")
	ErrNoAuthority  = errors.New("x509svid: no authorities for the trust domain")
	ErrWrongDomain  = errors.New("x509svid: SPIFFE ID is not in the expected trust domain")
	ErrMultipleURIs = errors.New("x509svid: certificate must have exactly one URI SAN")
)

// IDFromCert returns the SPIFFE ID in cert's single URI SAN.
func IDFromCert(cert *x509.Certificate) (spiffeid.ID, error) {
	switch len(cert.URIs) {
	case 0:
		return spiffeid.ID{}, ErrNoSPIFFEID
	case 1:
	default:
		return spiffeid.ID{}, ErrMultipleURIs
	}
	id, err := spiffeid.FromString(cert.URIs[0].String())
	if err != nil {
		return spiffeid.ID{}, fmt.Errorf("x509svid: %w", err)
	}
	return id, nil
}

// SessionID returns the broker renewal session the SVID belongs to, which
// the broker records in the subject's serialNumber attribute.
func SessionID(cert *x509.Certificate) string { return cert.Subject.SerialNumber }

// SerialHex returns the certificate serial number as revocations name it.
func SerialHex(cert *x509.Certificate) string { return hex.EncodeToString(cert.SerialNumber.Bytes()) }

// AuthorityKeyID returns the ID of the CA key that signed cert, which is
// how key revocations name an X.509 authority.
func AuthorityKeyID(cert *x509.Certificate) string {
	return base64.RawURLEncoding.EncodeToString(cert.AuthorityKeyId)
}

// Credential returns what revocations can match in the SVID.
func Credential(id spiffeid.ID, cert *x509.Certificate) revocation.Credential {
	return revocation.Credential{
		TrustDomain: id.TrustDomain().String(),
		ID:          SerialHex(cert),
		SessionID:   SessionID(cert),
		SPIFFEID:    id.String(),
		KeyID:       AuthorityKeyID(cert),
		IssuedAt:    cert.NotBefore.Add(Backdate),
	}
}

// Verify checks that chain (leaf first) is a valid X.509-SVID at now,
// issued by one of the trust domain's authorities, and returns its SPIFFE
// ID. The SPIFFE ID must belong to td, the trust domain of authorities.
func Verify(chain []*x509.Certificate, td spiffeid.TrustDomain, authorities []*x509.Certificate, now time.Time) (spiffeid.ID, error) {
	if len(chain) == 0 {
		return spiffeid.ID{}, ErrEmptyChain
	}
	if len(authorities) == 0 {
		return spiffeid.ID{}, fmt.Errorf("%w %s", ErrNoAuthority, td)
	}
	leaf := chain[0]
	id, err := IDFromCert(leaf)
	if err != nil {
		return spiffeid.ID{}, err
	}
	switch {
	case id.Path() == "":
		return spiffeid.ID{}, fmt.Errorf("%w: SPIFFE ID %s names a trust domain", ErrNotLeaf, id)
	case leaf.IsCA:
		return spiffeid.ID{}, fmt.Errorf("%w: it is a CA", ErrNotLeaf)
	case leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0:
		return spiffeid.ID{}, fmt.Errorf("%w: digitalSignature key usage missing", ErrNotLeaf)
	case leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0:
		return spiffeid.ID{}, fmt.Errorf("%w: has certificate or CRL signing key usage", ErrNotLeaf)
	case !id.MemberOf(td):
		return spiffeid.ID{}, fmt.Errorf("%w: %s is not in %s", ErrWrongDomain, id, td)
	}
	roots := x509.NewCertPool()
	for _, a := range authorities {
		roots.AddCert(a)
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		// SVIDs authenticate either end of a connection.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return spiffeid.ID{}, fmt.Errorf("%w: %w", ErrUntrusted, err)
	}
	return id, nil
}
