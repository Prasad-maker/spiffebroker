package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

// Algorithm is the signature algorithm of every key the broker generates.
const Algorithm = "ES256"

// KeyID returns the RFC 7638 JWK thumbprint (SHA-256, base64url) of pub.
// X.509 CAs use the raw thumbprint as their subject key identifier, so a key
// revocation names JWT keys and CAs the same way.
func KeyID(pub *ecdsa.PublicKey) (string, []byte, error) {
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", nil, fmt.Errorf("keys: thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(tp), tp, nil
}

func binding(tenantID uuid.UUID, kind domain.KeyKind, kid string) []byte {
	return []byte("spiffebroker/signing-key/v1|" + tenantID.String() + "|" + string(kind) + "|" + kid)
}

// Generate creates a staged key of the given kind for the tenant. X.509 CAs
// are self-signed, valid from now for caValidity and name-constrained to the
// trust domain.
func Generate(tenantID uuid.UUID, td spiffeid.TrustDomain, kind domain.KeyKind, now time.Time, caValidity time.Duration, sealer *Sealer) (domain.SigningKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return domain.SigningKey{}, err
	}
	kid, ski, err := KeyID(&priv.PublicKey)
	if err != nil {
		return domain.SigningKey{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return domain.SigningKey{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return domain.SigningKey{}, err
	}
	k := domain.SigningKey{
		TenantID:         tenantID,
		ID:               kid,
		Kind:             kind,
		Algorithm:        Algorithm,
		Status:           domain.KeyStaged,
		PublicKey:        pub,
		SealedPrivateKey: sealer.Seal(pkcs8, binding(tenantID, kind, kid)),
		CreatedAt:        now,
	}
	switch kind {
	case domain.KeyJWT:
	case domain.KeyX509:
		cert, err := selfSignedCA(td, priv, ski, kid, now, now.Add(caValidity))
		if err != nil {
			return domain.SigningKey{}, err
		}
		k.Certificate, k.NotAfter = cert.Raw, cert.NotAfter
	default:
		return domain.SigningKey{}, fmt.Errorf("keys: unknown key kind %q", kind)
	}
	return k, nil
}

func selfSignedCA(td spiffeid.TrustDomain, priv *ecdsa.PrivateKey, ski []byte, kid string, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"SpiffeBroker"}, CommonName: td.String() + " CA " + kid[:8]},
		URIs:                  []*url.URL{td.ID().URL()},
		NotBefore:             notBefore.Add(-x509svid.Backdate),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          ski,
		// Even a mis-issued leaf cannot claim an ID in another trust domain.
		PermittedURIDomains:         []string{td.String()},
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("keys: create CA certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// randomSerial returns a positive 128-bit serial number.
func randomSerial() (*big.Int, error) {
	for {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

// Material is an unsealed key, ready to sign.
type Material struct {
	Key    domain.SigningKey
	Public *ecdsa.PublicKey
	// Cert is the CA certificate of X.509 keys.
	Cert    *x509.Certificate
	private *ecdsa.PrivateKey
	signer  *jwtsvid.Signer
}

// Unseal decrypts k. Expired keys have no private key and yield material
// that can only verify.
func Unseal(k domain.SigningKey, sealer *Sealer) (*Material, error) {
	pub, err := x509.ParsePKIXPublicKey(k.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: public key: %w", k.ID, err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("keys: %s: not an ECDSA key", k.ID)
	}
	m := &Material{Key: k, Public: ecPub}
	if k.Kind == domain.KeyX509 {
		if m.Cert, err = x509.ParseCertificate(k.Certificate); err != nil {
			return nil, fmt.Errorf("keys: %s: certificate: %w", k.ID, err)
		}
	}
	if len(k.SealedPrivateKey) == 0 {
		return m, nil
	}
	pkcs8, err := sealer.Open(k.SealedPrivateKey, binding(k.TenantID, k.Kind, k.ID))
	if err != nil {
		return nil, fmt.Errorf("keys: %s: %w", k.ID, err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: private key: %w", k.ID, err)
	}
	ecPriv, ok := priv.(*ecdsa.PrivateKey)
	if !ok || !ecPriv.PublicKey.Equal(ecPub) {
		return nil, fmt.Errorf("keys: %s: private key does not match the public key", k.ID)
	}
	m.private = ecPriv
	if k.Kind == domain.KeyJWT {
		if m.signer, err = jwtsvid.NewSigner(ecPriv, k.ID); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// CanSign reports whether the private key is available.
func (m *Material) CanSign() bool { return m.private != nil }

// SignJWT signs a JWT-SVID with a JWT key.
func (m *Material) SignJWT(c jwtsvid.Claims) (string, error) {
	if m.signer == nil {
		return "", fmt.Errorf("keys: %s cannot sign JWT-SVIDs", m.Key.ID)
	}
	return m.signer.Sign(c)
}

// ErrInvalidCSR wraps every reason a CSR is refused.
var ErrInvalidCSR = errors.New("invalid certificate signing request")

// ParseCSR parses a DER PKCS #10 request and verifies its self-signature,
// which proves possession of the private key. Only P-256, P-384, Ed25519
// and RSA keys of at least 2048 bits are accepted.
func ParseCSR(der []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrInvalidCSR, err)
	}
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() {
			return nil, fmt.Errorf("%w: unsupported curve %s", ErrInvalidCSR, pub.Curve.Params().Name)
		}
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, fmt.Errorf("%w: RSA keys must have at least 2048 bits", ErrInvalidCSR)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported public key type %T", ErrInvalidCSR, pub)
	}
	return csr, nil
}

// X509Request describes an X.509-SVID to issue. Only the CSR's public key
// is used; its subject, SANs and extensions are ignored.
type X509Request struct {
	CSR       *x509.CertificateRequest
	SPIFFEID  spiffeid.ID
	SessionID string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// IssueX509SVID signs a leaf X.509-SVID with an X.509 CA key. The leaf
// never outlives the CA.
func (m *Material) IssueX509SVID(req X509Request) (*x509.Certificate, error) {
	if m.Cert == nil || m.private == nil {
		return nil, fmt.Errorf("keys: %s cannot issue X.509-SVIDs", m.Key.ID)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	keyUsage := x509.KeyUsageDigitalSignature
	if _, ok := req.CSR.PublicKey.(*rsa.PublicKey); ok {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"SPIFFE"}, SerialNumber: req.SessionID},
		URIs:                  []*url.URL{req.SPIFFEID.URL()},
		NotBefore:             req.IssuedAt.Add(-x509svid.Backdate),
		NotAfter:              minTime(req.ExpiresAt, m.Cert.NotAfter),
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.Cert, req.CSR.PublicKey, m.private)
	if err != nil {
		return nil, fmt.Errorf("keys: sign X.509-SVID: %w", err)
	}
	return x509.ParseCertificate(der)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
