package sdk

import (
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

// Authorizer decides whether a peer with a verified SPIFFE ID may connect.
type Authorizer func(id spiffeid.ID) error

// AuthorizeAny accepts any verified peer of the trust domain.
func AuthorizeAny() Authorizer { return func(spiffeid.ID) error { return nil } }

// AuthorizeID accepts only the given SPIFFE IDs.
func AuthorizeID(allowed ...spiffeid.ID) Authorizer {
	return func(id spiffeid.ID) error {
		if slices.Contains(allowed, id) {
			return nil
		}
		return fmt.Errorf("sdk: peer %s is not authorized", id)
	}
}

// AuthorizeMemberOf accepts peers whose SPIFFE ID is in td.
func AuthorizeMemberOf(td spiffeid.TrustDomain) Authorizer {
	return func(id spiffeid.ID) error {
		if id.MemberOf(td) {
			return nil
		}
		return fmt.Errorf("sdk: peer %s is not in trust domain %s", id, td)
	}
}

type tlsOptions struct {
	validator *Validator
}

// TLSOption configures the TLS helpers.
type TLSOption func(*tlsOptions)

// WithRevocationCheck also refuses peers whose X.509-SVID was revoked,
// using the validator's revocation feed (and failing closed when it is
// stale).
func WithRevocationCheck(v *Validator) TLSOption { return func(o *tlsOptions) { o.validator = v } }

func (s *Source) certificate() (*tls.Certificate, error) {
	svid, err := s.X509SVID()
	if err != nil {
		return nil, err
	}
	return svid.TLSCertificate(), nil
}

// verifier verifies a peer's X.509-SVID against the trust domain's current
// authorities instead of the system roots. It runs as VerifyConnection,
// which, unlike VerifyPeerCertificate, also runs for resumed sessions, so a
// session resumed after its certificate was revoked is refused too.
func (s *Source) verifier(authorize Authorizer, o tlsOptions) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		chain := cs.PeerCertificates
		if len(chain) == 0 {
			return errors.New("sdk: peer presented no certificate")
		}
		id, err := x509svid.Verify(chain, s.td, s.X509Authorities(), time.Now())
		if err != nil {
			return err
		}
		if err := authorize(id); err != nil {
			return err
		}
		if o.validator != nil {
			return o.validator.CheckX509(id, chain[0])
		}
		return nil
	}
}

func tlsOpts(opts []TLSOption) tlsOptions {
	var o tlsOptions
	for _, f := range opts {
		f(&o)
	}
	return o
}

// ServerTLSConfig returns a TLS 1.3 server configuration for mutual TLS:
// it presents the current X.509-SVID on every handshake, so rotations need
// no restart, and accepts only clients with an X.509-SVID of the trust
// domain that authorize accepts.
func (s *Source) ServerTLSConfig(authorize Authorizer, opts ...TLSOption) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ClientAuth:       tls.RequireAnyClientCert,
		GetCertificate:   func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.certificate() },
		VerifyConnection: s.verifier(authorize, tlsOpts(opts)),
	}
}

// ClientTLSConfig returns a TLS 1.3 client configuration for mutual TLS
// that verifies the server's X.509-SVID against the trust domain's
// authorities and authorize.
func (s *Source) ClientTLSConfig(authorize Authorizer, opts ...TLSOption) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Hostname and system-root verification do not apply to SPIFFE
		// identities; VerifyConnection verifies the server's SVID against
		// the trust bundle and authorizes its SPIFFE ID.
		InsecureSkipVerify:   true, //nolint:gosec // G402: replaced by SPIFFE verification in VerifyConnection.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return s.certificate() },
		VerifyConnection:     s.verifier(authorize, tlsOpts(opts)),
	}
}
