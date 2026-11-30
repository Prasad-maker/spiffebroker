// Package bundle models a SPIFFE trust bundle: the X.509 authorities and
// JWT signing keys of one trust domain. It reads and writes the SPIFFE
// bundle format (a JWK Set whose keys have use "x509-svid" or "jwt-svid")
// and an OIDC-style JWKS of the JWT keys, for relying parties that only
// speak OIDC.
package bundle

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

const (
	useX509 = "x509-svid"
	useJWT  = "jwt-svid"
)

// Bundle is the trust material of one trust domain.
type Bundle struct {
	TrustDomain spiffeid.TrustDomain
	// Sequence increases whenever the contents change.
	Sequence int64
	// RefreshHint is how often relying parties should refetch the bundle.
	RefreshHint     time.Duration
	X509Authorities []*x509.Certificate
	JWTAuthorities  map[string]crypto.PublicKey
}

// JWTAuthority returns the JWT signing key with the given ID.
func (b *Bundle) JWTAuthority(keyID string) (crypto.PublicKey, bool) {
	k, ok := b.JWTAuthorities[keyID]
	return k, ok
}

type document struct {
	Keys        []jose.JSONWebKey `json:"keys"`
	Sequence    int64             `json:"spiffe_sequence,omitempty"`
	RefreshHint int64             `json:"spiffe_refresh_hint,omitempty"`
}

// MarshalSPIFFE encodes b in the SPIFFE bundle format.
func (b *Bundle) MarshalSPIFFE() ([]byte, error) {
	doc := document{Keys: []jose.JSONWebKey{}, Sequence: b.Sequence, RefreshHint: int64(b.RefreshHint / time.Second)}
	for _, c := range b.X509Authorities {
		doc.Keys = append(doc.Keys, jose.JSONWebKey{Key: c.PublicKey, Use: useX509, Certificates: []*x509.Certificate{c}})
	}
	for _, kid := range slices.Sorted(maps.Keys(b.JWTAuthorities)) {
		doc.Keys = append(doc.Keys, jose.JSONWebKey{Key: b.JWTAuthorities[kid], KeyID: kid, Use: useJWT})
	}
	return json.Marshal(doc)
}

// MarshalJWKS encodes the JWT signing keys as an OIDC JWKS (use "sig").
func (b *Bundle) MarshalJWKS(algorithm string) ([]byte, error) {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, kid := range slices.Sorted(maps.Keys(b.JWTAuthorities)) {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: b.JWTAuthorities[kid], KeyID: kid, Use: "sig", Algorithm: algorithm})
	}
	return json.Marshal(set)
}

// ParseSPIFFE decodes a SPIFFE bundle of td. Keys with other uses are
// ignored, as the format requires.
func ParseSPIFFE(td spiffeid.TrustDomain, data []byte) (*Bundle, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if doc.Keys == nil {
		return nil, errors.New(`bundle: no "keys" member`)
	}
	b := &Bundle{
		TrustDomain:    td,
		Sequence:       doc.Sequence,
		RefreshHint:    time.Duration(doc.RefreshHint) * time.Second,
		JWTAuthorities: map[string]crypto.PublicKey{},
	}
	for i, k := range doc.Keys {
		switch k.Use {
		case useX509:
			if len(k.Certificates) != 1 {
				return nil, fmt.Errorf("bundle: key %d: an x509-svid key needs exactly one certificate", i)
			}
			b.X509Authorities = append(b.X509Authorities, k.Certificates[0])
		case useJWT:
			if k.KeyID == "" {
				return nil, fmt.Errorf("bundle: key %d: a jwt-svid key needs a kid", i)
			}
			if !k.IsPublic() {
				return nil, fmt.Errorf("bundle: key %d: not a public key", i)
			}
			b.JWTAuthorities[k.KeyID] = k.Key
		}
	}
	return b, nil
}
