// Package jwtsvid signs and validates JWT-SVIDs: JWTs whose subject is a
// SPIFFE ID, signed with a key from the subject's trust domain bundle.
//
// Validation is strict. Only compact ES256 tokens are accepted, the signing
// key is looked up in the bundle of the trust domain named by the subject
// (so one trust domain's key can never vouch for another's identities),
// lifetimes are checked against an injectable clock with a bounded leeway
// for clock skew, and revocation data that is too stale to trust fails the
// validation instead of being ignored.
package jwtsvid

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// Algorithm is the only signature algorithm the broker issues or accepts.
const Algorithm = jose.ES256

// DefaultLeeway is the clock skew tolerated when checking lifetimes.
const DefaultLeeway = 30 * time.Second

// Validation errors. Validate wraps exactly one of them; Reason maps them to
// stable codes.
var (
	ErrMalformed             = errors.New("jwtsvid: malformed token")
	ErrAlgorithm             = errors.New("jwtsvid: unsupported signature algorithm")
	ErrUntrustedDomain       = errors.New("jwtsvid: trust domain not accepted")
	ErrUnknownKey            = errors.New("jwtsvid: unknown signing key")
	ErrKeysUnavailable       = errors.New("jwtsvid: signing keys unavailable")
	ErrSignature             = errors.New("jwtsvid: invalid signature")
	ErrExpired               = errors.New("jwtsvid: token expired")
	ErrNotYetValid           = errors.New("jwtsvid: token not yet valid")
	ErrLifetime              = errors.New("jwtsvid: token lifetime exceeds the maximum")
	ErrAudience              = errors.New("jwtsvid: audience mismatch")
	ErrRevoked               = errors.New("jwtsvid: token revoked")
	ErrRevocationUnavailable = errors.New("jwtsvid: revocation data unavailable")
)

// Reason returns a stable snake_case code for a validation error, for
// metrics and API error details.
func Reason(err error) string {
	for _, r := range []struct {
		err    error
		reason string
	}{
		{ErrMalformed, "malformed"},
		{ErrAlgorithm, "unsupported_algorithm"},
		{ErrUntrustedDomain, "untrusted_trust_domain"},
		{ErrUnknownKey, "unknown_key"},
		{ErrKeysUnavailable, "keys_unavailable"},
		{ErrSignature, "invalid_signature"},
		{ErrExpired, "expired"},
		{ErrNotYetValid, "not_yet_valid"},
		{ErrLifetime, "lifetime_exceeded"},
		{ErrAudience, "audience_mismatch"},
		{ErrRevoked, "revoked"},
		{ErrRevocationUnavailable, "revocation_data_unavailable"},
	} {
		if errors.Is(err, r.err) {
			return r.reason
		}
	}
	return "invalid"
}

// Claims are the claims of a JWT-SVID.
type Claims struct {
	Issuer   string
	SPIFFEID spiffeid.ID
	Audience []string
	// Scopes is the space-separated "scope" claim (RFC 8693).
	Scopes    []string
	ID        string // jti
	SessionID string // sid
	IssuedAt  time.Time
	NotBefore time.Time
	Expiry    time.Time
	// KeyID is the "kid" header; set by Validate and ParseInsecure.
	KeyID string
}

// HasScopes reports whether the claims carry every scope in required.
func (c *Claims) HasScopes(required ...string) bool {
	for _, s := range required {
		if !slices.Contains(c.Scopes, s) {
			return false
		}
	}
	return true
}

// Credential returns what revocations can match in the token.
func (c *Claims) Credential() revocation.Credential {
	return revocation.Credential{
		TrustDomain: c.SPIFFEID.TrustDomain().String(),
		ID:          c.ID,
		SessionID:   c.SessionID,
		SPIFFEID:    c.SPIFFEID.String(),
		KeyID:       c.KeyID,
		IssuedAt:    c.IssuedAt,
	}
}

type payload struct {
	Issuer    string           `json:"iss,omitempty"`
	Subject   string           `json:"sub"`
	Audience  jwt.Audience     `json:"aud"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf,omitempty"`
	IssuedAt  *jwt.NumericDate `json:"iat,omitempty"`
	ID        string           `json:"jti,omitempty"`
	SessionID string           `json:"sid,omitempty"`
	Scope     string           `json:"scope,omitempty"`
}

// Signer signs JWT-SVIDs with one ECDSA P-256 key. It is safe for
// concurrent use.
type Signer struct {
	kid    string
	signer jose.Signer
}

// NewSigner returns a signer for key, announced in tokens as kid.
func NewSigner(key *ecdsa.PrivateKey, kid string) (*Signer, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("jwtsvid: signing key must be ECDSA P-256")
	}
	if kid == "" {
		return nil, errors.New("jwtsvid: key ID is required")
	}
	s, err := jose.NewSigner(
		jose.SigningKey{Algorithm: Algorithm, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("jwtsvid: %w", err)
	}
	return &Signer{kid: kid, signer: s}, nil
}

// KeyID returns the ID of the signing key.
func (s *Signer) KeyID() string { return s.kid }

// Sign returns the compact serialization of a JWT-SVID carrying c.
// Timestamps are truncated to whole seconds.
func (s *Signer) Sign(c Claims) (string, error) {
	switch {
	case c.SPIFFEID.IsZero() || c.SPIFFEID.Path() == "":
		return "", errors.New("jwtsvid: subject must be a workload SPIFFE ID")
	case len(c.Audience) == 0:
		return "", errors.New("jwtsvid: at least one audience is required")
	case c.Expiry.IsZero():
		return "", errors.New("jwtsvid: expiry is required")
	}
	b, err := json.Marshal(payload{
		Issuer:    c.Issuer,
		Subject:   c.SPIFFEID.String(),
		Audience:  jwt.Audience(c.Audience),
		Expiry:    jwt.NewNumericDate(c.Expiry),
		NotBefore: numericDate(c.NotBefore),
		IssuedAt:  numericDate(c.IssuedAt),
		ID:        c.ID,
		SessionID: c.SessionID,
		Scope:     strings.Join(c.Scopes, " "),
	})
	if err != nil {
		return "", fmt.Errorf("jwtsvid: encode claims: %w", err)
	}
	jws, err := s.signer.Sign(b)
	if err != nil {
		return "", fmt.Errorf("jwtsvid: sign: %w", err)
	}
	return jws.CompactSerialize()
}

func numericDate(t time.Time) *jwt.NumericDate {
	if t.IsZero() {
		return nil
	}
	return jwt.NewNumericDate(t)
}

// KeySource resolves JWT signing keys from trust bundles.
type KeySource interface {
	// JWTAuthority returns the public key with ID keyID from the bundle of
	// td. It wraps ErrUnknownKey when the bundle has no such key; any other
	// error means the bundle is unavailable.
	JWTAuthority(ctx context.Context, td spiffeid.TrustDomain, keyID string) (crypto.PublicKey, error)
}

// RevocationSource answers revocation queries.
type RevocationSource interface {
	// Revoked reports whether c is revoked. It returns an error when its
	// data is too stale to answer, and the validation then fails closed.
	Revoked(c revocation.Credential) (revocation.Revocation, bool, error)
}

// Validator validates JWT-SVIDs.
type Validator struct {
	Keys KeySource
	// Revocations is optional; nil skips revocation checks.
	Revocations RevocationSource
	// TrustDomains lists the accepted trust domains; empty accepts any
	// trust domain Keys knows, and callers must then check the SPIFFE ID.
	TrustDomains []spiffeid.TrustDomain
	// Leeway is the clock skew tolerated on exp, nbf and iat.
	Leeway time.Duration
	// MaxLifetime rejects tokens valid for longer (exp - iat); 0 disables.
	MaxLifetime time.Duration
	// Now defaults to time.Now.
	Now func() time.Time
}

var parseAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512, jose.EdDSA, jose.HS256, jose.HS384, jose.HS512,
}

// Validate verifies token and checks that it is meant for audience.
func (v *Validator) Validate(ctx context.Context, token, audience string) (*Claims, error) {
	if audience == "" {
		return nil, fmt.Errorf("%w: the validator requires an audience", ErrAudience)
	}
	jws, p, err := parse(token)
	if err != nil {
		return nil, err
	}
	kid := jws.Signatures[0].Protected.KeyID
	id, err := subject(p)
	if err != nil {
		return nil, err
	}
	td := id.TrustDomain()
	if len(v.TrustDomains) > 0 && !slices.Contains(v.TrustDomains, td) {
		return nil, fmt.Errorf("%w: %s", ErrUntrustedDomain, td)
	}
	key, err := v.Keys.JWTAuthority(ctx, td, kid)
	switch {
	case errors.Is(err, ErrUnknownKey):
		return nil, fmt.Errorf("%w: %q in trust domain %s", ErrUnknownKey, kid, td)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}
	// The payload decoded above is exactly what this verifies.
	if _, err := jws.Verify(key); err != nil {
		return nil, ErrSignature
	}

	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	exp := p.Expiry.Time()
	switch {
	case now.After(exp.Add(v.Leeway)):
		return nil, fmt.Errorf("%w at %s", ErrExpired, exp.UTC().Format(time.RFC3339))
	case p.NotBefore != nil && now.Add(v.Leeway).Before(p.NotBefore.Time()):
		return nil, fmt.Errorf("%w: nbf is %s", ErrNotYetValid, p.NotBefore.Time().UTC().Format(time.RFC3339))
	case p.IssuedAt != nil && now.Add(v.Leeway).Before(p.IssuedAt.Time()):
		return nil, fmt.Errorf("%w: issued in the future", ErrNotYetValid)
	}
	if v.MaxLifetime > 0 {
		if p.IssuedAt == nil {
			return nil, fmt.Errorf("%w: no iat", ErrLifetime)
		}
		if exp.Sub(p.IssuedAt.Time()) > v.MaxLifetime {
			return nil, fmt.Errorf("%w (%s)", ErrLifetime, v.MaxLifetime)
		}
	}
	if !slices.Contains(p.Audience, audience) {
		return nil, fmt.Errorf("%w: token is not for %q", ErrAudience, audience)
	}

	c := claims(id, kid, p)
	if v.Revocations != nil {
		r, revoked, err := v.Revocations.Revoked(c.Credential())
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRevocationUnavailable, err)
		}
		if revoked {
			return nil, fmt.Errorf("%w: %s %s revoked at %s (%s)", ErrRevoked, r.Kind, r.Value,
				r.RevokedAt.UTC().Format(time.RFC3339), r.Reason)
		}
	}
	return c, nil
}

// ParseInsecure decodes a token WITHOUT verifying it, for routing decisions
// such as which trust domain it claims. Never trust the result.
func ParseInsecure(token string) (*Claims, error) {
	jws, p, err := parse(token)
	if err != nil {
		return nil, err
	}
	id, err := subject(p)
	if err != nil {
		return nil, err
	}
	return claims(id, jws.Signatures[0].Protected.KeyID, p), nil
}

func parse(token string) (*jose.JSONWebSignature, *payload, error) {
	jws, err := jose.ParseSignedCompact(token, parseAlgorithms)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(jws.Signatures) != 1 {
		return nil, nil, fmt.Errorf("%w: want exactly one signature", ErrMalformed)
	}
	h := jws.Signatures[0].Protected
	if h.Algorithm != string(Algorithm) {
		return nil, nil, fmt.Errorf("%w: %q", ErrAlgorithm, h.Algorithm)
	}
	if h.KeyID == "" {
		return nil, nil, fmt.Errorf("%w: missing kid header", ErrMalformed)
	}
	if typ, ok := h.ExtraHeaders[jose.HeaderType]; ok && typ != "JWT" && typ != "JOSE" {
		return nil, nil, fmt.Errorf("%w: typ %v", ErrMalformed, typ)
	}
	var p payload
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &p); err != nil {
		return nil, nil, fmt.Errorf("%w: claims: %w", ErrMalformed, err)
	}
	if p.Expiry == nil {
		return nil, nil, fmt.Errorf("%w: missing exp", ErrMalformed)
	}
	if len(p.Audience) == 0 {
		return nil, nil, fmt.Errorf("%w: missing aud", ErrMalformed)
	}
	return jws, &p, nil
}

func subject(p *payload) (spiffeid.ID, error) {
	id, err := spiffeid.FromString(p.Subject)
	if err != nil {
		return spiffeid.ID{}, fmt.Errorf("%w: sub: %w", ErrMalformed, err)
	}
	if id.Path() == "" {
		return spiffeid.ID{}, fmt.Errorf("%w: sub is a trust domain, not a workload", ErrMalformed)
	}
	return id, nil
}

func claims(id spiffeid.ID, kid string, p *payload) *Claims {
	c := &Claims{
		Issuer:    p.Issuer,
		SPIFFEID:  id,
		Audience:  []string(p.Audience),
		Scopes:    strings.Fields(p.Scope),
		ID:        p.ID,
		SessionID: p.SessionID,
		Expiry:    p.Expiry.Time(),
		KeyID:     kid,
	}
	if p.IssuedAt != nil {
		c.IssuedAt = p.IssuedAt.Time()
	}
	if p.NotBefore != nil {
		c.NotBefore = p.NotBefore.Time()
	}
	return c
}
