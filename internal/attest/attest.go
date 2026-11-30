// Package attest verifies workload attestation evidence: tokens issued by a
// trust domain's trust sources (Kubernetes projected service account
// tokens, GitHub Actions or any other OIDC issuer), turning their verified
// claims into selectors that registration entries match.
package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
)

// Asymmetric algorithms only: an HMAC "attestation" would require sharing
// a secret with the broker, and "none" is never acceptable.
var algorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

// Evidence is what a verified attestation token established.
type Evidence struct {
	Source    domain.TrustSource
	Subject   string
	Selectors []string
	// TokenID and Expiry identify the token for single-use sources.
	TokenID string
	Expiry  time.Time
}

// Options configures a Verifier.
type Options struct {
	// Leeway is the clock skew tolerated on exp, nbf and iat.
	Leeway time.Duration
	// HTTPClient fetches JWKS URLs; see NewHTTPClient.
	HTTPClient *http.Client
	// MinRefresh bounds key-set fetches caused by unknown key IDs; MaxAge
	// forces a periodic refresh.
	MinRefresh time.Duration
	MaxAge     time.Duration
	Now        func() time.Time
}

// Verifier verifies attestation tokens. It caches each trust source's keys.
type Verifier struct {
	opts Options

	mu   sync.Mutex
	sets map[uuid.UUID]*keySet
}

// NewVerifier returns a verifier.
func NewVerifier(opts Options) *Verifier {
	if opts.HTTPClient == nil {
		opts.HTTPClient = NewHTTPClient(false, 10*time.Second)
	}
	if opts.MinRefresh <= 0 {
		opts.MinRefresh = 10 * time.Second
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = 15 * time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Verifier{opts: opts, sets: map[uuid.UUID]*keySet{}}
}

// Issuer returns the unverified "iss" of a token, to find its trust source.
func Issuer(token string) (string, error) {
	jws, err := jose.ParseSignedCompact(token, algorithms)
	if err != nil {
		return "", rejected("malformed attestation token", err)
	}
	var c struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &c); err != nil || c.Issuer == "" {
		return "", rejected("attestation token has no issuer", err)
	}
	return c.Issuer, nil
}

func (v *Verifier) keySet(src domain.TrustSource) (*keySet, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if ks, ok := v.sets[src.ID]; ok {
		return ks, nil
	}
	var ks *keySet
	if src.JWKSURL != "" {
		ks = &keySet{url: src.JWKSURL, client: v.opts.HTTPClient, minRefresh: v.opts.MinRefresh,
			maxAge: v.opts.MaxAge, timeout: 5 * time.Second, now: v.opts.Now}
	} else {
		var err error
		if ks, err = staticKeySet(src.JWKS); err != nil {
			return nil, err
		}
	}
	v.sets[src.ID] = ks
	return ks, nil
}

// Verify checks token against the trust source and derives its selectors.
func (v *Verifier) Verify(ctx context.Context, src domain.TrustSource, token string) (Evidence, error) {
	tok, err := jwt.ParseSigned(token, algorithms)
	if err != nil {
		return Evidence{}, rejected("malformed attestation token", err)
	}
	if len(tok.Headers) != 1 {
		return Evidence{}, rejected("malformed attestation token", nil)
	}
	h := tok.Headers[0]
	ks, err := v.keySet(src)
	if err != nil {
		return Evidence{}, fmt.Errorf("trust source %s: %w", src.Name, err)
	}
	key, err := ks.lookup(ctx, h.KeyID, h.Algorithm)
	if errors.Is(err, errKeysUnavailable) {
		return Evidence{}, domain.Unavailable("trust source keys unavailable", err)
	}
	if err != nil {
		return Evidence{}, rejected("attestation token signed by an unknown key", err)
	}
	var std jwt.Claims
	var extra map[string]json.RawMessage
	if err := tok.Claims(key, &std, &extra); err != nil {
		return Evidence{}, rejected("attestation token signature is invalid", err)
	}
	if std.Expiry == nil {
		return Evidence{}, rejected("attestation token has no expiry", nil)
	}
	expected := jwt.Expected{Issuer: src.Issuer, AnyAudience: jwt.Audience{src.Audience}, Time: v.opts.Now()}
	if err := std.ValidateWithLeeway(expected, v.opts.Leeway); err != nil {
		switch {
		case errors.Is(err, jwt.ErrExpired):
			return Evidence{}, rejected("attestation token expired", err)
		case errors.Is(err, jwt.ErrInvalidAudience):
			return Evidence{}, rejected("attestation token is not meant for this broker", err)
		}
		return Evidence{}, rejected("attestation token rejected", err)
	}
	if std.Subject == "" {
		return Evidence{}, rejected("attestation token has no subject", nil)
	}
	ev := Evidence{Source: src, Subject: std.Subject, TokenID: std.ID, Expiry: std.Expiry.Time()}
	if src.SingleUse && ev.TokenID == "" {
		return Evidence{}, rejected("single-use trust source requires a jti claim", nil)
	}
	switch src.Kind {
	case domain.TrustSourceKubernetes:
		ev.Selectors, err = kubernetesSelectors(std.Subject, extra)
	case domain.TrustSourceOIDC:
		ev.Selectors, err = oidcSelectors(std.Subject, src.SelectorClaims, extra)
	default:
		err = fmt.Errorf("unknown trust source kind %q", src.Kind)
	}
	if err != nil {
		return Evidence{}, rejected("attestation token claims are unusable", err)
	}
	return ev, nil
}

// kubernetesSelectors reads the claims of a projected service account token:
//
//	"sub": "system:serviceaccount:<ns>:<sa>",
//	"kubernetes.io": {"namespace": ..., "serviceaccount": {"name", "uid"},
//	                  "pod": {"name", "uid"}, "node": {"name", "uid"}}
func kubernetesSelectors(sub string, extra map[string]json.RawMessage) ([]string, error) {
	var k8s struct {
		Namespace      string `json:"namespace"`
		ServiceAccount *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"serviceaccount"`
		Pod *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"pod"`
		Node *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"node"`
	}
	raw, ok := extra["kubernetes.io"]
	if !ok {
		return nil, errors.New(`no "kubernetes.io" claim`)
	}
	if err := json.Unmarshal(raw, &k8s); err != nil {
		return nil, fmt.Errorf(`"kubernetes.io" claim: %w`, err)
	}
	if k8s.Namespace == "" || k8s.ServiceAccount == nil || k8s.ServiceAccount.Name == "" {
		return nil, errors.New("token names no namespace or service account")
	}
	if want := "system:serviceaccount:" + k8s.Namespace + ":" + k8s.ServiceAccount.Name; sub != want {
		return nil, fmt.Errorf("subject %q does not match the service account %q", sub, want)
	}
	sel := []string{
		"k8s:ns:" + k8s.Namespace,
		"k8s:sa:" + k8s.ServiceAccount.Name,
	}
	if k8s.ServiceAccount.UID != "" {
		sel = append(sel, "k8s:sa-uid:"+k8s.ServiceAccount.UID)
	}
	if k8s.Pod != nil {
		sel = append(sel, "k8s:pod-name:"+k8s.Pod.Name, "k8s:pod-uid:"+k8s.Pod.UID)
	}
	if k8s.Node != nil {
		sel = append(sel, "k8s:node-name:"+k8s.Node.Name)
	}
	slices.Sort(sel)
	return sel, nil
}

// oidcSelectors yields oidc:sub:<sub> plus oidc:<claim>:<value> for each
// configured claim; array claims yield one selector per element.
func oidcSelectors(sub string, claims []string, extra map[string]json.RawMessage) ([]string, error) {
	sel := []string{"oidc:sub:" + sub}
	for _, name := range claims {
		raw, ok := extra[name]
		if !ok {
			continue
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		values := []any{v}
		if arr, ok := v.([]any); ok {
			values = arr
		}
		for _, x := range values {
			switch x := x.(type) {
			case string:
				sel = append(sel, "oidc:"+name+":"+x)
			case bool:
				sel = append(sel, "oidc:"+name+":"+strconv.FormatBool(x))
			case float64:
				sel = append(sel, "oidc:"+name+":"+strconv.FormatFloat(x, 'f', -1, 64))
			}
		}
	}
	slices.Sort(sel)
	return slices.Compact(sel), nil
}

func rejected(msg string, cause error) error {
	return domain.Unauthenticated("attestation_failed", msg, cause)
}

// HasSelectors reports whether every selector of want is in have.
func HasSelectors(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return len(want) > 0
}

// ValidSelector reports whether s has the form type:key:value.
func ValidSelector(s string) bool {
	parts := strings.SplitN(s, ":", 3)
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" && len(s) <= 512
}
