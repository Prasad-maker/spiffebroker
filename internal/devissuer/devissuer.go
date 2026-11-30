// Package devissuer is a DEVELOPMENT-ONLY OpenID Connect issuer that mints
// Kubernetes-style projected service account tokens and generic OIDC
// tokens on request. It stands in for a cluster's API server or a CI
// system's OIDC provider in the local stack, the demo and the load test.
//
// Anyone holding its shared secret can mint a token for any workload, so it
// must never be reachable from outside a development environment.
package devissuer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Issuer mints tokens.
type Issuer struct {
	issuer string
	secret string
	key    *rsa.PrivateKey
	kid    string
	signer jose.Signer
	now    func() time.Time
}

// New returns an issuer whose tokens carry iss. Minting requires secret as
// a bearer token; an empty secret disables that check.
func New(iss, secret string) (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	kid := hex.EncodeToString(b)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return nil, err
	}
	return &Issuer{issuer: strings.TrimSuffix(iss, "/"), secret: secret, key: key, kid: kid, signer: signer, now: time.Now}, nil
}

// KubernetesRequest asks for a projected service account token.
type KubernetesRequest struct {
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"service_account"`
	Audience       string `json:"audience"`
	Pod            string `json:"pod,omitempty"`
	TTLSeconds     int    `json:"ttl_seconds,omitempty"`
}

// OIDCRequest asks for a generic OIDC token, as a CI system would issue.
type OIDCRequest struct {
	Subject  string         `json:"sub"`
	Audience string         `json:"audience"`
	Claims   map[string]any `json:"claims,omitempty"`
	// UniqueID adds a random jti, for single-use trust sources.
	UniqueID   bool `json:"unique_id,omitempty"`
	TTLSeconds int  `json:"ttl_seconds,omitempty"`
}

func ttl(seconds int) time.Duration {
	if seconds <= 0 {
		return 10 * time.Minute
	}
	return min(time.Duration(seconds)*time.Second, 24*time.Hour)
}

// Kubernetes mints a service account token.
func (i *Issuer) Kubernetes(r KubernetesRequest) (string, error) {
	if r.Namespace == "" || r.ServiceAccount == "" || r.Audience == "" {
		return "", errors.New("namespace, service_account and audience are required")
	}
	now := i.now()
	k8s := map[string]any{
		"namespace":      r.Namespace,
		"serviceaccount": map[string]any{"name": r.ServiceAccount, "uid": "dev-" + r.Namespace + "-" + r.ServiceAccount},
	}
	if r.Pod != "" {
		k8s["pod"] = map[string]any{"name": r.Pod, "uid": "dev-pod-" + r.Pod}
	}
	return jwt.Signed(i.signer).Claims(map[string]any{
		"iss": i.issuer, "sub": "system:serviceaccount:" + r.Namespace + ":" + r.ServiceAccount, "aud": []string{r.Audience},
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(ttl(r.TTLSeconds)).Unix(), "kubernetes.io": k8s,
	}).Serialize()
}

// OIDC mints a generic OIDC token.
func (i *Issuer) OIDC(r OIDCRequest) (string, error) {
	if r.Subject == "" || r.Audience == "" {
		return "", errors.New("sub and audience are required")
	}
	now := i.now()
	claims := map[string]any{}
	for k, v := range r.Claims {
		claims[k] = v
	}
	for k, v := range map[string]any{"iss": i.issuer, "sub": r.Subject, "aud": r.Audience,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(ttl(r.TTLSeconds)).Unix()} {
		claims[k] = v
	}
	if r.UniqueID {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		claims["jti"] = hex.EncodeToString(b)
	}
	return jwt.Signed(i.signer).Claims(claims).Serialize()
}

// Handler serves the discovery document, the key set and the minting
// endpoints POST /token/kubernetes and POST /token/oidc.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"issuer": i.issuer, "jwks_uri": i.issuer + "/jwks",
			"response_types_supported": []string{"id_token"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: i.key.Public(), KeyID: i.kid, Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token/kubernetes", i.mint(func(body []byte) (string, error) {
		var r KubernetesRequest
		if err := json.Unmarshal(body, &r); err != nil {
			return "", err
		}
		return i.Kubernetes(r)
	}))
	mux.HandleFunc("POST /token/oidc", i.mint(func(body []byte) (string, error) {
		var r OIDCRequest
		if err := json.Unmarshal(body, &r); err != nil {
			return "", err
		}
		return i.OIDC(r)
	}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	return mux
}

func (i *Issuer) mint(fn func([]byte) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if i.secret != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(i.secret)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "a valid bearer secret is required"})
				return
			}
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		token, err := fn(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"token": token})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
