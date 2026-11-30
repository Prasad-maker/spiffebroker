package transport

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
)

// Token types of the RFC 8693 token exchange endpoint.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeJWT           = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeIDToken       = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	// TokenTypeJoinToken is SpiffeBroker's own type for join tokens.
	TokenTypeJoinToken = "urn:spiffebroker:params:oauth:token-type:join-token"
)

// httpAPI serves OIDC discovery, JWKS and SPIFFE bundles per trust domain,
// and an RFC 8693 token exchange endpoint, so relying parties that only
// speak OIDC (AWS STS AssumeRoleWithWebIdentity, Vault's JWT auth, service
// meshes) can consume JWT-SVIDs.
type httpAPI struct {
	b       *service.Broker
	log     *slog.Logger
	metrics *observability.Metrics
}

// instrument records metrics and logs for a plain HTTP route.
func (a *httpAPI) instrument(route string, h func(http.ResponseWriter, *http.Request) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		began, done := time.Now(), a.metrics.RPCStarted()
		id := requestID(r.Header)
		ctx := service.WithRequestID(r.Context(), id)
		w.Header().Set(RequestIDHeader, id)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		err := h(rec, r.WithContext(ctx))
		if err != nil {
			a.log.ErrorContext(ctx, "http handler failed", "route", route, "err", err)
		}
		done(route, strconv.Itoa(rec.status), time.Since(began))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func writeJSON(w http.ResponseWriter, status int, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, err = w.Write(append(body, '\n'))
	return err
}

func httpStatus(err error) int {
	switch domain.KindOf(err) {
	case domain.KindInvalid:
		return http.StatusBadRequest
	case domain.KindNotFound:
		return http.StatusNotFound
	case domain.KindUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func (a *httpAPI) writeError(w http.ResponseWriter, err error) error {
	status := httpStatus(err)
	msg := "internal error"
	if status != http.StatusInternalServerError {
		msg = err.Error()
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	if werr := writeJSON(w, status, map[string]string{"error": domain.ReasonOf(err), "message": msg}); werr != nil {
		return werr
	}
	if status == http.StatusInternalServerError {
		return err
	}
	return nil
}

func (a *httpAPI) cacheable(w http.ResponseWriter) {
	maxAge := int(min(a.b.Options().BundleRefreshHint, 5*time.Minute) / time.Second)
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(maxAge))
}

func (a *httpAPI) discovery(w http.ResponseWriter, r *http.Request) error {
	td := r.PathValue("td")
	if _, err := a.b.Bundle(r.Context(), td); err != nil {
		return a.writeError(w, err)
	}
	issuer := a.b.Issuer(td)
	a.cacheable(w)
	return writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"jwks_uri":                              issuer + "/jwks",
		"token_endpoint":                        issuer + "/token",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{string(jwtsvid.Algorithm)},
		"grant_types_supported":                 []string{GrantTypeTokenExchange},
		"claims_supported":                      []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "sid", "scope"},
	})
}

func (a *httpAPI) jwks(w http.ResponseWriter, r *http.Request) error {
	b, err := a.b.Bundle(r.Context(), r.PathValue("td"))
	if err != nil {
		return a.writeError(w, err)
	}
	body, err := b.MarshalJWKS(string(jwtsvid.Algorithm))
	if err != nil {
		return a.writeError(w, err)
	}
	a.cacheable(w)
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_, err = w.Write(body)
	return err
}

func (a *httpAPI) bundle(w http.ResponseWriter, r *http.Request) error {
	b, err := a.b.Bundle(r.Context(), r.PathValue("td"))
	if err != nil {
		return a.writeError(w, err)
	}
	body, err := b.MarshalSPIFFE()
	if err != nil {
		return a.writeError(w, err)
	}
	a.cacheable(w)
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(body)
	return err
}

// oauthError writes an RFC 6749 section 5.2 error response.
func oauthError(w http.ResponseWriter, status int, code, description string) error {
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	return writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func (a *httpAPI) oauthFailure(w http.ResponseWriter, err error) error {
	switch domain.KindOf(err) {
	case domain.KindInvalid:
		return oauthError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case domain.KindNotFound:
		return oauthError(w, http.StatusBadRequest, "invalid_target", err.Error())
	case domain.KindUnauthenticated, domain.KindFailedPrecondition:
		return oauthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
	case domain.KindForbidden:
		switch domain.ReasonOf(err) {
		case "scope_not_granted":
			return oauthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		case "audience_not_granted":
			return oauthError(w, http.StatusBadRequest, "invalid_target", err.Error())
		}
		return oauthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
	case domain.KindUnavailable:
		return oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "try again")
	}
	if werr := oauthError(w, http.StatusInternalServerError, "server_error", "internal error"); werr != nil {
		return werr
	}
	return err
}

// token implements the RFC 8693 token exchange grant: a Kubernetes or OIDC
// token, a join token, or a broker JWT-SVID is exchanged for a JWT-SVID
// for the requested audience and scopes.
func (a *httpAPI) token(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return oauthError(w, http.StatusBadRequest, "invalid_request", "the request must be application/x-www-form-urlencoded")
	}
	if err := r.ParseForm(); err != nil {
		return oauthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
	}
	f := r.PostForm
	if f.Get("grant_type") != GrantTypeTokenExchange {
		return oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "only "+GrantTypeTokenExchange+" is supported")
	}
	if f.Get("actor_token") != "" {
		return oauthError(w, http.StatusBadRequest, "invalid_request", "delegation (actor_token) is not supported")
	}
	switch f.Get("requested_token_type") {
	case "", TokenTypeJWT, TokenTypeAccessToken:
	default:
		return oauthError(w, http.StatusBadRequest, "invalid_request", "only JWTs can be issued")
	}
	td, subject := r.PathValue("td"), f.Get("subject_token")
	if subject == "" {
		return oauthError(w, http.StatusBadRequest, "invalid_request", "subject_token is required")
	}
	var cred service.Credential
	switch f.Get("subject_token_type") {
	case TokenTypeJWT, TokenTypeIDToken, TokenTypeAccessToken:
		// A JWT the broker itself issued continues its session; any other
		// JWT is attestation evidence.
		if c, err := jwtsvid.ParseInsecure(subject); err == nil && c.Issuer == a.b.Issuer(td) {
			cred.SVID = subject
		} else {
			cred.OIDCToken = subject
		}
	case TokenTypeJoinToken:
		cred.JoinToken = subject
	default:
		return oauthError(w, http.StatusBadRequest, "invalid_request", "unsupported subject_token_type")
	}
	audience := append(f["audience"], f["resource"]...)
	issued, err := a.b.MintJWT(r.Context(), service.MintJWTRequest{TrustDomain: td, Credential: cred, Audience: audience,
		Scopes: strings.Fields(f.Get("scope")), SPIFFEID: f.Get("spiffe_id")})
	if err != nil {
		return a.oauthFailure(w, err)
	}
	resp := map[string]any{
		"access_token":      issued.Token,
		"issued_token_type": TokenTypeJWT,
		"token_type":        "Bearer",
		"expires_in":        int64(time.Until(issued.Claims.Expiry) / time.Second),
	}
	if len(issued.Claims.Scopes) > 0 {
		resp["scope"] = strings.Join(issued.Claims.Scopes, " ")
	}
	if err := writeJSON(w, http.StatusOK, resp); err != nil {
		return fmt.Errorf("write token response: %w", err)
	}
	return nil
}
