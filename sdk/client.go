// Package sdk is the SpiffeBroker client SDK.
//
//   - Client calls the broker's services (gRPC or Connect protocol).
//   - Source keeps a workload's identity current: it attests, renews its
//     broker JWT-SVID before expiry, exchanges it for audience-scoped
//     tokens, rotates X.509-SVIDs, re-attests when its session is revoked,
//     and provides mTLS configurations that always present the current
//     certificate.
//   - Validator lets a relying party validate JWT-SVIDs locally, against
//     cached trust bundles and a streamed revocation feed, failing closed
//     when that data is stale.
package sdk

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/durationpb"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1/brokerv1connect"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// BrokerAudience is the default audience of broker JWT-SVIDs.
const BrokerAudience = "spiffebroker"

// Client calls a broker.
type Client struct {
	Workload brokerv1connect.WorkloadServiceClient
	Trust    brokerv1connect.TrustServiceClient
	Admin    brokerv1connect.AdminServiceClient
	audience string
}

type options struct {
	httpClient  *http.Client
	connectOpts []connect.ClientOption
	adminToken  func(context.Context) (string, error)
	audience    string
}

// Option configures a Client.
type Option func(*options)

// WithHTTPClient sets the HTTP client; it must speak HTTP/2 for the gRPC
// protocol (the default client does over TLS).
func WithHTTPClient(c *http.Client) Option { return func(o *options) { o.httpClient = c } }

// WithGRPC uses the gRPC protocol instead of Connect.
func WithGRPC() Option {
	return func(o *options) { o.connectOpts = append(o.connectOpts, connect.WithGRPC()) }
}

// WithAdminToken authenticates AdminService calls with a static bearer
// token: the platform administrator token or a broker JWT-SVID.
func WithAdminToken(token string) Option {
	return WithAdminTokenSource(func(context.Context) (string, error) { return token, nil })
}

// WithAdminTokenSource authenticates AdminService calls with a token
// obtained per call, such as Source.BrokerSVID.
func WithAdminTokenSource(fn func(context.Context) (string, error)) Option {
	return func(o *options) { o.adminToken = fn }
}

// WithBrokerAudience overrides the broker's audience.
func WithBrokerAudience(aud string) Option { return func(o *options) { o.audience = aud } }

// New returns a client for the broker at baseURL.
func New(baseURL string, opts ...Option) *Client {
	o := options{httpClient: http.DefaultClient, audience: BrokerAudience}
	for _, f := range opts {
		f(&o)
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	adminOpts := o.connectOpts
	if o.adminToken != nil {
		adminOpts = append(append([]connect.ClientOption(nil), o.connectOpts...), connect.WithInterceptors(bearer(o.adminToken)))
	}
	return &Client{
		Workload: brokerv1connect.NewWorkloadServiceClient(o.httpClient, baseURL, o.connectOpts...),
		Trust:    brokerv1connect.NewTrustServiceClient(o.httpClient, baseURL, o.connectOpts...),
		Admin:    brokerv1connect.NewAdminServiceClient(o.httpClient, baseURL, adminOpts...),
		audience: o.audience,
	}
}

func bearer(token func(context.Context) (string, error)) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			t, err := token(ctx)
			if err != nil {
				return nil, err
			}
			req.Header().Set("Authorization", "Bearer "+t)
			return next(ctx, req)
		}
	}
}

// Credential authenticates a workload; set exactly one field.
type Credential struct {
	// OIDCToken is attestation evidence such as a Kubernetes projected
	// service account token.
	OIDCToken string
	JoinToken string
	// SVID is a broker JWT-SVID.
	SVID string
}

func (c Credential) proto() *brokerv1.Credential {
	switch {
	case c.OIDCToken != "":
		return &brokerv1.Credential{Kind: &brokerv1.Credential_OidcToken{OidcToken: c.OIDCToken}}
	case c.JoinToken != "":
		return &brokerv1.Credential{Kind: &brokerv1.Credential_JoinToken{JoinToken: c.JoinToken}}
	case c.SVID != "":
		return &brokerv1.Credential{Kind: &brokerv1.Credential_Svid{Svid: c.SVID}}
	}
	return nil
}

// JWTSVID is a JWT-SVID and its claims.
type JWTSVID struct {
	Token     string
	SPIFFEID  spiffeid.ID
	Audience  []string
	Scopes    []string
	ID        string
	SessionID string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func jwtSVIDOf(p *brokerv1.JWTSVID) (JWTSVID, error) {
	id, err := spiffeid.FromString(p.GetSpiffeId())
	if err != nil {
		return JWTSVID{}, err
	}
	return JWTSVID{Token: p.GetToken(), SPIFFEID: id, Audience: p.GetAudience(), Scopes: p.GetScopes(), ID: p.GetId(),
		SessionID: p.GetSessionId(), IssuedAt: p.GetIssuedAt().AsTime(), ExpiresAt: p.GetExpiresAt().AsTime()}, nil
}

// X509SVID is an X.509-SVID and its private key.
type X509SVID struct {
	ID           spiffeid.ID
	Certificates []*x509.Certificate
	PrivateKey   crypto.Signer
	Serial       string
	SessionID    string
}

// TLSCertificate returns the SVID for a tls.Config.
func (s *X509SVID) TLSCertificate() *tls.Certificate {
	c := &tls.Certificate{PrivateKey: s.PrivateKey, Leaf: s.Certificates[0]}
	for _, cert := range s.Certificates {
		c.Certificate = append(c.Certificate, cert.Raw)
	}
	return c
}

// MintJWT obtains a JWT-SVID.
func (c *Client) MintJWT(ctx context.Context, trustDomain string, cred Credential, audience []string, scopes ...string) (JWTSVID, error) {
	return c.MintJWTWithTTL(ctx, trustDomain, cred, 0, audience, scopes...)
}

// MintJWTWithTTL obtains a JWT-SVID with at most the given lifetime.
func (c *Client) MintJWTWithTTL(ctx context.Context, trustDomain string, cred Credential, ttl time.Duration, audience []string, scopes ...string) (JWTSVID, error) {
	req := &brokerv1.MintJWTSVIDRequest{TrustDomain: trustDomain, Credential: cred.proto(), Audience: audience, Scopes: scopes}
	if ttl > 0 {
		req.Ttl = durationpb.New(ttl)
	}
	resp, err := c.Workload.MintJWTSVID(ctx, connect.NewRequest(req))
	if err != nil {
		return JWTSVID{}, err
	}
	return jwtSVIDOf(resp.Msg.GetSvid())
}

// RenewJWT renews a broker JWT-SVID. Each SVID renews at most once.
func (c *Client) RenewJWT(ctx context.Context, svid string) (JWTSVID, error) {
	resp, err := c.Workload.RenewJWTSVID(ctx, connect.NewRequest(&brokerv1.RenewJWTSVIDRequest{Svid: svid}))
	if err != nil {
		return JWTSVID{}, err
	}
	return jwtSVIDOf(resp.Msg.GetSvid())
}

// MintX509 obtains an X.509-SVID for the key in the DER CSR.
func (c *Client) MintX509(ctx context.Context, trustDomain string, cred Credential, csr []byte, ttl time.Duration) (*brokerv1.MintX509SVIDResponse, error) {
	req := &brokerv1.MintX509SVIDRequest{TrustDomain: trustDomain, Credential: cred.proto(), Csr: csr}
	if ttl > 0 {
		req.Ttl = durationpb.New(ttl)
	}
	resp, err := c.Workload.MintX509SVID(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// Validate asks the broker to validate a JWT-SVID. Validator does the same
// locally, without a round trip per token.
func (c *Client) Validate(ctx context.Context, token, audience, trustDomain string, requiredScopes ...string) (*brokerv1.ValidateJWTSVIDResponse, error) {
	resp, err := c.Trust.ValidateJWTSVID(ctx, connect.NewRequest(&brokerv1.ValidateJWTSVIDRequest{
		Token: token, Audience: audience, TrustDomain: trustDomain, RequiredScopes: requiredScopes}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// ErrorDomain is the domain of the broker's ErrorInfo error details.
const ErrorDomain = "spiffebroker.dev"

// Reason returns the broker's machine-readable reason for an error, such as
// "expired", "revoked", "token_replayed" or "scope_not_granted"; "" if it
// has none.
func Reason(err error) string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return ""
	}
	for _, d := range ce.Details() {
		if v, err := d.Value(); err == nil {
			if info, ok := v.(*errdetails.ErrorInfo); ok && info.GetDomain() == ErrorDomain {
				return info.GetReason()
			}
		}
	}
	return ""
}

// needsAttestation reports whether err means the current session is over:
// revoked, replayed, expired or deregistered. Attesting again is the only
// way forward. Policy refusals (PermissionDenied) are final.
func needsAttestation(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated, connect.CodeFailedPrecondition:
		return true
	}
	return false
}
