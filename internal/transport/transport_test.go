package transport_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1/brokerv1connect"
	"github.com/Prasad-maker/spiffebroker/internal/testenv"
	"github.com/Prasad-maker/spiffebroker/internal/transport"
	"github.com/Prasad-maker/spiffebroker/pkg/bundle"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

type clients struct {
	workload brokerv1connect.WorkloadServiceClient
	trust    brokerv1connect.TrustServiceClient
	admin    brokerv1connect.AdminServiceClient
}

func newClients(env *testenv.Env, opts ...connect.ClientOption) clients {
	hc := env.HTTPClient()
	return clients{
		workload: brokerv1connect.NewWorkloadServiceClient(hc, env.URL, opts...),
		trust:    brokerv1connect.NewTrustServiceClient(hc, env.URL, opts...),
		admin:    brokerv1connect.NewAdminServiceClient(hc, env.URL, opts...),
	}
}

func mint(t *testing.T, c clients, cred *brokerv1.Credential, audience []string, scopes ...string) *brokerv1.JWTSVID {
	t.Helper()
	resp, err := c.workload.MintJWTSVID(context.Background(), connect.NewRequest(&brokerv1.MintJWTSVIDRequest{
		TrustDomain: testenv.TrustDomain, Credential: cred, Audience: audience, Scopes: scopes}))
	if err != nil {
		t.Fatalf("MintJWTSVID: %v", err)
	}
	if resp.Header().Get(transport.RequestIDHeader) == "" {
		t.Error("response has no request ID")
	}
	return resp.Msg.GetSvid()
}

func oidc(token string) *brokerv1.Credential {
	return &brokerv1.Credential{Kind: &brokerv1.Credential_OidcToken{OidcToken: token}}
}

func svid(token string) *brokerv1.Credential {
	return &brokerv1.Credential{Kind: &brokerv1.Credential_Svid{Svid: token}}
}

func wantCode(t *testing.T, err error, code connect.Code, reason string) {
	t.Helper()
	if connect.CodeOf(err) != code || transport.Reason(err) != reason {
		t.Fatalf("err = %v (reason %q), want %v with reason %q", err, transport.Reason(err), code, reason)
	}
}

func TestAllProtocolsEndToEnd(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	for name, opts := range map[string][]connect.ClientOption{
		"connect":  nil,
		"grpc":     {connect.WithGRPC()},
		"grpc-web": {connect.WithGRPCWeb()},
	} {
		t.Run(name, func(t *testing.T) {
			c := newClients(env, opts...)
			broker := mint(t, c, oidc(env.WorkloadToken(t)), []string{testenv.BrokerAudience})
			if broker.GetSpiffeId() != testenv.WorkloadID || broker.GetSessionId() == "" || broker.GetExpiresAt() == nil {
				t.Fatalf("SVID = %+v", broker)
			}
			ledger := mint(t, c, svid(broker.GetToken()), []string{"ledger-api"}, "ledger:write")

			v, err := c.trust.ValidateJWTSVID(ctx, connect.NewRequest(&brokerv1.ValidateJWTSVIDRequest{Token: ledger.GetToken(),
				Audience: "ledger-api", TrustDomain: testenv.TrustDomain, RequiredScopes: []string{"ledger:write"}}))
			if err != nil || v.Msg.GetSpiffeId() != testenv.WorkloadID || v.Msg.GetSessionId() != broker.GetSessionId() {
				t.Fatalf("ValidateJWTSVID = %+v, %v", v, err)
			}
			_, err = c.workload.MintJWTSVID(ctx, connect.NewRequest(&brokerv1.MintJWTSVIDRequest{TrustDomain: testenv.TrustDomain,
				Credential: svid(broker.GetToken()), Audience: []string{"ledger-api"}, Scopes: []string{"ledger:admin"}}))
			wantCode(t, err, connect.CodePermissionDenied, "scope_not_granted")
			_, err = c.trust.ValidateJWTSVID(ctx, connect.NewRequest(&brokerv1.ValidateJWTSVIDRequest{Token: ledger.GetToken(), Audience: "payroll"}))
			wantCode(t, err, connect.CodeUnauthenticated, "audience_mismatch")

			renewed, err := c.workload.RenewJWTSVID(ctx, connect.NewRequest(&brokerv1.RenewJWTSVIDRequest{Svid: broker.GetToken()}))
			if err != nil || renewed.Msg.GetSvid().GetSessionId() != broker.GetSessionId() {
				t.Fatalf("RenewJWTSVID = %+v, %v", renewed, err)
			}
			_, err = c.workload.RenewJWTSVID(ctx, connect.NewRequest(&brokerv1.RenewJWTSVIDRequest{Svid: broker.GetToken()}))
			wantCode(t, err, connect.CodeUnauthenticated, "token_replayed")

			b, err := c.trust.GetBundle(ctx, connect.NewRequest(&brokerv1.GetBundleRequest{TrustDomain: testenv.TrustDomain}))
			if err != nil || len(b.Msg.GetJwtAuthorities()) == 0 || len(b.Msg.GetX509Authorities()) == 0 {
				t.Fatalf("GetBundle = %+v, %v", b, err)
			}
			if _, err := x509.ParseCertificate(b.Msg.GetX509Authorities()[0]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGRPCGoClientInterop(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	conn, err := grpc.NewClient(strings.TrimPrefix(env.URL, "https://"), grpc.WithTransportCredentials(credentials.NewTLS(env.TLSConfig())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// A stock grpc-go client, no Connect code involved.
	var resp brokerv1.MintJWTSVIDResponse
	err = conn.Invoke(ctx, brokerv1connect.WorkloadServiceMintJWTSVIDProcedure, &brokerv1.MintJWTSVIDRequest{
		TrustDomain: testenv.TrustDomain, Credential: oidc(env.WorkloadToken(t)), Audience: []string{"ledger-api"}}, &resp)
	if err != nil || resp.GetSvid().GetSpiffeId() != testenv.WorkloadID {
		t.Fatalf("Invoke = %+v, %v", resp.GetSvid(), err)
	}
	err = conn.Invoke(ctx, brokerv1connect.WorkloadServiceMintJWTSVIDProcedure, &brokerv1.MintJWTSVIDRequest{
		TrustDomain: testenv.TrustDomain, Credential: oidc(env.WorkloadToken(t)), Audience: []string{"payroll-api"}}, &resp)
	st, _ := status.FromError(err)
	var reason string
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			reason = info.GetReason()
		}
	}
	if st.Code() != codes.PermissionDenied || reason != "audience_not_granted" {
		t.Fatalf("gRPC status = %v, reason %q", st, reason)
	}
	health, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || health.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("health = %v, %v", health, err)
	}
}

func TestAdminAuthentication(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	c := newClients(env)
	list := func(token, td string) error {
		req := connect.NewRequest(&brokerv1.ListEntriesRequest{TrustDomain: td})
		if token != "" {
			req.Header().Set("Authorization", "Bearer "+token)
		}
		_, err := c.admin.ListEntries(ctx, req)
		return err
	}
	wantCode(t, list("", testenv.TrustDomain), connect.CodeUnauthenticated, "token_required")
	wantCode(t, list("guess", testenv.TrustDomain), connect.CodeUnauthenticated, "invalid_token")
	if err := list(testenv.PlatformToken, testenv.TrustDomain); err != nil {
		t.Fatal(err)
	}

	// Create a second tenant as the platform administrator.
	req := connect.NewRequest(&brokerv1.CreateTenantRequest{Name: "Globex", TrustDomain: "globex.test"})
	req.Header().Set("Authorization", "Bearer "+testenv.PlatformToken)
	if _, err := c.admin.CreateTenant(ctx, req); err != nil {
		t.Fatal(err)
	}

	// A tenant administrator authenticates with a broker JWT-SVID.
	admin := mint(t, c, oidc(env.AdminToken(t)), []string{testenv.BrokerAudience}, testenv.AdminScopes...).GetToken()
	if err := list(admin, testenv.TrustDomain); err != nil {
		t.Fatalf("tenant admin: %v", err)
	}
	wantCode(t, list(admin, "globex.test"), connect.CodePermissionDenied, "cross_tenant_request")
	tr := connect.NewRequest(&brokerv1.ListTenantsRequest{})
	tr.Header().Set("Authorization", "Bearer "+admin)
	_, err := c.admin.ListTenants(ctx, tr)
	wantCode(t, err, connect.CodePermissionDenied, "platform_admin_required")
	// A workload SVID with no admin scopes reads nothing.
	workload := mint(t, c, oidc(env.WorkloadToken(t)), []string{testenv.BrokerAudience}).GetToken()
	wantCode(t, list(workload, testenv.TrustDomain), connect.CodePermissionDenied, "missing_scope")

	// Validation errors carry field violations.
	er := connect.NewRequest(&brokerv1.CreateEntryRequest{TrustDomain: testenv.TrustDomain, Entry: &brokerv1.Entry{SpiffeId: "spiffe://globex.test/x"}})
	er.Header().Set("Authorization", "Bearer "+admin)
	_, err = c.admin.CreateEntry(ctx, er)
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeInvalidArgument {
		t.Fatalf("CreateEntry = %v", err)
	}
	found := false
	for _, d := range ce.Details() {
		if v, err := d.Value(); err == nil {
			if br, ok := v.(*errdetails.BadRequest); ok && len(br.GetFieldViolations()) > 0 && br.GetFieldViolations()[0].GetField() == "spiffe_id" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("no field violation for spiffe_id")
	}
}

func TestWatchRevocations(t *testing.T) {
	env := testenv.New(t)
	c := newClients(env, connect.WithGRPC())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	victim := mint(t, c, oidc(env.WorkloadToken(t)), []string{"ledger-api"})

	stream, err := c.trust.WatchRevocations(ctx, connect.NewRequest(&brokerv1.WatchRevocationsRequest{TrustDomain: testenv.TrustDomain}))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if !stream.Receive() || stream.Msg().GetSyncedAt() == nil || stream.Msg().GetServerTime() == nil {
		t.Fatalf("no initial message: %v", stream.Err())
	}
	req := connect.NewRequest(&brokerv1.RevokeRequest{TrustDomain: testenv.TrustDomain,
		Target: &brokerv1.RevokeRequest_SvidId{SvidId: victim.GetId()}, Reason: "test"})
	req.Header().Set("Authorization", "Bearer "+testenv.PlatformToken)
	began := time.Now()
	if _, err := c.admin.Revoke(ctx, req); err != nil {
		t.Fatal(err)
	}
	for stream.Receive() {
		for _, r := range stream.Msg().GetRevocations() {
			if r.GetValue() == victim.GetId() && r.GetKind() == brokerv1.RevocationKind_REVOCATION_KIND_SVID {
				t.Logf("revocation streamed %s after it was created", time.Since(began))
				return
			}
		}
	}
	t.Fatalf("stream ended without the revocation: %v", stream.Err())
}

func TestPlainHTTPJSON(t *testing.T) {
	env := testenv.New(t)
	resp, err := env.HTTPClient().Post(env.URL+brokerv1connect.TrustServiceGetBundleProcedure, "application/json",
		strings.NewReader(`{"trustDomain":"acme.test"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, %v", resp.StatusCode, err)
	}
	if body["trustDomain"] != "acme.test" || body["jwtAuthorities"] == nil || resp.Header.Get(transport.RequestIDHeader) == "" {
		t.Fatalf("body = %v", body)
	}
}

func postForm(t *testing.T, env *testenv.Env, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, err := env.HTTPClient().PostForm(env.URL+"/td/acme.test/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("token response is cacheable")
	}
	return resp.StatusCode, body
}

func getJSON(t *testing.T, env *testenv.Env, path string, v any) int {
	t.Helper()
	resp, err := env.HTTPClient().Get(env.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func TestOIDCDiscoveryAndTokenExchange(t *testing.T) {
	env := testenv.New(t)
	issuer := env.URL + "/td/acme.test"

	var disco map[string]any
	if code := getJSON(t, env, "/td/acme.test/.well-known/openid-configuration", &disco); code != http.StatusOK || disco["issuer"] != issuer {
		t.Fatalf("discovery %d: %v", code, disco)
	}

	status, body := postForm(t, env, url.Values{
		"grant_type": {transport.GrantTypeTokenExchange}, "subject_token": {env.WorkloadToken(t)},
		"subject_token_type": {transport.TokenTypeJWT}, "audience": {"ledger-api"}, "scope": {"ledger:read"},
	})
	if status != http.StatusOK || body["issued_token_type"] != transport.TokenTypeJWT || body["token_type"] != "Bearer" || body["scope"] != "ledger:read" {
		t.Fatalf("token exchange %d: %v", status, body)
	}
	token := body["access_token"].(string)

	// A generic OIDC relying party verifies it with nothing but the JWKS
	// the discovery document points to.
	var set jose.JSONWebKeySet
	if code := getJSON(t, env, strings.TrimPrefix(disco["jwks_uri"].(string), env.URL), &set); code != http.StatusOK {
		t.Fatalf("jwks %d", code)
	}
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(parsed.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatalf("kid %q not in the JWKS", parsed.Headers[0].KeyID)
	}
	var claims jwt.Claims
	if err := parsed.Claims(keys[0].Key, &claims); err != nil {
		t.Fatal(err)
	}
	if err := claims.Validate(jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{"ledger-api"}, Subject: testenv.WorkloadID, Time: time.Now()}); err != nil {
		t.Fatalf("standard OIDC validation: %v", err)
	}

	for name, tc := range map[string]struct {
		form url.Values
		want string
	}{
		"wrong grant":        {url.Values{"grant_type": {"client_credentials"}}, "unsupported_grant_type"},
		"no subject token":   {url.Values{"grant_type": {transport.GrantTypeTokenExchange}, "subject_token_type": {transport.TokenTypeJWT}}, "invalid_request"},
		"scope not granted":  {url.Values{"grant_type": {transport.GrantTypeTokenExchange}, "subject_token": {token}, "subject_token_type": {transport.TokenTypeJWT}, "audience": {"ledger-api"}, "scope": {"ledger:admin"}}, "invalid_grant"},
		"forged attestation": {url.Values{"grant_type": {transport.GrantTypeTokenExchange}, "subject_token": {"a.b.c"}, "subject_token_type": {transport.TokenTypeJWT}, "audience": {"ledger-api"}}, "invalid_grant"},
		"audience not granted": {url.Values{"grant_type": {transport.GrantTypeTokenExchange}, "subject_token": {env.WorkloadToken(t)},
			"subject_token_type": {transport.TokenTypeJWT}, "audience": {"payroll-api"}}, "invalid_target"},
		"scope not granted to the workload": {url.Values{"grant_type": {transport.GrantTypeTokenExchange}, "subject_token": {env.WorkloadToken(t)},
			"subject_token_type": {transport.TokenTypeJWT}, "audience": {"ledger-api"}, "scope": {"ledger:admin"}}, "invalid_scope"},
	} {
		t.Run(name, func(t *testing.T) {
			status, body := postForm(t, env, tc.form)
			if status != http.StatusBadRequest || body["error"] != tc.want {
				t.Fatalf("%d %v, want 400 %s", status, body, tc.want)
			}
		})
	}

	resp, err := env.HTTPClient().Get(env.URL + "/td/acme.test/bundle")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	b, err := bundle.ParseSPIFFE(spiffeid.RequireTrustDomain("acme.test"), raw)
	if err != nil || len(b.X509Authorities) != 1 || len(b.JWTAuthorities) != 1 || !strings.Contains(resp.Header.Get("Cache-Control"), "max-age") {
		t.Fatalf("bundle = %+v, %v", b, err)
	}
	if code := getJSON(t, env, "/td/unknown.test/jwks", nil); code != http.StatusNotFound {
		t.Fatalf("unknown trust domain: %d", code)
	}
}

func TestAdminEndpoints(t *testing.T) {
	env := testenv.New(t)
	mint(t, newClients(env), oidc(env.WorkloadToken(t)), []string{"ledger-api"})
	get := func(path string) (int, string) {
		resp, err := http.Get(env.Admin.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Fatalf("healthz %d", code)
	}
	if code, body := get("/readyz"); code != http.StatusOK {
		t.Fatalf("readyz %d: %s", code, body)
	}
	_, metrics := get("/metrics")
	for _, want := range []string{
		`spiffebroker_svids_issued_total{kind="jwt",method="kubernetes"} 1`,
		`spiffebroker_rpc_requests_total{code="ok",procedure="/spiffebroker.v1.WorkloadService/MintJWTSVID"} 1`,
		"spiffebroker_revocation_syncs_total",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	lines := strings.Split(metrics, "\n")
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "go_goroutines") }) {
		t.Error("no runtime metrics")
	}
}
