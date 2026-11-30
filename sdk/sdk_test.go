package sdk_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/testenv"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
	"github.com/Prasad-maker/spiffebroker/sdk"
)

var platform = domain.Principal{Platform: true}

func client(env *testenv.Env, opts ...sdk.Option) *sdk.Client {
	return sdk.New(env.URL, append([]sdk.Option{sdk.WithHTTPClient(env.HTTPClient())}, opts...)...)
}

// tokenFile writes a projected service account token, as the kubelet would.
func tokenFile(t *testing.T, env *testenv.Env, ns, sa string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(env.Cluster.Token(t, ns, sa)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newSource(t *testing.T, env *testenv.Env, ns, sa string, x509 bool, renewAt float64) *sdk.Source {
	t.Helper()
	src, err := sdk.NewSource(context.Background(), sdk.SourceConfig{Client: client(env), TrustDomain: testenv.TrustDomain,
		Attestor: sdk.KubernetesAttestor(tokenFile(t, env, ns, sa)), X509: x509, RenewAt: renewAt})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = src.Close() })
	return src
}

func revoke(t *testing.T, env *testenv.Env, req *brokerv1.RevokeRequest) {
	t.Helper()
	req.TrustDomain = testenv.TrustDomain
	if _, err := client(env, sdk.WithAdminToken(testenv.PlatformToken)).Admin.Revoke(context.Background(), connect.NewRequest(req)); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSourceIssuesAndCachesSVIDs(t *testing.T) {
	env := testenv.New(t)
	src := newSource(t, env, "payments", "api", true, 0)
	broker, err := src.BrokerSVID()
	if err != nil || broker.SPIFFEID.String() != testenv.WorkloadID || src.SPIFFEID() != broker.SPIFFEID {
		t.Fatalf("BrokerSVID = %+v, %v", broker, err)
	}

	// Concurrent callers share one exchange, and later calls hit the cache.
	ctx := context.Background()
	var wg sync.WaitGroup
	ids := make(chan string, 16)
	for range 16 {
		wg.Go(func() {
			tok, err := src.JWTSVID(ctx, "ledger-api", "ledger:read")
			if err != nil {
				t.Error(err)
				return
			}
			ids <- tok.ID
		})
	}
	wg.Wait()
	close(ids)
	first := ""
	for id := range ids {
		if first == "" {
			first = id
		}
		if id != first {
			t.Fatal("concurrent requests minted several tokens")
		}
	}
	again, _ := src.JWTSVID(ctx, "ledger-api", "ledger:read")
	if again.ID != first || again.SessionID != broker.SessionID {
		t.Fatal("cached token not reused")
	}
	if _, err := src.JWTSVID(ctx, "ledger-api", "ledger:admin"); connect.CodeOf(err) != connect.CodePermissionDenied || sdk.Reason(err) != "scope_not_granted" {
		t.Fatalf("ungranted scope: %v (%s)", err, sdk.Reason(err))
	}

	svid, err := src.X509SVID()
	if err != nil {
		t.Fatal(err)
	}
	if id, err := x509svid.Verify(svid.Certificates, spiffeid.RequireTrustDomain(testenv.TrustDomain), src.X509Authorities(), time.Now()); err != nil || id != svid.ID {
		t.Fatalf("X.509-SVID: %s %v", id, err)
	}
}

func TestSourceRenewsInTheBackground(t *testing.T) {
	env := testenv.New(t)
	if _, err := env.Broker.CreateEntry(context.Background(), platform, testenv.TrustDomain, service.EntryInput{
		SPIFFEID: "spiffe://acme.test/ns/batch/sa/short", TrustSource: "prod", Selectors: []string{"k8s:ns:batch", "k8s:sa:short"},
		Grants: []domain.Grant{{Audience: "ledger-api"}}, JWTTTL: 30 * time.Second, X509TTL: 30 * time.Second}); err != nil {
		t.Fatal(err)
	}
	// Renew at 2% of the 30s lifetime: every 600ms.
	src := newSource(t, env, "batch", "short", true, 0.02)
	first, _ := src.BrokerSVID()
	cert, _ := src.X509SVID()
	eventually(t, 10*time.Second, "two renewals", func() bool {
		b, _ := src.BrokerSVID()
		c, _ := src.X509SVID()
		return b.ID != first.ID && c.Serial != cert.Serial
	})
	renewed, _ := src.BrokerSVID()
	if renewed.SessionID != first.SessionID {
		t.Fatal("renewal started a new session instead of continuing it")
	}
	// The old SVID was renewed, so presenting it again counts as a replay.
	_, err := client(env).RenewJWT(context.Background(), first.Token)
	if sdk.Reason(err) != "token_replayed" && sdk.Reason(err) != "expired" {
		t.Fatalf("replaying a renewed SVID: %v", err)
	}
}

func TestSourceAttestsAgainAfterRevocation(t *testing.T) {
	env := testenv.New(t)
	src := newSource(t, env, "payments", "api", false, 0)
	before, _ := src.BrokerSVID()
	revoke(t, env, &brokerv1.RevokeRequest{Target: &brokerv1.RevokeRequest_SessionId{SessionId: before.SessionID}, Reason: "test"})

	// The next exchange finds the session revoked, attests again and retries.
	tok, err := src.JWTSVID(context.Background(), "ledger-api")
	if err != nil {
		t.Fatalf("JWTSVID after revocation: %v", err)
	}
	after, _ := src.BrokerSVID()
	if after.SessionID == before.SessionID || tok.SessionID != after.SessionID {
		t.Fatalf("no new session: before %s, after %s, token %s", before.SessionID, after.SessionID, tok.SessionID)
	}
}

func TestJoinTokenSourceCannotAttestTwice(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	e, err := env.Broker.CreateEntry(ctx, platform, testenv.TrustDomain, service.EntryInput{
		SPIFFEID: "spiffe://acme.test/edge/device-1", Grants: []domain.Grant{{Audience: "telemetry"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := env.Broker.CreateJoinToken(ctx, platform, testenv.TrustDomain, e.ID.String(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	src, err := sdk.NewSource(ctx, sdk.SourceConfig{Client: client(env), TrustDomain: testenv.TrustDomain, Attestor: sdk.JoinTokenAttestor(secret)})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	b, _ := src.BrokerSVID()
	revoke(t, env, &brokerv1.RevokeRequest{Target: &brokerv1.RevokeRequest_SessionId{SessionId: b.SessionID}})
	if _, err := src.JWTSVID(ctx, "telemetry"); !errors.Is(err, sdk.ErrAttestationExhausted) {
		t.Fatalf("err = %v, want ErrAttestationExhausted", err)
	}
}

func TestValidatorValidatesLocallyAndFollowsRevocations(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	v, err := sdk.NewValidator(ctx, sdk.ValidatorConfig{Client: client(env, sdk.WithGRPC()), TrustDomains: []string{testenv.TrustDomain},
		MaxStaleness: 2 * time.Second, MinBundleRefresh: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	src := newSource(t, env, "payments", "api", false, 0)
	tok, err := src.JWTSVID(ctx, "ledger-api", "ledger:write")
	if err != nil {
		t.Fatal(err)
	}
	c, err := v.Validate(ctx, tok.Token, "ledger-api", "ledger:write")
	if err != nil || c.SPIFFEID.String() != testenv.WorkloadID {
		t.Fatalf("Validate = %+v, %v", c, err)
	}
	if _, err := v.Validate(ctx, tok.Token, "ledger-api", "ledger:admin"); !errors.Is(err, sdk.ErrInsufficientScope) {
		t.Fatalf("missing scope: %v", err)
	}
	if _, err := v.Validate(ctx, tok.Token, "payroll"); !errors.Is(err, jwtsvid.ErrAudience) {
		t.Fatalf("wrong audience: %v", err)
	}

	revoke(t, env, &brokerv1.RevokeRequest{Target: &brokerv1.RevokeRequest_SvidId{SvidId: tok.ID}})
	began := time.Now()
	eventually(t, 2*time.Second, "the revocation reaching the validator", func() bool {
		_, err := v.Validate(ctx, tok.Token, "ledger-api")
		return errors.Is(err, jwtsvid.ErrRevoked)
	})
	t.Logf("revocation reached the SDK validator in %s", time.Since(began))

	// After an emergency rotation, new tokens carry an unknown key ID; the
	// validator fetches the new bundle on demand.
	admin := client(env, sdk.WithAdminToken(testenv.PlatformToken))
	if _, err := admin.Admin.RotateKeys(ctx, connect.NewRequest(&brokerv1.RotateKeysRequest{TrustDomain: testenv.TrustDomain,
		Kind: brokerv1.KeyKind_KEY_KIND_JWT, Emergency: true, Reason: "test"})); err != nil {
		t.Fatal(err)
	}
	fresh, err := src.JWTSVID(ctx, "audit")
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("ungranted audience: %v", err)
	}
	fresh, err = src.JWTSVID(ctx, "ledger-api", "ledger:read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(ctx, fresh.Token, "ledger-api"); err != nil {
		t.Fatalf("token signed with the rotated key: %v", err)
	}
}

func TestValidatorFailsClosedWhenTheBrokerFallsBehind(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	v, err := sdk.NewValidator(ctx, sdk.ValidatorConfig{Client: client(env), TrustDomains: []string{testenv.TrustDomain}, MaxStaleness: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	tok, err := client(env).MintJWT(ctx, testenv.TrustDomain, sdk.Credential{OIDCToken: env.WorkloadToken(t)}, []string{"ledger-api"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(ctx, tok.Token, "ledger-api"); err != nil {
		t.Fatal(err)
	}
	// The broker loses its database. Its heartbeats keep arriving, but they
	// report ever older data, and the validator stops trusting it.
	env.Store.SetUnavailable(true)
	eventually(t, 5*time.Second, "validation failing closed", func() bool {
		_, err := v.Validate(ctx, tok.Token, "ledger-api")
		return errors.Is(err, jwtsvid.ErrRevocationUnavailable)
	})
	env.Store.SetUnavailable(false)
	eventually(t, 5*time.Second, "recovery", func() bool {
		_, err := v.Validate(ctx, tok.Token, "ledger-api")
		return err == nil
	})
}

func TestMutualTLS(t *testing.T) {
	env := testenv.New(t)
	ctx := context.Background()
	if _, err := env.Broker.CreateEntry(ctx, platform, testenv.TrustDomain, service.EntryInput{SPIFFEID: "spiffe://acme.test/ns/web/sa/frontend",
		TrustSource: "prod", Selectors: []string{"k8s:ns:web", "k8s:sa:frontend"}}); err != nil {
		t.Fatal(err)
	}
	server := newSource(t, env, "payments", "api", true, 0)
	admin := newSource(t, env, "platform", "admin", true, 0)
	frontend := newSource(t, env, "web", "frontend", true, 0)
	v, err := sdk.NewValidator(ctx, sdk.ValidatorConfig{Client: client(env), TrustDomains: []string{testenv.TrustDomain}})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", server.ServerTLSConfig(sdk.AuthorizeID(admin.SPIFFEID()), sdk.WithRevocationCheck(v)))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := x509svid.IDFromCert(r.TLS.PeerCertificates[0])
		_, _ = io.WriteString(w, id.String())
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	call := func(src *sdk.Source) (string, error) {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: src.ClientTLSConfig(sdk.AuthorizeID(server.SPIFFEID())),
			DialContext: (&net.Dialer{}).DialContext, DisableKeepAlives: true}}
		resp, err := c.Get("https://" + ln.Addr().String())
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	if who, err := call(admin); err != nil || who != testenv.AdminID {
		t.Fatalf("authorized client: %q, %v", who, err)
	}
	if _, err := call(frontend); err == nil {
		t.Fatal("unauthorized SPIFFE ID accepted")
	}

	// Revoking the client's certificate closes the door within moments.
	cert, _ := admin.X509SVID()
	revoke(t, env, &brokerv1.RevokeRequest{Target: &brokerv1.RevokeRequest_SvidId{SvidId: cert.Serial}})
	eventually(t, 2*time.Second, "the revoked certificate being refused", func() bool {
		_, err := call(admin)
		return err != nil
	})
}
