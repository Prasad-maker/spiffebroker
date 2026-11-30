package service_test

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

func storePage() store.PageRequest { return store.PageRequest{Limit: 1000} }

func TestAttestMintAndExchange(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	broker := h.brokerSVID(h.acme)
	c := broker.Claims
	if c.SPIFFEID.String() != "spiffe://acme.test/ns/payments/sa/api" || !slices.Equal(c.Audience, []string{brokerAud}) ||
		c.Issuer != "https://broker.test/td/acme.test" || c.SessionID == "" || c.ID == "" ||
		!c.Expiry.Equal(start.Add(5*time.Minute)) || !c.IssuedAt.Equal(start) {
		t.Fatalf("broker SVID claims = %+v", c)
	}

	// Exchange the broker SVID for a token a ledger service accepts.
	ledger := h.exchange(broker.Token, h.acme, "ledger-api", "ledger:write")
	if ledger.Claims.SessionID != c.SessionID || !slices.Equal(ledger.Claims.Scopes, []string{"ledger:write"}) {
		t.Fatalf("exchanged claims = %+v", ledger.Claims)
	}
	got, err := h.broker.ValidateJWT(ctx, service.ValidateRequest{Token: ledger.Token, Audience: "ledger-api",
		TrustDomain: "acme.test", RequiredScopes: []string{"ledger:write"}})
	if err != nil || got.ID != ledger.Claims.ID {
		t.Fatalf("ValidateJWT = %+v, %v", got, err)
	}
	// The broker SVID is not a ledger token, and vice versa.
	wantErr(t, h.validate(h.broker, broker.Token, "ledger-api"), domain.KindUnauthenticated, "audience_mismatch")
	_, err = h.broker.RenewJWT(ctx, ledger.Token)
	wantErr(t, err, domain.KindUnauthenticated, "audience_mismatch")

	// Every issuance is audited in the same transaction.
	p, err := h.store.ListAuditEvents(ctx, h.acme.tenant.ID, domain.ActionSVIDIssued, storePage())
	if err != nil || len(p.Items) != 2 {
		t.Fatalf("issuance audit events = %d, %v", len(p.Items), err)
	}
	exchanged, attested := p.Items[0], p.Items[1]
	if attested.Actor != "kubernetes:prod/system:serviceaccount:payments:api" || exchanged.Actor != c.SPIFFEID.String() ||
		exchanged.Subject != c.SPIFFEID.String() {
		t.Fatalf("audit actors = %q, %q", attested.Actor, exchanged.Actor)
	}
}

func TestLeastPrivilege(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svid := h.brokerSVID(h.acme).Token
	tests := []struct {
		name       string
		req        service.MintJWTRequest
		kind       domain.ErrorKind
		reason     string
		wantExpiry time.Duration
	}{
		{name: "audience not granted", req: service.MintJWTRequest{Audience: []string{"payroll-api"}}, kind: domain.KindForbidden, reason: "audience_not_granted"},
		{name: "scope not granted", req: service.MintJWTRequest{Audience: []string{"ledger-api"}, Scopes: []string{"ledger:admin"}}, kind: domain.KindForbidden, reason: "scope_not_granted"},
		{name: "scope granted for one audience only", req: service.MintJWTRequest{Audience: []string{"ledger-api", "audit-api"}, Scopes: []string{"ledger:write"}}, kind: domain.KindForbidden, reason: "scope_not_granted"},
		{name: "broker scopes are never implicit", req: service.MintJWTRequest{Audience: []string{brokerAud}, Scopes: []string{domain.ScopeRevoke}}, kind: domain.KindForbidden, reason: "scope_not_granted"},
		{name: "another identity", req: service.MintJWTRequest{Audience: []string{"ledger-api"}, SPIFFEID: "spiffe://acme.test/ns/platform/sa/admin"}, kind: domain.KindForbidden, reason: "spiffe_id_mismatch"},
		{name: "no audience", req: service.MintJWTRequest{}, kind: domain.KindInvalid, reason: "audience_required"},
		{name: "ttl longer than the entry allows is clamped", req: service.MintJWTRequest{Audience: []string{"ledger-api"}, TTL: 2 * time.Hour}, wantExpiry: 5 * time.Minute},
		{name: "shorter ttl is honoured", req: service.MintJWTRequest{Audience: []string{"ledger-api"}, TTL: time.Minute}, wantExpiry: time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.TrustDomain, tt.req.Credential = "acme.test", service.Credential{SVID: svid}
			tok, err := h.broker.MintJWT(ctx, tt.req)
			if tt.reason != "" {
				wantErr(t, err, tt.kind, tt.reason)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := tok.Claims.Expiry.Sub(tok.Claims.IssuedAt); got != tt.wantExpiry {
				t.Fatalf("lifetime = %s, want %s", got, tt.wantExpiry)
			}
		})
	}

	// A workload no entry matches gets nothing.
	_, err := h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test",
		Credential: service.Credential{OIDCToken: h.attest(h.acme, "payments", "batch")}, Audience: []string{brokerAud}})
	wantErr(t, err, domain.KindForbidden, "no_matching_entry")

	// Relying parties can demand scopes.
	ledger := h.exchange(svid, h.acme, "ledger-api", "ledger:read")
	_, err = h.broker.ValidateJWT(ctx, service.ValidateRequest{Token: ledger.Token, Audience: "ledger-api", RequiredScopes: []string{"ledger:write"}})
	wantErr(t, err, domain.KindForbidden, "insufficient_scope")
}

func TestExpiredTokensAndClockSkew(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svid := h.brokerSVID(h.acme)
	ledger := h.exchange(svid.Token, h.acme, "ledger-api")

	// Within the 30s leeway past expiry a token is still accepted...
	h.advance(5*time.Minute + 29*time.Second)
	if err := h.validate(h.broker, ledger.Token, "ledger-api"); err != nil {
		t.Fatalf("token rejected within the clock-skew leeway: %v", err)
	}
	// ...beyond it, it is not, for validation, renewal or exchange.
	h.advance(2 * time.Second)
	wantErr(t, h.validate(h.broker, ledger.Token, "ledger-api"), domain.KindUnauthenticated, "expired")
	_, err := h.broker.RenewJWT(ctx, svid.Token)
	wantErr(t, err, domain.KindUnauthenticated, "expired")
	_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{SVID: svid.Token}, Audience: []string{"ledger-api"}})
	wantErr(t, err, domain.KindUnauthenticated, "expired")

	// An expired attestation token does not attest.
	stale := h.acme.cluster.token(t, h.clock.Now().Add(-20*time.Minute), "payments", "api", "spiffe://acme.test")
	_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{OIDCToken: stale}, Audience: []string{brokerAud}})
	wantErr(t, err, domain.KindUnauthenticated, "attestation_failed")

	// A token from a broker whose clock runs 20s ahead is accepted; 40s is not.
	fresh := h.brokerSVID(h.acme)
	h.clock.Advance(-20 * time.Second)
	if err := h.validate(h.broker, fresh.Token, brokerAud); err != nil {
		t.Fatalf("token from a clock 20s ahead rejected: %v", err)
	}
	h.clock.Advance(-20 * time.Second)
	wantErr(t, h.validate(h.broker, fresh.Token, brokerAud), domain.KindUnauthenticated, "not_yet_valid")
}

func TestSessionBoundsCredentialLifetime(t *testing.T) {
	h := newHarness(t)
	h.entry(platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/ns/jobs/sa/nightly", TrustSource: "prod",
		Selectors: []string{"k8s:ns:jobs", "k8s:sa:nightly"}, Grants: []domain.Grant{{Audience: "ledger-api"}},
		SessionTTL: 2 * time.Minute})
	svid := h.mint(h.broker, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "jobs", "nightly")}, []string{brokerAud})
	if got := svid.Claims.Expiry.Sub(svid.Claims.IssuedAt); got != 2*time.Minute {
		t.Fatalf("lifetime = %s, want the 2m session", got)
	}
	h.advance(90 * time.Second)
	renewed, err := h.broker.RenewJWT(context.Background(), svid.Token)
	if err != nil || !renewed.Claims.Expiry.Equal(start.Add(2*time.Minute)) {
		t.Fatalf("renewal did not stop at the session's end: %+v, %v", renewed, err)
	}
	h.advance(15 * time.Second)
	_, err = h.broker.RenewJWT(context.Background(), renewed.Token)
	wantErr(t, err, domain.KindFailedPrecondition, "session_expiring")
}

func TestRenewalReplayRevokesTheSession(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	t1 := h.brokerSVID(h.acme)
	h.advance(time.Minute)

	t2, err := h.broker.RenewJWT(ctx, t1.Token)
	if err != nil {
		t.Fatal(err)
	}
	if t2.Claims.SessionID != t1.Claims.SessionID || t2.Claims.ID == t1.Claims.ID || !t2.Claims.Expiry.After(t1.Claims.Expiry) {
		t.Fatalf("renewed claims = %+v", t2.Claims)
	}
	ledger := h.exchange(t2.Token, h.acme, "ledger-api")

	// Someone presents t1 again: either it was stolen, or the workload has
	// been cloned. The broker cannot tell which copy is legitimate.
	_, err = h.broker.RenewJWT(ctx, t1.Token)
	wantErr(t, err, domain.KindUnauthenticated, store.ReasonReplayed)

	// Every SVID of the session is now revoked, here and on other replicas.
	for _, tok := range []string{t1.Token, t2.Token} {
		wantErr(t, h.validate(h.broker, tok, brokerAud), domain.KindUnauthenticated, "revoked")
	}
	wantErr(t, h.validate(h.broker, ledger.Token, "ledger-api"), domain.KindUnauthenticated, "revoked")
	_, err = h.broker.RenewJWT(ctx, t2.Token)
	wantErr(t, err, domain.KindUnauthenticated, "revoked")

	actions := h.auditActions(h.acme)
	for _, want := range []string{domain.ActionSVIDRenewed, domain.ActionRenewalReplayed, domain.ActionRevocationCreated} {
		if !slices.Contains(actions, want) {
			t.Errorf("audit log lacks %s: %v", want, actions)
		}
	}

	// The workload recovers by attesting again.
	if err := h.validate(h.broker, h.brokerSVID(h.acme).Token, brokerAud); err != nil {
		t.Fatalf("re-attestation failed: %v", err)
	}
}

func TestConcurrentRenewalsOfOneToken(t *testing.T) {
	h := newHarness(t)
	t1 := h.brokerSVID(h.acme)

	const workers = 8
	var ok atomic.Int32
	var winner atomic.Value
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			tok, err := h.broker.RenewJWT(context.Background(), t1.Token)
			switch {
			case err == nil:
				ok.Add(1)
				winner.Store(tok.Token)
			case domain.IsReason(err, store.ReasonReplayed), domain.IsReason(err, "revoked"), domain.IsReason(err, store.ReasonSessionInactive):
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if ok.Load() > 1 {
		t.Fatalf("%d renewals of one SVID succeeded", ok.Load())
	}
	// Racing renewals are indistinguishable from theft: whoever won, the
	// session is revoked.
	if w, _ := winner.Load().(string); w != "" {
		wantErr(t, h.validate(h.broker, w, brokerAud), domain.KindUnauthenticated, "revoked")
	}
	sid := uuid.MustParse(t1.Claims.SessionID)
	sess, err := h.store.Session(context.Background(), h.acme.tenant.ID, sid)
	if err != nil || sess.RevokedAt.IsZero() {
		t.Fatalf("session not revoked: %+v, %v", sess, err)
	}
}

func TestJoinTokensAreSingleUse(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	device := h.entry(platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/edge/device-7",
		Grants: []domain.Grant{{Audience: "telemetry"}}})
	_, secret, err := h.broker.CreateJoinToken(ctx, platform, "acme.test", device.ID.String(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	first := h.mint(h.broker, h.acme, service.Credential{JoinToken: secret}, []string{brokerAud})
	if first.Claims.SPIFFEID != device.SPIFFEID {
		t.Fatalf("join token minted %s", first.Claims.SPIFFEID)
	}
	_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{JoinToken: secret}, Audience: []string{brokerAud}})
	wantErr(t, err, domain.KindUnauthenticated, store.ReasonReplayed)
	if !slices.Contains(h.auditActions(h.acme), domain.ActionAttestationReplayed) {
		t.Error("the replayed join token was not audited")
	}

	// Concurrent first uses: exactly one wins.
	_, secret, _ = h.broker.CreateJoinToken(ctx, platform, "acme.test", device.ID.String(), 0)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := h.broker.MintJWT(context.Background(), service.MintJWTRequest{TrustDomain: "acme.test",
				Credential: service.Credential{JoinToken: secret}, Audience: []string{brokerAud}}); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d concurrent uses of one join token succeeded", ok.Load())
	}

	_, secret, _ = h.broker.CreateJoinToken(ctx, platform, "acme.test", device.ID.String(), time.Minute)
	h.advance(time.Minute)
	_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{JoinToken: secret}, Audience: []string{brokerAud}})
	wantErr(t, err, domain.KindUnauthenticated, "join_token_expired")
	_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{JoinToken: "sbjt_forged"}, Audience: []string{brokerAud}})
	wantErr(t, err, domain.KindUnauthenticated, "join_token_invalid")

	// Join tokens are only for entries without a trust source.
	_, _, err = h.broker.CreateJoinToken(ctx, platform, "acme.test", h.acme.api.ID.String(), 0)
	wantErr(t, err, domain.KindFailedPrecondition, "not_a_join_token_entry")
}

func TestSingleUseAttestation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ci := newCluster(t, "https://token.actions.example")
	if _, err := h.broker.CreateTrustSource(ctx, platform, "acme.test", domain.TrustSource{Name: "ci", Kind: domain.TrustSourceOIDC,
		Issuer: ci.issuer, JWKS: ci.jwks(t), SelectorClaims: []string{"repository"}, SingleUse: true}); err != nil {
		t.Fatal(err)
	}
	h.entry(platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/ci/deployer", TrustSource: "ci",
		Selectors: []string{"oidc:repository:acme/app"}, Grants: []domain.Grant{{Audience: "deploy-api"}}})
	withJTI := func(c map[string]any) {
		c["sub"], c["repository"], c["jti"] = "repo:acme/app:ref:refs/heads/main", "acme/app", "run-1"
		delete(c, "kubernetes.io")
	}
	tok := ci.token(t, h.clock.Now(), "x", "y", "spiffe://acme.test", withJTI)
	req := service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{OIDCToken: tok}, Audience: []string{"deploy-api"}}
	if _, err := h.broker.MintJWT(ctx, req); err != nil {
		t.Fatal(err)
	}
	_, err := h.broker.MintJWT(ctx, req)
	wantErr(t, err, domain.KindUnauthenticated, store.ReasonReplayed)
}

func TestCrossTenantRequestsAreRefused(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	acmeSVID := h.brokerSVID(h.acme)

	t.Run("an SVID cannot mint in another trust domain", func(t *testing.T) {
		_, err := h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "globex.test", Credential: service.Credential{SVID: acmeSVID.Token}, Audience: []string{"ledger-api"}})
		wantErr(t, err, domain.KindForbidden, "trust_domain_mismatch")
	})
	t.Run("attestation tokens are bound to their trust domain", func(t *testing.T) {
		// globex does not trust acme's cluster...
		tok := h.attest(h.acme, "payments", "api")
		_, err := h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "globex.test", Credential: service.Credential{OIDCToken: tok}, Audience: []string{brokerAud}})
		wantErr(t, err, domain.KindUnauthenticated, "untrusted_issuer")
		// ...and even after it does, tokens minted for acme's audience do not attest to globex.
		if _, err := h.broker.CreateTrustSource(ctx, platform, "globex.test", domain.TrustSource{Name: "shared", Kind: domain.TrustSourceKubernetes,
			Issuer: h.acme.cluster.issuer, JWKS: h.acme.cluster.jwks(t)}); err != nil {
			t.Fatal(err)
		}
		h.entry(platform, "globex.test", service.EntryInput{SPIFFEID: "spiffe://globex.test/shared/api", TrustSource: "shared",
			Selectors: []string{"k8s:ns:payments"}, Grants: []domain.Grant{{Audience: "x"}}})
		_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "globex.test", Credential: service.Credential{OIDCToken: tok}, Audience: []string{brokerAud}})
		wantErr(t, err, domain.KindUnauthenticated, "attestation_failed")
		// A trust source cannot be configured to accept another trust domain's audience.
		_, err = h.broker.CreateTrustSource(ctx, platform, "globex.test", domain.TrustSource{Name: "steal", Kind: domain.TrustSourceKubernetes,
			Issuer: "https://other", JWKS: h.acme.cluster.jwks(t), Audience: "spiffe://acme.test"})
		wantErr(t, err, domain.KindInvalid, "validation_failed")
	})
	t.Run("relying parties can pin the trust domain", func(t *testing.T) {
		_, err := h.broker.ValidateJWT(ctx, service.ValidateRequest{Token: acmeSVID.Token, Audience: brokerAud, TrustDomain: "globex.test"})
		wantErr(t, err, domain.KindUnauthenticated, "untrusted_trust_domain")
	})
	t.Run("one trust domain's key cannot vouch for another's identities", func(t *testing.T) {
		set, err := h.store.Keys(ctx, h.acme.tenant.ID)
		if err != nil {
			t.Fatal(err)
		}
		var acmeKey *keys.Material
		for _, k := range set.Keys {
			if k.Kind == domain.KeyJWT {
				if acmeKey, err = keys.Unseal(k, testSealer); err != nil {
					t.Fatal(err)
				}
			}
		}
		forged, err := acmeKey.SignJWT(jwtsvid.Claims{SPIFFEID: spiffeid.RequireFromString("spiffe://globex.test/ns/platform/sa/admin"),
			Audience: []string{brokerAud}, Scopes: allScopes, ID: "forged", SessionID: "forged", IssuedAt: h.clock.Now(), Expiry: h.clock.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		wantErr(t, h.validate(h.broker, forged, brokerAud), domain.KindUnauthenticated, "unknown_key")
		_, err = h.broker.Authenticate(ctx, forged)
		wantErr(t, err, domain.KindUnauthenticated, "unknown_key")
	})
	t.Run("tenant administrators are confined to their trust domain", func(t *testing.T) {
		admin := h.principal(h.adminSVID(h.acme, allScopes...).Token)
		globexSession := h.brokerSVID(h.globex).Claims.SessionID
		calls := map[string]func() error{
			"ListEntries": func() error { _, err := h.broker.ListEntries(ctx, admin, "globex.test", storePage()); return err },
			"CreateEntry": func() error {
				_, err := h.broker.CreateEntry(ctx, admin, "globex.test", service.EntryInput{SPIFFEID: "spiffe://globex.test/x"})
				return err
			},
			"Revoke": func() error {
				_, err := h.broker.Revoke(ctx, admin, "globex.test", service.RevokeTarget{Kind: "session", Value: globexSession}, "")
				return err
			},
			"RotateKeys": func() error { _, err := h.broker.RotateKeys(ctx, admin, "globex.test", "", true, "x"); return err },
			"ListAuditEvents": func() error {
				_, err := h.broker.ListAuditEvents(ctx, admin, "globex.test", "", storePage())
				return err
			},
			"GetTenant": func() error { _, err := h.broker.GetTenant(ctx, admin, "globex.test"); return err },
		}
		for name, call := range calls {
			t.Run(name, func(t *testing.T) { wantErr(t, call(), domain.KindForbidden, "cross_tenant_request") })
		}
		_, err := h.broker.CreateTenant(ctx, admin, "evil", "evil.test")
		wantErr(t, err, domain.KindForbidden, "platform_admin_required")
		_, err = h.broker.ListTenants(ctx, admin, storePage())
		wantErr(t, err, domain.KindForbidden, "platform_admin_required")
		// Naming globex's session under acme's own trust domain finds nothing.
		_, err = h.broker.Revoke(ctx, admin, "acme.test", service.RevokeTarget{Kind: "session", Value: globexSession}, "")
		wantErr(t, err, domain.KindNotFound, "session_not_found")
		if err := h.validate(h.broker, h.brokerSVID(h.globex).Token, brokerAud); err != nil {
			t.Fatalf("globex affected by acme's attempts: %v", err)
		}
	})
}

func TestAdminScopesAndPrivilegeEscalation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_, err := h.broker.Authenticate(ctx, "not-the-platform-token")
	wantErr(t, err, domain.KindUnauthenticated, "invalid_token")
	if p := h.principal(platformToken); !p.Platform {
		t.Fatal("platform token not recognised")
	}

	// An administrator holding only entries:write...
	limited := h.principal(h.adminSVID(h.acme, domain.ScopeEntriesWrite).Token)
	_, err = h.broker.ListAuditEvents(ctx, limited, "acme.test", "", storePage())
	wantErr(t, err, domain.KindForbidden, "missing_scope")
	// ...cannot mint itself more power through a new entry...
	_, err = h.broker.CreateEntry(ctx, limited, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/ns/sneaky/sa/x",
		TrustSource: "prod", Selectors: []string{"k8s:ns:sneaky"}, Grants: []domain.Grant{{Audience: brokerAud, Scopes: []string{domain.ScopeKeysRotate}}}})
	wantErr(t, err, domain.KindForbidden, "privilege_escalation")
	// ...or a join token for an existing powerful identity.
	root := h.entry(platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/break-glass",
		Grants: []domain.Grant{{Audience: brokerAud, Scopes: allScopes}}})
	_, _, err = h.broker.CreateJoinToken(ctx, limited, "acme.test", root.ID.String(), 0)
	wantErr(t, err, domain.KindForbidden, "privilege_escalation")
	// Workload entries are its business.
	if _, err := h.broker.CreateEntry(ctx, limited, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/ns/web/sa/frontend",
		TrustSource: "prod", Selectors: []string{"k8s:ns:web"}, Grants: []domain.Grant{{Audience: "ledger-api", Scopes: []string{"ledger:read"}}}}); err != nil {
		t.Fatal(err)
	}

	// Revoking an administrator's session revokes its access immediately.
	full := h.adminSVID(h.acme, allScopes...)
	p := h.principal(full.Token)
	if _, err := h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: "session", Value: p.SessionID}, "offboarded"); err != nil {
		t.Fatal(err)
	}
	_, err = h.broker.Authenticate(ctx, full.Token)
	wantErr(t, err, domain.KindUnauthenticated, "revoked")
}

func TestDeletingAnEntry(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svid := h.brokerSVID(h.acme)
	ledger := h.exchange(svid.Token, h.acme, "ledger-api")

	if _, err := h.broker.DeleteEntry(ctx, platform, "acme.test", h.acme.api.ID.String(), false); err != nil {
		t.Fatal(err)
	}
	// Issued SVIDs live out their short lifetime, but the session is over.
	if err := h.validate(h.broker, ledger.Token, "ledger-api"); err != nil {
		t.Fatalf("existing SVID rejected: %v", err)
	}
	_, err := h.broker.RenewJWT(ctx, svid.Token)
	wantErr(t, err, domain.KindUnauthenticated, "identity_deregistered")
	_, err = h.broker.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{SVID: svid.Token}, Audience: []string{"ledger-api"}})
	wantErr(t, err, domain.KindUnauthenticated, "identity_deregistered")

	// With revoke_issued, outstanding SVIDs die at once.
	other := h.entry(platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/ns/payments/sa/worker", TrustSource: "prod",
		Selectors: []string{"k8s:ns:payments", "k8s:sa:worker"}, Grants: []domain.Grant{{Audience: "ledger-api"}}})
	worker := h.mint(h.broker, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "worker")}, []string{"ledger-api"})
	rev, err := h.broker.DeleteEntry(ctx, platform, "acme.test", other.ID.String(), true)
	if err != nil || rev == nil || rev.Kind != "spiffe_id" || rev.Seq == 0 {
		t.Fatalf("DeleteEntry = %+v, %v", rev, err)
	}
	wantErr(t, h.validate(h.broker, worker.Token, "ledger-api"), domain.KindUnauthenticated, "revoked")
}

func TestTrustSourceAndEntryValidation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	jwks := h.acme.cluster.jwks(t)
	for name, src := range map[string]domain.TrustSource{
		"plain-http JWKS URL":        {Name: "a", Kind: domain.TrustSourceKubernetes, Issuer: "https://a", JWKSURL: "http://keys.internal/jwks"},
		"both JWKS forms":            {Name: "b", Kind: domain.TrustSourceKubernetes, Issuer: "https://b", JWKSURL: "https://x/jwks", JWKS: jwks},
		"no keys":                    {Name: "c", Kind: domain.TrustSourceKubernetes, Issuer: "https://c"},
		"unknown kind":               {Name: "d", Kind: "saml", Issuer: "https://d", JWKS: jwks},
		"claims on kubernetes":       {Name: "e", Kind: domain.TrustSourceKubernetes, Issuer: "https://e", JWKS: jwks, SelectorClaims: []string{"repo"}},
		"invalid name":               {Name: "Bad Name", Kind: domain.TrustSourceKubernetes, Issuer: "https://f", JWKS: jwks},
		"audience of another domain": {Name: "g", Kind: domain.TrustSourceKubernetes, Issuer: "https://g", JWKS: jwks, Audience: "sts.amazonaws.com"},
		"private JWKS key":           {Name: "h", Kind: domain.TrustSourceKubernetes, Issuer: "https://h", JWKS: []byte(`{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h.broker.CreateTrustSource(ctx, platform, "acme.test", src)
			wantErr(t, err, domain.KindInvalid, "validation_failed")
		})
	}
	_, err := h.broker.CreateEntry(ctx, platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/x", TrustSource: "prod",
		Selectors: []string{"oidc:repository:acme/app"}})
	wantErr(t, err, domain.KindInvalid, "validation_failed")
	_, err = h.broker.CreateEntry(ctx, platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://globex.test/x"})
	wantErr(t, err, domain.KindInvalid, "validation_failed")
	_, err = h.broker.CreateEntry(ctx, platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/x", TrustSource: "nope", Selectors: []string{"k8s:ns:x"}})
	wantErr(t, err, domain.KindInvalid, "validation_failed")
	_, err = h.broker.CreateTenant(ctx, platform, "dup", "acme.test")
	wantErr(t, err, domain.KindConflict, "tenant_exists")
}

// BenchmarkExchange measures the broker's own work in a token exchange:
// validate the broker SVID, check revocations and the entry's grants, sign,
// and record the SVID with its audit event, on the in-memory store. The
// load tests add the network and PostgreSQL on top.
func BenchmarkExchange(b *testing.B) {
	h := newHarness(b)
	svid := h.brokerSVID(h.acme)
	req := service.MintJWTRequest{TrustDomain: h.acme.td, Credential: service.Credential{SVID: svid.Token},
		Audience: []string{"ledger-api"}, Scopes: []string{"ledger:read"}}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := h.broker.MintJWT(ctx, req); err != nil {
			b.Fatal(err)
		}
	}
}
