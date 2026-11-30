package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

func TestRevocationPropagatesToOtherReplicas(t *testing.T) {
	h := newRealTimeHarness(t, func(o *service.Options) {
		// Polling is effectively off: only change notifications can
		// deliver the revocations in time.
		o.RevocationPollInterval = time.Hour
		o.RevocationMaxStaleness = 2 * time.Hour
	})
	a, b := h.broker, h.replica()
	h.run(a, b)
	ctx := context.Background()

	svid := h.mint(a, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{brokerAud})
	ledger := h.exchange(svid.Token, h.acme, "ledger-api", "ledger:read")
	other := h.mint(a, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{"ledger-api"})
	if err := h.validate(b, ledger.Token, "ledger-api"); err != nil {
		t.Fatalf("replica B rejected a valid SVID: %v", err)
	}

	revokeAndWait := func(target service.RevokeTarget, tokens map[string]string) {
		t.Helper()
		if _, err := a.Revoke(ctx, platform, "acme.test", target, "test"); err != nil {
			t.Fatal(err)
		}
		for token, audience := range tokens {
			took := eventually(t, 2*time.Second, "revocation reaching replica B", func() error {
				if err := h.validate(b, token, audience); !domain.IsReason(err, "revoked") {
					return errors.New("still accepted")
				}
				return nil
			})
			t.Logf("%s revocation reached replica B after %s", target.Kind, took)
		}
	}
	// One SVID: the other SVIDs of the session stay valid.
	revokeAndWait(service.RevokeTarget{Kind: revocation.KindSVID, Value: ledger.Claims.ID}, map[string]string{ledger.Token: "ledger-api"})
	if err := h.validate(b, svid.Token, brokerAud); err != nil {
		t.Fatalf("revoking one SVID revoked its session: %v", err)
	}
	// The session: every SVID in it.
	revokeAndWait(service.RevokeTarget{Kind: revocation.KindSession, Value: svid.Claims.SessionID}, map[string]string{svid.Token: brokerAud})
	if err := h.validate(b, other.Token, "ledger-api"); err != nil {
		t.Fatalf("revoking one session revoked another: %v", err)
	}
	// The SPIFFE ID: every SVID issued so far, whatever its session.
	revokeAndWait(service.RevokeTarget{Kind: revocation.KindSPIFFEID, Value: "spiffe://acme.test/ns/payments/sa/api"}, map[string]string{other.Token: "ledger-api"})

	// SVIDs issued after a SPIFFE ID revocation are valid; times have
	// one-second precision, so wait for the next second.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	fresh := h.mint(b, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{"ledger-api"})
	if err := h.validate(a, fresh.Token, "ledger-api"); err != nil {
		t.Fatalf("SVID issued after the revocation rejected: %v", err)
	}
	// globex was never affected.
	if err := h.validate(b, h.mint(a, h.globex, service.Credential{OIDCToken: h.attest(h.globex, "payments", "api")}, []string{"ledger-api"}).Token, "ledger-api"); err != nil {
		t.Fatal(err)
	}
}

func TestStaleRevocationDataFailsClosed(t *testing.T) {
	h := newRealTimeHarness(t, func(o *service.Options) {
		o.RevocationPollInterval = 20 * time.Millisecond
		o.RevocationMaxStaleness = 300 * time.Millisecond
	})
	b := h.replica()
	h.run(h.broker, b)
	svid := h.mint(h.broker, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{"ledger-api"})
	if err := h.validate(b, svid.Token, "ledger-api"); err != nil || b.Ready() != nil {
		t.Fatalf("validate = %v, ready = %v", err, b.Ready())
	}

	// The database goes away. B cannot learn of new revocations, so once its
	// data is older than the staleness bound it stops vouching for tokens
	// and reports itself unready, instead of accepting revoked ones.
	h.mem.SetUnavailable(true)
	eventually(t, 5*time.Second, "validation failing closed", func() error {
		if err := h.validate(b, svid.Token, "ledger-api"); domain.KindOf(err) != domain.KindUnavailable ||
			domain.ReasonOf(err) != "revocation_data_unavailable" {
			return errors.New("still answering")
		}
		return nil
	})
	if b.Ready() == nil {
		t.Fatal("a replica with stale revocation data reports ready")
	}
	h.mem.SetUnavailable(false)
	eventually(t, 5*time.Second, "recovery", func() error {
		if err := b.Ready(); err != nil {
			return err
		}
		return h.validate(b, svid.Token, "ledger-api")
	})
}

// The staleness bound holds whatever the wall clock does, e.g. when NTP
// steps it or a paused VM catches up after its host slept.
func TestRevocationStalenessIgnoresWallClockSteps(t *testing.T) {
	var step atomic.Int64
	h := newHarness(t, func(o *service.Options) {
		now := o.Now
		o.Now = func() time.Time { return now().Add(time.Duration(step.Load())) }
	})
	svid := h.mint(h.broker, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{"ledger-api"})

	// Forward past the bound: the data, synchronised a moment ago, is fresh.
	step.Store(int64(2 * time.Minute))
	if err := h.validate(h.broker, svid.Token, "ledger-api"); err != nil {
		t.Fatalf("fresh revocation data refused after a forward step: %v", err)
	}
	// Backward: 90 seconds pass without a sync while the wall clock is set
	// back by a minute. By the wall clock the data is 30 seconds old, but it
	// is 90 seconds old, past the 1-minute bound.
	step.Store(int64(-time.Minute))
	h.clock.Advance(90 * time.Second)
	err := h.validate(h.broker, svid.Token, "ledger-api")
	wantErr(t, err, domain.KindUnavailable, "revocation_data_unavailable")
	if age := h.broker.RevocationAge(); age != 90*time.Second {
		t.Fatalf("RevocationAge = %s, want 1m30s", age)
	}
}

func TestLaggingReplicaCannotExchangeRevokedCredentials(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	lagging := h.replica() // never synchronised after this point
	svid := h.brokerSVID(h.acme)
	if _, err := h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: revocation.KindSVID, Value: svid.Claims.ID}, "stolen"); err != nil {
		t.Fatal(err)
	}
	// Until it synchronises, the lagging replica still validates the SVID:
	// the window that the poll interval and staleness bound limit...
	if err := h.validate(lagging, svid.Token, brokerAud); err != nil {
		t.Fatalf("lagging replica already rejects: %v", err)
	}
	// ...but it cannot turn the revoked SVID into new credentials, because
	// the issuing transaction checks the revocations in the database.
	_, err := lagging.MintJWT(ctx, service.MintJWTRequest{TrustDomain: "acme.test", Credential: service.Credential{SVID: svid.Token}, Audience: []string{"ledger-api"}})
	wantErr(t, err, domain.KindUnauthenticated, store.ReasonCredentialRevoked)
	_, err = lagging.RenewJWT(ctx, svid.Token)
	wantErr(t, err, domain.KindUnauthenticated, store.ReasonCredentialRevoked)

	if err := lagging.SyncRevocations(ctx); err != nil {
		t.Fatal(err)
	}
	wantErr(t, h.validate(lagging, svid.Token, brokerAud), domain.KindUnauthenticated, "revoked")
}

func TestRevocationFeed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svid := h.brokerSVID(h.acme)
	rev, err := h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: revocation.KindSVID, Value: svid.Claims.ID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !rev.ExpiresAt.Equal(svid.Claims.Expiry.Add(service.DefaultLeeway)) {
		t.Errorf("revocation expires at %s, want the SVID's expiry plus leeway", rev.ExpiresAt)
	}
	page, err := h.broker.Revocations(ctx, "acme.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Revocations) != 1 || page.Revocations[0].Value != svid.Claims.ID || page.NextSince < rev.Seq || page.SyncedAt.IsZero() {
		t.Fatalf("feed = %+v", page)
	}
	if next, _ := h.broker.Revocations(ctx, "acme.test", page.NextSince); len(next.Revocations) != 0 {
		t.Fatalf("cursor did not advance: %+v", next.Revocations)
	}
	if g, _ := h.broker.Revocations(ctx, "globex.test", 0); len(g.Revocations) != 0 {
		t.Fatalf("globex's feed shows acme's revocations: %+v", g.Revocations)
	}
	_, err = h.broker.Revocations(ctx, "unknown.test", 0)
	wantErr(t, err, domain.KindNotFound, "trust_domain_not_found")

	// Expired revocations leave the feed.
	h.advance(10 * time.Minute)
	if p, _ := h.broker.Revocations(ctx, "acme.test", 0); len(p.Revocations) != 0 {
		t.Fatalf("expired revocation still served: %+v", p.Revocations)
	}
}

func jwtKeyIDs(t *testing.T, h *harness) []string {
	t.Helper()
	b, err := h.broker.Bundle(context.Background(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(b.JWTAuthorities))
}

func activeKey(t *testing.T, h *harness, kind domain.KeyKind) domain.SigningKey {
	t.Helper()
	ks, err := h.broker.ListKeys(context.Background(), platform, "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range ks {
		if k.Kind == kind && k.Status == domain.KeyActive {
			return k
		}
	}
	t.Fatalf("no active %s key", kind)
	return domain.SigningKey{}
}

func TestScheduledKeyRotation(t *testing.T) {
	h := newHarness(t, func(o *service.Options) {
		o.JWTRotation = keys.Policy{Period: 24 * time.Hour, Prepublish: time.Hour}
	})
	ctx := context.Background()
	h.entry(platform, "acme.test", service.EntryInput{SPIFFEID: "spiffe://acme.test/ns/batch/sa/report", TrustSource: "prod",
		Selectors: []string{"k8s:ns:batch", "k8s:sa:report"}, Grants: []domain.Grant{{Audience: "ledger-api"}}, JWTTTL: time.Hour})
	report := func() *service.IssuedJWT {
		return h.mint(h.broker, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "batch", "report")}, []string{"ledger-api"})
	}
	k1 := activeKey(t, h, domain.KeyJWT)
	seq0 := mustBundle(t, h).Sequence

	// Nothing is due before period - prepublish.
	h.advance(22 * time.Hour)
	if err := h.broker.RotateDue(ctx); err != nil {
		t.Fatal(err)
	}
	if ids := jwtKeyIDs(t, h); len(ids) != 1 {
		t.Fatalf("rotated early: %v", ids)
	}
	// At period - prepublish a successor is staged: published, not signing.
	h.advance(time.Hour)
	if err := h.broker.RotateDue(ctx); err != nil {
		t.Fatal(err)
	}
	if ids := jwtKeyIDs(t, h); len(ids) != 2 || mustBundle(t, h).Sequence <= seq0 {
		t.Fatalf("no staged key published: %v", ids)
	}
	h.advance(59 * time.Minute)
	long := report() // signed by k1, valid for an hour
	if long.Claims.KeyID != k1.ID {
		t.Fatalf("staged key signs before its pre-publication ended")
	}
	// At the period the successor takes over; k1 is retired but stays
	// published while SVIDs it signed can still be valid.
	h.advance(time.Minute)
	if err := h.broker.RotateDue(ctx); err != nil {
		t.Fatal(err)
	}
	k2 := activeKey(t, h, domain.KeyJWT)
	if k2.ID == k1.ID || report().Claims.KeyID != k2.ID {
		t.Fatal("successor not signing after the period")
	}
	set, err := h.store.Keys(ctx, h.acme.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range set.Keys {
		if k.ID == k1.ID && (k.Status != domain.KeyRetired || len(k.SealedPrivateKey) > 0) {
			t.Fatalf("k1 is %s with a %d-byte private key, want retired without one", k.Status, len(k.SealedPrivateKey))
		}
	}
	if err := h.validate(h.broker, long.Token, "ledger-api"); err != nil {
		t.Fatalf("SVID signed by the retired key rejected during the overlap: %v", err)
	}
	// Once every SVID k1 signed has expired, k1 is unpublished.
	h.advance(time.Hour + 3*time.Minute)
	if err := h.broker.RotateDue(ctx); err != nil {
		t.Fatal(err)
	}
	if ids := jwtKeyIDs(t, h); !slices.Equal(ids, []string{k2.ID}) {
		t.Fatalf("bundle = %v, want only %s", ids, k2.ID)
	}
	actions := h.auditActions(h.acme)
	for _, want := range []string{domain.ActionKeyStaged, domain.ActionKeyActivated, domain.ActionKeyRetired, domain.ActionKeyExpired} {
		if !slices.Contains(actions, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	// Running the schedule again, on any replica, changes nothing.
	before := mustBundle(t, h).Sequence
	if err := h.replica().RotateDue(ctx); err != nil {
		t.Fatal(err)
	}
	if mustBundle(t, h).Sequence != before {
		t.Fatal("an idle rotation changed the bundle")
	}
}

func mustBundle(t *testing.T, h *harness) *bundleView {
	t.Helper()
	b, err := h.broker.Bundle(context.Background(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	return &bundleView{Sequence: b.Sequence, CAs: b.X509Authorities}
}

type bundleView struct {
	Sequence int64
	CAs      []*x509.Certificate
}

func newCSR(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestX509SVIDs(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	issued, err := h.broker.MintX509(ctx, service.MintX509Request{TrustDomain: "acme.test",
		Credential: service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, CSR: newCSR(t)})
	if err != nil {
		t.Fatal(err)
	}
	id, err := x509svid.Verify([]*x509.Certificate{issued.Cert}, h.acme.tenant.TrustDomain, issued.Bundle, h.clock.Now())
	if err != nil || id != h.acme.api.SPIFFEID {
		t.Fatalf("Verify = %s, %v", id, err)
	}
	if !issued.Cert.NotAfter.Equal(start.Add(time.Hour)) || x509svid.SessionID(issued.Cert) != issued.SessionID.String() {
		t.Fatalf("certificate: NotAfter %s, session %q", issued.Cert.NotAfter, x509svid.SessionID(issued.Cert))
	}
	// Another domain's authorities do not vouch for it.
	globex := mustBundleOf(t, h, "globex.test")
	if _, err := x509svid.Verify([]*x509.Certificate{issued.Cert}, h.acme.tenant.TrustDomain, globex, h.clock.Now()); !errors.Is(err, x509svid.ErrUntrusted) {
		t.Fatalf("globex's CA verified acme's SVID: %v", err)
	}

	// Rotation of an X.509-SVID with the broker JWT-SVID continues the session.
	svid := h.brokerSVID(h.acme)
	rotated, err := h.broker.MintX509(ctx, service.MintX509Request{TrustDomain: "acme.test", Credential: service.Credential{SVID: svid.Token}, CSR: newCSR(t), TTL: 10 * time.Minute})
	if err != nil || rotated.SessionID.String() != svid.Claims.SessionID || !rotated.Cert.NotAfter.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("MintX509 with an SVID = %+v, %v", rotated, err)
	}

	csr := newCSR(t)
	csr[len(csr)-5] ^= 0xff
	_, err = h.broker.MintX509(ctx, service.MintX509Request{TrustDomain: "acme.test", Credential: service.Credential{SVID: svid.Token}, CSR: csr})
	wantErr(t, err, domain.KindInvalid, "invalid_csr")

	// Revocation by serial, in the colon-separated form openssl prints.
	serial := x509svid.SerialHex(issued.Cert)
	var colons string
	for i := 0; i < len(serial); i += 2 {
		if i > 0 {
			colons += ":"
		}
		colons += serial[i : i+2]
	}
	rev, err := h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: revocation.KindSVID, Value: colons}, "decommissioned")
	if err != nil || rev.Value != serial {
		t.Fatalf("Revoke = %+v, %v", rev, err)
	}
	if _, revoked, err := h.broker.Revoked(x509svid.Credential(id, issued.Cert)); err != nil || !revoked {
		t.Fatalf("revoked X.509-SVID not in the revocation set: %v", err)
	}
	// The plain hex form the API returns: 128-bit serials are 32 hex
	// digits, which must not be mistaken for a UUID.
	plain := x509svid.SerialHex(rotated.Cert)
	if rev, err := h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: revocation.KindSVID, Value: plain}, ""); err != nil || rev.Value != plain {
		t.Fatalf("Revoke(%s) = %+v, %v", plain, rev, err)
	}
}

func mustBundleOf(t *testing.T, h *harness, td string) []*x509.Certificate {
	t.Helper()
	b, err := h.broker.Bundle(context.Background(), td)
	if err != nil {
		t.Fatal(err)
	}
	return b.X509Authorities
}

func TestEmergencyKeyRotation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svid := h.brokerSVID(h.acme)
	ledger := h.exchange(svid.Token, h.acme, "ledger-api")
	cert, err := h.broker.MintX509(ctx, service.MintX509Request{TrustDomain: "acme.test", Credential: service.Credential{SVID: svid.Token}, CSR: newCSR(t)})
	if err != nil {
		t.Fatal(err)
	}
	oldJWT, oldCA := activeKey(t, h, domain.KeyJWT), activeKey(t, h, domain.KeyX509)
	globexSVID := h.brokerSVID(h.globex)

	// The active key cannot be revoked while it signs...
	_, err = h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: revocation.KindKey, Value: oldJWT.ID}, "")
	wantErr(t, err, domain.KindFailedPrecondition, "key_active")
	// ...an emergency rotation replaces and revokes it.
	admin := h.principal(h.adminSVID(h.acme, domain.ScopeKeysRotate).Token)
	if _, err := h.broker.RotateKeys(ctx, admin, "acme.test", "", true, "signing host compromised"); err != nil {
		t.Fatal(err)
	}
	newJWT := activeKey(t, h, domain.KeyJWT)
	if newJWT.ID == oldJWT.ID || activeKey(t, h, domain.KeyX509).ID == oldCA.ID {
		t.Fatal("emergency rotation kept the old keys")
	}
	for tok, aud := range map[string]string{svid.Token: brokerAud, ledger.Token: "ledger-api"} {
		if err := h.validate(h.broker, tok, aud); domain.KindOf(err) != domain.KindUnauthenticated {
			t.Fatalf("SVID signed by the compromised key accepted: %v", err)
		}
	}
	if _, err := h.broker.RenewJWT(ctx, svid.Token); err == nil {
		t.Fatal("SVID signed by the compromised key renewed")
	}
	if _, err := x509svid.Verify([]*x509.Certificate{cert.Cert}, h.acme.tenant.TrustDomain, mustBundleOf(t, h, "acme.test"), h.clock.Now()); err == nil {
		t.Fatal("X.509-SVID of the compromised CA still verifies against the bundle")
	}
	if ids := jwtKeyIDs(t, h); !slices.Equal(ids, []string{newJWT.ID}) {
		t.Fatalf("bundle = %v, want only the new key", ids)
	}
	page, _ := h.broker.Revocations(ctx, "acme.test", 0)
	var revokedKeys []string
	for _, r := range page.Revocations {
		if r.Kind == revocation.KindKey {
			revokedKeys = append(revokedKeys, r.Value)
		}
	}
	slices.Sort(revokedKeys)
	want := []string{oldJWT.ID, oldCA.ID}
	slices.Sort(want)
	if !slices.Equal(revokedKeys, want) {
		t.Fatalf("key revocations = %v, want %v", revokedKeys, want)
	}
	// New credentials work at once; the other tenant never noticed.
	fresh := h.brokerSVID(h.acme)
	if fresh.Claims.KeyID != newJWT.ID || h.validate(h.broker, fresh.Token, brokerAud) != nil {
		t.Fatal("new key not in use")
	}
	if err := h.validate(h.broker, globexSVID.Token, brokerAud); err != nil {
		t.Fatalf("globex affected: %v", err)
	}
}

func TestManualRotationAndRetiredKeyRevocation(t *testing.T) {
	h := newHarness(t, func(o *service.Options) {
		o.JWTRotation = keys.Policy{Period: 24 * time.Hour, Prepublish: time.Hour}
	})
	ctx := context.Background()
	k1 := activeKey(t, h, domain.KeyJWT)
	for range 2 { // idempotent
		if _, err := h.broker.RotateKeys(ctx, platform, "acme.test", domain.KeyJWT, false, "scheduled"); err != nil {
			t.Fatal(err)
		}
	}
	if ids := jwtKeyIDs(t, h); len(ids) != 2 {
		t.Fatalf("manual rotation staged %d keys", len(ids)-1)
	}
	h.advance(59 * time.Minute)
	old := h.brokerSVID(h.acme) // still signed by k1
	h.advance(time.Minute)
	if err := h.broker.RotateDue(ctx); err != nil {
		t.Fatal(err)
	}
	if activeKey(t, h, domain.KeyJWT).ID == k1.ID || old.Claims.KeyID != k1.ID {
		t.Fatal("staged key not promoted after pre-publication")
	}
	if err := h.validate(h.broker, old.Token, brokerAud); err != nil {
		t.Fatalf("SVID of the retired key rejected: %v", err)
	}
	if _, err := h.broker.Revoke(ctx, platform, "acme.test", service.RevokeTarget{Kind: revocation.KindKey, Value: k1.ID}, "retired early"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, h.validate(h.broker, old.Token, brokerAud), domain.KindUnauthenticated, "revoked")
	_, err := h.broker.RotateKeys(ctx, platform, "acme.test", "rsa", false, "")
	wantErr(t, err, domain.KindInvalid, "invalid_key_kind")
}
