package keys_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

var (
	now    = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	td     = spiffeid.RequireTrustDomain("acme.test")
	tenant = uuid.MustParse("01938a2e-0000-7000-8000-000000000001")
)

func sealer(t testing.TB) *keys.Sealer {
	t.Helper()
	s, err := keys.NewSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealerBindsCiphertexts(t *testing.T) {
	s := sealer(t)
	sealed := s.Seal([]byte("private key"), []byte("tenant-a|jwt|k1"))
	if pt, err := s.Open(sealed, []byte("tenant-a|jwt|k1")); err != nil || string(pt) != "private key" {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	if _, err := s.Open(sealed, []byte("tenant-b|jwt|k1")); err == nil {
		t.Fatal("a sealed key opened under another tenant's binding")
	}
	other, _ := keys.NewSealer(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open(sealed, []byte("tenant-a|jwt|k1")); err == nil {
		t.Fatal("opened with the wrong KEK")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := s.Open(sealed, []byte("tenant-a|jwt|k1")); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	if _, err := keys.NewSealer(make([]byte, 16)); err == nil {
		t.Fatal("16-byte KEK accepted")
	}
}

func TestSealerKEKRotation(t *testing.T) {
	oldKEK, newKEK := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	before, _ := keys.NewSealer(oldKEK)
	sealedOld := before.Seal([]byte("old"), []byte("aad"))

	// After rotation the new KEK seals, the previous one still opens.
	after, err := keys.NewSealer(newKEK, oldKEK)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := after.Open(sealedOld, []byte("aad")); err != nil || string(pt) != "old" {
		t.Fatalf("previous KEK no longer opens: %v", err)
	}
	sealedNew := after.Seal([]byte("new"), []byte("aad"))
	if !after.SealedWithPrimary(sealedNew) || after.SealedWithPrimary(sealedOld) {
		t.Fatal("SealedWithPrimary is wrong")
	}
	// Once the previous KEK is removed its keys no longer open, and a
	// sealer without the new KEK cannot open the new keys.
	retired, _ := keys.NewSealer(newKEK)
	if _, err := retired.Open(sealedOld, []byte("aad")); err == nil {
		t.Fatal("opened with a removed KEK")
	}
	if _, err := before.Open(sealedNew, []byte("aad")); err == nil {
		t.Fatal("old sealer opened a key sealed with the new KEK")
	}
	if _, err := keys.NewSealer(oldKEK, oldKEK); err == nil {
		t.Fatal("duplicate KEK accepted")
	}
}

func TestParseKEK(t *testing.T) {
	raw := bytes.Repeat([]byte{0xab}, 32)
	for _, s := range []string{
		"abababababababababababababababababababababababababababababababab",
		"q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=",
		"q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s",
	} {
		if got, err := keys.ParseKEK(s); err != nil || !bytes.Equal(got, raw) {
			t.Errorf("ParseKEK(%q) = %x, %v", s, got, err)
		}
	}
	if _, err := keys.ParseKEK("abcd"); err == nil {
		t.Error("short key accepted")
	}
}

func TestJWTKeySignsVerifiableTokens(t *testing.T) {
	rec, err := keys.Generate(tenant, td, domain.KeyJWT, now, 0, sealer(t))
	if err != nil {
		t.Fatal(err)
	}
	m, err := keys.Unseal(rec, sealer(t))
	if err != nil {
		t.Fatal(err)
	}
	if kid, _, _ := keys.KeyID(m.Public); kid != rec.ID || rec.Status != domain.KeyStaged || rec.Algorithm != "ES256" {
		t.Fatalf("record = %+v", rec)
	}
	tok, err := m.SignJWT(jwtsvid.Claims{SPIFFEID: spiffeid.RequireFromString("spiffe://acme.test/w"),
		Audience: []string{"a"}, IssuedAt: now, Expiry: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := jwtsvid.ParseInsecure(tok)
	if err != nil || c.KeyID != rec.ID {
		t.Fatalf("token kid = %v, %v", c, err)
	}

	// The sealed key is bound to its tenant: moved to another row, it fails.
	moved := rec
	moved.TenantID = uuid.New()
	if _, err := keys.Unseal(moved, sealer(t)); err == nil {
		t.Fatal("sealed key opened for another tenant")
	}
}

func TestCAIsNameConstrainedToItsTrustDomain(t *testing.T) {
	rec, err := keys.Generate(tenant, td, domain.KeyX509, now, 48*time.Hour, sealer(t))
	if err != nil {
		t.Fatal(err)
	}
	m, err := keys.Unseal(rec, sealer(t))
	if err != nil {
		t.Fatal(err)
	}
	ca := m.Cert
	_, ski, _ := keys.KeyID(m.Public)
	switch {
	case !ca.IsCA || !ca.MaxPathLenZero:
		t.Error("not a path-length-0 CA")
	case len(ca.PermittedURIDomains) != 1 || ca.PermittedURIDomains[0] != "acme.test":
		t.Errorf("name constraints = %v", ca.PermittedURIDomains)
	case !bytes.Equal(ca.SubjectKeyId, ski):
		t.Error("SKI is not the key thumbprint")
	case len(ca.URIs) != 1 || ca.URIs[0].String() != "spiffe://acme.test":
		t.Errorf("URIs = %v", ca.URIs)
	case !rec.NotAfter.Equal(ca.NotAfter) || !ca.NotAfter.Equal(now.Add(48*time.Hour)):
		t.Errorf("NotAfter = %v / %v", ca.NotAfter, rec.NotAfter)
	}
}

func csr(t testing.TB, key any, mutate func(*x509.CertificateRequest)) []byte {
	t.Helper()
	evil, _ := url.Parse("spiffe://other.test/admin")
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "please make me admin"},
		DNSNames: []string{"evil.example"},
		URIs:     []*url.URL{evil},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParseCSR(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := keys.ParseCSR(csr(t, ec, nil)); err != nil {
		t.Fatalf("valid CSR rejected: %v", err)
	}
	tampered := csr(t, ec, nil)
	tampered[len(tampered)-3] ^= 0xff
	if _, err := keys.ParseCSR(tampered); !errors.Is(err, keys.ErrInvalidCSR) {
		t.Errorf("CSR with a broken signature: %v", err)
	}
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if _, err := keys.ParseCSR(csr(t, p521, nil)); !errors.Is(err, keys.ErrInvalidCSR) {
		t.Errorf("P-521 accepted: %v", err)
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024) // deliberately weak: it must be refused
	if _, err := keys.ParseCSR(csr(t, weak, nil)); !errors.Is(err, keys.ErrInvalidCSR) {
		t.Errorf("RSA-1024 accepted: %v", err)
	}
}

func TestIssueX509SVIDIgnoresRequestedNames(t *testing.T) {
	rec, _ := keys.Generate(tenant, td, domain.KeyX509, now, 2*time.Hour, sealer(t))
	ca, err := keys.Unseal(rec, sealer(t))
	if err != nil {
		t.Fatal(err)
	}
	wk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	req, err := keys.ParseCSR(csr(t, wk, nil))
	if err != nil {
		t.Fatal(err)
	}
	id := spiffeid.RequireFromString("spiffe://acme.test/ns/payments/sa/api")
	leaf, err := ca.IssueX509SVID(keys.X509Request{CSR: req, SPIFFEID: id, SessionID: "sess-1",
		IssuedAt: now, ExpiresAt: now.Add(3 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := x509svid.Verify([]*x509.Certificate{leaf}, td, []*x509.Certificate{ca.Cert}, now)
	if err != nil || got != id {
		t.Fatalf("Verify = %v, %v", got, err)
	}
	cred := x509svid.Credential(got, leaf)
	switch {
	case len(leaf.DNSNames) != 0 || len(leaf.URIs) != 1 || leaf.Subject.CommonName != "":
		t.Errorf("names requested in the CSR leaked into the SVID: %v %v %q", leaf.DNSNames, leaf.URIs, leaf.Subject.CommonName)
	case cred.KeyID != rec.ID:
		t.Errorf("authority key ID %q, want the CA key ID %q", cred.KeyID, rec.ID)
	case cred.SessionID != "sess-1" || !cred.IssuedAt.Equal(now):
		t.Errorf("credential = %+v", cred)
	case !leaf.NotAfter.Equal(ca.Cert.NotAfter):
		t.Errorf("leaf outlives its CA: %v > %v", leaf.NotAfter, ca.Cert.NotAfter)
	case !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&wk.PublicKey):
		t.Error("leaf does not certify the CSR's key")
	}
}

func key(status domain.KeyStatus, created, activated time.Time) domain.SigningKey {
	return domain.SigningKey{ID: string(status) + created.Format("1504"), Status: status, CreatedAt: created, ActivatedAt: activated}
}

func TestPlanRotationTimeline(t *testing.T) {
	p := keys.Policy{Period: 24 * time.Hour, Prepublish: time.Hour, Overlap: 2 * time.Hour}
	active := key(domain.KeyActive, now, now)

	if plan := keys.PlanRotation(nil, now, p); !plan.ActivateNew {
		t.Fatalf("no keys: %+v", plan)
	}
	if plan := keys.PlanRotation([]domain.SigningKey{active}, now.Add(22*time.Hour), p); !plan.Empty() {
		t.Fatalf("before the stage point: %+v", plan)
	}
	if plan := keys.PlanRotation([]domain.SigningKey{active}, now.Add(23*time.Hour), p); !plan.StageNew {
		t.Fatalf("at period - prepublish: %+v", plan)
	}
	staged := key(domain.KeyStaged, now.Add(23*time.Hour), time.Time{})
	if plan := keys.PlanRotation([]domain.SigningKey{active, staged}, now.Add(23*time.Hour+59*time.Minute), p); !plan.Empty() {
		t.Fatalf("staged key promoted before its pre-publication ended: %+v", plan)
	}
	plan := keys.PlanRotation([]domain.SigningKey{active, staged}, now.Add(24*time.Hour), p)
	if plan.Promote == nil || plan.Promote.ID != staged.ID || plan.Retire == nil || plan.Retire.ID != active.ID {
		t.Fatalf("at the period: %+v", plan)
	}
	retired := active
	retired.Status, retired.PublishUntil = domain.KeyRetired, now.Add(26*time.Hour)
	if plan := keys.PlanRotation([]domain.SigningKey{retired}, now.Add(25*time.Hour), p); len(plan.Expire) != 0 {
		t.Fatalf("retired key expired while still published: %+v", plan)
	}
	if plan := keys.PlanRotation([]domain.SigningKey{retired}, now.Add(26*time.Hour), p); len(plan.Expire) != 1 {
		t.Fatalf("retired key kept past publish_until: %+v", plan)
	}

	// A CA close to its NotAfter is replaced at once, staged or not.
	ca := active
	ca.NotAfter = now.Add(3 * time.Hour)
	if plan := keys.PlanRotation([]domain.SigningKey{ca}, now.Add(time.Hour), p); !plan.ActivateNew || plan.Retire == nil {
		t.Fatalf("expiring CA without a successor: %+v", plan)
	}

	if plan := keys.PlanEmergency([]domain.SigningKey{active, staged, retired}); !plan.ActivateNew || len(plan.Expire) != 3 {
		t.Fatalf("emergency: %+v", plan)
	}
}

type fakeKeyStore struct {
	mu    sync.Mutex
	keys  []domain.SigningKey
	calls int
	err   error
}

func (f *fakeKeyStore) Keys(context.Context, uuid.UUID) (keys.KeySet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return keys.KeySet{Keys: append([]domain.SigningKey(nil), f.keys...), BundleSeq: 3}, f.err
}

func TestKeyringCachesRefreshesAndSurvivesStoreErrors(t *testing.T) {
	jwtKey, _ := keys.Generate(tenant, td, domain.KeyJWT, now, 0, sealer(t))
	jwtKey.Status = domain.KeyActive
	caKey, _ := keys.Generate(tenant, td, domain.KeyX509, now, time.Hour, sealer(t))
	caKey.Status = domain.KeyActive
	store := &fakeKeyStore{keys: []domain.SigningKey{jwtKey, caKey}}
	clock := now
	kr := keys.NewKeyring(store, sealer(t), 30*time.Second, time.Second, func() time.Time { return clock })
	ctx := context.Background()

	snap, err := kr.Snapshot(ctx, tenant)
	if err != nil || snap.ActiveJWT == nil || snap.ActiveX509 == nil || len(snap.X509Authorities(now)) != 1 ||
		len(snap.JWTAuthorities(now)) != 1 || snap.BundleSeq != 3 || len(snap.Records()) != 2 {
		t.Fatalf("snapshot = %+v, %v", snap, err)
	}
	if _, err := kr.Snapshot(ctx, tenant); err != nil || store.calls != 1 {
		t.Fatalf("not cached: %d loads", store.calls)
	}
	kr.Invalidate(tenant)
	if _, err := kr.Snapshot(ctx, tenant); err != nil || store.calls != 2 {
		t.Fatalf("Invalidate did not reload: %d loads", store.calls)
	}
	if _, err := kr.Refresh(ctx, tenant); err != nil || store.calls != 2 {
		t.Fatalf("Refresh within minRefresh reloaded: %d loads", store.calls)
	}

	// With the store failing, the last good keys keep being served and the
	// store is not retried on every call.
	store.err = errors.New("database down")
	clock = clock.Add(time.Minute)
	if s, err := kr.Snapshot(ctx, tenant); err != nil || s.ActiveJWT == nil {
		t.Fatalf("store error surfaced: %v", err)
	}
	calls := store.calls
	if _, err := kr.Snapshot(ctx, tenant); err != nil || store.calls != calls {
		t.Fatalf("failing store retried immediately (%d -> %d)", calls, store.calls)
	}
}

func BenchmarkIssueX509SVID(b *testing.B) {
	rec, _ := keys.Generate(tenant, td, domain.KeyX509, now, 2*time.Hour, sealer(b))
	ca, err := keys.Unseal(rec, sealer(b))
	if err != nil {
		b.Fatal(err)
	}
	wk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := csr(b, wk, nil)
	id := spiffeid.RequireFromString("spiffe://acme.test/ns/payments/sa/api")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			// Parsing checks the CSR's proof of possession, as on every request.
			req, err := keys.ParseCSR(der)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := ca.IssueX509SVID(keys.X509Request{CSR: req, SPIFFEID: id, SessionID: "sess-1",
				IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
