// Package storetest is the contract test suite of the store port. Every
// adapter runs it: memstore in unit tests, postgres in integration tests
// against a real database shared with other tests, so the suite only
// creates uniquely named tenants and only asserts on data it created.
package storetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// Run runs the contract tests against the store newStore returns.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	tests := []struct {
		name string
		fn   func(t *testing.T, s store.Store)
	}{
		{"Tenants", testTenants},
		{"TrustSourcesAndEntries", testTrustSourcesAndEntries},
		{"TenantIsolation", testTenantIsolation},
		{"JoinTokenIsSingleUse", testJoinTokenSingleUse},
		{"AttestationReplayKeyIsSingleUse", testReplayKeySingleUse},
		{"IssueRequiresActiveSession", testIssueRequiresActiveSession},
		{"RenewOnlyOnce", testRenewOnce},
		{"NotRevokedGuard", testNotRevokedGuard},
		{"RevocationFeedIsCommitOrdered", testRevocationFeed},
		{"KeyUpdatesAreSerialisedAndKeepInvariants", testUpdateKeys},
		{"AuditEvents", testAuditEvents},
		{"Purge", testPurge},
		{"Listen", testListen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.fn(t, newStore(t)) })
	}
}

var (
	kek       = bytes.Repeat([]byte{42}, 32)
	sealer, _ = keys.NewSealer(kek)
	counter   atomic.Int64
)

// Now is truncated to microseconds, the precision PostgreSQL stores.
func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func ctx(t *testing.T) context.Context { return t.Context() }

// newTenant creates a tenant with an active JWT key and X.509 CA in a
// trust domain no other test uses.
func newTenant(t *testing.T, s store.Store) domain.Tenant {
	t.Helper()
	n := counter.Add(1)
	td := spiffeid.RequireTrustDomain(fmt.Sprintf("t%d-%s.storetest", n, uuid.NewString()[:8]))
	tenant := domain.Tenant{ID: domain.NewID(), Name: "tenant " + td.String(), TrustDomain: td, CreatedAt: now(), CreatedBy: domain.PlatformAdmin}
	var ks []domain.SigningKey
	for _, kind := range domain.KeyKinds {
		k, err := keys.Generate(tenant.ID, td, kind, now(), 48*time.Hour, sealer)
		if err != nil {
			t.Fatal(err)
		}
		k.Status, k.ActivatedAt = domain.KeyActive, now()
		ks = append(ks, k)
	}
	if err := s.CreateTenant(ctx(t), tenant, ks, []domain.AuditEvent{audit(tenant.ID, domain.ActionTenantCreated)}); err != nil {
		t.Fatal(err)
	}
	return tenant
}

func audit(tenantID uuid.UUID, action string) domain.AuditEvent {
	return domain.AuditEvent{TenantID: tenantID, ID: domain.NewID(), OccurredAt: now(), Actor: "storetest",
		Action: action, Subject: "test", Details: []byte(`{"k":"v"}`), RequestID: "req-1"}
}

func newSource(t *testing.T, s store.Store, tenant domain.Tenant, name string) domain.TrustSource {
	t.Helper()
	src := domain.TrustSource{TenantID: tenant.ID, ID: domain.NewID(), Name: name, Kind: domain.TrustSourceKubernetes,
		Issuer: "https://" + name + ".example", Audience: tenant.TrustDomain.IDString(),
		JWKS: []byte(`{"keys":[]}`), SelectorClaims: []string{}, CreatedAt: now(), CreatedBy: "storetest"}
	if err := s.CreateTrustSource(ctx(t), src, audit(tenant.ID, domain.ActionTrustSourceCreated)); err != nil {
		t.Fatal(err)
	}
	return src
}

func newEntry(t *testing.T, s store.Store, tenant domain.Tenant, sourceID uuid.UUID, path string, selectors ...string) domain.Entry {
	t.Helper()
	e := domain.Entry{
		TenantID: tenant.ID, ID: domain.NewID(),
		SPIFFEID:      spiffeid.RequireFromString(tenant.TrustDomain.IDString() + path),
		TrustSourceID: sourceID, Selectors: selectors,
		Grants: []domain.Grant{{Audience: "ledger", Scopes: []string{"ledger:read"}}},
		JWTTTL: 5 * time.Minute, X509TTL: time.Hour, SessionTTL: 24 * time.Hour,
		CreatedAt: now(), CreatedBy: "storetest",
	}
	if e.Selectors == nil {
		e.Selectors = []string{}
	}
	if err := s.CreateEntry(ctx(t), e, audit(tenant.ID, domain.ActionEntryCreated)); err != nil {
		t.Fatal(err)
	}
	return e
}

func newSession(tenant domain.Tenant, e domain.Entry, expires time.Time) *domain.Session {
	return &domain.Session{TenantID: tenant.ID, ID: domain.NewID(), EntryID: e.ID, SPIFFEID: e.SPIFFEID.String(),
		Attestation: "test", CreatedAt: now(), ExpiresAt: expires}
}

func newSVID(tenant domain.Tenant, e domain.Entry, sessionID uuid.UUID, parent string) domain.SVID {
	return domain.SVID{TenantID: tenant.ID, ID: domain.NewID().String(), Kind: domain.SVIDJWT, SessionID: sessionID,
		EntryID: e.ID, SPIFFEID: e.SPIFFEID.String(), Audience: []string{"ledger"}, Scopes: []string{"ledger:read"},
		KeyID: "kid", ParentID: parent, IssuedAt: now(), ExpiresAt: now().Add(5 * time.Minute)}
}

// issueSession starts a session with a first SVID.
func issueSession(t *testing.T, s store.Store, tenant domain.Tenant, e domain.Entry) (*domain.Session, domain.SVID) {
	t.Helper()
	sess := newSession(tenant, e, now().Add(time.Hour))
	sv := newSVID(tenant, e, sess.ID, "")
	if err := s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), NewSession: sess, SVID: sv,
		Audit: []domain.AuditEvent{audit(tenant.ID, domain.ActionSVIDIssued)}}); err != nil {
		t.Fatal(err)
	}
	return sess, sv
}

func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	if !domain.IsReason(err, reason) {
		t.Fatalf("err = %v (reason %q), want reason %q", err, domain.ReasonOf(err), reason)
	}
}

func wantKind(t *testing.T, err error, kind domain.ErrorKind) {
	t.Helper()
	if domain.KindOf(err) != kind {
		t.Fatalf("err = %v (kind %v), want kind %v", err, domain.KindOf(err), kind)
	}
}

func testTenants(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	got, err := s.TenantByTrustDomain(ctx(t), tenant.TrustDomain.String())
	if err != nil || got.ID != tenant.ID || got.Name != tenant.Name || got.BundleSeq < 1 || !got.CreatedAt.Equal(tenant.CreatedAt) {
		t.Fatalf("TenantByTrustDomain = %+v, %v", got, err)
	}
	if got, err := s.Tenant(ctx(t), tenant.ID); err != nil || got.TrustDomain != tenant.TrustDomain {
		t.Fatalf("Tenant = %+v, %v", got, err)
	}
	_, err = s.TenantByTrustDomain(ctx(t), "missing.storetest")
	wantKind(t, err, domain.KindNotFound)

	dup := tenant
	dup.ID = domain.NewID()
	wantReason(t, s.CreateTenant(ctx(t), dup, nil, nil), "tenant_exists")

	set, err := s.Keys(ctx(t), tenant.ID)
	if err != nil || len(set.Keys) != 2 || set.BundleSeq != got.BundleSeq {
		t.Fatalf("Keys = %+v, %v", set, err)
	}
	for _, k := range set.Keys {
		if k.Status != domain.KeyActive || len(k.SealedPrivateKey) == 0 || (k.Kind == domain.KeyX509) != (len(k.Certificate) > 0) {
			t.Fatalf("key %+v", k)
		}
		if _, err := keys.Unseal(k, sealer); err != nil {
			t.Fatalf("stored key does not unseal: %v", err)
		}
	}

	// Pagination visits every tenant once, in ID order.
	second := newTenant(t, s)
	seen := map[uuid.UUID]int{}
	var last string
	page := store.PageRequest{Limit: 1}
	for range 100000 {
		p, err := s.ListTenants(ctx(t), page)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range p.Items {
			seen[x.ID]++
			if x.ID.String() <= last {
				t.Fatalf("tenants out of order: %s after %s", x.ID, last)
			}
			last = x.ID.String()
		}
		if p.NextPageToken == "" {
			break
		}
		page.Token = p.NextPageToken
	}
	if seen[tenant.ID] != 1 || seen[second.ID] != 1 {
		t.Fatalf("pagination saw the tenants %d and %d times", seen[tenant.ID], seen[second.ID])
	}
}

func testTrustSourcesAndEntries(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	src := newSource(t, s, tenant, "cluster-a")
	other := newSource(t, s, tenant, "cluster-b")

	dup := src
	dup.ID = domain.NewID()
	wantReason(t, s.CreateTrustSource(ctx(t), dup, audit(tenant.ID, "x")), "trust_source_exists")
	dup.Name = "cluster-c"
	wantReason(t, s.CreateTrustSource(ctx(t), dup, audit(tenant.ID, "x")), "trust_source_issuer_exists")

	if got, err := s.TrustSourceByIssuer(ctx(t), tenant.ID, src.Issuer); err != nil || got.ID != src.ID || got.Kind != src.Kind || got.Audience != src.Audience {
		t.Fatalf("TrustSourceByIssuer = %+v, %v", got, err)
	}
	if got, err := s.TrustSourceByName(ctx(t), tenant.ID, "cluster-b"); err != nil || got.ID != other.ID {
		t.Fatalf("TrustSourceByName = %+v, %v", got, err)
	}
	if all, err := s.TrustSources(ctx(t), tenant.ID); err != nil || len(all) != 2 || all[0].Name != "cluster-a" {
		t.Fatalf("TrustSources = %+v, %v", all, err)
	}

	api := newEntry(t, s, tenant, src.ID, "/ns/payments/sa/api", "k8s:ns:payments", "k8s:sa:api")
	ns := newEntry(t, s, tenant, src.ID, "/ns/payments", "k8s:ns:payments")
	newEntry(t, s, tenant, other.ID, "/other", "k8s:ns:payments")
	join := newEntry(t, s, tenant, uuid.Nil, "/edge/device-1")

	apiDup := api
	apiDup.ID = domain.NewID()
	wantReason(t, s.CreateEntry(ctx(t), apiDup, audit(tenant.ID, "x")), "entry_exists")
	joinDup := join
	joinDup.ID = domain.NewID()
	wantReason(t, s.CreateEntry(ctx(t), joinDup, audit(tenant.ID, "x")), "entry_exists")

	got, err := s.Entry(ctx(t), tenant.ID, api.ID)
	if err != nil || got.SPIFFEID != api.SPIFFEID || !slices.Equal(got.Selectors, api.Selectors) ||
		got.TrustSource != "cluster-a" || len(got.Grants) != 1 || got.Grants[0].Scopes[0] != "ledger:read" ||
		got.JWTTTL != api.JWTTTL || got.SessionTTL != api.SessionTTL {
		t.Fatalf("Entry = %+v, %v", got, err)
	}

	ids := func(es []domain.Entry) []uuid.UUID {
		out := make([]uuid.UUID, len(es))
		for i, e := range es {
			out[i] = e.ID
		}
		slices.SortFunc(out, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
		return out
	}
	for _, tc := range []struct {
		selectors []string
		want      []uuid.UUID
	}{
		{[]string{"k8s:ns:payments", "k8s:sa:api", "k8s:pod-name:x"}, ids([]domain.Entry{api, ns})},
		{[]string{"k8s:ns:payments"}, ids([]domain.Entry{ns})},
		{[]string{"k8s:sa:api"}, nil},
		{nil, nil},
	} {
		m, err := s.MatchEntries(ctx(t), tenant.ID, src.ID, tc.selectors)
		if err != nil || !slices.Equal(ids(m), tc.want) && len(m)+len(tc.want) > 0 {
			t.Errorf("MatchEntries(%v) = %v, %v; want %v", tc.selectors, ids(m), err, tc.want)
		}
	}
	if m, _ := s.MatchEntries(ctx(t), tenant.ID, uuid.Nil, nil); len(m) != 0 {
		t.Errorf("join-token entries matched by selectors: %v", m)
	}

	var listed []uuid.UUID
	page := store.PageRequest{Limit: 3}
	for {
		p, err := s.ListEntries(ctx(t), tenant.ID, page)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Items {
			listed = append(listed, e.ID)
		}
		if p.NextPageToken == "" {
			break
		}
		page.Token = p.NextPageToken
	}
	if len(listed) != 4 || !slices.IsSortedFunc(listed, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }) {
		t.Fatalf("ListEntries = %v", listed)
	}

	wantReason(t, s.DeleteTrustSource(ctx(t), tenant.ID, src.ID, audit(tenant.ID, "x")), store.ReasonTrustSourceInUse)
	for _, id := range []uuid.UUID{api.ID, ns.ID} {
		if _, err := s.DeleteEntry(ctx(t), tenant.ID, id, nil, []domain.AuditEvent{audit(tenant.ID, domain.ActionEntryDeleted)}); err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.DeleteEntry(ctx(t), tenant.ID, api.ID, nil, nil)
	wantKind(t, err, domain.KindNotFound)
	if err := s.DeleteTrustSource(ctx(t), tenant.ID, src.ID, audit(tenant.ID, domain.ActionTrustSourceDeleted)); err != nil {
		t.Fatal(err)
	}
	_, err = s.TrustSourceByName(ctx(t), tenant.ID, "cluster-a")
	wantKind(t, err, domain.KindNotFound)
}

func testTenantIsolation(t *testing.T, s store.Store) {
	a, b := newTenant(t, s), newTenant(t, s)
	src := newSource(t, s, a, "cluster")
	e := newEntry(t, s, a, src.ID, "/w", "k8s:ns:x")
	sess, sv := issueSession(t, s, a, e)

	_, err := s.Entry(ctx(t), b.ID, e.ID)
	wantKind(t, err, domain.KindNotFound)
	_, err = s.TrustSourceByIssuer(ctx(t), b.ID, src.Issuer)
	wantKind(t, err, domain.KindNotFound)
	_, err = s.Session(ctx(t), b.ID, sess.ID)
	wantKind(t, err, domain.KindNotFound)
	_, err = s.SVID(ctx(t), b.ID, sv.ID)
	wantKind(t, err, domain.KindNotFound)
	if m, err := s.MatchEntries(ctx(t), b.ID, src.ID, []string{"k8s:ns:x"}); err != nil || len(m) != 0 {
		t.Fatalf("tenant B matched tenant A's entry: %v %v", m, err)
	}
	_, err = s.DeleteEntry(ctx(t), b.ID, e.ID, nil, nil)
	wantKind(t, err, domain.KindNotFound)

	// Renewing A's SVID through B finds nothing.
	next := newSVID(b, e, sess.ID, sv.ID)
	err = s.Renew(ctx(t), store.RenewRequest{TenantID: b.ID, Now: now(), ParentID: sv.ID, SVID: next})
	wantKind(t, err, domain.KindNotFound)

	// An exchange in B's name cannot continue A's session.
	err = s.Issue(ctx(t), store.IssueRequest{TenantID: b.ID, Now: now(), SVID: newSVID(b, e, sess.ID, "")})
	wantReason(t, err, store.ReasonSessionInactive)

	if p, err := s.ListAuditEvents(ctx(t), b.ID, "", store.PageRequest{}); err != nil || len(p.Items) != 1 || p.Items[0].Action != domain.ActionTenantCreated {
		t.Fatalf("tenant B's audit log = %+v, %v", p.Items, err)
	}
}

func testJoinTokenSingleUse(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	e := newEntry(t, s, tenant, uuid.Nil, "/edge/device")
	hash := sha256.Sum256([]byte("sbjt_secret"))
	jt := domain.JoinToken{TenantID: tenant.ID, ID: domain.NewID(), Hash: hash[:], EntryID: e.ID,
		ExpiresAt: now().Add(10 * time.Minute), CreatedAt: now(), CreatedBy: "storetest"}
	if err := s.CreateJoinToken(ctx(t), jt, audit(tenant.ID, domain.ActionJoinTokenCreated)); err != nil {
		t.Fatal(err)
	}
	got, err := s.JoinTokenByHash(ctx(t), tenant.ID, hash[:])
	if err != nil || got.ID != jt.ID || got.EntryID != e.ID || !got.UsedAt.IsZero() {
		t.Fatalf("JoinTokenByHash = %+v, %v", got, err)
	}

	const workers = 16
	var ok, replays atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			sess := newSession(tenant, e, now().Add(time.Hour))
			err := s.Issue(context.Background(), store.IssueRequest{TenantID: tenant.ID, Now: now(), JoinTokenID: jt.ID,
				NewSession: sess, SVID: newSVID(tenant, e, sess.ID, ""), Audit: []domain.AuditEvent{audit(tenant.ID, domain.ActionSVIDIssued)}})
			switch {
			case err == nil:
				ok.Add(1)
			case domain.IsReason(err, store.ReasonReplayed):
				replays.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || replays.Load() != workers-1 {
		t.Fatalf("%d issuances succeeded and %d were replays, want 1 and %d", ok.Load(), replays.Load(), workers-1)
	}
	p, _ := s.ListAuditEvents(ctx(t), tenant.ID, domain.ActionSVIDIssued, store.PageRequest{})
	if len(p.Items) != 1 {
		t.Fatalf("%d issuance audit events, want exactly 1: failed issuances must not write", len(p.Items))
	}

	expired := jt
	expired.ID, expired.Hash, expired.ExpiresAt = domain.NewID(), bytes.Repeat([]byte{1}, 32), now().Add(-time.Second)
	if err := s.CreateJoinToken(ctx(t), expired, audit(tenant.ID, "x")); err != nil {
		t.Fatal(err)
	}
	sess := newSession(tenant, e, now().Add(time.Hour))
	err = s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), JoinTokenID: expired.ID, NewSession: sess, SVID: newSVID(tenant, e, sess.ID, "")})
	wantKind(t, err, domain.KindUnauthenticated)
	if _, err := s.Session(ctx(t), tenant.ID, sess.ID); domain.KindOf(err) != domain.KindNotFound {
		t.Fatalf("a failed issuance created its session: %v", err)
	}

	// Deleting the entry deletes its join tokens.
	if _, err := s.DeleteEntry(ctx(t), tenant.ID, e.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	_, err = s.JoinTokenByHash(ctx(t), tenant.ID, hash[:])
	wantKind(t, err, domain.KindNotFound)
}

func testReplayKeySingleUse(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	src := newSource(t, s, tenant, "github")
	e := newEntry(t, s, tenant, src.ID, "/ci", "oidc:repository:acme/app")
	key := domain.ReplayKey{TenantID: tenant.ID, SourceID: src.ID, TokenID: "run-1-attempt-1", ExpiresAt: now().Add(5 * time.Minute)}

	const workers = 16
	var ok, replays atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			sess := newSession(tenant, e, now().Add(time.Hour))
			k := key
			err := s.Issue(context.Background(), store.IssueRequest{TenantID: tenant.ID, Now: now(), ReplayKey: &k,
				NewSession: sess, SVID: newSVID(tenant, e, sess.ID, "")})
			switch {
			case err == nil:
				ok.Add(1)
			case domain.IsReason(err, store.ReasonReplayed):
				replays.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || replays.Load() != workers-1 {
		t.Fatalf("%d succeeded, %d replays; want 1 and %d", ok.Load(), replays.Load(), workers-1)
	}

	// The same token ID from another trust source is a different token.
	other := newSource(t, s, tenant, "gitlab")
	k := key
	k.SourceID = other.ID
	sess := newSession(tenant, e, now().Add(time.Hour))
	if err := s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), ReplayKey: &k, NewSession: sess, SVID: newSVID(tenant, e, sess.ID, "")}); err != nil {
		t.Fatal(err)
	}
}

func testIssueRequiresActiveSession(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	e := newEntry(t, s, tenant, uuid.Nil, "/w")
	sess, _ := issueSession(t, s, tenant, e)

	// A second SVID in the same session (a token exchange).
	if err := s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), SVID: newSVID(tenant, e, sess.ID, "")}); err != nil {
		t.Fatal(err)
	}
	err := s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), SVID: newSVID(tenant, e, domain.NewID(), "")})
	wantReason(t, err, store.ReasonSessionInactive)
	err = s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: sess.ExpiresAt, SVID: newSVID(tenant, e, sess.ID, "")})
	wantReason(t, err, store.ReasonSessionInactive)

	rev := domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "storetest", Revocation: revocation.Revocation{
		Kind: revocation.KindSession, Value: sess.ID.String(), RevokedAt: now(), ExpiresAt: now().Add(time.Hour), Reason: "test"}}
	if _, err := s.Revoke(ctx(t), rev, []domain.AuditEvent{audit(tenant.ID, domain.ActionRevocationCreated)}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Session(ctx(t), tenant.ID, sess.ID)
	if err != nil || got.RevokedAt.IsZero() || got.Active(now()) {
		t.Fatalf("revoked session = %+v, %v", got, err)
	}
	err = s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), SVID: newSVID(tenant, e, sess.ID, "")})
	wantReason(t, err, store.ReasonSessionInactive)
}

func testRenewOnce(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	e := newEntry(t, s, tenant, uuid.Nil, "/w")
	sess, parent := issueSession(t, s, tenant, e)

	const workers = 16
	var ok, replays atomic.Int32
	var winner atomic.Value
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			next := newSVID(tenant, e, sess.ID, parent.ID)
			err := s.Renew(context.Background(), store.RenewRequest{TenantID: tenant.ID, Now: now(), ParentID: parent.ID, SVID: next,
				Audit: []domain.AuditEvent{audit(tenant.ID, domain.ActionSVIDRenewed)}})
			switch {
			case err == nil:
				ok.Add(1)
				winner.Store(next.ID)
			case domain.IsReason(err, store.ReasonAlreadyRenewed):
				replays.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || replays.Load() != workers-1 {
		t.Fatalf("%d renewals succeeded and %d were rejected, want 1 and %d", ok.Load(), replays.Load(), workers-1)
	}
	got, err := s.SVID(ctx(t), tenant.ID, parent.ID)
	if err != nil || got.RenewedAt.IsZero() {
		t.Fatalf("parent = %+v, %v", got, err)
	}
	child, err := s.SVID(ctx(t), tenant.ID, winner.Load().(string))
	if err != nil || child.ParentID != parent.ID || !child.RenewedAt.IsZero() || !slices.Equal(child.Scopes, []string{"ledger:read"}) {
		t.Fatalf("child = %+v, %v", child, err)
	}
	if p, _ := s.ListAuditEvents(ctx(t), tenant.ID, domain.ActionSVIDRenewed, store.PageRequest{}); len(p.Items) != 1 {
		t.Fatalf("%d renewal audit events, want 1", len(p.Items))
	}
	err = s.Renew(ctx(t), store.RenewRequest{TenantID: tenant.ID, Now: now(), ParentID: "unknown", SVID: newSVID(tenant, e, sess.ID, "unknown")})
	wantKind(t, err, domain.KindNotFound)
}

func testNotRevokedGuard(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	e := newEntry(t, s, tenant, uuid.Nil, "/w")
	sess, sv := issueSession(t, s, tenant, e)
	cred := &revocation.Credential{TrustDomain: tenant.TrustDomain.String(), ID: sv.ID, SessionID: sess.ID.String(),
		SPIFFEID: e.SPIFFEID.String(), KeyID: "kid-1", IssuedAt: sv.IssuedAt}

	issue := func() error {
		return s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: now(), NotRevoked: cred, SVID: newSVID(tenant, e, sess.ID, "")})
	}
	if err := issue(); err != nil {
		t.Fatal(err)
	}
	revoke := func(kind revocation.Kind, value string, at time.Time) {
		t.Helper()
		rev := domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "storetest", Revocation: revocation.Revocation{
			Kind: kind, Value: value, RevokedAt: at, ExpiresAt: now().Add(time.Hour)}}
		if _, err := s.Revoke(ctx(t), rev, nil); err != nil {
			t.Fatal(err)
		}
	}
	// A SPIFFE ID revocation older than the credential does not match it.
	revoke(revocation.KindSPIFFEID, e.SPIFFEID.String(), sv.IssuedAt.Add(-time.Second))
	if err := issue(); err != nil {
		t.Fatalf("revocation older than the credential matched: %v", err)
	}
	revoke(revocation.KindKey, "kid-1", now())
	wantReason(t, issue(), store.ReasonCredentialRevoked)
	err := s.Renew(ctx(t), store.RenewRequest{TenantID: tenant.ID, Now: now(), ParentID: sv.ID, NotRevoked: cred, SVID: newSVID(tenant, e, sess.ID, sv.ID)})
	wantReason(t, err, store.ReasonCredentialRevoked)
	if got, _ := s.SVID(ctx(t), tenant.ID, sv.ID); !got.RenewedAt.IsZero() {
		t.Fatal("a refused renewal marked the parent renewed")
	}
}

func testRevocationFeed(t *testing.T, s store.Store) {
	a, b := newTenant(t, s), newTenant(t, s)
	_, start, err := s.RevocationsSince(ctx(t), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Re-read the head without a limit: with a limit of 1 it is the first
	// unexpired revocation, not the newest.
	for {
		revs, head, err := s.RevocationsSince(ctx(t), start, 10000)
		if err != nil {
			t.Fatal(err)
		}
		start = head
		if len(revs) == 0 {
			break
		}
	}

	const workers, perWorker = 8, 10
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			tenant := a
			if w%2 == 1 {
				tenant = b
			}
			for i := range perWorker {
				rev := domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "storetest", Revocation: revocation.Revocation{
					Kind: revocation.KindSVID, Value: fmt.Sprintf("w%d-%d", w, i), RevokedAt: now(), ExpiresAt: now().Add(time.Hour), Reason: "feed"}}
				stored, err := s.Revoke(context.Background(), rev, []domain.AuditEvent{audit(tenant.ID, domain.ActionRevocationCreated)})
				if err != nil {
					t.Error(err)
					return
				}
				if stored.Seq <= start || stored.TrustDomain != tenant.TrustDomain.String() {
					t.Errorf("stored revocation = %+v", stored)
				}
			}
		})
	}
	wg.Wait()

	// Read the feed in small pages, as a replica catching up would.
	ours := map[string]int{}
	var lastSeq int64
	since := start
	for {
		revs, head, err := s.RevocationsSince(ctx(t), since, 7)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range revs {
			if r.Seq <= lastSeq {
				t.Fatalf("feed not strictly increasing: %d after %d", r.Seq, lastSeq)
			}
			lastSeq = r.Seq
			if r.TrustDomain == a.TrustDomain.String() || r.TrustDomain == b.TrustDomain.String() {
				ours[r.Value]++
			}
		}
		if head < since {
			t.Fatalf("head went backwards: %d < %d", head, since)
		}
		if len(revs) == 0 && head == since {
			break
		}
		since = head
	}
	if len(ours) != workers*perWorker {
		t.Fatalf("feed delivered %d of %d revocations", len(ours), workers*perWorker)
	}
	for v, n := range ours {
		if n != 1 {
			t.Fatalf("revocation %s delivered %d times", v, n)
		}
	}

	expired := domain.Revocation{TenantID: a.ID, ID: domain.NewID(), RevokedBy: "storetest", Revocation: revocation.Revocation{
		Kind: revocation.KindSVID, Value: "already-expired", RevokedAt: now().Add(-2 * time.Hour), ExpiresAt: now().Add(-time.Hour)}}
	if _, err := s.Revoke(ctx(t), expired, nil); err != nil {
		t.Fatal(err)
	}
	revs, _, err := s.RevocationsSince(ctx(t), since, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range revs {
		if r.Value == "already-expired" {
			t.Fatal("the feed returned an expired revocation")
		}
	}
}

func testUpdateKeys(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	before, _ := s.Tenant(ctx(t), tenant.ID)

	// Two active JWT keys violate the invariant; nothing changes.
	_, err := s.UpdateKeys(ctx(t), tenant.ID, func(current []domain.SigningKey) (store.KeyChange, error) {
		k, err := keys.Generate(tenant.ID, tenant.TrustDomain, domain.KeyJWT, now(), 0, sealer)
		k.Status = domain.KeyActive
		return store.KeyChange{Inserts: []domain.SigningKey{k}}, err
	})
	wantKind(t, err, domain.KindConflict)
	if set, _ := s.Keys(ctx(t), tenant.ID); len(set.Keys) != 2 || set.BundleSeq != before.BundleSeq {
		t.Fatalf("a rejected change was applied: %+v", set)
	}

	// Concurrent planners are serialised: each sees the previous change,
	// so exactly one stages a successor.
	const workers = 8
	var staged atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			ch, err := s.UpdateKeys(context.Background(), tenant.ID, func(current []domain.SigningKey) (store.KeyChange, error) {
				for _, k := range current {
					if k.Kind == domain.KeyJWT && k.Status == domain.KeyStaged {
						return store.KeyChange{}, nil
					}
				}
				k, err := keys.Generate(tenant.ID, tenant.TrustDomain, domain.KeyJWT, now(), 0, sealer)
				return store.KeyChange{Inserts: []domain.SigningKey{k}, Audit: []domain.AuditEvent{audit(tenant.ID, domain.ActionKeyStaged)}}, err
			})
			if err != nil {
				t.Error(err)
			}
			if len(ch.Inserts) == 1 {
				staged.Add(1)
			}
		})
	}
	wg.Wait()
	if staged.Load() != 1 {
		t.Fatalf("%d planners staged a key, want 1", staged.Load())
	}

	// Rotate: retire the active key, then promote the staged one; with a
	// key revocation for good measure.
	var oldID, newID string
	_, err = s.UpdateKeys(ctx(t), tenant.ID, func(current []domain.SigningKey) (store.KeyChange, error) {
		var ch store.KeyChange
		for _, k := range current {
			if k.Kind != domain.KeyJWT {
				continue
			}
			switch k.Status {
			case domain.KeyActive:
				oldID = k.ID
				k.Status, k.SealedPrivateKey = domain.KeyExpired, nil
				ch.Updates = append([]domain.SigningKey{k}, ch.Updates...)
			case domain.KeyStaged:
				newID = k.ID
				k.Status, k.ActivatedAt = domain.KeyActive, now()
				ch.Updates = append(ch.Updates, k)
			}
		}
		ch.Revocations = []domain.Revocation{{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: domain.ActorSystem,
			Revocation: revocation.Revocation{Kind: revocation.KindKey, Value: oldID, RevokedAt: now(), ExpiresAt: now().Add(time.Hour)}}}
		return ch, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.Keys(ctx(t), tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := s.Tenant(ctx(t), tenant.ID)
	if after.BundleSeq <= before.BundleSeq || set.BundleSeq != after.BundleSeq {
		t.Fatalf("bundle sequence %d -> %d (keys say %d)", before.BundleSeq, after.BundleSeq, set.BundleSeq)
	}
	var active []string
	for _, k := range set.Keys {
		if k.ID == oldID {
			t.Fatal("Keys returned an expired key")
		}
		if k.Kind == domain.KeyJWT && k.Status == domain.KeyActive {
			active = append(active, k.ID)
		}
	}
	if !slices.Equal(active, []string{newID}) {
		t.Fatalf("active JWT keys = %v, want [%s]", active, newID)
	}

	// Retiring a key destroys its private key: a retired key that keeps
	// one breaks the invariant, as does an active key without one.
	for name, mutate := range map[string]func(*domain.SigningKey){
		"retired with its private key": func(k *domain.SigningKey) { k.Status, k.RetiredAt = domain.KeyRetired, now() },
		"active without a private key": func(k *domain.SigningKey) { k.SealedPrivateKey = nil },
	} {
		_, err = s.UpdateKeys(ctx(t), tenant.ID, func(current []domain.SigningKey) (store.KeyChange, error) {
			for _, k := range current {
				if k.ID == newID {
					mutate(&k)
					return store.KeyChange{Updates: []domain.SigningKey{k}}, nil
				}
			}
			return store.KeyChange{}, errors.New("active key not found")
		})
		if !domain.IsReason(err, "signing_key_invariant") {
			t.Fatalf("%s: %v, want signing_key_invariant", name, err)
		}
	}
}

func testAuditEvents(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	e := newEntry(t, s, tenant, uuid.Nil, "/w")
	for range 5 {
		issueSession(t, s, tenant, e)
	}
	all, err := s.ListAuditEvents(ctx(t), tenant.ID, "", store.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Items) != 7 { // tenant.created, entry.created, 5 x svid.issued
		t.Fatalf("%d audit events, want 7", len(all.Items))
	}
	if !slices.IsSortedFunc(all.Items, func(a, b domain.AuditEvent) int { return bytes.Compare(b.ID[:], a.ID[:]) }) {
		t.Fatal("audit events are not newest first")
	}
	got := all.Items[0]
	if got.Actor != "storetest" || got.Subject != "test" || got.RequestID != "req-1" || !bytes.Contains(got.Details, []byte(`"k"`)) || got.OccurredAt.IsZero() {
		t.Fatalf("event = %+v", got)
	}
	var paged []uuid.UUID
	page := store.PageRequest{Limit: 2}
	for {
		p, err := s.ListAuditEvents(ctx(t), tenant.ID, domain.ActionSVIDIssued, page)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range p.Items {
			if ev.Action != domain.ActionSVIDIssued {
				t.Fatalf("filter returned %s", ev.Action)
			}
			paged = append(paged, ev.ID)
		}
		if p.NextPageToken == "" {
			break
		}
		page.Token = p.NextPageToken
	}
	if len(paged) != 5 {
		t.Fatalf("paged %d issuance events, want 5", len(paged))
	}
	_, err = s.ListAuditEvents(ctx(t), tenant.ID, "", store.PageRequest{Token: "not-a-token"})
	wantKind(t, err, domain.KindInvalid)

	if err := s.AppendAudit(ctx(t), tenant.ID, []domain.AuditEvent{audit(tenant.ID, domain.ActionRenewalReplayed)}); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.ListAuditEvents(ctx(t), tenant.ID, domain.ActionRenewalReplayed, store.PageRequest{}); len(p.Items) != 1 {
		t.Fatalf("appended event not listed: %+v", p.Items)
	}
}

func testPurge(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	e := newEntry(t, s, tenant, uuid.Nil, "/w")
	old := now().Add(-48 * time.Hour)

	expiredSess := newSession(tenant, e, old.Add(time.Hour))
	expiredSess.CreatedAt = old
	expiredSVID := newSVID(tenant, e, expiredSess.ID, "")
	expiredSVID.IssuedAt, expiredSVID.ExpiresAt = old, old.Add(5*time.Minute)
	if err := s.Issue(ctx(t), store.IssueRequest{TenantID: tenant.ID, Now: old, NewSession: expiredSess, SVID: expiredSVID}); err != nil {
		t.Fatal(err)
	}
	liveSess, liveSVID := issueSession(t, s, tenant, e)
	oldRev := domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "storetest", Revocation: revocation.Revocation{
		Kind: revocation.KindSVID, Value: "old", RevokedAt: old, ExpiresAt: old.Add(time.Hour)}}
	if _, err := s.Revoke(ctx(t), oldRev, nil); err != nil {
		t.Fatal(err)
	}

	res, err := s.Purge(ctx(t), store.PurgeRequest{Now: now(), Margin: time.Hour, Limit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	if res["svids"] < 1 || res["sessions"] < 1 || res["revocations"] < 1 {
		t.Fatalf("purge result = %v", res)
	}
	_, err = s.SVID(ctx(t), tenant.ID, expiredSVID.ID)
	wantKind(t, err, domain.KindNotFound)
	_, err = s.Session(ctx(t), tenant.ID, expiredSess.ID)
	wantKind(t, err, domain.KindNotFound)
	if _, err := s.SVID(ctx(t), tenant.ID, liveSVID.ID); err != nil {
		t.Fatalf("live SVID purged: %v", err)
	}
	if _, err := s.Session(ctx(t), tenant.ID, liveSess.ID); err != nil {
		t.Fatalf("live session purged: %v", err)
	}

	// Audit retention removes only events older than the retention, and
	// never anything younger than the floor.
	oldEvent := audit(tenant.ID, "old.event")
	oldEvent.OccurredAt = now().Add(-72 * time.Hour)
	if err := s.AppendAudit(ctx(t), tenant.ID, []domain.AuditEvent{oldEvent}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Purge(ctx(t), store.PurgeRequest{Now: now(), Margin: time.Hour, AuditRetention: time.Second, Limit: 10000}); err != nil {
		t.Fatal(err)
	}
	p, _ := s.ListAuditEvents(ctx(t), tenant.ID, "", store.PageRequest{})
	if len(p.Items) == 0 || slices.ContainsFunc(p.Items, func(e domain.AuditEvent) bool { return e.Action == "old.event" }) {
		t.Fatalf("retention kept the 72h-old event or removed recent ones: %d events", len(p.Items))
	}
	// A purge without retention keeps every event.
	before := len(p.Items)
	if _, err := s.Purge(ctx(t), store.PurgeRequest{Now: now(), Margin: time.Hour, Limit: 10000}); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.ListAuditEvents(ctx(t), tenant.ID, "", store.PageRequest{}); len(p.Items) != before {
		t.Fatalf("purge without retention deleted audit events")
	}
}

func testListen(t *testing.T, s store.Store) {
	tenant := newTenant(t, s)
	lctx, cancel := context.WithCancel(ctx(t))
	defer cancel()
	ready := make(chan struct{})
	events := make(chan store.Event, 16)
	done := make(chan error, 1)
	go func() {
		done <- s.Listen(lctx, func() { close(ready) }, func(ev store.Event) { events <- ev })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Listen returned before ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Listen never became ready")
	}

	wait := func(match func(store.Event) bool) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case ev := <-events:
				if match(ev) {
					return
				}
			case <-deadline:
				t.Fatal("notification not delivered")
			}
		}
	}
	rev := domain.Revocation{TenantID: tenant.ID, ID: domain.NewID(), RevokedBy: "storetest", Revocation: revocation.Revocation{
		Kind: revocation.KindSVID, Value: "x", RevokedAt: now(), ExpiresAt: now().Add(time.Hour)}}
	if _, err := s.Revoke(ctx(t), rev, nil); err != nil {
		t.Fatal(err)
	}
	wait(func(ev store.Event) bool { return ev.Revocations })

	if _, err := s.UpdateKeys(ctx(t), tenant.ID, func(current []domain.SigningKey) (store.KeyChange, error) {
		k, err := keys.Generate(tenant.ID, tenant.TrustDomain, domain.KeyX509, now(), time.Hour, sealer)
		return store.KeyChange{Inserts: []domain.SigningKey{k}}, err
	}); err != nil {
		t.Fatal(err)
	}
	wait(func(ev store.Event) bool { return ev.KeysChanged == tenant.ID })

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Listen returned %v after cancel", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Listen did not stop")
	}
}
