package revocation_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func rev(seq int64, td string, kind revocation.Kind, value string, revokedAt time.Time) revocation.Revocation {
	return revocation.Revocation{Seq: seq, TrustDomain: td, Kind: kind, Value: value,
		RevokedAt: revokedAt, ExpiresAt: revokedAt.Add(time.Hour), Reason: "test"}
}

func TestCheckMatchesEachKind(t *testing.T) {
	s := revocation.NewSet()
	s.Apply([]revocation.Revocation{
		rev(1, "acme.test", revocation.KindSVID, "jti-1", t0),
		rev(2, "acme.test", revocation.KindSession, "sess-1", t0),
		rev(3, "acme.test", revocation.KindKey, "kid-1", t0),
		rev(4, "acme.test", revocation.KindSPIFFEID, "spiffe://acme.test/api", t0),
	}, 4, t0)

	base := revocation.Credential{TrustDomain: "acme.test", ID: "jti-x", SessionID: "sess-x", KeyID: "kid-x",
		SPIFFEID: "spiffe://acme.test/other", IssuedAt: t0.Add(-time.Minute)}
	tests := []struct {
		name   string
		mutate func(*revocation.Credential)
		want   bool
	}{
		{"unrelated credential", func(*revocation.Credential) {}, false},
		{"revoked svid id", func(c *revocation.Credential) { c.ID = "jti-1" }, true},
		{"revoked session", func(c *revocation.Credential) { c.SessionID = "sess-1" }, true},
		{"revoked signing key", func(c *revocation.Credential) { c.KeyID = "kid-1" }, true},
		{"spiffe id issued before revocation", func(c *revocation.Credential) { c.SPIFFEID = "spiffe://acme.test/api" }, true},
		{"spiffe id issued at revocation instant", func(c *revocation.Credential) {
			c.SPIFFEID, c.IssuedAt = "spiffe://acme.test/api", t0
		}, true},
		{"spiffe id issued after revocation", func(c *revocation.Credential) {
			c.SPIFFEID, c.IssuedAt = "spiffe://acme.test/api", t0.Add(time.Second)
		}, false},
		{"same values in another trust domain", func(c *revocation.Credential) {
			c.TrustDomain, c.ID, c.SessionID = "other.test", "jti-1", "sess-1"
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := base
			tt.mutate(&c)
			if _, got := s.Check(c); got != tt.want {
				t.Fatalf("Check = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestApplyIgnoresReplayedBatches(t *testing.T) {
	s := revocation.NewSet()
	batch := []revocation.Revocation{rev(1, "a.test", revocation.KindSVID, "x", t0), rev(2, "a.test", revocation.KindSVID, "y", t0)}
	s.Apply(batch, 2, t0)
	s.Apply(batch, 2, t0.Add(time.Second))
	if s.Len() != 2 || s.Head() != 2 {
		t.Fatalf("len=%d head=%d, want 2 and 2", s.Len(), s.Head())
	}
	if !s.SyncedAt().Equal(t0.Add(time.Second)) {
		t.Errorf("SyncedAt not advanced by an empty re-read")
	}
	// The head reported by the source moves forward even without entries
	// for this trust domain.
	s.MarkSynced(10, t0.Add(2*time.Second))
	if s.Head() != 10 {
		t.Errorf("head = %d, want 10", s.Head())
	}
}

func TestSinceIsACursorPerTrustDomain(t *testing.T) {
	s := revocation.NewSet()
	s.Apply([]revocation.Revocation{
		rev(1, "a.test", revocation.KindSVID, "1", t0),
		rev(2, "b.test", revocation.KindSVID, "2", t0),
		rev(3, "a.test", revocation.KindSVID, "3", t0),
	}, 3, t0)
	revs, head, _ := s.Since("a.test", 0)
	if len(revs) != 2 || revs[0].Seq != 1 || revs[1].Seq != 3 || head != 3 {
		t.Fatalf("Since(a, 0) = %v head %d", revs, head)
	}
	if revs, _, _ := s.Since("a.test", 1); len(revs) != 1 || revs[0].Seq != 3 {
		t.Fatalf("Since(a, 1) = %v", revs)
	}
	if revs, _, _ := s.Since("a.test", 3); len(revs) != 0 {
		t.Fatalf("Since(a, 3) = %v, want none", revs)
	}
	if revs, _, _ := s.Since("unknown.test", 0); len(revs) != 0 {
		t.Fatalf("unknown trust domain returned %v", revs)
	}
}

func TestPruneKeepsCoverageOfDuplicates(t *testing.T) {
	s := revocation.NewSet()
	early := rev(1, "a.test", revocation.KindSPIFFEID, "spiffe://a.test/w", t0)
	late := rev(2, "a.test", revocation.KindSPIFFEID, "spiffe://a.test/w", t0.Add(30*time.Minute))
	s.Apply([]revocation.Revocation{early, late}, 2, t0)

	// Past the first revocation's expiry only the second remains, and it
	// still covers credentials issued before it.
	if n := s.Prune(early.ExpiresAt.Add(time.Second)); n != 1 {
		t.Fatalf("pruned %d, want 1", n)
	}
	c := revocation.Credential{TrustDomain: "a.test", SPIFFEID: "spiffe://a.test/w", IssuedAt: t0.Add(20 * time.Minute)}
	if _, ok := s.Check(c); !ok {
		t.Fatal("pruning the older revocation lost the newer one's coverage")
	}
	s.Prune(late.ExpiresAt.Add(time.Second))
	if _, ok := s.Check(c); ok || s.Len() != 0 {
		t.Fatalf("expired revocations still held (len %d)", s.Len())
	}
	if s.Head() != 2 {
		t.Errorf("pruning moved the head to %d", s.Head())
	}
}

func TestChangedBroadcastsOnlyOnNewEntries(t *testing.T) {
	s := revocation.NewSet()
	ch := s.Changed()
	s.MarkSynced(0, t0)
	select {
	case <-ch:
		t.Fatal("an empty sync woke watchers")
	default:
	}
	s.Apply([]revocation.Revocation{rev(1, "a.test", revocation.KindSVID, "x", t0)}, 1, t0)
	select {
	case <-ch:
	default:
		t.Fatal("watchers not woken by a new revocation")
	}
}

func TestConcurrentApplyAndCheck(t *testing.T) {
	s := revocation.NewSet()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := int64(1); i <= 500; i++ {
			s.Apply([]revocation.Revocation{rev(i, "a.test", revocation.KindSVID, fmt.Sprint(i), t0)}, i, t0)
			if i%50 == 0 {
				s.Prune(t0)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			s.Check(revocation.Credential{TrustDomain: "a.test", ID: fmt.Sprint(i % 500)})
			s.Since("a.test", int64(i%500))
			<-time.After(0)
		}
	}()
	wg.Wait()
	if _, ok := s.Check(revocation.Credential{TrustDomain: "a.test", ID: "500"}); !ok {
		t.Fatal("last revocation missing")
	}
}
