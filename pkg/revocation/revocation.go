// Package revocation holds revocation lists of SPIFFE credentials. A Set is
// filled from the broker's revocation feed (the broker itself reads it from
// PostgreSQL; relying parties stream or poll it) and answers whether a
// credential is revoked.
//
// Credentials are short-lived, so a revocation only has to outlive the
// credentials it can match: each one carries an expiry after which it is
// pruned, keeping the set small however many revocations accumulate.
package revocation

import (
	"slices"
	"sync"
	"time"
)

// Kind names what a revocation applies to.
type Kind string

const (
	// KindSVID revokes one credential by ID: a JWT-SVID's jti or an
	// X.509-SVID's serial number.
	KindSVID Kind = "svid"
	// KindSession revokes every credential of a renewal session.
	KindSession Kind = "session"
	// KindSPIFFEID revokes every credential of a SPIFFE ID issued at or
	// before the revocation.
	KindSPIFFEID Kind = "spiffe_id"
	// KindKey revokes every credential signed by a key or CA.
	KindKey Kind = "key"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	switch k {
	case KindSVID, KindSession, KindSPIFFEID, KindKey:
		return true
	}
	return false
}

// Revocation is one entry of the feed.
type Revocation struct {
	// Seq orders the broker-wide feed; it increases in commit order.
	Seq         int64
	TrustDomain string
	Kind        Kind
	Value       string
	RevokedAt   time.Time
	// ExpiresAt is when every credential the revocation can match has expired.
	ExpiresAt time.Time
	Reason    string
}

// Credential is what a revocation can match in an SVID.
type Credential struct {
	TrustDomain string
	// ID is a JWT-SVID's jti or an X.509-SVID's hex serial number.
	ID        string
	SessionID string
	SPIFFEID  string
	// KeyID is the JWT signing key ID, or the X.509 authority key ID.
	KeyID    string
	IssuedAt time.Time
}

// Set is a concurrency-safe revocation list for any number of trust
// domains.
type Set struct {
	mu       sync.RWMutex
	head     int64
	syncedAt time.Time
	domains  map[string]*domain
	changed  chan struct{}
}

type domain struct {
	byKind map[Kind]map[string]Revocation
	log    []Revocation // ascending Seq
}

// NewSet returns an empty set.
func NewSet() *Set {
	return &Set{domains: map[string]*domain{}, changed: make(chan struct{})}
}

// Apply adds revocations, which must be in ascending Seq order, and
// advances the head to head (or to the last applied Seq, if greater).
// Entries at or below the current head are ignored, so overlapping
// batches are harmless. syncedAt records when the source was read.
func (s *Set) Apply(revs []Revocation, head int64, syncedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	added := false
	for _, r := range revs {
		if r.Seq <= s.head || !r.Kind.Valid() {
			continue
		}
		d := s.domains[r.TrustDomain]
		if d == nil {
			d = &domain{byKind: map[Kind]map[string]Revocation{}}
			s.domains[r.TrustDomain] = d
		}
		d.index(r)
		d.log = append(d.log, r)
		s.head = r.Seq
		added = true
	}
	s.head = max(s.head, head)
	if syncedAt.After(s.syncedAt) {
		s.syncedAt = syncedAt
	}
	if added {
		close(s.changed)
		s.changed = make(chan struct{})
	}
}

// MarkSynced records a successful read of the source that found nothing new.
func (s *Set) MarkSynced(head int64, at time.Time) { s.Apply(nil, head, at) }

// Check returns the revocation that matches c, if any.
func (s *Set) Check(c Credential) (Revocation, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d := s.domains[c.TrustDomain]
	if d == nil {
		return Revocation{}, false
	}
	if r, ok := d.byKind[KindSVID][c.ID]; ok && c.ID != "" {
		return r, true
	}
	if r, ok := d.byKind[KindSession][c.SessionID]; ok && c.SessionID != "" {
		return r, true
	}
	if r, ok := d.byKind[KindKey][c.KeyID]; ok && c.KeyID != "" {
		return r, true
	}
	if r, ok := d.byKind[KindSPIFFEID][c.SPIFFEID]; ok && c.SPIFFEID != "" && !c.IssuedAt.After(r.RevokedAt) {
		return r, true
	}
	return Revocation{}, false
}

// Since returns the trust domain's revocations with Seq greater than
// since, in order, with the head and sync time they are current as of.
func (s *Set) Since(trustDomain string, since int64) (revs []Revocation, head int64, syncedAt time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if d := s.domains[trustDomain]; d != nil {
		i, _ := slices.BinarySearchFunc(d.log, since, func(r Revocation, seq int64) int {
			switch {
			case r.Seq <= seq:
				return -1
			default:
				return 1
			}
		})
		revs = slices.Clone(d.log[i:])
	}
	return revs, s.head, s.syncedAt
}

// Prune drops revocations that expired before now and returns how many.
func (s *Set) Prune(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := 0
	for name, d := range s.domains {
		kept := d.log[:0]
		for _, r := range d.log {
			if r.ExpiresAt.Before(now) {
				pruned++
				continue
			}
			kept = append(kept, r)
		}
		clear(d.log[len(kept):])
		d.log = kept
		if len(d.log) == 0 {
			delete(s.domains, name)
			continue
		}
		// Rebuild the index: several revocations may share a value.
		d.byKind = map[Kind]map[string]Revocation{}
		for _, r := range d.log {
			d.index(r)
		}
	}
	return pruned
}

func (d *domain) index(r Revocation) {
	m := d.byKind[r.Kind]
	if m == nil {
		m = map[string]Revocation{}
		d.byKind[r.Kind] = m
	}
	// A later revocation of the same SPIFFE ID covers more credentials.
	if prev, ok := m[r.Value]; !ok || r.RevokedAt.After(prev.RevokedAt) {
		m[r.Value] = r
	}
}

// Head returns the highest Seq applied (or reported by the source).
func (s *Set) Head() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.head
}

// SyncedAt returns when the source was last read successfully; zero if
// never.
func (s *Set) SyncedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.syncedAt
}

// Len returns the number of revocations held.
func (s *Set) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, d := range s.domains {
		n += len(d.log)
	}
	return n
}

// Changed returns a channel that is closed the next time Apply adds a
// revocation.
func (s *Set) Changed() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.changed
}
