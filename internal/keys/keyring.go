package keys

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
)

// KeySet is a tenant's keys that have not expired, with the sequence number
// of the trust bundle they make up.
type KeySet struct {
	Keys      []domain.SigningKey
	BundleSeq int64
}

// KeyStore loads a tenant's keys.
type KeyStore interface {
	Keys(ctx context.Context, tenantID uuid.UUID) (KeySet, error)
}

// Snapshot is a tenant's unsealed keys as loaded at one moment.
type Snapshot struct {
	TenantID   uuid.UUID
	BundleSeq  int64
	ActiveJWT  *Material
	ActiveX509 *Material
	keys       []*Material
	byID       map[string]*Material
	LoadedAt   time.Time
}

// Records returns the key records in the snapshot.
func (s *Snapshot) Records() []domain.SigningKey {
	out := make([]domain.SigningKey, len(s.keys))
	for i, m := range s.keys {
		out[i] = m.Key
	}
	return out
}

// Lookup returns the key with the given ID and kind.
func (s *Snapshot) Lookup(kind domain.KeyKind, id string) (*Material, bool) {
	m, ok := s.byID[id]
	if !ok || m.Key.Kind != kind {
		return nil, false
	}
	return m, true
}

// Published returns the keys relying parties should trust at now.
func (s *Snapshot) Published(now time.Time) []*Material {
	out := make([]*Material, 0, len(s.keys))
	for _, m := range s.keys {
		if m.Key.Published(now) {
			out = append(out, m)
		}
	}
	return out
}

// X509Authorities returns the published CA certificates.
func (s *Snapshot) X509Authorities(now time.Time) []*x509.Certificate {
	var out []*x509.Certificate
	for _, m := range s.Published(now) {
		if m.Key.Kind == domain.KeyX509 {
			out = append(out, m.Cert)
		}
	}
	return out
}

// JWTAuthorities returns the published JWT verification keys by key ID.
func (s *Snapshot) JWTAuthorities(now time.Time) map[string]crypto.PublicKey {
	out := map[string]crypto.PublicKey{}
	for _, m := range s.Published(now) {
		if m.Key.Kind == domain.KeyJWT {
			out[m.Key.ID] = m.Public
		}
	}
	return out
}

// ErrNoActiveKey means a tenant has no key able to sign.
var ErrNoActiveKey = errors.New("keys: no active signing key")

// Keyring caches each tenant's unsealed keys on one replica. Snapshots are
// reloaded after a TTL, on demand when an unknown key ID is seen (rate
// limited), and immediately after Invalidate, which a database notification
// triggers when another replica rotates keys.
type Keyring struct {
	store      KeyStore
	sealer     *Sealer
	ttl        time.Duration
	minRefresh time.Duration
	now        func() time.Time

	mu      sync.Mutex
	tenants map[uuid.UUID]*tenantKeys
}

type tenantKeys struct {
	mu       sync.Mutex // serialises loads
	snap     *Snapshot
	stale    bool
	retryAt  time.Time // after a failed load, serve snap until then
	unsealed map[string]*Material
}

// NewKeyring returns a keyring. ttl bounds how long a replica can sign with
// a key another replica has rotated away; minRefresh bounds reloads
// triggered by unknown key IDs.
func NewKeyring(store KeyStore, sealer *Sealer, ttl, minRefresh time.Duration, now func() time.Time) *Keyring {
	if now == nil {
		now = time.Now
	}
	return &Keyring{store: store, sealer: sealer, ttl: ttl, minRefresh: minRefresh, now: now, tenants: map[uuid.UUID]*tenantKeys{}}
}

func (k *Keyring) tenant(id uuid.UUID) *tenantKeys {
	k.mu.Lock()
	defer k.mu.Unlock()
	t := k.tenants[id]
	if t == nil {
		t = &tenantKeys{unsealed: map[string]*Material{}}
		k.tenants[id] = t
	}
	return t
}

// Snapshot returns the tenant's keys, reloading them when older than the TTL.
func (k *Keyring) Snapshot(ctx context.Context, tenantID uuid.UUID) (*Snapshot, error) {
	t := k.tenant(tenantID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.snap != nil && (!t.stale && k.now().Sub(t.snap.LoadedAt) < k.ttl || k.now().Before(t.retryAt)) {
		return t.snap, nil
	}
	return k.load(ctx, tenantID, t)
}

// Refresh reloads the tenant's keys unless they were loaded within
// minRefresh; it is how a key ID minted by another replica is found.
func (k *Keyring) Refresh(ctx context.Context, tenantID uuid.UUID) (*Snapshot, error) {
	t := k.tenant(tenantID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.snap != nil && (!t.stale && k.now().Sub(t.snap.LoadedAt) < k.minRefresh || k.now().Before(t.retryAt)) {
		return t.snap, nil
	}
	return k.load(ctx, tenantID, t)
}

// Invalidate makes the next Snapshot reload the tenant's keys.
func (k *Keyring) Invalidate(tenantID uuid.UUID) {
	t := k.tenant(tenantID)
	t.mu.Lock()
	t.stale = true
	t.mu.Unlock()
}

// InvalidateAll invalidates every tenant, e.g. after missed notifications.
func (k *Keyring) InvalidateAll() {
	k.mu.Lock()
	ids := make([]uuid.UUID, 0, len(k.tenants))
	for id := range k.tenants {
		ids = append(ids, id)
	}
	k.mu.Unlock()
	for _, id := range ids {
		k.Invalidate(id)
	}
}

func (k *Keyring) load(ctx context.Context, tenantID uuid.UUID, t *tenantKeys) (*Snapshot, error) {
	set, err := k.store.Keys(ctx, tenantID)
	if err != nil {
		if t.snap != nil {
			// Keep signing and validating with the last good keys, and do not
			// hammer a failing database on every request.
			t.retryAt = k.now().Add(k.minRefresh)
			return t.snap, nil
		}
		return nil, err
	}
	snap := &Snapshot{TenantID: tenantID, BundleSeq: set.BundleSeq, byID: map[string]*Material{}, LoadedAt: k.now()}
	unsealed := map[string]*Material{}
	for _, rec := range set.Keys {
		if rec.Status == domain.KeyExpired {
			continue
		}
		var m *Material
		if prev, ok := t.unsealed[rec.ID]; ok && prev.CanSign() == (len(rec.SealedPrivateKey) > 0) {
			cp := *prev
			cp.Key = rec
			m = &cp
		} else if m, err = Unseal(rec, k.sealer); err != nil {
			return nil, err
		}
		unsealed[rec.ID] = m
		snap.keys = append(snap.keys, m)
		snap.byID[rec.ID] = m
		if rec.Status == domain.KeyActive && m.CanSign() {
			switch rec.Kind {
			case domain.KeyJWT:
				snap.ActiveJWT = m
			case domain.KeyX509:
				snap.ActiveX509 = m
			}
		}
	}
	t.snap, t.stale, t.retryAt, t.unsealed = snap, false, time.Time{}, unsealed
	return snap, nil
}
