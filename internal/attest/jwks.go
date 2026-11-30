package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

var (
	errKeysUnavailable = errors.New("attest: trust source keys unavailable")
	errUnknownKey      = errors.New("attest: token signed with an unknown key")
)

// keySet is one trust source's JSON Web Key Set: either fixed (inline) or
// fetched from a URL and cached.
//
// A token with an unknown key ID triggers a refresh, which is how issuer key
// rotation is picked up, but at most one per minRefresh, so a flood of
// forged tokens cannot turn the broker into a request amplifier. Keys older
// than maxAge are refreshed so removed keys stop validating. If the issuer
// is unreachable the last good set keeps being served.
type keySet struct {
	url        string
	client     *http.Client
	minRefresh time.Duration
	maxAge     time.Duration
	timeout    time.Duration
	now        func() time.Time

	mu      sync.Mutex // serialises refreshes
	current atomic.Pointer[keySnapshot]
}

type keySnapshot struct {
	keys      []jose.JSONWebKey
	fetched   time.Time // last successful fetch; zero if none yet
	attempted time.Time
	err       error
}

func staticKeySet(raw []byte) (*keySet, error) {
	keys, err := parseKeySet(raw)
	if err != nil {
		return nil, err
	}
	ks := &keySet{}
	ks.current.Store(&keySnapshot{keys: keys})
	return ks, nil
}

func (s *keySnapshot) find(kid, alg string) *jose.JSONWebKey {
	if s == nil {
		return nil
	}
	if kid == "" && len(s.keys) != 1 {
		return nil
	}
	for i := range s.keys {
		k := &s.keys[i]
		if (kid == "" || k.KeyID == kid) && (k.Algorithm == "" || k.Algorithm == alg) {
			return k
		}
	}
	return nil
}

func (ks *keySet) lookup(ctx context.Context, kid, alg string) (*jose.JSONWebKey, error) {
	snap := ks.current.Load()
	if ks.url != "" && ks.shouldRefresh(snap, kid, alg) {
		snap = ks.refresh(ctx, snap)
	}
	if k := snap.find(kid, alg); k != nil {
		return k, nil
	}
	if ks.url != "" && snap.fetched.IsZero() {
		return nil, fmt.Errorf("%w: %w", errKeysUnavailable, snap.err)
	}
	return nil, errUnknownKey
}

func (ks *keySet) shouldRefresh(snap *keySnapshot, kid, alg string) bool {
	if snap == nil {
		return true
	}
	now := ks.now()
	backoff := ks.minRefresh
	if snap.fetched.IsZero() {
		backoff = min(backoff, time.Second)
	}
	if now.Sub(snap.attempted) < backoff {
		return false
	}
	return now.Sub(snap.fetched) >= ks.maxAge || snap.find(kid, alg) == nil
}

func (ks *keySet) refresh(ctx context.Context, seen *keySnapshot) *keySnapshot {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if cur := ks.current.Load(); cur != seen {
		return cur
	}
	next := &keySnapshot{attempted: ks.now()}
	keys, err := ks.fetch(ctx)
	switch {
	case err == nil:
		next.keys, next.fetched = keys, next.attempted
	case seen != nil:
		next.keys, next.fetched, next.err = seen.keys, seen.fetched, err
	default:
		next.err = err
	}
	ks.current.Store(next)
	return next
}

func (ks *keySet) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	// The fetch serves every waiting request, so it must not die with the
	// one request that happened to trigger it.
	ctx, cancel := withoutCancel(ctx, ks.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ks.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := ks.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks %s: unexpected status %d", ks.url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("jwks %s: %w", ks.url, err)
	}
	return parseKeySet(body)
}

// parseKeySet decodes a JWKS and keeps the public signing keys.
func parseKeySet(raw []byte) ([]jose.JSONWebKey, error) {
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := set.Keys[:0]
	for _, k := range set.Keys {
		if k.Valid() && k.IsPublic() && (k.Use == "" || k.Use == "sig") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: no usable public signing keys")
	}
	return keys, nil
}

// ValidateJWKS checks an inline key set when a trust source is created.
func ValidateJWKS(raw []byte) error {
	_, err := parseKeySet(raw)
	return err
}
