// Package memstore is an in-memory implementation of the store port. It
// mirrors the PostgreSQL adapter's semantics (uniqueness, single use,
// commit-ordered revocation sequence numbers, append-only audit events,
// change notifications), so the service can be tested, and several
// "replicas" can share one store in a test, without a database. Data is
// lost when the process exits.
package memstore

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

type replayID struct {
	tenant, source uuid.UUID
	token          string
}

type tenantData struct {
	tenant     domain.Tenant
	sources    map[uuid.UUID]domain.TrustSource
	entries    map[uuid.UUID]domain.Entry
	joinTokens map[uuid.UUID]domain.JoinToken
	sessions   map[uuid.UUID]domain.Session
	svids      map[string]domain.SVID
	keys       []domain.SigningKey
	audit      []domain.AuditEvent
}

// Store is the in-memory store. The zero value is not usable; call New.
type Store struct {
	now func() time.Time

	mu          sync.Mutex
	tenants     map[uuid.UUID]*tenantData
	byTD        map[string]uuid.UUID
	replays     map[replayID]time.Time
	revocations []domain.Revocation // ascending Seq
	revSeq      int64
	unavailable bool
	subs        map[*subscriber]struct{}
}

// New returns an empty store. now defaults to time.Now; it is only used to
// hide expired revocations from RevocationsSince.
func New(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{
		now:     now,
		tenants: map[uuid.UUID]*tenantData{},
		byTD:    map[string]uuid.UUID{},
		replays: map[replayID]time.Time{},
		subs:    map[*subscriber]struct{}{},
	}
}

var _ store.Store = (*Store)(nil)

// SetUnavailable makes every call fail as if the database were down.
func (s *Store) SetUnavailable(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unavailable = down
}

// Subscribers returns the number of active Listen calls.
func (s *Store) Subscribers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs)
}

var errDown = domain.Unavailable("memstore: unavailable", nil)

// lock acquires the store and reports whether it is available.
func (s *Store) lock() error {
	s.mu.Lock()
	if s.unavailable {
		s.mu.Unlock()
		return errDown
	}
	return nil
}

func (s *Store) tenant(id uuid.UUID) (*tenantData, error) {
	t := s.tenants[id]
	if t == nil {
		return nil, domain.NotFound("tenant")
	}
	return t, nil
}

// Ping implements store.Store.
func (s *Store) Ping(context.Context) error {
	if err := s.lock(); err != nil {
		return err
	}
	s.mu.Unlock()
	return nil
}

// CreateTenant implements store.Store.
func (s *Store) CreateTenant(_ context.Context, t domain.Tenant, ks []domain.SigningKey, audit []domain.AuditEvent) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	if _, ok := s.byTD[t.TrustDomain.String()]; ok {
		return domain.Conflict("tenant_exists", "a tenant already owns trust domain "+t.TrustDomain.String())
	}
	if _, ok := s.tenants[t.ID]; ok {
		return domain.Conflict("tenant_exists", "tenant ID already in use")
	}
	if t.BundleSeq == 0 {
		t.BundleSeq = 1
	}
	td := &tenantData{
		tenant:     t,
		sources:    map[uuid.UUID]domain.TrustSource{},
		entries:    map[uuid.UUID]domain.Entry{},
		joinTokens: map[uuid.UUID]domain.JoinToken{},
		sessions:   map[uuid.UUID]domain.Session{},
		svids:      map[string]domain.SVID{},
	}
	for _, k := range ks {
		td.keys = append(td.keys, cloneKey(k))
	}
	if err := checkKeyInvariants(td.keys); err != nil {
		return err
	}
	td.audit = append(td.audit, cloneAudit(audit)...)
	s.tenants[t.ID] = td
	s.byTD[t.TrustDomain.String()] = t.ID
	return nil
}

// Tenant implements store.Store.
func (s *Store) Tenant(_ context.Context, id uuid.UUID) (domain.Tenant, error) {
	if err := s.lock(); err != nil {
		return domain.Tenant{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(id)
	if err != nil {
		return domain.Tenant{}, err
	}
	return t.tenant, nil
}

// TenantByTrustDomain implements store.Store.
func (s *Store) TenantByTrustDomain(_ context.Context, trustDomain string) (domain.Tenant, error) {
	if err := s.lock(); err != nil {
		return domain.Tenant{}, err
	}
	defer s.mu.Unlock()
	id, ok := s.byTD[trustDomain]
	if !ok {
		return domain.Tenant{}, domain.NotFound("tenant")
	}
	return s.tenants[id].tenant, nil
}

// ListTenants implements store.Store.
func (s *Store) ListTenants(_ context.Context, page store.PageRequest) (domain.Page[domain.Tenant], error) {
	if err := s.lock(); err != nil {
		return domain.Page[domain.Tenant]{}, err
	}
	defer s.mu.Unlock()
	all := make([]domain.Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		all = append(all, t.tenant)
	}
	return paginate(all, page, func(t domain.Tenant) uuid.UUID { return t.ID }, false)
}

// CreateTrustSource implements store.Store.
func (s *Store) CreateTrustSource(_ context.Context, src domain.TrustSource, audit domain.AuditEvent) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(src.TenantID)
	if err != nil {
		return err
	}
	if _, dup := t.sources[src.ID]; dup {
		return domain.Conflict("trust_source_exists", "trust source ID already in use")
	}
	for _, other := range t.sources {
		switch {
		case other.Name == src.Name:
			return domain.Conflict("trust_source_exists", "a trust source named "+src.Name+" already exists")
		case other.Issuer == src.Issuer:
			return domain.Conflict("trust_source_issuer_exists", "a trust source for issuer "+src.Issuer+" already exists")
		}
	}
	src.SelectorClaims = slices.Clone(src.SelectorClaims)
	src.JWKS = bytes.Clone(src.JWKS)
	t.sources[src.ID] = src
	t.audit = append(t.audit, cloneAudit([]domain.AuditEvent{audit})...)
	return nil
}

// TrustSources implements store.Store.
func (s *Store) TrustSources(_ context.Context, tenantID uuid.UUID) ([]domain.TrustSource, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.TrustSource, 0, len(t.sources))
	for _, src := range t.sources {
		out = append(out, src)
	}
	slices.SortFunc(out, func(a, b domain.TrustSource) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s *Store) findSource(tenantID uuid.UUID, match func(domain.TrustSource) bool) (domain.TrustSource, error) {
	if err := s.lock(); err != nil {
		return domain.TrustSource{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.TrustSource{}, err
	}
	for _, src := range t.sources {
		if match(src) {
			return src, nil
		}
	}
	return domain.TrustSource{}, domain.NotFound("trust_source")
}

// TrustSourceByIssuer implements store.Store.
func (s *Store) TrustSourceByIssuer(_ context.Context, tenantID uuid.UUID, issuer string) (domain.TrustSource, error) {
	return s.findSource(tenantID, func(src domain.TrustSource) bool { return src.Issuer == issuer })
}

// TrustSourceByName implements store.Store.
func (s *Store) TrustSourceByName(_ context.Context, tenantID uuid.UUID, name string) (domain.TrustSource, error) {
	return s.findSource(tenantID, func(src domain.TrustSource) bool { return src.Name == name })
}

// DeleteTrustSource implements store.Store.
func (s *Store) DeleteTrustSource(_ context.Context, tenantID, id uuid.UUID, audit domain.AuditEvent) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return err
	}
	if _, ok := t.sources[id]; !ok {
		return domain.NotFound("trust_source")
	}
	for _, e := range t.entries {
		if e.TrustSourceID == id {
			return domain.FailedPrecondition(store.ReasonTrustSourceInUse, "registration entries still use the trust source; delete them first")
		}
	}
	delete(t.sources, id)
	t.audit = append(t.audit, cloneAudit([]domain.AuditEvent{audit})...)
	return nil
}

// CreateEntry implements store.Store.
func (s *Store) CreateEntry(_ context.Context, e domain.Entry, audit domain.AuditEvent) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(e.TenantID)
	if err != nil {
		return err
	}
	if e.TrustSourceID != uuid.Nil {
		if _, ok := t.sources[e.TrustSourceID]; !ok {
			return domain.NotFound("trust_source")
		}
	}
	if _, dup := t.entries[e.ID]; dup {
		return domain.Conflict("entry_exists", "entry ID already in use")
	}
	for _, other := range t.entries {
		if other.TrustSourceID == e.TrustSourceID && other.SPIFFEID == e.SPIFFEID && slices.Equal(other.Selectors, e.Selectors) {
			return domain.Conflict("entry_exists", "an identical registration entry already exists")
		}
	}
	t.entries[e.ID] = cloneEntry(e)
	t.audit = append(t.audit, cloneAudit([]domain.AuditEvent{audit})...)
	return nil
}

// Entry implements store.Store.
func (s *Store) Entry(_ context.Context, tenantID, id uuid.UUID) (domain.Entry, error) {
	if err := s.lock(); err != nil {
		return domain.Entry{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.Entry{}, err
	}
	e, ok := t.entries[id]
	if !ok {
		return domain.Entry{}, domain.NotFound("entry")
	}
	return s.withSourceName(t, cloneEntry(e)), nil
}

func (s *Store) withSourceName(t *tenantData, e domain.Entry) domain.Entry {
	if src, ok := t.sources[e.TrustSourceID]; ok {
		e.TrustSource = src.Name
	}
	return e
}

// ListEntries implements store.Store.
func (s *Store) ListEntries(_ context.Context, tenantID uuid.UUID, page store.PageRequest) (domain.Page[domain.Entry], error) {
	if err := s.lock(); err != nil {
		return domain.Page[domain.Entry]{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.Page[domain.Entry]{}, err
	}
	all := make([]domain.Entry, 0, len(t.entries))
	for _, e := range t.entries {
		all = append(all, s.withSourceName(t, cloneEntry(e)))
	}
	return paginate(all, page, func(e domain.Entry) uuid.UUID { return e.ID }, false)
}

// MatchEntries implements store.Store.
func (s *Store) MatchEntries(_ context.Context, tenantID, sourceID uuid.UUID, selectors []string) ([]domain.Entry, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return nil, err
	}
	var out []domain.Entry
	for _, e := range t.entries {
		if e.TrustSourceID != sourceID || sourceID == uuid.Nil || len(e.Selectors) == 0 {
			continue
		}
		if !slices.ContainsFunc(e.Selectors, func(sel string) bool { return !slices.Contains(selectors, sel) }) {
			out = append(out, s.withSourceName(t, cloneEntry(e)))
		}
	}
	slices.SortFunc(out, func(a, b domain.Entry) int { return cmp.Compare(a.ID.String(), b.ID.String()) })
	return out, nil
}

// DeleteEntry implements store.Store.
func (s *Store) DeleteEntry(_ context.Context, tenantID, id uuid.UUID, rev *domain.Revocation, audit []domain.AuditEvent) (*domain.Revocation, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	t, err := s.tenant(tenantID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if _, ok := t.entries[id]; !ok {
		s.mu.Unlock()
		return nil, domain.NotFound("entry")
	}
	delete(t.entries, id)
	for jid, jt := range t.joinTokens {
		if jt.EntryID == id {
			delete(t.joinTokens, jid)
		}
	}
	var stored *domain.Revocation
	if rev != nil {
		r := s.appendRevocation(t, *rev)
		stored = &r
	}
	t.audit = append(t.audit, cloneAudit(audit)...)
	s.mu.Unlock()
	if stored != nil {
		s.publish(store.Event{Revocations: true})
	}
	return stored, nil
}

// CreateJoinToken implements store.Store.
func (s *Store) CreateJoinToken(_ context.Context, jt domain.JoinToken, audit domain.AuditEvent) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(jt.TenantID)
	if err != nil {
		return err
	}
	if _, ok := t.entries[jt.EntryID]; !ok {
		return domain.NotFound("entry")
	}
	for _, other := range t.joinTokens {
		if bytes.Equal(other.Hash, jt.Hash) {
			return domain.Conflict("join_token_exists", "join token collision")
		}
	}
	jt.Hash = bytes.Clone(jt.Hash)
	t.joinTokens[jt.ID] = jt
	t.audit = append(t.audit, cloneAudit([]domain.AuditEvent{audit})...)
	return nil
}

// JoinTokenByHash implements store.Store.
func (s *Store) JoinTokenByHash(_ context.Context, tenantID uuid.UUID, hash []byte) (domain.JoinToken, error) {
	if err := s.lock(); err != nil {
		return domain.JoinToken{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.JoinToken{}, err
	}
	for _, jt := range t.joinTokens {
		if bytes.Equal(jt.Hash, hash) {
			jt.Hash = bytes.Clone(jt.Hash)
			return jt, nil
		}
	}
	return domain.JoinToken{}, domain.NotFound("join_token")
}

// Session implements store.Store.
func (s *Store) Session(_ context.Context, tenantID, id uuid.UUID) (domain.Session, error) {
	if err := s.lock(); err != nil {
		return domain.Session{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.Session{}, err
	}
	sess, ok := t.sessions[id]
	if !ok {
		return domain.Session{}, domain.NotFound("session")
	}
	return sess, nil
}

// SVID implements store.Store.
func (s *Store) SVID(_ context.Context, tenantID uuid.UUID, id string) (domain.SVID, error) {
	if err := s.lock(); err != nil {
		return domain.SVID{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.SVID{}, err
	}
	sv, ok := t.svids[id]
	if !ok {
		return domain.SVID{}, domain.NotFound("svid")
	}
	return cloneSVID(sv), nil
}

func replayed(msg string) error {
	return domain.Unauthenticated(store.ReasonReplayed, msg, nil)
}

func (s *Store) checkSession(t *tenantData, id uuid.UUID, now time.Time) error {
	sess, ok := t.sessions[id]
	if !ok || !sess.Active(now) {
		return domain.Unauthenticated(store.ReasonSessionInactive, "the session has been revoked or has expired", nil)
	}
	return nil
}

func (s *Store) checkNotRevoked(t *tenantData, c *revocation.Credential) error {
	if c == nil {
		return nil
	}
	td := t.tenant.TrustDomain.String()
	for _, r := range s.revocations {
		if r.TenantID != t.tenant.ID || r.TrustDomain != td {
			continue
		}
		match := false
		switch r.Kind {
		case revocation.KindSVID:
			match = c.ID != "" && r.Value == c.ID
		case revocation.KindSession:
			match = c.SessionID != "" && r.Value == c.SessionID
		case revocation.KindKey:
			match = c.KeyID != "" && r.Value == c.KeyID
		case revocation.KindSPIFFEID:
			match = r.Value == c.SPIFFEID && !c.IssuedAt.After(r.RevokedAt)
		}
		if match {
			return domain.Unauthenticated(store.ReasonCredentialRevoked, "the credential has been revoked", nil)
		}
	}
	return nil
}

// Issue implements store.Store.
func (s *Store) Issue(_ context.Context, req store.IssueRequest) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(req.TenantID)
	if err != nil {
		return err
	}
	// Check everything first so that a failure writes nothing.
	if req.JoinTokenID != uuid.Nil {
		jt, ok := t.joinTokens[req.JoinTokenID]
		switch {
		case ok && !jt.UsedAt.IsZero():
			return replayed("the join token has already been used")
		case !ok || !req.Now.Before(jt.ExpiresAt):
			return domain.Unauthenticated("join_token_invalid", "the join token is invalid or has expired", nil)
		}
	}
	var rid replayID
	if req.ReplayKey != nil {
		rid = replayID{tenant: req.TenantID, source: req.ReplayKey.SourceID, token: req.ReplayKey.TokenID}
		if _, used := s.replays[rid]; used {
			return replayed("the attestation token has already been used")
		}
	}
	if req.NewSession == nil {
		if err := s.checkSession(t, req.SVID.SessionID, req.Now); err != nil {
			return err
		}
	}
	if err := s.checkNotRevoked(t, req.NotRevoked); err != nil {
		return err
	}
	if _, dup := t.svids[req.SVID.ID]; dup {
		return domain.Conflict("svid_exists", "SVID ID already in use")
	}

	if req.JoinTokenID != uuid.Nil {
		jt := t.joinTokens[req.JoinTokenID]
		jt.UsedAt = req.Now
		t.joinTokens[req.JoinTokenID] = jt
	}
	if req.ReplayKey != nil {
		s.replays[rid] = req.ReplayKey.ExpiresAt
	}
	if req.NewSession != nil {
		t.sessions[req.NewSession.ID] = *req.NewSession
	}
	t.svids[req.SVID.ID] = cloneSVID(req.SVID)
	t.audit = append(t.audit, cloneAudit(req.Audit)...)
	return nil
}

// Renew implements store.Store.
func (s *Store) Renew(_ context.Context, req store.RenewRequest) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(req.TenantID)
	if err != nil {
		return err
	}
	parent, ok := t.svids[req.ParentID]
	switch {
	case !ok:
		return domain.NotFound("svid")
	case !parent.RenewedAt.IsZero():
		return domain.Unauthenticated(store.ReasonAlreadyRenewed, "the SVID has already been renewed", nil)
	}
	if err := s.checkSession(t, req.SVID.SessionID, req.Now); err != nil {
		return err
	}
	if err := s.checkNotRevoked(t, req.NotRevoked); err != nil {
		return err
	}
	if _, dup := t.svids[req.SVID.ID]; dup {
		return domain.Conflict("svid_exists", "SVID ID already in use")
	}
	parent.RenewedAt = req.Now
	t.svids[req.ParentID] = parent
	t.svids[req.SVID.ID] = cloneSVID(req.SVID)
	t.audit = append(t.audit, cloneAudit(req.Audit)...)
	return nil
}

func (s *Store) appendRevocation(t *tenantData, rev domain.Revocation) domain.Revocation {
	s.revSeq++
	rev.Seq = s.revSeq
	rev.TenantID = t.tenant.ID
	rev.TrustDomain = t.tenant.TrustDomain.String()
	s.revocations = append(s.revocations, rev)
	if rev.Kind == revocation.KindSession {
		if id, err := uuid.Parse(rev.Value); err == nil {
			if sess, ok := t.sessions[id]; ok && sess.RevokedAt.IsZero() {
				sess.RevokedAt = rev.RevokedAt
				t.sessions[id] = sess
			}
		}
	}
	return rev
}

// Revoke implements store.Store.
func (s *Store) Revoke(_ context.Context, rev domain.Revocation, audit []domain.AuditEvent) (domain.Revocation, error) {
	if err := s.lock(); err != nil {
		return domain.Revocation{}, err
	}
	t, err := s.tenant(rev.TenantID)
	if err != nil {
		s.mu.Unlock()
		return domain.Revocation{}, err
	}
	stored := s.appendRevocation(t, rev)
	t.audit = append(t.audit, cloneAudit(audit)...)
	s.mu.Unlock()
	s.publish(store.Event{Revocations: true})
	return stored, nil
}

// RevocationsSince implements store.Store.
func (s *Store) RevocationsSince(_ context.Context, since int64, limit int) ([]revocation.Revocation, int64, error) {
	if err := s.lock(); err != nil {
		return nil, 0, err
	}
	defer s.mu.Unlock()
	head := s.revSeq
	now := s.now()
	var out []revocation.Revocation
	i, _ := slices.BinarySearchFunc(s.revocations, since+1, func(r domain.Revocation, seq int64) int { return cmp.Compare(r.Seq, seq) })
	for _, r := range s.revocations[i:] {
		if !r.ExpiresAt.After(now) {
			continue
		}
		out = append(out, r.Revocation)
		if len(out) == limit {
			head = r.Seq
			break
		}
	}
	return out, head, nil
}

// Keys implements keys.KeyStore.
func (s *Store) Keys(_ context.Context, tenantID uuid.UUID) (keys.KeySet, error) {
	if err := s.lock(); err != nil {
		return keys.KeySet{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return keys.KeySet{}, err
	}
	set := keys.KeySet{BundleSeq: t.tenant.BundleSeq}
	for _, k := range t.keys {
		if k.Status != domain.KeyExpired {
			set.Keys = append(set.Keys, cloneKey(k))
		}
	}
	return set, nil
}

// UpdateKeys implements store.Store.
func (s *Store) UpdateKeys(_ context.Context, tenantID uuid.UUID, plan store.KeyPlanner) (store.KeyChange, error) {
	if err := s.lock(); err != nil {
		return store.KeyChange{}, err
	}
	t, err := s.tenant(tenantID)
	if err != nil {
		s.mu.Unlock()
		return store.KeyChange{}, err
	}
	current := make([]domain.SigningKey, len(t.keys))
	for i, k := range t.keys {
		current[i] = cloneKey(k)
	}
	change, err := plan(current)
	if err != nil || change.Empty() {
		s.mu.Unlock()
		return change, err
	}
	next := slices.Clone(t.keys)
	for _, u := range change.Updates {
		i := slices.IndexFunc(next, func(k domain.SigningKey) bool { return k.ID == u.ID })
		if i < 0 {
			s.mu.Unlock()
			return store.KeyChange{}, domain.NotFound("signing_key")
		}
		next[i] = cloneKey(u)
	}
	for _, k := range change.Inserts {
		if slices.ContainsFunc(next, func(o domain.SigningKey) bool { return o.ID == k.ID }) {
			s.mu.Unlock()
			return store.KeyChange{}, domain.Conflict("signing_key_exists", "signing key ID already in use")
		}
		next = append(next, cloneKey(k))
	}
	if err := checkKeyInvariants(next); err != nil {
		s.mu.Unlock()
		return store.KeyChange{}, err
	}
	t.keys = next
	if len(change.Updates) > 0 || len(change.Inserts) > 0 {
		t.tenant.BundleSeq++
	}
	for i, r := range change.Revocations {
		change.Revocations[i] = s.appendRevocation(t, r)
	}
	t.audit = append(t.audit, cloneAudit(change.Audit)...)
	s.mu.Unlock()
	s.publish(store.Event{KeysChanged: tenantID, Revocations: len(change.Revocations) > 0})
	return change, nil
}

func checkKeyInvariants(ks []domain.SigningKey) error {
	count := map[domain.KeyKind]map[domain.KeyStatus]int{}
	for _, k := range ks {
		if count[k.Kind] == nil {
			count[k.Kind] = map[domain.KeyStatus]int{}
		}
		count[k.Kind][k.Status]++
		if signs := k.Status == domain.KeyStaged || k.Status == domain.KeyActive; signs != (len(k.SealedPrivateKey) > 0) {
			return domain.Conflict("signing_key_invariant", "retired and expired keys have no private key, others must")
		}
	}
	for _, c := range count {
		if c[domain.KeyActive] > 1 || c[domain.KeyStaged] > 1 {
			return domain.Conflict("signing_key_invariant", "at most one active and one staged key per kind")
		}
	}
	return nil
}

// ListAuditEvents implements store.Store.
func (s *Store) ListAuditEvents(_ context.Context, tenantID uuid.UUID, action string, page store.PageRequest) (domain.Page[domain.AuditEvent], error) {
	if err := s.lock(); err != nil {
		return domain.Page[domain.AuditEvent]{}, err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return domain.Page[domain.AuditEvent]{}, err
	}
	var all []domain.AuditEvent
	for _, e := range t.audit {
		if action == "" || e.Action == action {
			all = append(all, e)
		}
	}
	return paginate(cloneAudit(all), page, func(e domain.AuditEvent) uuid.UUID { return e.ID }, true)
}

// AppendAudit implements store.Store.
func (s *Store) AppendAudit(_ context.Context, tenantID uuid.UUID, events []domain.AuditEvent) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	t, err := s.tenant(tenantID)
	if err != nil {
		return err
	}
	t.audit = append(t.audit, cloneAudit(events)...)
	return nil
}

// Purge implements store.Store.
func (s *Store) Purge(_ context.Context, req store.PurgeRequest) (store.PurgeResult, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	cutoff := req.Now.Add(-max(req.Margin, store.MinPurgeMargin))
	limit := req.Limit
	if limit <= 0 {
		limit = 1000
	}
	var auditBefore time.Time
	if req.AuditRetention > 0 {
		auditBefore = req.Now.Add(-max(req.AuditRetention, store.MinAuditRetention))
	}
	res := store.PurgeResult{}
	purge := func(table string, n int64) { res[table] += n }
	var n int64
	for id, exp := range s.replays {
		if exp.Before(cutoff) && n < int64(limit) {
			delete(s.replays, id)
			n++
		}
	}
	purge("attestation_replays", n)
	for _, t := range s.tenants {
		purge("join_tokens", deleteWhere(t.joinTokens, limit, func(jt domain.JoinToken) bool { return jt.ExpiresAt.Before(cutoff) }))
		purge("svids", deleteWhere(t.svids, limit, func(sv domain.SVID) bool { return sv.ExpiresAt.Before(cutoff) }))
		purge("sessions", deleteWhere(t.sessions, limit, func(ss domain.Session) bool { return ss.ExpiresAt.Before(cutoff) }))
		if !auditBefore.IsZero() {
			kept := t.audit[:0]
			var deleted int64
			for _, e := range t.audit {
				if e.OccurredAt.Before(auditBefore) && deleted < int64(limit) {
					deleted++
					continue
				}
				kept = append(kept, e)
			}
			clear(t.audit[len(kept):])
			t.audit = kept
			purge("audit_events", deleted)
		}
	}
	kept := s.revocations[:0]
	var deleted int64
	for _, r := range s.revocations {
		if r.ExpiresAt.Before(cutoff) && deleted < int64(limit) {
			deleted++
			continue
		}
		kept = append(kept, r)
	}
	clear(s.revocations[len(kept):])
	s.revocations = kept
	purge("revocations", deleted)
	return res, nil
}

func deleteWhere[K comparable, V any](m map[K]V, limit int, doomed func(V) bool) int64 {
	var n int64
	for k, v := range m {
		if n >= int64(limit) {
			break
		}
		if doomed(v) {
			delete(m, k)
			n++
		}
	}
	return n
}

// subscriber receives events through an unbounded queue, so a slow
// listener never blocks a writer and never loses a notification.
type subscriber struct {
	mu     sync.Mutex
	queue  []store.Event
	signal chan struct{}
}

// Listen implements store.Store.
func (s *Store) Listen(ctx context.Context, ready func(), fn func(store.Event)) error {
	sub := &subscriber{signal: make(chan struct{}, 1)}
	s.mu.Lock()
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, sub)
		s.mu.Unlock()
	}()
	if ready != nil {
		ready()
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sub.signal:
		}
		sub.mu.Lock()
		events := sub.queue
		sub.queue = nil
		sub.mu.Unlock()
		for _, ev := range events {
			fn(ev)
		}
	}
}

func (s *Store) publish(ev store.Event) {
	s.mu.Lock()
	subs := make([]*subscriber, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()
	for _, sub := range subs {
		sub.mu.Lock()
		sub.queue = append(sub.queue, ev)
		sub.mu.Unlock()
		select {
		case sub.signal <- struct{}{}:
		default:
		}
	}
}

// paginate sorts items by ID (descending when newestFirst) and returns the
// page after the token, which is the last ID of the previous page.
func paginate[T any](items []T, page store.PageRequest, id func(T) uuid.UUID, newestFirst bool) (domain.Page[T], error) {
	compare := func(a, b T) int { return cmp.Compare(id(a).String(), id(b).String()) }
	if newestFirst {
		slices.SortFunc(items, func(a, b T) int { return compare(b, a) })
	} else {
		slices.SortFunc(items, compare)
	}
	start := 0
	if page.Token != "" {
		after, err := uuid.Parse(page.Token)
		if err != nil {
			return domain.Page[T]{}, domain.Invalid("invalid_page_token", "invalid page token")
		}
		start = len(items)
		for i, it := range items {
			c := strings.Compare(id(it).String(), after.String())
			if newestFirst && c < 0 || !newestFirst && c > 0 {
				start = i
				break
			}
		}
	}
	end := min(start+page.Size(), len(items))
	p := domain.Page[T]{Items: items[start:end]}
	if end < len(items) {
		p.NextPageToken = id(items[end-1]).String()
	}
	return p, nil
}

func cloneEntry(e domain.Entry) domain.Entry {
	e.Selectors = slices.Clone(e.Selectors)
	grants := make([]domain.Grant, len(e.Grants))
	for i, g := range e.Grants {
		grants[i] = domain.Grant{Audience: g.Audience, Scopes: slices.Clone(g.Scopes)}
	}
	e.Grants = grants
	return e
}

func cloneSVID(sv domain.SVID) domain.SVID {
	sv.Audience = slices.Clone(sv.Audience)
	sv.Scopes = slices.Clone(sv.Scopes)
	return sv
}

func cloneKey(k domain.SigningKey) domain.SigningKey {
	k.PublicKey = bytes.Clone(k.PublicKey)
	k.SealedPrivateKey = bytes.Clone(k.SealedPrivateKey)
	k.Certificate = bytes.Clone(k.Certificate)
	return k
}

func cloneAudit(events []domain.AuditEvent) []domain.AuditEvent {
	out := make([]domain.AuditEvent, len(events))
	for i, e := range events {
		e.Details = bytes.Clone(e.Details)
		out[i] = e
	}
	return out
}
