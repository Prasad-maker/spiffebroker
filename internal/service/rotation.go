package service

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

func (b *Broker) rotationPolicy(kind domain.KeyKind) keys.Policy {
	if kind == domain.KeyX509 {
		return b.opts.X509Rotation
	}
	return b.opts.JWTRotation
}

func (b *Broker) keyEvent(ctx context.Context, tenantID uuid.UUID, actor, action string, k domain.SigningKey, extra map[string]any) domain.AuditEvent {
	details := map[string]any{"key_id": k.ID, "kind": k.Kind, "status": k.Status, "algorithm": k.Algorithm}
	if !k.PublishUntil.IsZero() {
		details["publish_until"] = k.PublishUntil
	}
	if !k.NotAfter.IsZero() {
		details["not_after"] = k.NotAfter
	}
	for key, v := range extra {
		details[key] = v
	}
	return b.event(ctx, tenantID, actor, action, string(k.Kind)+"-key:"+k.ID, details)
}

// applyPlan turns a rotation plan into store changes. Updates are ordered
// expire, retire, promote, so at most one key per kind is ever active or
// staged at any point of the transaction.
func (b *Broker) applyPlan(ctx context.Context, tenant domain.Tenant, kind domain.KeyKind, plan keys.Plan, actor string, emergency bool, reason string) (store.KeyChange, error) {
	var ch store.KeyChange
	now := b.now()
	pol := b.rotationPolicy(kind)
	extra := map[string]any{}
	if emergency {
		extra["emergency"] = true
		extra["reason"] = reason
	}
	for _, k := range plan.Expire {
		signed := k.Status == domain.KeyActive || k.Status == domain.KeyRetired
		k.Status, k.SealedPrivateKey = domain.KeyExpired, nil
		if k.RetiredAt.IsZero() {
			k.RetiredAt = now
		}
		if k.PublishUntil.IsZero() || k.PublishUntil.After(now) {
			k.PublishUntil = now
		}
		ch.Updates = append(ch.Updates, k)
		ch.Audit = append(ch.Audit, b.keyEvent(ctx, tenant.ID, actor, domain.ActionKeyExpired, k, extra))
		if emergency && signed {
			// Everything the compromised key signed is revoked.
			rev := b.newRevocation(tenant, revocation.KindKey, k.ID, "emergency key rotation: "+reason, actor,
				now.Add(b.maxCredentialTTL()+b.opts.Leeway+b.opts.KeyringTTL))
			ch.Revocations = append(ch.Revocations, rev)
			ch.Audit = append(ch.Audit, b.revocationEvent(ctx, actor, rev))
		}
	}
	if plan.Retire != nil {
		k := *plan.Retire
		// A retired key never signs again: its private key is destroyed now,
		// while the public key stays published for the SVIDs it signed.
		k.Status, k.RetiredAt, k.PublishUntil, k.SealedPrivateKey = domain.KeyRetired, now, now.Add(pol.Overlap), nil
		ch.Updates = append(ch.Updates, k)
		ch.Audit = append(ch.Audit, b.keyEvent(ctx, tenant.ID, actor, domain.ActionKeyRetired, k, extra))
	}
	if plan.Promote != nil {
		k := *plan.Promote
		k.Status, k.ActivatedAt = domain.KeyActive, now
		ch.Updates = append(ch.Updates, k)
		ch.Audit = append(ch.Audit, b.keyEvent(ctx, tenant.ID, actor, domain.ActionKeyActivated, k, extra))
	}
	if plan.StageNew || plan.ActivateNew {
		k, err := keys.Generate(tenant.ID, tenant.TrustDomain, kind, now, pol.CAValidity(), b.sealer)
		if err != nil {
			return store.KeyChange{}, err
		}
		action := domain.ActionKeyStaged
		if plan.ActivateNew {
			k.Status, k.ActivatedAt, action = domain.KeyActive, now, domain.ActionKeyActivated
		}
		ch.Inserts = append(ch.Inserts, k)
		ch.Audit = append(ch.Audit, b.keyEvent(ctx, tenant.ID, actor, action, k, extra))
	}
	return ch, nil
}

func merge(a, c store.KeyChange) store.KeyChange {
	a.Updates = append(a.Updates, c.Updates...)
	a.Inserts = append(a.Inserts, c.Inserts...)
	a.Revocations = append(a.Revocations, c.Revocations...)
	a.Audit = append(a.Audit, c.Audit...)
	return a
}

func ofKind(ks []domain.SigningKey, kind domain.KeyKind) []domain.SigningKey {
	var out []domain.SigningKey
	for _, k := range ks {
		if k.Kind == kind {
			out = append(out, k)
		}
	}
	return out
}

// updateKeys runs planner under the store's per-tenant key lock and
// refreshes this replica's key ring; other replicas are notified.
func (b *Broker) updateKeys(ctx context.Context, tenant domain.Tenant, planner func([]domain.SigningKey) (store.KeyChange, error)) (store.KeyChange, error) {
	ch, err := b.store.UpdateKeys(ctx, tenant.ID, planner)
	if err != nil {
		return ch, err
	}
	if !ch.Empty() {
		b.keyring.Invalidate(tenant.ID)
		for _, k := range ch.Updates {
			b.metrics.KeyRotation(string(k.Kind), string(k.Status))
		}
		for _, k := range ch.Inserts {
			b.metrics.KeyRotation(string(k.Kind), string(k.Status))
		}
		for _, r := range ch.Revocations {
			b.metrics.Revoked(string(r.Kind))
		}
		if len(ch.Revocations) > 0 {
			b.syncAfterWrite(ctx)
		}
	}
	return ch, nil
}

// RotateKeys starts a rotation of one kind of key (or both, when kind is
// empty). A normal rotation stages a successor that takes over after the
// pre-publication period, so relying parties learn it first. An emergency
// rotation, for a compromised key, activates a new key at once, unpublishes
// the old ones and revokes everything they signed.
func (b *Broker) RotateKeys(ctx context.Context, p domain.Principal, trustDomain string, kind domain.KeyKind, emergency bool, reason string) ([]domain.SigningKey, error) {
	tenant, err := b.authorize(ctx, p, trustDomain, domain.ScopeKeysRotate)
	if err != nil {
		return nil, err
	}
	kinds := domain.KeyKinds
	switch kind {
	case "":
	case domain.KeyJWT, domain.KeyX509:
		kinds = []domain.KeyKind{kind}
	default:
		return nil, domain.Invalid("invalid_key_kind", fmt.Sprintf("unknown key kind %q", kind))
	}
	if len(reason) > 256 {
		return nil, domain.Invalid("invalid_reason", "reason must be at most 256 bytes")
	}
	_, err = b.updateKeys(ctx, tenant, func(current []domain.SigningKey) (store.KeyChange, error) {
		var all store.KeyChange
		for _, k := range kinds {
			mine := ofKind(current, k)
			var plan keys.Plan
			if emergency {
				plan = keys.PlanEmergency(mine)
			} else {
				staged := false
				for _, key := range mine {
					staged = staged || key.Status == domain.KeyStaged
				}
				// Idempotent: a successor already waiting is the rotation.
				plan.StageNew = !staged
			}
			ch, err := b.applyPlan(ctx, tenant, k, plan, p.Actor(), emergency, reason)
			if err != nil {
				return store.KeyChange{}, err
			}
			all = merge(all, ch)
		}
		return all, nil
	})
	if err != nil {
		return nil, err
	}
	set, err := b.store.Keys(ctx, tenant.ID)
	return set.Keys, err
}

// RotateDue advances every tenant's key rotation schedule. Replicas run it
// concurrently; the store's per-tenant lock and the idempotent planner make
// that safe.
func (b *Broker) RotateDue(ctx context.Context) error {
	page := store.PageRequest{Limit: 500}
	for {
		tenants, err := b.store.ListTenants(ctx, page)
		if err != nil {
			return err
		}
		for _, t := range tenants.Items {
			if err := b.rotateTenant(ctx, t); err != nil {
				b.log.ErrorContext(ctx, "key rotation failed", "tenant_id", t.ID, "trust_domain", t.TrustDomain.String(), "err", err)
			}
		}
		if tenants.NextPageToken == "" {
			return nil
		}
		page.Token = tenants.NextPageToken
	}
}

func (b *Broker) rotateTenant(ctx context.Context, t domain.Tenant) error {
	// Planning on the cached keys first keeps the common case, nothing to
	// do, off the database's lock path.
	snap, err := b.keyring.Snapshot(ctx, t.ID)
	if err != nil {
		return err
	}
	now := b.now()
	due := false
	for _, kind := range domain.KeyKinds {
		due = due || !keys.PlanRotation(ofKind(snap.Records(), kind), now, b.rotationPolicy(kind)).Empty()
	}
	if !due {
		return nil
	}
	_, err = b.updateKeys(ctx, t, func(current []domain.SigningKey) (store.KeyChange, error) {
		var all store.KeyChange
		for _, kind := range domain.KeyKinds {
			plan := keys.PlanRotation(ofKind(current, kind), b.now(), b.rotationPolicy(kind))
			ch, err := b.applyPlan(ctx, t, kind, plan, domain.ActorSystem, false, "")
			if err != nil {
				return store.KeyChange{}, err
			}
			all = merge(all, ch)
		}
		return all, nil
	})
	return err
}

// Run runs the replica's background loops until ctx ends: revocation
// synchronisation (change notifications plus polling), key rotation and
// purging of expired records.
func (b *Broker) Run(ctx context.Context) {
	done := make(chan struct{}, 4)
	run := func(fn func(context.Context)) {
		go func() {
			defer func() { done <- struct{}{} }()
			fn(ctx)
		}()
	}
	run(b.syncLoop)
	run(b.listenLoop)
	run(func(ctx context.Context) { b.every(ctx, b.opts.KeyCheckInterval, "key rotation", b.RotateDue) })
	run(func(ctx context.Context) { b.every(ctx, b.opts.PurgeInterval, "purge", b.purge) })
	for range 4 {
		<-done
	}
}

func (b *Broker) syncLoop(ctx context.Context) {
	ticker := time.NewTicker(b.opts.RevocationPollInterval)
	defer ticker.Stop()
	backoff := 100 * time.Millisecond
	for {
		if err := b.SyncRevocations(ctx); err != nil && ctx.Err() == nil {
			b.log.WarnContext(ctx, "revocation sync failed", "err", err, "age", b.RevocationAge().String())
			// Retry sooner than the poll interval until the set is fresh.
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(2*backoff, b.opts.RevocationPollInterval)
				continue
			}
		}
		backoff = 100 * time.Millisecond
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-b.syncKick:
		}
	}
}

func (b *Broker) listenLoop(ctx context.Context) {
	backoff := time.Second
	for {
		err := b.store.Listen(ctx, func() {
			// Anything committed while not listening is caught up now.
			b.keyring.InvalidateAll()
			b.kickSync()
			b.listening.Store(true)
			backoff = time.Second
		}, func(ev store.Event) {
			if ev.Revocations {
				b.kickSync()
			}
			if ev.KeysChanged != uuid.Nil {
				b.keyring.Invalidate(ev.KeysChanged)
			}
		})
		b.listening.Store(false)
		if ctx.Err() != nil {
			return
		}
		b.log.WarnContext(ctx, "change notifications interrupted; relying on polling until they resume", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			backoff = min(2*backoff, 30*time.Second)
		}
	}
}

func (b *Broker) every(ctx context.Context, interval time.Duration, name string, fn func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			b.log.WarnContext(ctx, name+" failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

const purgeBatch = 5000

func (b *Broker) purge(ctx context.Context) error {
	req := store.PurgeRequest{Now: b.now(), Margin: b.opts.PurgeMargin, AuditRetention: b.opts.AuditRetention, Limit: purgeBatch}
	for range 20 {
		res, err := b.store.Purge(ctx, req)
		if err != nil {
			return err
		}
		b.metrics.Purged(res)
		more := false
		for _, n := range res {
			more = more || n >= purgeBatch
		}
		if !more {
			return nil
		}
	}
	return nil
}

// Ready reports whether the replica can validate credentials: its
// revocation data is fresh.
func (b *Broker) Ready() error { return b.revocationFreshness() }

// Listening reports whether the replica currently receives change
// notifications; without them it relies on polling.
func (b *Broker) Listening() bool { return b.listening.Load() }
