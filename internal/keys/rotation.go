package keys

import (
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
)

// Policy configures the rotation of one kind of key.
type Policy struct {
	// Period is how long a key signs before its successor takes over.
	Period time.Duration
	// Prepublish is how long a successor is published before it signs.
	// Relying parties that refresh bundles at least this often learn a key
	// before they meet a credential it signed.
	Prepublish time.Duration
	// Overlap is how long a retired key stays published: the longest SVID
	// lifetime, plus the clock skew tolerated, plus how long a replica may
	// keep signing with a cached key.
	Overlap time.Duration
}

// CAValidity is how long a new X.509 CA must be valid: published for
// Prepublish, signing for Period, and trusted for Overlap afterwards, twice
// over so that a delayed rotation still has room.
func (p Policy) CAValidity() time.Duration { return 2 * (p.Prepublish + p.Period + p.Overlap) }

// Plan is the next rotation step for one kind of key.
type Plan struct {
	// StageNew creates a successor, published but not yet signing.
	StageNew bool
	// ActivateNew creates a key that signs immediately. It only happens
	// when no usable key exists (a new tenant, recovery after a long outage,
	// or an emergency rotation), because the key skips pre-publication.
	ActivateNew bool
	Promote     *domain.SigningKey
	Retire      *domain.SigningKey
	Expire      []domain.SigningKey
}

// Empty reports whether the plan changes nothing.
func (p Plan) Empty() bool {
	return !p.StageNew && !p.ActivateNew && p.Promote == nil && p.Retire == nil && len(p.Expire) == 0
}

// PlanRotation decides the next step for keys, all of one kind, at now.
func PlanRotation(keys []domain.SigningKey, now time.Time, p Policy) Plan {
	var plan Plan
	var active, staged *domain.SigningKey
	for i := range keys {
		k := &keys[i]
		switch k.Status {
		case domain.KeyActive:
			active = k
		case domain.KeyStaged:
			staged = k
		case domain.KeyRetired:
			if !now.Before(k.PublishUntil) {
				plan.Expire = append(plan.Expire, *k)
			}
		}
	}
	// A CA must stop signing early enough that its leaves can still be
	// trusted for Overlap afterwards.
	urgent := func(k *domain.SigningKey) bool {
		return !k.NotAfter.IsZero() && !now.Before(k.NotAfter.Add(-p.Overlap))
	}
	if staged != nil && urgent(staged) {
		plan.Expire = append(plan.Expire, *staged)
		staged = nil
	}
	switch {
	case active == nil && staged != nil:
		plan.Promote = staged
	case active == nil:
		plan.ActivateNew = true
	case staged != nil && (!now.Before(staged.CreatedAt.Add(p.Prepublish)) || urgent(active)):
		plan.Promote, plan.Retire = staged, active
	case urgent(active):
		plan.ActivateNew, plan.Retire = true, active
	case staged == nil && !now.Before(active.ActivatedAt.Add(p.Period-p.Prepublish)):
		plan.StageNew = true
	}
	return plan
}

// PlanEmergency replaces compromised keys: every existing key expires at
// once and a new key signs immediately. The caller revokes what the old
// keys signed.
func PlanEmergency(keys []domain.SigningKey) Plan {
	plan := Plan{ActivateNew: true}
	for _, k := range keys {
		if k.Status != domain.KeyExpired {
			plan.Expire = append(plan.Expire, k)
		}
	}
	return plan
}
