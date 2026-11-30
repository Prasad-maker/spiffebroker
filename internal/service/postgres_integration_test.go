//go:build integration

package service_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/internal/store/postgres/pgtest"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

// Run with: eval "$(scripts/test-db.sh)" && go test -race -tags integration ./internal/service/

func newPostgresHarness(t *testing.T) *harness {
	t.Helper()
	st := pgtest.Open(t)
	return buildHarness(t, &clock{real: true}, st, nil, "-"+uuid.NewString()[:8], func(o *service.Options) {
		// Only notifications can deliver changes in time.
		o.RevocationPollInterval = time.Hour
		o.RevocationMaxStaleness = 2 * time.Hour
		o.KeyringTTL = time.Hour
	})
}

func TestReplicasOverPostgres(t *testing.T) {
	h := newPostgresHarness(t)
	a, b := h.broker, h.replica()
	h.run(a, b)
	ctx := context.Background()
	td := h.acme.td

	svid := h.mint(a, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{brokerAud})
	ledger := h.exchange(svid.Token, h.acme, "ledger-api", "ledger:write")
	if err := h.validate(b, ledger.Token, "ledger-api"); err != nil {
		t.Fatalf("replica B rejects a valid SVID: %v", err)
	}

	t.Run("revocation reaches the other replica through LISTEN/NOTIFY", func(t *testing.T) {
		if _, err := a.Revoke(ctx, platform, td, service.RevokeTarget{Kind: revocation.KindSession, Value: svid.Claims.SessionID}, "test"); err != nil {
			t.Fatal(err)
		}
		took := eventually(t, 5*time.Second, "revocation reaching B", func() error {
			if err := h.validate(b, ledger.Token, "ledger-api"); !domain.IsReason(err, "revoked") {
				return errors.New("still accepted")
			}
			return nil
		})
		t.Logf("session revocation reached replica B after %s", took)
	})

	t.Run("concurrent renewals of one SVID across replicas", func(t *testing.T) {
		fresh := h.mint(a, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{brokerAud})
		var ok atomic.Int32
		var wg sync.WaitGroup
		for i := range 8 {
			replica := []*service.Broker{a, b}[i%2]
			wg.Go(func() {
				if _, err := replica.RenewJWT(context.Background(), fresh.Token); err == nil {
					ok.Add(1)
				}
			})
		}
		wg.Wait()
		if ok.Load() > 1 {
			t.Fatalf("%d renewals of one SVID succeeded", ok.Load())
		}
		sess, err := h.store.Session(ctx, h.acme.tenant.ID, uuid.MustParse(fresh.Claims.SessionID))
		if err != nil || sess.RevokedAt.IsZero() {
			t.Fatalf("the replayed session was not revoked: %+v, %v", sess, err)
		}
	})

	t.Run("join tokens are single use across replicas", func(t *testing.T) {
		device := h.entry(platform, td, service.EntryInput{SPIFFEID: "spiffe://" + td + "/edge/sensor", Grants: []domain.Grant{{Audience: "telemetry"}}})
		_, secret, err := a.CreateJoinToken(ctx, platform, td, device.ID.String(), 0)
		if err != nil {
			t.Fatal(err)
		}
		var ok, replays atomic.Int32
		var wg sync.WaitGroup
		for i := range 8 {
			replica := []*service.Broker{a, b}[i%2]
			wg.Go(func() {
				_, err := replica.MintJWT(context.Background(), service.MintJWTRequest{TrustDomain: td,
					Credential: service.Credential{JoinToken: secret}, Audience: []string{brokerAud}})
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
		if ok.Load() != 1 || replays.Load() != 7 {
			t.Fatalf("%d uses succeeded, %d were replays", ok.Load(), replays.Load())
		}
	})

	t.Run("an emergency rotation reaches the other replica's key ring", func(t *testing.T) {
		old := h.mint(a, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{"ledger-api"})
		if err := h.validate(b, old.Token, "ledger-api"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.RotateKeys(ctx, platform, td, domain.KeyJWT, true, "test"); err != nil {
			t.Fatal(err)
		}
		took := eventually(t, 5*time.Second, "rotation reaching B", func() error {
			if err := h.validate(b, old.Token, "ledger-api"); domain.KindOf(err) != domain.KindUnauthenticated {
				return errors.New("still accepted")
			}
			return nil
		})
		t.Logf("emergency rotation reached replica B after %s", took)
		// B signs with the new key at once.
		fresh := h.mint(b, h.acme, service.Credential{OIDCToken: h.attest(h.acme, "payments", "api")}, []string{"ledger-api"})
		if fresh.Claims.KeyID == old.Claims.KeyID || h.validate(a, fresh.Token, "ledger-api") != nil {
			t.Fatal("replica B still signs with the compromised key")
		}
	})

	t.Run("tenants stay isolated", func(t *testing.T) {
		_, err := b.MintJWT(ctx, service.MintJWTRequest{TrustDomain: h.globex.td, Credential: service.Credential{SVID: ledger.Token}, Audience: []string{"ledger-api"}})
		if domain.KindOf(err) != domain.KindUnauthenticated && domain.KindOf(err) != domain.KindForbidden {
			t.Fatalf("cross-tenant mint: %v", err)
		}
		admin := h.principal(h.adminSVID(h.acme, allScopes...).Token)
		_, err = b.ListAuditEvents(ctx, admin, h.globex.td, "", storePage())
		wantErr(t, err, domain.KindForbidden, "cross_tenant_request")
		p, err := b.ListAuditEvents(ctx, admin, td, domain.ActionRenewalReplayed, storePage())
		if err != nil || len(p.Items) == 0 {
			t.Fatalf("acme's audit log lacks the replay: %v", err)
		}
	})
}
