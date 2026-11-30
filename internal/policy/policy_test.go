package policy_test

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/policy"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

var limits = policy.Limits{
	BrokerAudience: "spiffebroker",
	JWTDefaultTTL:  5 * time.Minute, JWTMaxTTL: time.Hour,
	X509DefaultTTL: time.Hour, X509MaxTTL: 24 * time.Hour,
	SessionDefaultTTL: 24 * time.Hour, SessionMaxTTL: 30 * 24 * time.Hour,
}

func entry() domain.Entry {
	return domain.Entry{
		ID:       uuid.New(),
		SPIFFEID: spiffeid.RequireFromString("spiffe://acme.test/ns/payments/sa/api"),
		Grants: []domain.Grant{
			{Audience: "ledger-api", Scopes: []string{"ledger:read", "ledger:write"}},
			{Audience: "audit-api", Scopes: []string{"ledger:read"}},
		},
		JWTTTL: 10 * time.Minute,
	}
}

func TestAuthorizeJWT(t *testing.T) {
	tests := []struct {
		name       string
		audience   []string
		scopes     []string
		ttl        time.Duration
		wantReason string
		wantTTL    time.Duration
	}{
		{name: "granted audience and scopes", audience: []string{"ledger-api"}, scopes: []string{"ledger:write"}, wantTTL: 10 * time.Minute},
		{name: "broker audience is implicit, without scopes", audience: []string{"spiffebroker"}, wantTTL: 10 * time.Minute},
		{name: "broker audience with a scope", audience: []string{"spiffebroker"}, scopes: []string{"broker:revoke"}, wantReason: "scope_not_granted"},
		{name: "audience not granted", audience: []string{"payroll-api"}, wantReason: "audience_not_granted"},
		{name: "scope not granted", audience: []string{"ledger-api"}, scopes: []string{"ledger:admin"}, wantReason: "scope_not_granted"},
		{name: "scope granted for one audience only", audience: []string{"ledger-api", "audit-api"}, scopes: []string{"ledger:write"}, wantReason: "scope_not_granted"},
		{name: "scope granted for both audiences", audience: []string{"ledger-api", "audit-api"}, scopes: []string{"ledger:read"}, wantTTL: 10 * time.Minute},
		{name: "no audience", wantReason: "audience_required"},
		{name: "too many audiences", audience: []string{"a", "b", "c", "d", "e", "f"}, wantReason: "too_many_audiences"},
		{name: "ttl shorter than requested max is kept", audience: []string{"ledger-api"}, ttl: 2 * time.Minute, wantTTL: 2 * time.Minute},
		{name: "ttl longer than the entry allows is clamped", audience: []string{"ledger-api"}, ttl: time.Hour, wantTTL: 10 * time.Minute},
		{name: "ttl below the minimum", audience: []string{"ledger-api"}, ttl: time.Second, wantReason: "invalid_ttl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := policy.AuthorizeJWT(entry(), tt.audience, tt.scopes, tt.ttl, limits)
			if tt.wantReason != "" {
				if domain.ReasonOf(err) != tt.wantReason {
					t.Fatalf("err = %v, want reason %s", err, tt.wantReason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.TTL != tt.wantTTL || !slices.Equal(d.Scopes, dedupe(tt.scopes)) {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

func dedupe(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Compact(s)
}

func TestSelectEntry(t *testing.T) {
	a, b := entry(), entry()
	b.SPIFFEID = spiffeid.RequireFromString("spiffe://acme.test/ns/payments/sa/batch")
	if _, err := policy.SelectEntry(nil, ""); domain.ReasonOf(err) != "no_matching_entry" {
		t.Errorf("no matches: %v", err)
	}
	if got, err := policy.SelectEntry([]domain.Entry{a}, ""); err != nil || got.ID != a.ID {
		t.Errorf("single match: %v", err)
	}
	if _, err := policy.SelectEntry([]domain.Entry{a, b}, ""); domain.ReasonOf(err) != "ambiguous_entries" {
		t.Errorf("two matches without a choice: %v", err)
	}
	if got, err := policy.SelectEntry([]domain.Entry{a, b}, b.SPIFFEID.String()); err != nil || got.ID != b.ID {
		t.Errorf("explicit choice: %v", err)
	}
	if _, err := policy.SelectEntry([]domain.Entry{a}, "spiffe://acme.test/admin"); domain.ReasonOf(err) != "no_matching_entry" {
		t.Errorf("choosing an identity the workload does not match: %v", err)
	}
}

func TestValidateEntry(t *testing.T) {
	td := spiffeid.RequireTrustDomain("acme.test")
	ok := entry()
	ok.TrustSourceID = uuid.New()
	ok.Selectors = []string{"k8s:sa:api", "k8s:ns:payments", "k8s:sa:api"}
	if err := policy.ValidateEntry(&ok, td, limits); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ok.Selectors, []string{"k8s:ns:payments", "k8s:sa:api"}) || ok.X509TTL != time.Hour || ok.SessionTTL != 24*time.Hour {
		t.Fatalf("not normalised: %+v", ok)
	}

	for name, mutate := range map[string]func(*domain.Entry){
		"foreign trust domain":        func(e *domain.Entry) { e.SPIFFEID = spiffeid.RequireFromString("spiffe://other.test/x") },
		"trust domain ID":             func(e *domain.Entry) { e.SPIFFEID = spiffeid.RequireFromString("spiffe://acme.test") },
		"no selectors with a source":  func(e *domain.Entry) { e.Selectors = nil },
		"malformed selector":          func(e *domain.Entry) { e.Selectors = []string{"k8s-ns-payments"} },
		"scope with a space":          func(e *domain.Entry) { e.Grants[0].Scopes = []string{"ledger read"} },
		"duplicate audience":          func(e *domain.Entry) { e.Grants = append(e.Grants, domain.Grant{Audience: "ledger-api"}) },
		"ttl above the broker cap":    func(e *domain.Entry) { e.JWTTTL = 2 * time.Hour },
		"selectors on join-token one": func(e *domain.Entry) { e.TrustSourceID = uuid.Nil },
	} {
		e := entry()
		e.TrustSourceID = uuid.New()
		e.Selectors = []string{"k8s:ns:payments"}
		mutate(&e)
		if err := policy.ValidateEntry(&e, td, limits); domain.KindOf(err) != domain.KindInvalid {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
