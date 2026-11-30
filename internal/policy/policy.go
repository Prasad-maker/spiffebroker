// Package policy decides what a workload may receive: which registration
// entry an attested workload maps to, and which audiences, scopes and
// lifetimes a credential request is allowed. Everything is denied unless an
// entry's grants allow it.
package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/attest"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// MinTTL is the shortest credential lifetime the broker issues.
const MinTTL = 30 * time.Second

const (
	maxAudiences = 5
	maxScopes    = 32
	maxGrants    = 64
	maxSelectors = 32
)

// Limits are the broker-wide bounds entries are clamped to.
type Limits struct {
	// BrokerAudience is the audience of broker JWT-SVIDs, which every entry
	// may request (they are needed to renew and exchange), with no scopes
	// unless the entry grants some explicitly.
	BrokerAudience    string
	JWTDefaultTTL     time.Duration
	JWTMaxTTL         time.Duration
	X509DefaultTTL    time.Duration
	X509MaxTTL        time.Duration
	SessionDefaultTTL time.Duration
	SessionMaxTTL     time.Duration
}

// SelectEntry picks the entry an attested workload maps to. When several
// match, the request must name the SPIFFE ID it wants.
func SelectEntry(matches []domain.Entry, spiffeID string) (domain.Entry, error) {
	if spiffeID != "" {
		i := slices.IndexFunc(matches, func(e domain.Entry) bool { return e.SPIFFEID.String() == spiffeID })
		if i < 0 {
			return domain.Entry{}, domain.Forbidden("no_matching_entry",
				fmt.Sprintf("no registration entry for %s matches the workload", spiffeID))
		}
		return matches[i], nil
	}
	switch len(matches) {
	case 0:
		return domain.Entry{}, domain.Forbidden("no_matching_entry", "no registration entry matches the workload's attested selectors")
	case 1:
		return matches[0], nil
	}
	ids := make([]string, len(matches))
	for i, e := range matches {
		ids[i] = e.SPIFFEID.String()
	}
	return domain.Entry{}, domain.FailedPrecondition("ambiguous_entries",
		fmt.Sprintf("%d registration entries match (%s); request one with spiffe_id", len(matches), strings.Join(ids, ", ")))
}

// JWTDecision is what a JWT-SVID request is granted.
type JWTDecision struct {
	Audience []string
	Scopes   []string
	TTL      time.Duration
}

// AuthorizeJWT checks a JWT-SVID request against the entry's grants. Every
// audience needs a grant, and every scope must be granted for every
// requested audience, so a scope granted for one service cannot ride along
// in a token another service accepts. The TTL is clamped to the entry's.
func AuthorizeJWT(e domain.Entry, audience, scopes []string, ttl time.Duration, l Limits) (JWTDecision, error) {
	audience, scopes = dedupe(audience), dedupe(scopes)
	switch {
	case len(audience) == 0:
		return JWTDecision{}, domain.Invalid("audience_required", "at least one audience is required")
	case len(audience) > maxAudiences:
		return JWTDecision{}, domain.Invalid("too_many_audiences", fmt.Sprintf("at most %d audiences per token", maxAudiences))
	case len(scopes) > maxScopes:
		return JWTDecision{}, domain.Invalid("too_many_scopes", fmt.Sprintf("at most %d scopes per token", maxScopes))
	}
	for _, aud := range audience {
		g, ok := e.Grant(aud)
		if !ok && aud != l.BrokerAudience {
			return JWTDecision{}, domain.Forbidden("audience_not_granted",
				fmt.Sprintf("%s is not granted audience %q", e.SPIFFEID, aud))
		}
		for _, s := range scopes {
			if !slices.Contains(g.Scopes, s) {
				return JWTDecision{}, domain.Forbidden("scope_not_granted",
					fmt.Sprintf("%s is not granted scope %q for audience %q", e.SPIFFEID, s, aud))
			}
		}
	}
	ttl, err := clampTTL(ttl, EntryJWTTTL(e, l))
	if err != nil {
		return JWTDecision{}, err
	}
	return JWTDecision{Audience: audience, Scopes: scopes, TTL: ttl}, nil
}

// AuthorizeX509 returns the lifetime of an X.509-SVID for the entry.
func AuthorizeX509(e domain.Entry, ttl time.Duration, l Limits) (time.Duration, error) {
	return clampTTL(ttl, EntryX509TTL(e, l))
}

// EntryJWTTTL is the entry's maximum JWT-SVID lifetime.
func EntryJWTTTL(e domain.Entry, l Limits) time.Duration {
	return effective(e.JWTTTL, l.JWTDefaultTTL, l.JWTMaxTTL)
}

// EntryX509TTL is the entry's maximum X.509-SVID lifetime.
func EntryX509TTL(e domain.Entry, l Limits) time.Duration {
	return effective(e.X509TTL, l.X509DefaultTTL, l.X509MaxTTL)
}

// EntrySessionTTL is how long the entry's sessions last.
func EntrySessionTTL(e domain.Entry, l Limits) time.Duration {
	return effective(e.SessionTTL, l.SessionDefaultTTL, l.SessionMaxTTL)
}

func effective(v, def, maxTTL time.Duration) time.Duration {
	if v <= 0 {
		v = def
	}
	return min(v, maxTTL)
}

func clampTTL(requested, maxTTL time.Duration) (time.Duration, error) {
	switch {
	case requested < 0:
		return 0, domain.Invalid("invalid_ttl", "ttl must not be negative")
	case requested == 0:
		return maxTTL, nil
	case requested < MinTTL:
		return 0, domain.Invalid("invalid_ttl", fmt.Sprintf("ttl must be at least %s", MinTTL))
	}
	return min(requested, maxTTL), nil
}

func dedupe(s []string) []string {
	out := make([]string, 0, len(s))
	for _, v := range s {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// ValidScope reports whether s is an RFC 6749 scope token: printable ASCII
// other than space, '"' and '\'.
func ValidScope(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ValidAudience reports whether s can be an audience.
func ValidAudience(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsAny(s, " \t\r\n")
}

// ValidateEntry checks and normalises a new registration entry.
func ValidateEntry(e *domain.Entry, td spiffeid.TrustDomain, l Limits) error {
	var v domain.Validator
	v.Check(e.SPIFFEID.MemberOf(td), "spiffe_id", "must be a SPIFFE ID in trust domain "+td.String())
	v.Check(e.SPIFFEID.Path() != "", "spiffe_id", "must name a workload, not the trust domain")

	e.Selectors = dedupe(e.Selectors)
	slices.Sort(e.Selectors)
	if e.TrustSourceID.String() != "00000000-0000-0000-0000-000000000000" {
		v.Check(len(e.Selectors) > 0, "selectors", "entries attested by a trust source need at least one selector")
	} else {
		v.Check(len(e.Selectors) == 0, "selectors", "join-token entries take no selectors")
	}
	v.Check(len(e.Selectors) <= maxSelectors, "selectors", fmt.Sprintf("at most %d selectors", maxSelectors))
	for _, s := range e.Selectors {
		v.Check(attest.ValidSelector(s), "selectors", fmt.Sprintf("%q is not of the form type:key:value", s))
	}

	v.Check(len(e.Grants) <= maxGrants, "grants", fmt.Sprintf("at most %d grants", maxGrants))
	seen := map[string]bool{}
	for i := range e.Grants {
		g := &e.Grants[i]
		field := fmt.Sprintf("grants[%d]", i)
		v.Check(ValidAudience(g.Audience), field+".audience", "must be a non-empty string without whitespace")
		v.Check(!seen[g.Audience], field+".audience", "duplicate audience")
		seen[g.Audience] = true
		g.Scopes = dedupe(g.Scopes)
		v.Check(len(g.Scopes) <= maxScopes, field+".scopes", fmt.Sprintf("at most %d scopes", maxScopes))
		for _, s := range g.Scopes {
			v.Check(ValidScope(s), field+".scopes", fmt.Sprintf("%q is not a valid scope token", s))
		}
	}

	for _, ttl := range []struct {
		field    string
		value    *time.Duration
		def, max time.Duration
	}{
		{"jwt_ttl", &e.JWTTTL, l.JWTDefaultTTL, l.JWTMaxTTL},
		{"x509_ttl", &e.X509TTL, l.X509DefaultTTL, l.X509MaxTTL},
		{"session_ttl", &e.SessionTTL, l.SessionDefaultTTL, l.SessionMaxTTL},
	} {
		if *ttl.value == 0 {
			*ttl.value = ttl.def
		}
		v.Check(*ttl.value >= MinTTL && *ttl.value <= ttl.max, ttl.field,
			fmt.Sprintf("must be between %s and %s", MinTTL, ttl.max))
	}
	return v.Err("invalid registration entry")
}
