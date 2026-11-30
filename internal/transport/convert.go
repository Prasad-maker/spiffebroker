package transport

import (
	"crypto/x509"
	"encoding/json"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

func ts(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func dur(d time.Duration) *durationpb.Duration {
	if d == 0 {
		return nil
	}
	return durationpb.New(d)
}

func durationOf(d *durationpb.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.AsDuration()
}

func credentialOf(c *brokerv1.Credential) service.Credential {
	return service.Credential{OIDCToken: c.GetOidcToken(), JoinToken: c.GetJoinToken(), SVID: c.GetSvid()}
}

func jwtSVID(token string, c *jwtsvid.Claims) *brokerv1.JWTSVID {
	return &brokerv1.JWTSVID{Token: token, SpiffeId: c.SPIFFEID.String(), Audience: c.Audience, Scopes: c.Scopes,
		Id: c.ID, SessionId: c.SessionID, IssuedAt: ts(c.IssuedAt), ExpiresAt: ts(c.Expiry)}
}

func x509SVID(issued *service.IssuedX509) (*brokerv1.X509SVID, [][]byte) {
	id, _ := x509svid.IDFromCert(issued.Cert)
	bundle := make([][]byte, len(issued.Bundle))
	for i, c := range issued.Bundle {
		bundle[i] = c.Raw
	}
	return &brokerv1.X509SVID{CertChain: [][]byte{issued.Cert.Raw}, SpiffeId: id.String(), Serial: x509svid.SerialHex(issued.Cert),
		SessionId: issued.SessionID.String(), IssuedAt: ts(issued.Cert.NotBefore.Add(x509svid.Backdate)), ExpiresAt: ts(issued.Cert.NotAfter)}, bundle
}

var revocationKinds = map[revocation.Kind]brokerv1.RevocationKind{
	revocation.KindSVID:     brokerv1.RevocationKind_REVOCATION_KIND_SVID,
	revocation.KindSession:  brokerv1.RevocationKind_REVOCATION_KIND_SESSION,
	revocation.KindSPIFFEID: brokerv1.RevocationKind_REVOCATION_KIND_SPIFFE_ID,
	revocation.KindKey:      brokerv1.RevocationKind_REVOCATION_KIND_KEY,
}

func revocationProto(r revocation.Revocation) *brokerv1.Revocation {
	return &brokerv1.Revocation{Seq: r.Seq, TrustDomain: r.TrustDomain, Kind: revocationKinds[r.Kind], Value: r.Value,
		RevokedAt: ts(r.RevokedAt), ExpiresAt: ts(r.ExpiresAt), Reason: r.Reason}
}

func revocationsProto(revs []revocation.Revocation) []*brokerv1.Revocation {
	out := make([]*brokerv1.Revocation, len(revs))
	for i, r := range revs {
		out[i] = revocationProto(r)
	}
	return out
}

func tenantProto(t domain.Tenant) *brokerv1.Tenant {
	return &brokerv1.Tenant{Id: t.ID.String(), Name: t.Name, TrustDomain: t.TrustDomain.String(), CreatedAt: ts(t.CreatedAt), CreatedBy: t.CreatedBy}
}

var sourceKinds = map[domain.TrustSourceKind]brokerv1.TrustSourceKind{
	domain.TrustSourceKubernetes: brokerv1.TrustSourceKind_TRUST_SOURCE_KIND_KUBERNETES,
	domain.TrustSourceOIDC:       brokerv1.TrustSourceKind_TRUST_SOURCE_KIND_OIDC,
}

func sourceKindOf(k brokerv1.TrustSourceKind) domain.TrustSourceKind {
	for d, p := range sourceKinds {
		if p == k {
			return d
		}
	}
	return domain.TrustSourceKind(k.String())
}

func trustSourceProto(s domain.TrustSource) *brokerv1.TrustSource {
	return &brokerv1.TrustSource{Id: s.ID.String(), Name: s.Name, Kind: sourceKinds[s.Kind], Issuer: s.Issuer, Audience: s.Audience,
		JwksUrl: s.JWKSURL, Jwks: string(s.JWKS), SelectorClaims: s.SelectorClaims, SingleUse: s.SingleUse,
		CreatedAt: ts(s.CreatedAt), CreatedBy: s.CreatedBy}
}

func trustSourceOf(p *brokerv1.TrustSource) domain.TrustSource {
	src := domain.TrustSource{Name: p.GetName(), Kind: sourceKindOf(p.GetKind()), Issuer: p.GetIssuer(), Audience: p.GetAudience(),
		JWKSURL: p.GetJwksUrl(), SelectorClaims: p.GetSelectorClaims(), SingleUse: p.GetSingleUse()}
	if p.GetJwks() != "" {
		src.JWKS = json.RawMessage(p.GetJwks())
	}
	return src
}

func entryProto(e domain.Entry) *brokerv1.Entry {
	grants := make([]*brokerv1.Grant, len(e.Grants))
	for i, g := range e.Grants {
		grants[i] = &brokerv1.Grant{Audience: g.Audience, Scopes: g.Scopes}
	}
	return &brokerv1.Entry{Id: e.ID.String(), SpiffeId: e.SPIFFEID.String(), TrustSource: e.TrustSource, Selectors: e.Selectors,
		Grants: grants, JwtTtl: dur(e.JWTTTL), X509Ttl: dur(e.X509TTL), SessionTtl: dur(e.SessionTTL),
		CreatedAt: ts(e.CreatedAt), CreatedBy: e.CreatedBy}
}

func entryInputOf(p *brokerv1.Entry) service.EntryInput {
	grants := make([]domain.Grant, len(p.GetGrants()))
	for i, g := range p.GetGrants() {
		scopes := g.GetScopes()
		if scopes == nil {
			scopes = []string{}
		}
		grants[i] = domain.Grant{Audience: g.GetAudience(), Scopes: scopes}
	}
	return service.EntryInput{SPIFFEID: p.GetSpiffeId(), TrustSource: p.GetTrustSource(), Selectors: p.GetSelectors(), Grants: grants,
		JWTTTL: durationOf(p.GetJwtTtl()), X509TTL: durationOf(p.GetX509Ttl()), SessionTTL: durationOf(p.GetSessionTtl())}
}

var keyKinds = map[domain.KeyKind]brokerv1.KeyKind{
	domain.KeyJWT:  brokerv1.KeyKind_KEY_KIND_JWT,
	domain.KeyX509: brokerv1.KeyKind_KEY_KIND_X509,
}

var keyStatuses = map[domain.KeyStatus]brokerv1.KeyStatus{
	domain.KeyStaged:  brokerv1.KeyStatus_KEY_STATUS_STAGED,
	domain.KeyActive:  brokerv1.KeyStatus_KEY_STATUS_ACTIVE,
	domain.KeyRetired: brokerv1.KeyStatus_KEY_STATUS_RETIRED,
	domain.KeyExpired: brokerv1.KeyStatus_KEY_STATUS_EXPIRED,
}

func keyKindOf(k brokerv1.KeyKind) domain.KeyKind {
	switch k {
	case brokerv1.KeyKind_KEY_KIND_UNSPECIFIED:
		return ""
	case brokerv1.KeyKind_KEY_KIND_JWT:
		return domain.KeyJWT
	case brokerv1.KeyKind_KEY_KIND_X509:
		return domain.KeyX509
	}
	return domain.KeyKind(k.String())
}

func keysProto(ks []domain.SigningKey) []*brokerv1.SigningKey {
	out := make([]*brokerv1.SigningKey, len(ks))
	for i, k := range ks {
		out[i] = &brokerv1.SigningKey{Id: k.ID, Kind: keyKinds[k.Kind], Status: keyStatuses[k.Status], Algorithm: k.Algorithm,
			CreatedAt: ts(k.CreatedAt), ActivatedAt: ts(k.ActivatedAt), RetiredAt: ts(k.RetiredAt), PublishUntil: ts(k.PublishUntil)}
	}
	return out
}

func auditProto(e domain.AuditEvent) *brokerv1.AuditEvent {
	var details map[string]any
	_ = json.Unmarshal(e.Details, &details)
	st, err := structpb.NewStruct(details)
	if err != nil {
		st = nil
	}
	return &brokerv1.AuditEvent{Id: e.ID.String(), OccurredAt: ts(e.OccurredAt), Actor: e.Actor, Action: e.Action,
		Subject: e.Subject, Details: st, RequestId: e.RequestID}
}

func certsDER(certs []*x509.Certificate) [][]byte {
	out := make([][]byte, len(certs))
	for i, c := range certs {
		out[i] = c.Raw
	}
	return out
}
