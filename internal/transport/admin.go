package transport

import (
	"context"

	"connectrpc.com/connect"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1/brokerv1connect"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/pkg/revocation"
)

type adminServer struct {
	brokerv1connect.UnimplementedAdminServiceHandler
	b *service.Broker
}

func page(size int32, token string) store.PageRequest {
	return store.PageRequest{Limit: int(size), Token: token}
}

// call runs fn with the authenticated principal and wraps its result.
func call[Req, Resp any](ctx context.Context, req *connect.Request[Req], fn func(domain.Principal, *Req) (*Resp, error)) (*connect.Response[Resp], error) {
	p, err := principalFrom(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := fn(p, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (s *adminServer) CreateTenant(ctx context.Context, req *connect.Request[brokerv1.CreateTenantRequest]) (*connect.Response[brokerv1.CreateTenantResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.CreateTenantRequest) (*brokerv1.CreateTenantResponse, error) {
		t, err := s.b.CreateTenant(ctx, p, m.GetName(), m.GetTrustDomain())
		return &brokerv1.CreateTenantResponse{Tenant: tenantProto(t)}, err
	})
}

func (s *adminServer) GetTenant(ctx context.Context, req *connect.Request[brokerv1.GetTenantRequest]) (*connect.Response[brokerv1.GetTenantResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.GetTenantRequest) (*brokerv1.GetTenantResponse, error) {
		t, err := s.b.GetTenant(ctx, p, m.GetTrustDomain())
		return &brokerv1.GetTenantResponse{Tenant: tenantProto(t)}, err
	})
}

func (s *adminServer) ListTenants(ctx context.Context, req *connect.Request[brokerv1.ListTenantsRequest]) (*connect.Response[brokerv1.ListTenantsResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.ListTenantsRequest) (*brokerv1.ListTenantsResponse, error) {
		ts, err := s.b.ListTenants(ctx, p, page(m.GetPageSize(), m.GetPageToken()))
		resp := &brokerv1.ListTenantsResponse{NextPageToken: ts.NextPageToken}
		for _, t := range ts.Items {
			resp.Tenants = append(resp.Tenants, tenantProto(t))
		}
		return resp, err
	})
}

func (s *adminServer) CreateTrustSource(ctx context.Context, req *connect.Request[brokerv1.CreateTrustSourceRequest]) (*connect.Response[brokerv1.CreateTrustSourceResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.CreateTrustSourceRequest) (*brokerv1.CreateTrustSourceResponse, error) {
		src, err := s.b.CreateTrustSource(ctx, p, m.GetTrustDomain(), trustSourceOf(m.GetTrustSource()))
		return &brokerv1.CreateTrustSourceResponse{TrustSource: trustSourceProto(src)}, err
	})
}

func (s *adminServer) ListTrustSources(ctx context.Context, req *connect.Request[brokerv1.ListTrustSourcesRequest]) (*connect.Response[brokerv1.ListTrustSourcesResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.ListTrustSourcesRequest) (*brokerv1.ListTrustSourcesResponse, error) {
		srcs, err := s.b.ListTrustSources(ctx, p, m.GetTrustDomain())
		resp := &brokerv1.ListTrustSourcesResponse{}
		for _, src := range srcs {
			resp.TrustSources = append(resp.TrustSources, trustSourceProto(src))
		}
		return resp, err
	})
}

func (s *adminServer) DeleteTrustSource(ctx context.Context, req *connect.Request[brokerv1.DeleteTrustSourceRequest]) (*connect.Response[brokerv1.DeleteTrustSourceResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.DeleteTrustSourceRequest) (*brokerv1.DeleteTrustSourceResponse, error) {
		return &brokerv1.DeleteTrustSourceResponse{}, s.b.DeleteTrustSource(ctx, p, m.GetTrustDomain(), m.GetName())
	})
}

func (s *adminServer) CreateEntry(ctx context.Context, req *connect.Request[brokerv1.CreateEntryRequest]) (*connect.Response[brokerv1.CreateEntryResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.CreateEntryRequest) (*brokerv1.CreateEntryResponse, error) {
		e, err := s.b.CreateEntry(ctx, p, m.GetTrustDomain(), entryInputOf(m.GetEntry()))
		return &brokerv1.CreateEntryResponse{Entry: entryProto(e)}, err
	})
}

func (s *adminServer) GetEntry(ctx context.Context, req *connect.Request[brokerv1.GetEntryRequest]) (*connect.Response[brokerv1.GetEntryResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.GetEntryRequest) (*brokerv1.GetEntryResponse, error) {
		e, err := s.b.GetEntry(ctx, p, m.GetTrustDomain(), m.GetId())
		return &brokerv1.GetEntryResponse{Entry: entryProto(e)}, err
	})
}

func (s *adminServer) ListEntries(ctx context.Context, req *connect.Request[brokerv1.ListEntriesRequest]) (*connect.Response[brokerv1.ListEntriesResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.ListEntriesRequest) (*brokerv1.ListEntriesResponse, error) {
		es, err := s.b.ListEntries(ctx, p, m.GetTrustDomain(), page(m.GetPageSize(), m.GetPageToken()))
		resp := &brokerv1.ListEntriesResponse{NextPageToken: es.NextPageToken}
		for _, e := range es.Items {
			resp.Entries = append(resp.Entries, entryProto(e))
		}
		return resp, err
	})
}

func (s *adminServer) DeleteEntry(ctx context.Context, req *connect.Request[brokerv1.DeleteEntryRequest]) (*connect.Response[brokerv1.DeleteEntryResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.DeleteEntryRequest) (*brokerv1.DeleteEntryResponse, error) {
		rev, err := s.b.DeleteEntry(ctx, p, m.GetTrustDomain(), m.GetId(), m.GetRevokeIssued())
		resp := &brokerv1.DeleteEntryResponse{}
		if rev != nil {
			resp.Revocation = revocationProto(rev.Revocation)
		}
		return resp, err
	})
}

func (s *adminServer) CreateJoinToken(ctx context.Context, req *connect.Request[brokerv1.CreateJoinTokenRequest]) (*connect.Response[brokerv1.CreateJoinTokenResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.CreateJoinTokenRequest) (*brokerv1.CreateJoinTokenResponse, error) {
		jt, secret, err := s.b.CreateJoinToken(ctx, p, m.GetTrustDomain(), m.GetEntryId(), durationOf(m.GetTtl()))
		return &brokerv1.CreateJoinTokenResponse{Id: jt.ID.String(), Token: secret, ExpiresAt: ts(jt.ExpiresAt)}, err
	})
}

func (s *adminServer) Revoke(ctx context.Context, req *connect.Request[brokerv1.RevokeRequest]) (*connect.Response[brokerv1.RevokeResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.RevokeRequest) (*brokerv1.RevokeResponse, error) {
		var target service.RevokeTarget
		switch t := m.GetTarget().(type) {
		case *brokerv1.RevokeRequest_SvidId:
			target = service.RevokeTarget{Kind: revocation.KindSVID, Value: t.SvidId}
		case *brokerv1.RevokeRequest_SessionId:
			target = service.RevokeTarget{Kind: revocation.KindSession, Value: t.SessionId}
		case *brokerv1.RevokeRequest_SpiffeId:
			target = service.RevokeTarget{Kind: revocation.KindSPIFFEID, Value: t.SpiffeId}
		case *brokerv1.RevokeRequest_KeyId:
			target = service.RevokeTarget{Kind: revocation.KindKey, Value: t.KeyId}
		}
		rev, err := s.b.Revoke(ctx, p, m.GetTrustDomain(), target, m.GetReason())
		return &brokerv1.RevokeResponse{Revocation: revocationProto(rev.Revocation)}, err
	})
}

func (s *adminServer) ListKeys(ctx context.Context, req *connect.Request[brokerv1.ListKeysRequest]) (*connect.Response[brokerv1.ListKeysResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.ListKeysRequest) (*brokerv1.ListKeysResponse, error) {
		ks, err := s.b.ListKeys(ctx, p, m.GetTrustDomain())
		return &brokerv1.ListKeysResponse{Keys: keysProto(ks)}, err
	})
}

func (s *adminServer) RotateKeys(ctx context.Context, req *connect.Request[brokerv1.RotateKeysRequest]) (*connect.Response[brokerv1.RotateKeysResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.RotateKeysRequest) (*brokerv1.RotateKeysResponse, error) {
		ks, err := s.b.RotateKeys(ctx, p, m.GetTrustDomain(), keyKindOf(m.GetKind()), m.GetEmergency(), m.GetReason())
		return &brokerv1.RotateKeysResponse{Keys: keysProto(ks)}, err
	})
}

func (s *adminServer) ListAuditEvents(ctx context.Context, req *connect.Request[brokerv1.ListAuditEventsRequest]) (*connect.Response[brokerv1.ListAuditEventsResponse], error) {
	return call(ctx, req, func(p domain.Principal, m *brokerv1.ListAuditEventsRequest) (*brokerv1.ListAuditEventsResponse, error) {
		evs, err := s.b.ListAuditEvents(ctx, p, m.GetTrustDomain(), m.GetAction(), page(m.GetPageSize(), m.GetPageToken()))
		resp := &brokerv1.ListAuditEventsResponse{NextPageToken: evs.NextPageToken}
		for _, e := range evs.Items {
			resp.Events = append(resp.Events, auditProto(e))
		}
		return resp, err
	})
}
