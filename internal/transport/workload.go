package transport

import (
	"context"
	"crypto/x509"
	"time"

	"connectrpc.com/connect"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1/brokerv1connect"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/pkg/jwtsvid"
)

// maxStreamLifetime ends watch streams periodically, so clients reconnect
// and spread over replicas as they scale.
const maxStreamLifetime = 15 * time.Minute

type workloadServer struct {
	brokerv1connect.UnimplementedWorkloadServiceHandler
	b *service.Broker
}

func (s *workloadServer) MintJWTSVID(ctx context.Context, req *connect.Request[brokerv1.MintJWTSVIDRequest]) (*connect.Response[brokerv1.MintJWTSVIDResponse], error) {
	m := req.Msg
	issued, err := s.b.MintJWT(ctx, service.MintJWTRequest{TrustDomain: m.GetTrustDomain(), Credential: credentialOf(m.GetCredential()),
		Audience: m.GetAudience(), Scopes: m.GetScopes(), TTL: durationOf(m.GetTtl()), SPIFFEID: m.GetSpiffeId()})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&brokerv1.MintJWTSVIDResponse{Svid: jwtSVID(issued.Token, &issued.Claims)}), nil
}

func (s *workloadServer) RenewJWTSVID(ctx context.Context, req *connect.Request[brokerv1.RenewJWTSVIDRequest]) (*connect.Response[brokerv1.RenewJWTSVIDResponse], error) {
	issued, err := s.b.RenewJWT(ctx, req.Msg.GetSvid())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&brokerv1.RenewJWTSVIDResponse{Svid: jwtSVID(issued.Token, &issued.Claims)}), nil
}

func (s *workloadServer) MintX509SVID(ctx context.Context, req *connect.Request[brokerv1.MintX509SVIDRequest]) (*connect.Response[brokerv1.MintX509SVIDResponse], error) {
	m := req.Msg
	issued, err := s.b.MintX509(ctx, service.MintX509Request{TrustDomain: m.GetTrustDomain(), Credential: credentialOf(m.GetCredential()),
		CSR: m.GetCsr(), TTL: durationOf(m.GetTtl()), SPIFFEID: m.GetSpiffeId()})
	if err != nil {
		return nil, err
	}
	svid, bundle := x509SVID(issued)
	return connect.NewResponse(&brokerv1.MintX509SVIDResponse{Svid: svid, Bundle: bundle}), nil
}

type trustServer struct {
	brokerv1connect.UnimplementedTrustServiceHandler
	b        *service.Broker
	shutdown <-chan struct{}
}

func (s *trustServer) ValidateJWTSVID(ctx context.Context, req *connect.Request[brokerv1.ValidateJWTSVIDRequest]) (*connect.Response[brokerv1.ValidateJWTSVIDResponse], error) {
	m := req.Msg
	c, err := s.b.ValidateJWT(ctx, service.ValidateRequest{Token: m.GetToken(), Audience: m.GetAudience(),
		TrustDomain: m.GetTrustDomain(), RequiredScopes: m.GetRequiredScopes()})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(validateResponse(c)), nil
}

func validateResponse(c *jwtsvid.Claims) *brokerv1.ValidateJWTSVIDResponse {
	return &brokerv1.ValidateJWTSVIDResponse{SpiffeId: c.SPIFFEID.String(), Audience: c.Audience, Scopes: c.Scopes, Id: c.ID,
		SessionId: c.SessionID, IssuedAt: ts(c.IssuedAt), ExpiresAt: ts(c.Expiry)}
}

func (s *trustServer) GetBundle(ctx context.Context, req *connect.Request[brokerv1.GetBundleRequest]) (*connect.Response[brokerv1.GetBundleResponse], error) {
	b, err := s.b.Bundle(ctx, req.Msg.GetTrustDomain())
	if err != nil {
		return nil, err
	}
	resp := &brokerv1.GetBundleResponse{TrustDomain: b.TrustDomain.String(), Sequence: b.Sequence,
		RefreshHint: dur(b.RefreshHint), X509Authorities: certsDER(b.X509Authorities)}
	for kid, pub := range b.JWTAuthorities {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, err
		}
		resp.JwtAuthorities = append(resp.JwtAuthorities, &brokerv1.JWTAuthority{KeyId: kid, PublicKey: der, Algorithm: string(jwtsvid.Algorithm)})
	}
	return connect.NewResponse(resp), nil
}

func (s *trustServer) ListRevocations(ctx context.Context, req *connect.Request[brokerv1.ListRevocationsRequest]) (*connect.Response[brokerv1.ListRevocationsResponse], error) {
	page, err := s.b.Revocations(ctx, req.Msg.GetTrustDomain(), req.Msg.GetSince())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&brokerv1.ListRevocationsResponse{Revocations: revocationsProto(page.Revocations),
		NextSince: page.NextSince, SyncedAt: ts(page.SyncedAt), ServerTime: ts(page.ServerTime)}), nil
}

// WatchRevocations streams the trust domain's revocations: first those
// after the cursor, then each new batch as the replica learns of it, with
// heartbeats in between that carry the replica's sync freshness.
func (s *trustServer) WatchRevocations(ctx context.Context, req *connect.Request[brokerv1.WatchRevocationsRequest], stream *connect.ServerStream[brokerv1.WatchRevocationsResponse]) error {
	td, since := req.Msg.GetTrustDomain(), req.Msg.GetSince()
	heartbeat := time.NewTicker(s.b.Options().WatchHeartbeat)
	defer heartbeat.Stop()
	end := time.NewTimer(maxStreamLifetime)
	defer end.Stop()
	for {
		// Subscribe before reading, so no change can slip in between.
		changed := s.b.RevocationsChanged()
		page, err := s.b.Revocations(ctx, td, since)
		if err != nil {
			return err
		}
		if err := stream.Send(&brokerv1.WatchRevocationsResponse{Revocations: revocationsProto(page.Revocations),
			NextSince: page.NextSince, SyncedAt: ts(page.SyncedAt), ServerTime: ts(page.ServerTime)}); err != nil {
			return err
		}
		since = page.NextSince
		select {
		case <-ctx.Done():
			return nil
		case <-s.shutdown:
			return nil
		case <-end.C:
			return nil
		case <-changed:
		case <-heartbeat.C:
		}
	}
}
