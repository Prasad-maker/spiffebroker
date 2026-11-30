package transport

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1/brokerv1connect"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/service"
)

// RequestIDHeader carries a caller-chosen request ID, recorded in logs and
// audit events and echoed in responses.
const RequestIDHeader = "X-Request-Id"

func validRequestID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func requestID(h http.Header) string {
	if id := h.Get(RequestIDHeader); validRequestID(id) {
		return id
	}
	return domain.NewID().String()
}

type principalKey struct{}

func principalFrom(ctx context.Context) (domain.Principal, error) {
	p, ok := ctx.Value(principalKey{}).(domain.Principal)
	if !ok {
		return domain.Principal{}, domain.Unauthenticated("token_required", "a bearer token is required", nil)
	}
	return p, nil
}

// interceptor assigns request IDs, authenticates administrators, maps
// errors and records logs and metrics for every RPC.
type interceptor struct {
	broker  *service.Broker
	log     *slog.Logger
	metrics *observability.Metrics
}

var _ connect.Interceptor = (*interceptor)(nil)

func isAdmin(procedure string) bool {
	return strings.HasPrefix(procedure, "/"+brokerv1connect.AdminServiceName+"/")
}

func bearer(h http.Header) string {
	auth := h.Get("Authorization")
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (i *interceptor) begin(ctx context.Context, procedure string, h http.Header) (context.Context, string, error) {
	id := requestID(h)
	ctx = service.WithRequestID(ctx, id)
	if isAdmin(procedure) {
		p, err := i.broker.Authenticate(ctx, bearer(h))
		if err != nil {
			return ctx, id, err
		}
		ctx = context.WithValue(ctx, principalKey{}, p)
	}
	return ctx, id, nil
}

func (i *interceptor) end(ctx context.Context, procedure string, began time.Time, done func(string, string, time.Duration), err error) error {
	code := "ok"
	var ce *connect.Error
	if err != nil {
		ce = toConnectError(err)
		code = ce.Code().String()
	}
	elapsed := time.Since(began)
	done(procedure, code, elapsed)
	attrs := []slog.Attr{slog.String("procedure", procedure), slog.String("code", code),
		slog.Float64("duration_ms", float64(elapsed.Microseconds())/1000)}
	switch {
	case ce == nil:
		i.log.LogAttrs(ctx, slog.LevelDebug, "rpc", attrs...)
		return nil
	case ce.Code() == connect.CodeInternal || ce.Code() == connect.CodeUnknown:
		i.log.LogAttrs(ctx, slog.LevelError, "rpc failed", append(attrs, slog.Any("err", err))...)
	case ce.Code() == connect.CodeUnauthenticated || ce.Code() == connect.CodePermissionDenied:
		i.log.LogAttrs(ctx, slog.LevelWarn, "rpc refused", append(attrs, slog.String("reason", domain.ReasonOf(err)), slog.String("detail", ce.Message()))...)
	default:
		var de *domain.Error
		if errors.As(err, &de) && de.Reason != "" {
			attrs = append(attrs, slog.String("reason", de.Reason))
		}
		i.log.LogAttrs(ctx, slog.LevelInfo, "rpc error", attrs...)
	}
	return ce
}

// WrapUnary implements connect.Interceptor.
func (i *interceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().IsClient {
			return next(ctx, req)
		}
		began, done := time.Now(), i.metrics.RPCStarted()
		procedure := req.Spec().Procedure
		ctx, id, err := i.begin(ctx, procedure, req.Header())
		var resp connect.AnyResponse
		if err == nil {
			resp, err = next(ctx, req)
		}
		if err = i.end(ctx, procedure, began, done, err); err != nil {
			var ce *connect.Error
			if errors.As(err, &ce) {
				ce.Meta().Set(RequestIDHeader, id)
			}
			return nil, err
		}
		resp.Header().Set(RequestIDHeader, id)
		return resp, nil
	}
}

// WrapStreamingClient implements connect.Interceptor.
func (i *interceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler implements connect.Interceptor.
func (i *interceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		began, done := time.Now(), i.metrics.RPCStarted()
		procedure := conn.Spec().Procedure
		ctx, id, err := i.begin(ctx, procedure, conn.RequestHeader())
		conn.ResponseHeader().Set(RequestIDHeader, id)
		if err == nil {
			err = next(ctx, conn)
		}
		return i.end(ctx, procedure, began, done, err)
	}
}
