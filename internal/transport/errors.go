// Package transport exposes the broker over Connect (gRPC, gRPC-Web and
// HTTP/JSON from one set of handlers) and plain HTTP: OIDC discovery, JWKS
// and SPIFFE bundle endpoints, and an RFC 8693 token exchange endpoint.
package transport

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	"github.com/Prasad-maker/spiffebroker/internal/domain"
)

// ErrorDomain is the domain of the google.rpc.ErrorInfo details the broker
// attaches to errors; their reason is the broker's stable reason code.
const ErrorDomain = "spiffebroker.dev"

func codeOf(k domain.ErrorKind) connect.Code {
	switch k {
	case domain.KindInvalid:
		return connect.CodeInvalidArgument
	case domain.KindNotFound:
		return connect.CodeNotFound
	case domain.KindConflict:
		return connect.CodeAlreadyExists
	case domain.KindUnauthenticated:
		return connect.CodeUnauthenticated
	case domain.KindForbidden:
		return connect.CodePermissionDenied
	case domain.KindFailedPrecondition:
		return connect.CodeFailedPrecondition
	case domain.KindUnavailable:
		return connect.CodeUnavailable
	}
	return connect.CodeInternal
}

// toConnectError maps an error to an RPC error. Internal details never
// reach the client.
func toConnectError(err error) *connect.Error {
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce
	}
	var de *domain.Error
	if errors.As(err, &de) && de.Kind != domain.KindInternal {
		ce := connect.NewError(codeOf(de.Kind), errors.New(de.Message))
		if d, err := connect.NewErrorDetail(&errdetails.ErrorInfo{Reason: de.Reason, Domain: ErrorDomain}); err == nil {
			ce.AddDetail(d)
		}
		if len(de.Fields) > 0 {
			br := &errdetails.BadRequest{}
			for _, f := range de.Fields {
				br.FieldViolations = append(br.FieldViolations, &errdetails.BadRequest_FieldViolation{Field: f.Field, Description: f.Message})
			}
			if d, err := connect.NewErrorDetail(br); err == nil {
				ce.AddDetail(d)
			}
		}
		return ce
	}
	switch {
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("request canceled"))
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	}
	return connect.NewError(connect.CodeInternal, errors.New("internal error"))
}

// Reason returns the broker's reason code from an RPC error's ErrorInfo
// detail, or "" if it has none.
func Reason(err error) string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return ""
	}
	for _, d := range ce.Details() {
		v, err := d.Value()
		if err != nil {
			continue
		}
		if info, ok := v.(*errdetails.ErrorInfo); ok && info.GetDomain() == ErrorDomain {
			return info.GetReason()
		}
	}
	return ""
}
