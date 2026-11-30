package sdk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Attestor produces attestation evidence. A Source calls it whenever it
// needs a new session: at start, and after its session was revoked or ran
// out.
type Attestor func(ctx context.Context) (Credential, error)

// ErrAttestationExhausted is returned by attestors that cannot attest
// again, such as a join token that was already used.
var ErrAttestationExhausted = errors.New("sdk: no attestation evidence left")

// KubernetesAttestor reads the projected service account token at path on
// every attestation; the kubelet keeps it fresh. Mount it with an audience
// of spiffe://<trust-domain>:
//
//	volumes:
//	- name: spiffebroker-token
//	  projected:
//	    sources:
//	    - serviceAccountToken:
//	        audience: spiffe://example.org
//	        expirationSeconds: 3600
//	        path: token
func KubernetesAttestor(path string) Attestor {
	return func(context.Context) (Credential, error) {
		b, err := os.ReadFile(path) //nolint:gosec // G304: the operator configures the token path.
		if err != nil {
			return Credential{}, fmt.Errorf("sdk: read service account token: %w", err)
		}
		return Credential{OIDCToken: strings.TrimSpace(string(b))}, nil
	}
}

// OIDCAttestor attests with a token from fetch, for example a GitHub
// Actions OIDC token requested with the trust domain as its audience.
func OIDCAttestor(fetch func(ctx context.Context) (string, error)) Attestor {
	return func(ctx context.Context) (Credential, error) {
		t, err := fetch(ctx)
		if err != nil {
			return Credential{}, err
		}
		return Credential{OIDCToken: t}, nil
	}
}

// JoinTokenAttestor attests once with a single-use join token. A workload
// bootstrapped this way must keep its session alive by renewing; once the
// session is lost it needs a new join token.
func JoinTokenAttestor(token string) Attestor {
	var used atomic.Bool
	return func(context.Context) (Credential, error) {
		if used.Swap(true) {
			return Credential{}, ErrAttestationExhausted
		}
		return Credential{JoinToken: token}, nil
	}
}
