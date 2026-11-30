package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/testenv"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

type harness struct {
	t      *testing.T
	env    *testenv.Env
	dir    string
	global []string
}

func newHarness(t *testing.T, protocol ...string) *harness {
	env := testenv.New(t)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: env.Server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, env: env, dir: dir, global: append([]string{"--broker", env.URL, "--ca-file", ca, "--trust-domain", testenv.TrustDomain}, protocol...)}
}

// sbctl runs a command; flags after the command words get the globals.
func (h *harness) sbctl(words int, args ...string) (code int, stdout, stderr string) {
	h.t.Helper()
	var out, errb bytes.Buffer
	full := append(append(append([]string{}, args[:words]...), h.global...), args[words:]...)
	code = run(context.Background(), full, &out, &errb)
	return code, strings.TrimSpace(out.String()), strings.TrimSpace(errb.String())
}

func (h *harness) file(name, content string) string {
	h.t.Helper()
	p := filepath.Join(h.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func TestWorkflow(t *testing.T) {
	for name, protocol := range map[string][]string{"connect": nil, "grpc": {"--grpc"}} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, protocol...)
			admin := []string{"--token", testenv.PlatformToken}

			code, out, errs := h.sbctl(2, append([]string{"tenant", "list"}, admin...)...)
			if code != 0 || !strings.Contains(out, "acme.test") {
				t.Fatalf("tenant list: %d %q %q", code, out, errs)
			}
			td := name + ".example"
			code, out, errs = h.sbctl(2, append([]string{"tenant", "create", "-o", "json", "--trust-domain", td}, admin...)...)
			var created struct{ Tenant struct{ Name string } }
			if code != 0 || json.Unmarshal([]byte(out), &created) != nil || created.Tenant.Name != td {
				t.Fatalf("tenant create without --name: %d %q %q", code, out, errs)
			}

			k8s := h.file("k8s-token", h.env.WorkloadToken(t))
			code, token, errs := h.sbctl(2, "mint", "jwt", "--oidc-token-file", k8s, "--audience", "ledger-api", "--scope", "ledger:read")
			if code != 0 || strings.Count(token, ".") != 2 {
				t.Fatalf("mint jwt: %d %q %q", code, token, errs)
			}
			tokenFile := h.file("ledger-token", token)
			code, out, errs = h.sbctl(1, "validate", "--jwt-file", tokenFile, "--audience", "ledger-api", "--scope", "ledger:read")
			if code != 0 || !strings.Contains(out, "valid: "+testenv.WorkloadID) {
				t.Fatalf("validate: %d %q %q", code, out, errs)
			}

			certOut, keyOut, bundleOut := filepath.Join(h.dir, "svid.pem"), filepath.Join(h.dir, "key.pem"), filepath.Join(h.dir, "bundle.pem")
			code, out, errs = h.sbctl(2, "mint", "x509", "--oidc-token-file", k8s, "--cert-out", certOut, "--key-out", keyOut, "--bundle-out", bundleOut)
			if code != 0 || !strings.HasPrefix(out, testenv.WorkloadID) {
				t.Fatalf("mint x509: %d %q %q", code, out, errs)
			}
			leaf, bundle := readCerts(t, certOut), readCerts(t, bundleOut)
			if id, err := x509svid.Verify(leaf, spiffeid.RequireTrustDomain(testenv.TrustDomain), bundle, time.Now()); err != nil || id.String() != testenv.WorkloadID {
				t.Fatalf("written SVID does not verify: %v", err)
			}
			if fi, err := os.Stat(keyOut); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("key file mode: %v %v", fi.Mode(), err)
			}

			// Revoke the token and watch validation fail with a reason.
			code, out, _ = h.sbctl(2, "mint", "jwt", "--oidc-token-file", k8s, "--audience", "ledger-api", "-o", "json")
			if code != 0 || !strings.Contains(out, `"id"`) {
				t.Fatalf("mint json: %q", out)
			}
			jti := jsonField(out, "id")
			code, out, errs = h.sbctl(1, append([]string{"revoke", "--svid-id", jti, "--reason", "test"}, admin...)...)
			if code != 0 || !strings.Contains(out, "revoked svid "+jti) {
				t.Fatalf("revoke: %d %q %q", code, out, errs)
			}
			code, out, errs = h.sbctl(2, append([]string{"revocations", "list"}, admin...)...)
			if code != 0 || !strings.Contains(out, jti) {
				t.Fatalf("revocations list: %q %s", out, errs)
			}

			code, out, errs = h.sbctl(2, append([]string{"entry", "create", "--spiffe-id", "spiffe://acme.test/ns/web/sa/frontend",
				"--source", "prod", "--selector", "k8s:ns:web", "--selector", "k8s:sa:frontend",
				"--grant", "ledger-api=ledger:read", "--jwt-ttl", "2m"}, admin...)...)
			if code != 0 || len(out) != 36 {
				t.Fatalf("entry create: %d %q %q", code, out, errs)
			}
			code, out, _ = h.sbctl(2, append([]string{"entry", "list"}, admin...)...)
			if code != 0 || !strings.Contains(out, "ledger-api=ledger:read") || !strings.Contains(out, "k8s:ns:web k8s:sa:frontend") {
				t.Fatalf("entry list: %q", out)
			}
			code, out, _ = h.sbctl(2, append([]string{"keys", "list"}, admin...)...)
			if code != 0 || !strings.Contains(out, "active") {
				t.Fatalf("keys list: %q", out)
			}
			code, out, _ = h.sbctl(2, "bundle", "get", "--format", "pem")
			if code != 0 || !strings.HasPrefix(out, "-----BEGIN CERTIFICATE-----") {
				t.Fatalf("bundle get: %q", out)
			}
			code, out, _ = h.sbctl(2, append([]string{"audit", "list", "--action", "revocation.created"}, admin...)...)
			if code != 0 || !strings.Contains(out, "revocation.created") {
				t.Fatalf("audit list: %q", out)
			}
		})
	}
}

func mustMint(t *testing.T, h *harness, k8s string) string {
	t.Helper()
	code, out, errs := h.sbctl(2, "mint", "jwt", "--oidc-token-file", k8s, "--audience", "ledger-api", "-o", "json")
	if code != 0 {
		t.Fatalf("mint: %s", errs)
	}
	return out
}

func TestRevokedTokenFailsValidationWithItsReason(t *testing.T) {
	h := newHarness(t)
	k8s := h.file("k8s", h.env.WorkloadToken(t))
	minted := mustMint(t, h, k8s)
	tokenFile := h.file("token", jsonField(minted, "token"))
	if code, _, errs := h.sbctl(1, "revoke", "--svid-id", jsonField(minted, "id"), "--token", testenv.PlatformToken); code != 0 {
		t.Fatal(errs)
	}
	code, _, errs := h.sbctl(1, "validate", "--jwt-file", tokenFile, "--audience", "ledger-api")
	if code != 1 || !strings.Contains(errs, "reason: revoked") {
		t.Fatalf("validate revoked: %d %q", code, errs)
	}
	code, _, errs = h.sbctl(2, "mint", "jwt", "--oidc-token-file", k8s, "--audience", "payroll-api")
	if code != 1 || !strings.Contains(errs, "reason: audience_not_granted") {
		t.Fatalf("ungranted audience: %d %q", code, errs)
	}
}

func TestUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"nope"},
		{"mint", "jwt", "--trust-domain", "acme.test"},
		{"revoke", "--trust-domain", "acme.test"},
		{"entry", "create", "--trust-domain", "acme.test"},
	} {
		if code := run(context.Background(), args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, errb.String())
		}
	}
	if code := run(context.Background(), []string{"help"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "mint x509") {
		t.Fatalf("help: %d", code)
	}
}

func readCerts(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return out
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

// jsonField extracts a top-level string field of the svid object printed
// with -o json, without depending on the output's exact layout.
func jsonField(out, field string) string {
	i := strings.Index(out, `"`+field+`":`)
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(out[i+len(field)+3:])
	rest = strings.TrimPrefix(rest, `"`)
	return rest[:strings.Index(rest, `"`)]
}
