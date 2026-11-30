package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/pkg/bundle"
	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

// credentialFlags registers the ways a workload authenticates.
type credentialFlags struct {
	oidcFile  *string
	joinToken *string
	svidFile  *string
}

func addCredentialFlags(c *cli, name string) (*credentialFlags, *flag.FlagSet, func(args []string, required ...string) error) {
	fs := c.flags(name, true)
	cf := &credentialFlags{
		oidcFile:  fs.String("oidc-token-file", "", "attestation token file (Kubernetes service account or OIDC token); - for stdin"),
		joinToken: fs.String("join-token", "", "single-use join token"),
		svidFile:  fs.String("svid-file", "", "broker JWT-SVID file; - for stdin"),
	}
	return cf, fs, func(args []string, required ...string) error { return c.parse(fs, args, required...) }
}

func (cf *credentialFlags) credential() (*brokerv1.Credential, error) {
	var set int
	var cred *brokerv1.Credential
	if *cf.oidcFile != "" {
		set++
		t, err := readFile(*cf.oidcFile)
		if err != nil {
			return nil, err
		}
		cred = &brokerv1.Credential{Kind: &brokerv1.Credential_OidcToken{OidcToken: t}}
	}
	if *cf.joinToken != "" {
		set++
		cred = &brokerv1.Credential{Kind: &brokerv1.Credential_JoinToken{JoinToken: *cf.joinToken}}
	}
	if *cf.svidFile != "" {
		set++
		t, err := readFile(*cf.svidFile)
		if err != nil {
			return nil, err
		}
		cred = &brokerv1.Credential{Kind: &brokerv1.Credential_Svid{Svid: t}}
	}
	if set != 1 {
		return nil, usageError{"set exactly one of --oidc-token-file, --join-token and --svid-file"}
	}
	return cred, nil
}

func writePEM(path, typ string, ders ...[]byte) error {
	var b strings.Builder
	for _, der := range ders {
		if err := pem.Encode(&b, &pem.Block{Type: typ, Bytes: der}); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

func init() {
	register("mint jwt", "obtain a JWT-SVID", func(ctx context.Context, c *cli, args []string) error {
		cf, fs, parse := addCredentialFlags(c, "mint jwt")
		var audience, scopes stringList
		fs.Var(&audience, "audience", "audience (repeatable)")
		fs.Var(&scopes, "scope", "scope (repeatable)")
		ttl := fs.Duration("ttl", 0, "lifetime, at most what the entry allows")
		spiffeID := fs.String("spiffe-id", "", "identity, when several entries match")
		if err := parse(args, "trust-domain"); err != nil {
			return err
		}
		if len(audience) == 0 {
			return usageError{"--audience is required"}
		}
		cred, err := cf.credential()
		if err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		r := &brokerv1.MintJWTSVIDRequest{TrustDomain: c.trustDomain, Credential: cred, Audience: audience, Scopes: scopes, SpiffeId: *spiffeID}
		if *ttl > 0 {
			r.Ttl = durationpb.New(*ttl)
		}
		resp, err := cl.Workload.MintJWTSVID(ctx, req(r))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { fmt.Fprintln(w, resp.Msg.GetSvid().GetToken()) })
	})

	register("mint x509", "obtain an X.509-SVID for a new key", func(ctx context.Context, c *cli, args []string) error {
		cf, fs, parse := addCredentialFlags(c, "mint x509")
		certOut := fs.String("cert-out", "svid.pem", "certificate chain output file")
		keyOut := fs.String("key-out", "svid-key.pem", "private key output file (mode 0600)")
		bundleOut := fs.String("bundle-out", "", "trust bundle output file")
		ttl := fs.Duration("ttl", 0, "lifetime, at most what the entry allows")
		spiffeID := fs.String("spiffe-id", "", "identity, when several entries match")
		if err := parse(args, "trust-domain"); err != nil {
			return err
		}
		cred, err := cf.credential()
		if err != nil {
			return err
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		r := &brokerv1.MintX509SVIDRequest{TrustDomain: c.trustDomain, Credential: cred, Csr: csr, SpiffeId: *spiffeID}
		if *ttl > 0 {
			r.Ttl = durationpb.New(*ttl)
		}
		resp, err := cl.Workload.MintX509SVID(ctx, req(r))
		if err != nil {
			return err
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		if err := writePEM(*keyOut, "PRIVATE KEY", pkcs8); err != nil {
			return err
		}
		if err := writePEM(*certOut, "CERTIFICATE", resp.Msg.GetSvid().GetCertChain()...); err != nil {
			return err
		}
		if *bundleOut != "" {
			if err := writePEM(*bundleOut, "CERTIFICATE", resp.Msg.GetBundle()...); err != nil {
				return err
			}
		}
		s := resp.Msg.GetSvid()
		return c.print(resp.Msg, func(w io.Writer) {
			fmt.Fprintf(w, "%s\tserial %s\tsession %s\texpires %s\n", s.GetSpiffeId(), s.GetSerial(), s.GetSessionId(), ts(s.GetExpiresAt()))
		})
	})

	register("renew", "renew a broker JWT-SVID (each renews once)", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("renew", false)
		svidFile := fs.String("svid-file", "", "broker JWT-SVID file; - for stdin")
		if err := c.parse(fs, args, "svid-file"); err != nil {
			return err
		}
		svid, err := readFile(*svidFile)
		if err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Workload.RenewJWTSVID(ctx, req(&brokerv1.RenewJWTSVIDRequest{Svid: svid}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { fmt.Fprintln(w, resp.Msg.GetSvid().GetToken()) })
	})

	register("validate", "ask the broker to validate a JWT-SVID", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("validate", true)
		tokenFile := fs.String("jwt-file", "", "JWT-SVID file; - for stdin")
		audience := fs.String("audience", "", "expected audience")
		var scopes stringList
		fs.Var(&scopes, "scope", "required scope (repeatable)")
		if err := c.parse(fs, args, "jwt-file", "audience"); err != nil {
			return err
		}
		token, err := readFile(*tokenFile)
		if err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Trust.ValidateJWTSVID(ctx, req(&brokerv1.ValidateJWTSVIDRequest{Token: token, Audience: *audience,
			TrustDomain: c.trustDomain, RequiredScopes: scopes}))
		if err != nil {
			return err
		}
		m := resp.Msg
		return c.print(m, func(w io.Writer) {
			fmt.Fprintf(w, "valid: %s\taudience %s\tscopes %s\tsession %s\texpires %s\n", m.GetSpiffeId(),
				list(m.GetAudience()), list(m.GetScopes()), m.GetSessionId(), ts(m.GetExpiresAt()))
		})
	})

	register("bundle get", "fetch a trust bundle (spiffe, jwks or pem)", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("bundle get", true)
		format := fs.String("format", "spiffe", "spiffe (SPIFFE bundle JSON), jwks (OIDC key set) or pem (X.509 authorities)")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		hc, err := c.httpClient()
		if err != nil {
			return err
		}
		td, err := spiffeid.TrustDomainFromString(c.trustDomain)
		if err != nil {
			return err
		}
		path := "/bundle"
		if *format == "jwks" {
			path = "/jwks"
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.broker, "/")+"/td/"+td.String()+path, nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(r)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
		}
		switch *format {
		case "spiffe", "jwks":
			_, err = fmt.Fprintln(c.stdout, string(body))
			return err
		case "pem":
			b, err := bundle.ParseSPIFFE(td, body)
			if err != nil {
				return err
			}
			for _, ca := range b.X509Authorities {
				if err := pem.Encode(c.stdout, &pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}); err != nil {
					return err
				}
			}
			return nil
		}
		return usageError{"--format must be spiffe, jwks or pem"}
	})

	register("revocations list", "list a trust domain's unexpired revocations", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("revocations list", true)
		since := fs.Int64("since", 0, "only revocations after this feed sequence number")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Trust.ListRevocations(ctx, req(&brokerv1.ListRevocationsRequest{TrustDomain: c.trustDomain, Since: *since}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { printRevocations(w, resp.Msg.GetRevocations()) })
	})

	register("revocations watch", "stream revocations as they happen", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("revocations watch", true)
		since := fs.Int64("since", 0, "start after this feed sequence number")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		for ctx.Err() == nil {
			stream, err := cl.Trust.WatchRevocations(ctx, req(&brokerv1.WatchRevocationsRequest{TrustDomain: c.trustDomain, Since: *since}))
			if err != nil {
				return err
			}
			for stream.Receive() {
				msg := stream.Msg()
				*since = msg.GetNextSince()
				if len(msg.GetRevocations()) == 0 {
					continue
				}
				if err := c.print(msg, func(w io.Writer) { printRevocations(w, msg.GetRevocations()) }); err != nil {
					return err
				}
			}
			if err := stream.Err(); err != nil && !errors.Is(err, context.Canceled) && connect.CodeOf(err) != connect.CodeCanceled {
				return err
			}
			_ = stream.Close()
			select {
			case <-ctx.Done():
			case <-time.After(time.Second): // the broker ends streams periodically
			}
		}
		return nil
	})
}

func printRevocations(w io.Writer, revs []*brokerv1.Revocation) {
	table(w, "SEQ\tKIND\tVALUE\tREVOKED\tUNTIL\tREASON", func(tw io.Writer) {
		for _, r := range revs {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", r.GetSeq(), strings.ToLower(strings.TrimPrefix(r.GetKind().String(), "REVOCATION_KIND_")),
				r.GetValue(), ts(r.GetRevokedAt()), ts(r.GetExpiresAt()), r.GetReason())
		}
	})
}
