package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
)

func table(w io.Writer, header string, rows func(tw io.Writer)) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, header)
	rows(tw)
	_ = tw.Flush()
}

func dur(d time.Duration) *durationpb.Duration {
	if d == 0 {
		return nil
	}
	return durationpb.New(d)
}

func init() {
	register("tenant create", "create a tenant and its trust domain (platform admin)", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("tenant create", true)
		name := fs.String("name", "", "display name (default: the trust domain)")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		if *name == "" {
			*name = c.trustDomain
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.CreateTenant(ctx, req(&brokerv1.CreateTenantRequest{Name: *name, TrustDomain: c.trustDomain}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) {
			fmt.Fprintf(w, "tenant %s created: trust domain %s\n", resp.Msg.GetTenant().GetId(), c.trustDomain)
		})
	})

	register("tenant get", "show a tenant", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("tenant get", true)
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.GetTenant(ctx, req(&brokerv1.GetTenantRequest{TrustDomain: c.trustDomain}))
		if err != nil {
			return err
		}
		t := resp.Msg.GetTenant()
		return c.print(resp.Msg, func(w io.Writer) {
			fmt.Fprintf(w, "%s\t%s\t%s\tcreated %s by %s\n", t.GetId(), t.GetTrustDomain(), t.GetName(), ts(t.GetCreatedAt()), t.GetCreatedBy())
		})
	})

	register("tenant list", "list tenants (platform admin)", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("tenant list", false)
		if err := c.parse(fs, args); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		all := &brokerv1.ListTenantsResponse{}
		for page := ""; ; {
			resp, err := cl.Admin.ListTenants(ctx, req(&brokerv1.ListTenantsRequest{PageSize: 500, PageToken: page}))
			if err != nil {
				return err
			}
			all.Tenants = append(all.Tenants, resp.Msg.GetTenants()...)
			if page = resp.Msg.GetNextPageToken(); page == "" {
				break
			}
		}
		return c.print(all, func(w io.Writer) {
			table(w, "ID\tTRUST DOMAIN\tNAME", func(tw io.Writer) {
				for _, t := range all.GetTenants() {
					fmt.Fprintf(tw, "%s\t%s\t%s\n", t.GetId(), t.GetTrustDomain(), t.GetName())
				}
			})
		})
	})

	register("source create", "register a trust source (Kubernetes cluster or OIDC issuer)", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("source create", true)
		name := fs.String("name", "", "trust source name")
		kind := fs.String("kind", "kubernetes", "kubernetes or oidc")
		issuer := fs.String("issuer", "", "issuer (iss claim) of attestation tokens")
		audience := fs.String("audience", "", "audience attestation tokens must carry (default spiffe://<trust-domain>)")
		jwksURL := fs.String("jwks-url", "", "https URL of the issuer's JSON Web Key Set")
		jwksFile := fs.String("jwks-file", "", "file holding the issuer's JSON Web Key Set")
		singleUse := fs.Bool("single-use", false, "accept each token (by jti) only once")
		var claims stringList
		fs.Var(&claims, "selector-claim", "OIDC claim turned into selectors (repeatable)")
		if err := c.parse(fs, args, "trust-domain", "name", "issuer"); err != nil {
			return err
		}
		src := &brokerv1.TrustSource{Name: *name, Issuer: *issuer, Audience: *audience, JwksUrl: *jwksURL, SelectorClaims: claims, SingleUse: *singleUse}
		switch *kind {
		case "kubernetes":
			src.Kind = brokerv1.TrustSourceKind_TRUST_SOURCE_KIND_KUBERNETES
		case "oidc":
			src.Kind = brokerv1.TrustSourceKind_TRUST_SOURCE_KIND_OIDC
		default:
			return usageError{"--kind must be kubernetes or oidc"}
		}
		if *jwksFile != "" {
			jwks, err := readFile(*jwksFile)
			if err != nil {
				return err
			}
			src.Jwks = jwks
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.CreateTrustSource(ctx, req(&brokerv1.CreateTrustSourceRequest{TrustDomain: c.trustDomain, TrustSource: src}))
		if err != nil {
			return err
		}
		s := resp.Msg.GetTrustSource()
		return c.print(resp.Msg, func(w io.Writer) {
			fmt.Fprintf(w, "trust source %s created: issuer %s, audience %s\n", s.GetName(), s.GetIssuer(), s.GetAudience())
		})
	})

	register("source list", "list trust sources", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("source list", true)
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.ListTrustSources(ctx, req(&brokerv1.ListTrustSourcesRequest{TrustDomain: c.trustDomain}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) {
			table(w, "NAME\tKIND\tISSUER\tAUDIENCE\tSINGLE USE", func(tw io.Writer) {
				for _, s := range resp.Msg.GetTrustSources() {
					kind := strings.ToLower(strings.TrimPrefix(s.GetKind().String(), "TRUST_SOURCE_KIND_"))
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\n", s.GetName(), kind, s.GetIssuer(), s.GetAudience(), s.GetSingleUse())
				}
			})
		})
	})

	register("source delete", "delete an unused trust source", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("source delete", true)
		name := fs.String("name", "", "trust source name")
		if err := c.parse(fs, args, "trust-domain", "name"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.DeleteTrustSource(ctx, req(&brokerv1.DeleteTrustSourceRequest{TrustDomain: c.trustDomain, Name: *name}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { fmt.Fprintf(w, "trust source %s deleted\n", *name) })
	})

	register("entry create", "register a workload identity", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("entry create", true)
		id := fs.String("spiffe-id", "", "SPIFFE ID to issue")
		source := fs.String("source", "", "attesting trust source (omit for join-token entries)")
		jwtTTL := fs.Duration("jwt-ttl", 0, "maximum JWT-SVID lifetime")
		x509TTL := fs.Duration("x509-ttl", 0, "maximum X.509-SVID lifetime")
		sessionTTL := fs.Duration("session-ttl", 0, "how long renewals may extend a session")
		var selectors, grants stringList
		fs.Var(&selectors, "selector", "selector the workload must have, e.g. k8s:ns:payments (repeatable)")
		fs.Var(&grants, "grant", "audience and allowed scopes, e.g. 'ledger-api=ledger:read,ledger:write' (repeatable)")
		if err := c.parse(fs, args, "trust-domain", "spiffe-id"); err != nil {
			return err
		}
		e := &brokerv1.Entry{SpiffeId: *id, TrustSource: *source, Selectors: selectors,
			JwtTtl: dur(*jwtTTL), X509Ttl: dur(*x509TTL), SessionTtl: dur(*sessionTTL)}
		for _, g := range grants {
			aud, scopes, _ := strings.Cut(g, "=")
			grant := &brokerv1.Grant{Audience: aud}
			for _, s := range strings.Split(scopes, ",") {
				if s = strings.TrimSpace(s); s != "" {
					grant.Scopes = append(grant.Scopes, s)
				}
			}
			e.Grants = append(e.Grants, grant)
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.CreateEntry(ctx, req(&brokerv1.CreateEntryRequest{TrustDomain: c.trustDomain, Entry: e}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { fmt.Fprintln(w, resp.Msg.GetEntry().GetId()) })
	})

	register("entry get", "show a registration entry", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("entry get", true)
		id := fs.String("id", "", "entry ID")
		if err := c.parse(fs, args, "trust-domain", "id"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.GetEntry(ctx, req(&brokerv1.GetEntryRequest{TrustDomain: c.trustDomain, Id: *id}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { printEntries(w, []*brokerv1.Entry{resp.Msg.GetEntry()}) })
	})

	register("entry list", "list registration entries", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("entry list", true)
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		all := &brokerv1.ListEntriesResponse{}
		for page := ""; ; {
			resp, err := cl.Admin.ListEntries(ctx, req(&brokerv1.ListEntriesRequest{TrustDomain: c.trustDomain, PageSize: 500, PageToken: page}))
			if err != nil {
				return err
			}
			all.Entries = append(all.Entries, resp.Msg.GetEntries()...)
			if page = resp.Msg.GetNextPageToken(); page == "" {
				break
			}
		}
		return c.print(all, func(w io.Writer) { printEntries(w, all.GetEntries()) })
	})

	register("entry delete", "delete a registration entry", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("entry delete", true)
		id := fs.String("id", "", "entry ID")
		revoke := fs.Bool("revoke-issued", false, "also revoke every outstanding SVID of the entry's SPIFFE ID")
		if err := c.parse(fs, args, "trust-domain", "id"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.DeleteEntry(ctx, req(&brokerv1.DeleteEntryRequest{TrustDomain: c.trustDomain, Id: *id, RevokeIssued: *revoke}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) {
			fmt.Fprintf(w, "entry %s deleted\n", *id)
			if r := resp.Msg.GetRevocation(); r != nil {
				fmt.Fprintf(w, "revoked every SVID of %s (feed sequence %d)\n", r.GetValue(), r.GetSeq())
			}
		})
	})

	register("jointoken create", "create a single-use join token for an entry", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("jointoken create", true)
		entry := fs.String("entry-id", "", "entry the token attests as")
		ttl := fs.Duration("ttl", 0, "token lifetime (default 15m)")
		if err := c.parse(fs, args, "trust-domain", "entry-id"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.CreateJoinToken(ctx, req(&brokerv1.CreateJoinTokenRequest{TrustDomain: c.trustDomain, EntryId: *entry, Ttl: dur(*ttl)}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { fmt.Fprintln(w, resp.Msg.GetToken()) })
	})

	register("revoke", "revoke an SVID, a session, a SPIFFE ID or a retired key", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("revoke", true)
		svid := fs.String("svid-id", "", "JWT-SVID ID (jti) or X.509-SVID serial number")
		session := fs.String("session-id", "", "session ID")
		spiffeID := fs.String("spiffe-id", "", "SPIFFE ID: every SVID issued so far")
		key := fs.String("key-id", "", "retired signing key ID: every SVID it signed")
		reason := fs.String("reason", "", "why")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		r := &brokerv1.RevokeRequest{TrustDomain: c.trustDomain, Reason: *reason}
		set := 0
		for _, t := range []struct {
			v   string
			set func()
		}{
			{*svid, func() { r.Target = &brokerv1.RevokeRequest_SvidId{SvidId: *svid} }},
			{*session, func() { r.Target = &brokerv1.RevokeRequest_SessionId{SessionId: *session} }},
			{*spiffeID, func() { r.Target = &brokerv1.RevokeRequest_SpiffeId{SpiffeId: *spiffeID} }},
			{*key, func() { r.Target = &brokerv1.RevokeRequest_KeyId{KeyId: *key} }},
		} {
			if t.v != "" {
				set++
				t.set()
			}
		}
		if set != 1 {
			return usageError{"set exactly one of --svid-id, --session-id, --spiffe-id and --key-id"}
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.Revoke(ctx, req(r))
		if err != nil {
			return err
		}
		rev := resp.Msg.GetRevocation()
		return c.print(resp.Msg, func(w io.Writer) {
			kind := strings.ToLower(strings.TrimPrefix(rev.GetKind().String(), "REVOCATION_KIND_"))
			fmt.Fprintf(w, "revoked %s %s (feed sequence %d, until %s)\n", kind, rev.GetValue(), rev.GetSeq(), ts(rev.GetExpiresAt()))
		})
	})

	register("keys list", "list signing keys and X.509 CAs", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("keys list", true)
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.ListKeys(ctx, req(&brokerv1.ListKeysRequest{TrustDomain: c.trustDomain}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { printKeys(w, resp.Msg.GetKeys()) })
	})

	register("keys rotate", "rotate signing keys (staged, or --emergency)", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("keys rotate", true)
		kind := fs.String("kind", "", "jwt or x509 (default both)")
		emergency := fs.Bool("emergency", false, "replace now and revoke everything the old keys signed")
		reason := fs.String("reason", "", "why")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		r := &brokerv1.RotateKeysRequest{TrustDomain: c.trustDomain, Emergency: *emergency, Reason: *reason}
		switch *kind {
		case "":
		case "jwt":
			r.Kind = brokerv1.KeyKind_KEY_KIND_JWT
		case "x509":
			r.Kind = brokerv1.KeyKind_KEY_KIND_X509
		default:
			return usageError{"--kind must be jwt or x509"}
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.RotateKeys(ctx, req(r))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) { printKeys(w, resp.Msg.GetKeys()) })
	})

	register("audit list", "list audit events, newest first", func(ctx context.Context, c *cli, args []string) error {
		fs := c.flags("audit list", true)
		action := fs.String("action", "", "only this action, e.g. svid.renewal_replayed")
		limit := fs.Int("limit", 50, "number of events")
		if err := c.parse(fs, args, "trust-domain"); err != nil {
			return err
		}
		cl, err := c.client()
		if err != nil {
			return err
		}
		resp, err := cl.Admin.ListAuditEvents(ctx, req(&brokerv1.ListAuditEventsRequest{TrustDomain: c.trustDomain, Action: *action,
			PageSize: int32(min(max(*limit, 1), 1000))}))
		if err != nil {
			return err
		}
		return c.print(resp.Msg, func(w io.Writer) {
			table(w, "TIME\tACTION\tACTOR\tSUBJECT", func(tw io.Writer) {
				for _, e := range resp.Msg.GetEvents() {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.GetOccurredAt().AsTime().UTC().Format(time.RFC3339), e.GetAction(), e.GetActor(), e.GetSubject())
				}
			})
		})
	})
}

func printEntries(w io.Writer, entries []*brokerv1.Entry) {
	table(w, "ID\tSPIFFE ID\tSOURCE\tSELECTORS\tGRANTS", func(tw io.Writer) {
		for _, e := range entries {
			var grants []string
			for _, g := range e.GetGrants() {
				if len(g.GetScopes()) == 0 {
					grants = append(grants, g.GetAudience())
					continue
				}
				grants = append(grants, g.GetAudience()+"="+strings.Join(g.GetScopes(), ","))
			}
			source := e.GetTrustSource()
			if source == "" {
				source = "(join token)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", e.GetId(), e.GetSpiffeId(), source, strings.Join(e.GetSelectors(), " "), strings.Join(grants, " "))
		}
	})
}

func printKeys(w io.Writer, keys []*brokerv1.SigningKey) {
	table(w, "KEY ID\tKIND\tSTATUS\tCREATED\tPUBLISHED UNTIL", func(tw io.Writer) {
		for _, k := range keys {
			until := ""
			if k.GetPublishUntil() != nil {
				until = ts(k.GetPublishUntil())
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", k.GetId(), strings.ToLower(strings.TrimPrefix(k.GetKind().String(), "KEY_KIND_")),
				strings.ToLower(strings.TrimPrefix(k.GetStatus().String(), "KEY_STATUS_")), ts(k.GetCreatedAt()), until)
		}
	})
}
