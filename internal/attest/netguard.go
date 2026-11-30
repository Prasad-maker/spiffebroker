package attest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// reserved lists ranges that are not private in the netip sense but are
// never legitimate JWKS hosts.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can reach IPv4 internals
}

// publicAddr reports whether ip is a public unicast address.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// ErrForbiddenAddress is returned when a JWKS URL resolves to a non-public
// address.
var ErrForbiddenAddress = errors.New("attest: refusing to fetch keys from a non-public address")

// NewHTTPClient returns the client that fetches trust source key sets.
// Tenant administrators choose those URLs, so unless allowInsecure is set
// (local development) it only speaks HTTPS and refuses, at dial time and
// after DNS resolution, to connect to loopback, private, link-local
// (including the cloud metadata service) and other reserved addresses.
// Checking the dialled address, not the hostname, also defeats DNS
// rebinding.
func NewHTTPClient(allowInsecure bool, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if !allowInsecure {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddr(ap.Addr()) {
				return fmt.Errorf("%w: %s", ErrForbiddenAddress, address)
			}
			return nil
		}
	}
	transport := &http.Transport{
		// No proxy: a proxy would make the dial guard check the proxy's
		// address instead of the key server's.
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       time.Minute,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("attest: too many redirects")
			}
			if !allowInsecure && req.URL.Scheme != "https" {
				return errors.New("attest: refusing a redirect away from https")
			}
			return nil
		},
	}
}

// ValidateJWKSURL checks a trust source's key set URL when it is created.
func ValidateJWKSURL(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !u.IsAbs() {
		return errors.New("must be an absolute URL")
	}
	switch {
	case u.User != nil:
		return errors.New("must not contain credentials")
	case u.Fragment != "":
		return errors.New("must not contain a fragment")
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && allowInsecure:
		return nil
	}
	return errors.New("must use https")
}

// withoutCancel keeps a shared fetch alive when the request that triggered
// it is cancelled, while preserving its values.
func withoutCancel(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), timeout)
}
