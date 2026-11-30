package attest

import "net/netip"

// PublicAddrForTest exposes publicAddr to the external test package.
func PublicAddrForTest(ip netip.Addr) bool { return publicAddr(ip) }
