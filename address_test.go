package dn42

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestAddressNameRoundTrip(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
		reverse, _ := dns.ReverseAddr(ip)
		v6 := strings.Contains(ip, ":")
		suffix := ".in-addr.arpa."
		if v6 {
			suffix = ".ip6.arpa."
		}
		p, ok := addressName(strings.TrimSuffix(reverse, suffix), v6)
		if !ok || p.Addr() != netip.MustParseAddr(ip) || p.Bits() != p.Addr().BitLen() {
			t.Fatal(ip, p, ok)
		}
	}
}
