package dn42

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/coredns/coredns/plugin/pkg/dnsutil"
	"github.com/miekg/dns"
)

// Pad partial reverse names to an address to identify empty nonterminal networks.
func addressName(relative string, v6 bool) (netip.Prefix, bool) {
	labels, step, suffix := 4, 8, dnsutil.IP4arpa
	if v6 {
		labels, step, suffix = 32, 4, dnsutil.IP6arpa
	}
	var parts []string
	if relative != "" {
		parts = strings.Split(relative, ".")
	}
	if len(parts) > labels {
		return netip.Prefix{}, false
	}
	for _, s := range parts {
		if v6 {
			if len(s) != 1 {
				return netip.Prefix{}, false
			}
			if _, err := strconv.ParseUint(s, 16, 4); err != nil {
				return netip.Prefix{}, false
			}
		} else {
			n, err := strconv.ParseUint(s, 10, 8)
			if err != nil || strconv.FormatUint(n, 10) != s {
				return netip.Prefix{}, false
			}
		}
	}
	reverse := strings.TrimSuffix(strings.Repeat("0.", labels-len(parts))+relative, ".") + suffix
	addr, err := netip.ParseAddr(dnsutil.ExtractAddressFromReverse(reverse))
	if err != nil {
		return netip.Prefix{}, false
	}
	// CoreDNS formats IPv4-mapped IPv6 as IPv4; retain the queried address family.
	if v6 && addr.Is4() {
		addr = netip.AddrFrom16(addr.As16())
	}
	return netip.PrefixFrom(addr, len(parts)*step), true
}

func addressRR(n nameserver, ttl uint32) dns.RR {
	h := dns.RR_Header{Name: n.name, Class: dns.ClassINET, Ttl: ttl}
	if n.addr.Is4() {
		h.Rrtype = dns.TypeA
		return &dns.A{Hdr: h, A: n.addr.AsSlice()}
	}
	h.Rrtype = dns.TypeAAAA
	return &dns.AAAA{Hdr: h, AAAA: n.addr.AsSlice()}
}

func (in instance) relative(name string) string {
	if in.base == "." {
		return strings.TrimSuffix(name, ".")
	}
	return strings.TrimSuffix(strings.TrimSuffix(name, in.base), ".")
}
