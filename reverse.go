package dn42

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/apparentlymart/go-cidr/cidr"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

func (in instance) handleReverse(r *reader, state request.Request, cutOnly, v6 bool) (lookup, error) {
	kind := "inetnum"
	if v6 {
		kind = "inet6num"
	}
	name := state.Name()
	var queryIP netip.Addr
	if !v6 && strings.HasSuffix(name, ".in-addr.arpa.") {
		p, ok := addressName(strings.TrimSuffix(name, ".in-addr.arpa."), false)
		if ok && p.Bits() == 32 {
			queryIP = p.Addr()
		}
	}
	return in.handleDelegations(r, state, cutOnly, kind, func(filename string) ([]cutCandidate, error) {
		p, err := filePrefix(filename)
		if err != nil {
			return nil, err
		}
		if p.Addr().Is6() != v6 {
			return nil, fmt.Errorf("wrong reverse family")
		}
		owners := reverseOwners(p)
		var candidates []cutCandidate
		if queryIP.IsValid() && p.Bits() > 24 && p.Bits() < 32 && p.Contains(queryIP) {
			target := strings.Split(name, ".")[0] + "." + owners[0]
			candidates = append(candidates, cutCandidate{filename: filename, owner: name, target: target, bits: p.Bits()})
		}
		for _, owner := range owners {
			candidates = append(candidates, cutCandidate{filename: filename, owner: owner, bits: p.Bits()})
		}
		return candidates, nil
	})
}

// Expand at most one boundary: 128 IPv4 octets or 8 IPv6 nibbles.
func reverseOwners(p netip.Prefix) []string {
	bits := p.Bits()
	if p.Addr().Is4() && bits > 24 && bits < 32 {
		n, _ := dns.ReverseAddr(p.Addr().String())
		labels := dns.SplitDomainName(n)
		labels[0] += "/" + strconv.Itoa(bits)
		return []string{strings.Join(labels, ".") + "."}
	}
	step, suffix := 8, "in-addr.arpa."
	if p.Addr().Is6() {
		step, suffix = 4, "ip6.arpa."
	}
	rounded := (bits + step - 1) / step * step
	count := 1 << (rounded - bits)
	network := &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(bits, p.Addr().BitLen())}
	out := make([]string, 0, count)
	for k := 0; k < count; k++ {
		// The rounded boundary and k are within the validated parent prefix.
		subnet, _ := cidr.Subnet(network, rounded-bits, k)
		full, _ := dns.ReverseAddr(subnet.IP.String())
		labels := dns.SplitDomainName(full)
		n := p.Addr().BitLen() / step
		if rounded == 0 {
			out = append(out, suffix)
		} else {
			out = append(out, strings.Join(labels[n-rounded/step:], ".")+".")
		}
	}
	return out
}
