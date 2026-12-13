package dn42

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

type nameserver struct {
	name string
	addr netip.Addr
}

func parseNS(value string) (nameserver, error) {
	fields := strings.Fields(value)
	if len(fields) < 1 || len(fields) > 2 {
		return nameserver{}, fmt.Errorf("invalid nserver")
	}
	n := nameserver{name: strings.ToLower(dns.Fqdn(fields[0]))}
	if !validName(n.name) || strings.ContainsAny(n.name, "/_") {
		return n, fmt.Errorf("invalid nameserver name")
	}
	if len(fields) == 2 {
		a, e := netip.ParseAddr(fields[1])
		if e != nil || a.Is4In6() || a.Zone() != "" {
			return n, fmt.Errorf("invalid nameserver address")
		}
		n.addr = a
		return n, nil
	}
	for _, family := range []struct {
		suffix string
		v6     bool
	}{{"ipv4.registry-sync.dn42.", false}, {"ipv6.registry-sync.dn42.", true}} {
		if strings.HasSuffix(n.name, "."+family.suffix) {
			rel := strings.TrimSuffix(n.name, "."+family.suffix)
			p, ok := addressName(rel, family.v6)
			if !ok || p.Bits() != p.Addr().BitLen() {
				return n, fmt.Errorf("invalid registry-sync address")
			}
			n.addr = p.Addr()
		}
	}
	return n, nil
}

// Addresses stored in another domain object are streamed, never indexed globally.
func (in instance) addresses(r *reader, name string) ([]dns.RR, error) {
	var out []dns.RR
	err := r.scan("dns", func(filename string) error {
		obj, e := r.read("dns", filename, "nserver")
		if e != nil {
			return e
		}
		if obj == nil {
			return nil
		}
		for _, v := range obj["nserver"] {
			fields := strings.Fields(v)
			if len(fields) == 0 || strings.ToLower(dns.Fqdn(fields[0])) != name {
				continue
			}
			n, e := parseNS(v)
			if e != nil {
				return e
			}
			if n.addr.IsValid() {
				out = append(out, addressRR(n, in.ttl))
				if len(out) > maxRRs {
					return fmt.Errorf("too many addresses")
				}
			}
		}
		return nil
	})
	return dns.Dedup(out, nil), err
}
