package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestForwardDataModes(t *testing.T) {
	testDataModes(t, []dataCase{
		{"child.dn42.", dns.TypeNS, 0, "", "child.dn42."},
		{"www.child.dn42.", dns.TypeA, 0, "", "child.dn42."},
		{"nested.child.dn42.", dns.TypeNS, 0, "", "child.dn42."},
		{"child.dn42.", dns.TypeDS, 0, "DS", ""},
		{"unsigned.dn42.", dns.TypeDS, 0, "", "SOA"},
		{"ns.shared.dn42.", dns.TypeA, 0, "172.20.0.3", ""},
		{"shared.dn42.", dns.TypeTXT, 0, "", "SOA"},
		{"1.0.20.172.ipv4.registry-sync.dn42.", dns.TypeA, 0, "172.20.0.1", ""},
		{"ns.shared.dn42.", dns.TypeAAAA, 0, "", "SOA"},
		{"missing.dn42.", dns.TypeANY, 3, "", "SOA"},
	})
}

func TestForwardWire(t *testing.T) {
	testIndependentModeWire(t, "forward", "child.dn42.", dns.TypeNS)
}
