package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestOriginDataModes(t *testing.T) {
	testDataModes(t, []dataCase{
		{"1.0.20.172.origin.asn.example.", dns.TypeTXT, 0, "4242420002, 4242420003 | 172.20.0.0/25", ""},
		{"200.0.20.172.origin.asn.example.", dns.TypeTXT, 0, "4242420001 | 172.20.0.0/16", ""},
		{"1.0.21.172.origin.asn.example.", dns.TypeTXT, 0, "4242420002 | 172.21.0.0/18", ""},
		{"999.0.20.172.origin.asn.example.", dns.TypeTXT, 3, "", "SOA"},
		{"20.172.origin.asn.example.", dns.TypeTXT, 0, "", "SOA"},
		{"9.0.192.origin.asn.example.", dns.TypeTXT, 3, "", "SOA"},
	})
}

func TestOriginWire(t *testing.T) {
	testIndependentModeWire(t, "origin", "1.0.20.172.origin.asn.example.", dns.TypeTXT)
}
