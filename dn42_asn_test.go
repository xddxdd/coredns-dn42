package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestASNDataModes(t *testing.T) {
	testDataModes(t, []dataCase{
		{"AS4242420001.asn.example.", dns.TypeTXT, 0, "4242420001 | ZZ | DN42 | 1970-01-01 | Test", ""},
		{"as4242420001.asn.example.", dns.TypeA, 0, "", "SOA"},
		{"as999.asn.example.", dns.TypeTXT, 3, "", "SOA"},
		{"asn.example.", dns.TypeTXT, 0, "", "SOA"},
	})
}

func TestASNWire(t *testing.T) {
	testIndependentModeWire(t, "asn", "AS4242420001.asn.example.", dns.TypeTXT)
}
