package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestTelephonyDataModes(t *testing.T) {
	testDataModes(t, []dataCase{
		{"4.3.2.1.tel.dn42.", dns.TypeNS, 0, "", "4.3.2.1.tel.dn42."},
		{"3.2.1.tel.dn42.", dns.TypeTXT, 0, "", "SOA"},
		{"9.tel.dn42.", dns.TypeTXT, 3, "", "SOA"},
	})
}

func TestTelephonyWire(t *testing.T) {
	testIndependentModeWire(t, "telephony", "4.3.2.1.tel.dn42.", dns.TypeNS)
}
