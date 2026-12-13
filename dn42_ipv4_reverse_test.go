package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestIPv4ReverseDataModes(t *testing.T) {
	testDataModes(t, []dataCase{
		{"129.0.20.172.in-addr.arpa.", dns.TypePTR, 0, "", "0.20.172.in-addr.arpa."},
		{"0.0.21.172.in-addr.arpa.", dns.TypePTR, 0, "0.0/25.0.21.172.in-addr.arpa.", ""},
		{"127.0.21.172.in-addr.arpa.", dns.TypePTR, 0, "127.0/25.0.21.172.in-addr.arpa.", ""},
		{"0.1.21.172.in-addr.arpa.", dns.TypePTR, 0, "0.0/31.1.21.172.in-addr.arpa.", ""},
		{"1.1.21.172.in-addr.arpa.", dns.TypePTR, 0, "1.0/31.1.21.172.in-addr.arpa.", ""},
		{"1.2.21.172.in-addr.arpa.", dns.TypePTR, 0, "", "1.2.21.172.in-addr.arpa."},
		{"0/25.0.21.172.in-addr.arpa.", dns.TypeNS, 0, "", "0/25.0.21.172.in-addr.arpa."},
		{"1.0.23.172.in-addr.arpa.", dns.TypePTR, 0, "", "23.172.in-addr.arpa."},
	})
}

func TestIPv4ReverseWire(t *testing.T) {
	testIndependentModeWire(t, "ipv4-reverse", "129.0.20.172.in-addr.arpa.", dns.TypePTR)
}
