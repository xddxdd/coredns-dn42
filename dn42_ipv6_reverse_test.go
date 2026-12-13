package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestIPv6ReverseWire(t *testing.T) {
	testIndependentModeWire(t, "ipv6-reverse", wireQueries[6].name, dns.TypeNS)
}
