package dn42

import (
	"testing"

	"github.com/miekg/dns"
)

func TestOrigin6Wire(t *testing.T) {
	testIndependentModeWire(t, "origin6", wireQueries[4].name, dns.TypeTXT)
}
