package dn42

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestTXTRecordLength(t *testing.T) {
	rr, err := txtRecords("long.example.", strings.Repeat("a", 1000), 3600)
	if err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	m.Answer = rr
	if _, err = m.Pack(); err != nil {
		t.Fatal(err)
	}
}
