package dn42

import (
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPrefixBoundaries(t *testing.T) {
	b, err := os.ReadFile("testdata/ptr-reference.json")
	if err != nil {
		t.Fatal(err)
	}
	var measured map[string][]string
	if err = json.Unmarshal(b, &measured); err != nil {
		t.Fatal(err)
	}
	for prefix, expected := range measured {
		if strings.HasSuffix(prefix, "/0") {
			if len(expected) != 0 {
				t.Fatal("reference /0 changed")
			}
			continue
		}
		got := reverseOwners(netip.MustParsePrefix(prefix))
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("%s differs from measured reference: %v != %v", prefix, got, expected)
		}
	}
	for _, c := range []struct {
		prefix      string
		count       int
		first, last string
	}{
		{"0.0.0.0/0", 1, "in-addr.arpa.", "in-addr.arpa."},
		{"172.20.0.0/17", 128, "0.20.172.in-addr.arpa.", "127.20.172.in-addr.arpa."},
		{"172.20.0.0/24", 1, "0.20.172.in-addr.arpa.", "0.20.172.in-addr.arpa."},
		{"172.20.0.128/25", 1, "128/25.0.20.172.in-addr.arpa.", "128/25.0.20.172.in-addr.arpa."},
		{"172.20.0.254/31", 1, "254/31.0.20.172.in-addr.arpa.", "254/31.0.20.172.in-addr.arpa."},
		{"172.20.0.255/32", 1, "255.0.20.172.in-addr.arpa.", "255.0.20.172.in-addr.arpa."},
		{"::/0", 1, "ip6.arpa.", "ip6.arpa."},
		{"fd00::/33", 8, "0.0.0.0.0.0.0.d.f.ip6.arpa.", "7.0.0.0.0.0.0.d.f.ip6.arpa."},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127", 2, "e.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.ip6.arpa.", "f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.ip6.arpa."},
	} {
		t.Run(c.prefix, func(t *testing.T) {
			owners := reverseOwners(netip.MustParsePrefix(c.prefix))
			if len(owners) != c.count || owners[0] != c.first || owners[len(owners)-1] != c.last {
				t.Fatal(owners)
			}
		})
	}

}
