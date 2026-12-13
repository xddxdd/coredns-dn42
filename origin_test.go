package dn42

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestOriginBoundaries(t *testing.T) {
	root := copyFixture(t)
	d := fixtureDN(t)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	for _, c := range []struct{ kind, prefix, query string }{
		{"route", "0.0.0.0/0", "0.0.0.0.origin.asn.example."},
		{"route", "255.255.255.255/32", "255.255.255.255.origin.asn.example."},
		{"route6", "::/0", "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.origin6.asn.example."},
		{"route6", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", strings.Repeat("f.", 32) + "origin6.asn.example."},
		{"route6", "fd00::/33", wireQueries[4].name},
	} {
		data := fmt.Sprintf("%s: %s\norigin: AS42\n", c.kind, c.prefix)
		if err := os.WriteFile(root+"/data/"+c.kind+"/"+strings.ReplaceAll(c.prefix, "/", "_"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		m, _, err := serve(d, c.query, dns.TypeTXT)
		if err != nil || !strings.Contains(fmt.Sprint(m.Answer), "42 | "+c.prefix+" | ZZ") {
			t.Fatal(c, m, err)
		}
	}
}
