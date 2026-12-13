package dn42

import (
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestGlueAndRegistrySync(t *testing.T) {
	d := fixtureDN(t)
	m, _, err := serve(d, "child.dn42.", dns.TypeNS)
	if err != nil || len(m.Ns) != 2 || len(m.Extra) != 2 || m.Authoritative {
		t.Fatal(m, err)
	}
	for _, rr := range m.Extra {
		if rr.Header().Name != "ns.child.dn42." {
			t.Fatal("out-of-bailiwick glue", m)
		}
	}
	value := "1." + strings.Repeat("0.", 29) + "d.f.ipv6.registry-sync.dn42"
	ns, err := parseNS(value)
	if err != nil || ns.addr.String() != "fd00::1" {
		t.Fatal(ns, err)
	}
	for _, bad := range []string{"ns.example not-an-ip", "bad..name 192.0.2.1", "1.ipv4.registry-sync.dn42", "ns.example fe80::1%eth0"} {
		if _, err := parseNS(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	root := copyFixture(t)
	os.WriteFile(root+"/data/dns/cross.dn42", []byte("domain: cross.dn42\nnserver: ns.child.dn42 172.20.0.8\n"), 0600)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	m, _, err = serve(d, "child.dn42.", dns.TypeNS)
	if err != nil || len(m.Extra) != 3 {
		t.Fatal("cross-object glue", m, err)
	}
	d.zones = []string{"other.dn42."}
	m, _, err = serve(d, "ns.external.example.", dns.TypeA)
	if err != nil || m.Rcode != 3 || len(m.Answer) != 0 {
		t.Fatal("external address claimed", m, err)
	}
}

func TestUnrelatedEmptyNameserver(t *testing.T) {
	root := copyFixture(t)
	d := fixtureDN(t)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	if err := os.WriteFile(root+"/data/dns/broken.dn42", []byte("domain: broken.dn42\nnserver:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		name string
		typ  uint16
	}{{"ns.shared.dn42.", dns.TypeA}, {"child.dn42.", dns.TypeNS}, {"shared.dn42.", dns.TypeTXT}} {
		if _, _, err := serve(d, q.name, q.typ); err != nil {
			t.Fatal(q, err)
		}
	}
	if m, code, err := serve(d, "broken.dn42.", dns.TypeNS); m != nil || code != 2 || err == nil {
		t.Fatal("related malformed field masked", m, code, err)
	}
}
