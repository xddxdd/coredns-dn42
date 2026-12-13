package dn42

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/caddy"
	"github.com/miekg/dns"
)

func TestMultipleBlocksAndProviderFailuresWire(t *testing.T) {
	binary := os.Getenv("COREDNS_BINARY")
	if binary == "" {
		t.Skip("COREDNS_BINARY required")
	}
	path := copyFixture(t)
	t.Run("blocks", func(t *testing.T) {
		config := ""
		for _, zone := range []string{"example.", "other."} {
			file := filepath.Join(t.TempDir(), "zone")
			if err := os.WriteFile(file, []byte(fmt.Sprintf("$ORIGIN %s\n$TTL 600\n@ IN SOA ns.example. hostmaster.example. 1 2 3 4 5\n@ IN NS ns.example.\nstatic IN TXT \"static\"\n", zone)), 0600); err != nil {
				t.Fatal(err)
			}
			config += fmt.Sprintf("%s {\nbind 127.0.0.1\ndn42 asn asn.%s {\nregistry %s\nttl 42\n}\nfile %s %s\n}\n", zone, zone, path, file, zone)
		}
		addr := startCore(t, binary, config)
		for _, zone := range []string{"example.", "other."} {
			for _, network := range []string{"udp", "tcp"} {
				m := queryWire(t, addr, "AS4242420001.asn."+zone, dns.TypeTXT, network, false)
				if len(m.Answer) != 1 || m.Answer[0].Header().Ttl != 42 || !m.Authoritative {
					t.Fatal(m)
				}
				for _, typ := range []uint16{dns.TypeSOA, dns.TypeNS} {
					m = queryWire(t, addr, zone, typ, network, false)
					if len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != typ || !m.Authoritative {
						t.Fatal(m)
					}
				}
				m = queryWire(t, addr, "missing.asn."+zone, dns.TypeTXT, network, false)
				if m.Rcode != 3 || len(m.Ns) != 1 || m.Ns[0].Header().Name != zone {
					t.Fatal(m)
				}
				m = queryWire(t, addr, "static."+zone, dns.TypeTXT, network, false)
				if len(m.Answer) != 1 {
					t.Fatal(m)
				}
			}
		}
	})
	for _, wrong := range []bool{false, true} {
		t.Run(fmt.Sprint("provider-wrong=", wrong), func(t *testing.T) {
			config := fmt.Sprintf(". {\nbind 127.0.0.1\ndn42 asn asn.example. {\nregistry %s\n}\n", path)
			if wrong {
				file := filepath.Join(t.TempDir(), "wrong.zone")
				if err := os.WriteFile(file, []byte("$ORIGIN other.\n@ 600 IN SOA ns.other. hostmaster.other. 1 2 3 4 5\n@ 600 IN NS ns.other.\n"), 0600); err != nil {
					t.Fatal(err)
				}
				config += "file " + file + " other.\n"
			}
			config += "}\n"
			addr := startCore(t, binary, config)
			for _, network := range []string{"udp", "tcp"} {
				m := queryWire(t, addr, "AS4242420001.asn.example.", dns.TypeTXT, network, false)
				if len(m.Answer) != 1 {
					t.Fatal(m)
				}
				m = queryWire(t, addr, "AS9.asn.example.", dns.TypeTXT, network, false)
				if m.Rcode != 2 {
					t.Fatal(m)
				}
			}
		})
	}
}

func TestConfig(t *testing.T) {
	path := copyFixture(t)
	for _, c := range []struct {
		text string
		bad  bool
	}{
		{"dn42 asn asn.example. {\nregistry " + path + "\n}\ndn42 origin asn.example. {\nregistry " + path + "\n}", false},
		{"dn42 origin6 asn.example. {\nregistry " + path + "\nttl 42\n}", false},
		{"dn42 asn outside. {\nregistry " + path + "\n}", true},
		{"dn42 asn asn.example. {\nregistry relative\n}", true},
		{"dn42 invalid asn.example. {\nregistry " + path + "\n}", true},
		{"dn42 asn asn.example.", true},
		{"dn42 asn asn.example {\nregistry " + path + "\n}", true},
		{"dn42 asn asn.example. {\nregistry " + path + "\nttl -1\n}", true},
		{"dn42 asn asn.example. {\nregistry " + path + "\nunknown 1\n}", true},
		{"dn42 asn asn.example. {\nregistry " + path + "\n}\ndn42 asn asn.example. {\nregistry " + path + "\n}", true},
		{"dn42 forward asn.example. {\nregistry " + path + "\n}\ndn42 asn asn.example. {\nregistry " + path + "\n}", true},
	} {
		ctrl := caddy.NewTestController("dns", c.text)
		ctrl.ServerBlockKeys = []string{"example."}
		_, err := parse(ctrl)
		if (err != nil) != c.bad {
			t.Fatalf("%s: %v", c.text, err)
		}
	}
}
