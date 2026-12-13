package dn42

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestRegistryAudit(t *testing.T) {
	d := fixtureDN(t)
	path := d.instances[0].registry
	for kind, want := range map[string]int{"dns": 4, "inetnum": 6, "inet6num": 2, "telephony": 1, "aut-num": 1, "route": 4, "route6": 2} {
		root, e := os.OpenRoot(path)
		if e != nil {
			t.Fatal(e)
		}
		r := &reader{root: root, ctx: t.Context()}
		count, bad := 0, 0
		e = r.scan(kind, func(name string) error {
			count++
			obj, err := r.read(kind, name)
			if err == nil && obj != nil {
				err = validateObject(obj, kind, name)
				if err == nil {
					switch kind {
					case "dns", "inetnum", "inet6num", "telephony":
						_, err = d.instances[0].delegation(obj, "audit.example.")
					case "aut-num":
						value, _ := obj.scalar("aut-num", "")
						_, err = asNumber(value)
					case "route", "route6":
						p, pe := filePrefix(name)
						v, _ := obj.scalar(kind, "")
						if pe != nil || p.String() != v {
							err = fmt.Errorf("prefix mismatch")
						}
						if len(obj["origin"]) == 0 {
							err = fmt.Errorf("missing origin")
						}
						for _, v := range obj["origin"] {
							_, ae := asNumber(v)
							if ae != nil {
								err = ae
							}
						}
					}
				}
			}
			if err != nil {
				bad++
				t.Logf("invalid %s/%s: %v", kind, name, err)
			}
			return nil
		})
		root.Close()
		if e != nil {
			t.Fatal(e)
		}
		if count != want || bad != 0 {
			t.Fatalf("objects %s=%d want=%d invalid=%d", kind, count, want, bad)
		}
		t.Logf("objects %s=%d invalid=%d", kind, count, bad)
	}
}

func TestDuplicatesAndValidation(t *testing.T) {
	root := copyFixture(t)
	d := fixtureDN(t)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	path := root + "/data/aut-num/AS4242420001"
	if err := os.WriteFile(path, []byte("aut-num: AS4242420001\naut-num: AS4242420001\nsource: DN42\nsource: DN42\ndescr: one\ndescr: two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, _, err := serve(d, "AS4242420001.asn.example.", dns.TypeTXT)
	if err != nil || !strings.Contains(fmt.Sprint(m.Answer), "one two") {
		t.Fatal(m, err)
	}
	if err = os.WriteFile(root+"/data/route/172.20.0.0_25", []byte("route: 172.20.0.0/25\norigin: AS4242420002\norigin: AS4242420002\norigin: AS4242420003\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, _, err = serve(d, "1.0.20.172.origin.asn.example.", dns.TypeTXT)
	if err != nil || strings.Count(fmt.Sprint(m.Answer), "4242420002") != 1 {
		t.Fatal(m, err)
	}
	for _, c := range []struct{ path, data, query string }{{"aut-num/AS4242420001", "aut-num: AS4242420001\nsource: DN42\nsource: OTHER\n", "AS4242420001.asn.example."}, {"route/172.20.0.0_25", "route: 172.20.0.0/25\norigin: ASbad\n", "1.0.20.172.origin.asn.example."}, {"telephony/+1234", "telephony: +9999\nnserver: ns.example\n", "4.3.2.1.tel.dn42."}, {"dns/child.dn42", "domain: child.dn42\nnserver: ns.child.dn42\nds-rdata: 12345 13 2 " + strings.Repeat("GG", 32) + "\n", "child.dn42."}} {
		if err = os.WriteFile(root+"/data/"+c.path, []byte(c.data), 0600); err != nil {
			t.Fatal(err)
		}
		m, code, err := serve(d, c.query, dns.TypeTXT)
		if m != nil || code != 2 || err == nil {
			t.Fatal(c.path, m, code, err)
		}
	}
}
