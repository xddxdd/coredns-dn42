package dn42

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

func TestReaderFormatting(t *testing.T) {
	path := copyFixture(t)
	data := "# synthetic object\n\n orphan continuation\naut-num: AS4242420001\ndescr: first\n+second\n\tthird\n"
	if err := os.WriteFile(path+"/data/aut-num/AS4242420001", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := &reader{root: root, ctx: t.Context()}
	obj, err := r.read("aut-num", "AS4242420001")
	if err != nil || len(obj["descr"]) != 1 || obj["descr"][0] != "first second third" {
		t.Fatal(obj, err)
	}
}

func TestFilePermissionsAndLimits(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission checks need non-root")
	}
	for _, scan := range []bool{false, true} {
		t.Run(fmt.Sprint("scan=", scan), func(t *testing.T) {
			root := copyFixture(t)
			d := fixtureDN(t)
			for i := range d.instances {
				d.instances[i].registry = root
			}
			path := root + "/data/aut-num/AS4242420001"
			query := "AS4242420001.asn.example."
			if scan {
				path = root + "/data/dns"
				query = "missing.dn42."
			}
			if err := os.Chmod(path, 0); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(path, 0700)
			m, code, err := serve(d, query, dns.TypeTXT)
			if m != nil || code != 2 || err == nil {
				t.Fatal(m, code, err)
			}
		})
	}
	root := copyFixture(t)
	d := fixtureDN(t)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	os.WriteFile(root+"/data/aut-num/AS4242420001", []byte(strings.Repeat("x", maxObject+1)), 0600)
	if _, code, err := serve(d, "AS4242420001.asn.example.", dns.TypeTXT); code != 2 || err == nil {
		t.Fatal(code, err)
	}

}

func TestMutableRegistry(t *testing.T) {
	root := copyFixture(t)
	d := fixtureDN(t)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	path := root + "/data/aut-num/AS4242420001"
	for _, descr := range []string{"first", "second"} {
		if err := os.WriteFile(path, []byte("aut-num: AS4242420001\ndescr: "+descr+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		m, _, err := serve(d, "AS4242420001.asn.example.", dns.TypeTXT)
		if err != nil || !strings.Contains(fmt.Sprint(m.Answer), descr) {
			t.Fatal(m, err)
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			os.WriteFile(path, []byte("aut-num: AS4242420001\ndescr: changing\n"), 0600)
		}
	}()
	for i := 0; i < 200; i++ {
		m, code, err := serve(d, "AS4242420001.asn.example.", dns.TypeTXT)
		if err == nil {
			if code != 0 || m == nil || len(m.Answer) != 1 {
				t.Fatal(m, code)
			}
		} else if code != 2 || m != nil {
			t.Fatal(m, code, err)
		}
	}
	wg.Wait()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m, code, err := serve(d, "AS4242420001.asn.example.", dns.TypeTXT)
	if err != nil || code != 3 || len(m.Answer) != 0 {
		t.Fatal(m, code, err)
	}
}

func TestConcurrentDisappearance(t *testing.T) {
	root := copyFixture(t)
	d := fixtureDN(t)
	for i := range d.instances {
		d.instances[i].registry = root
	}
	path := root + "/data/aut-num/AS4242420001"
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			os.Remove(path)
			os.WriteFile(path, []byte("aut-num: AS4242420001\n"), 0600)
		}
	}()
	for i := 0; i < 200; i++ {
		m, code, err := serve(d, "AS4242420001.asn.example.", dns.TypeTXT)
		if err != nil {
			if m != nil || code != 2 {
				t.Fatal(m, code, err)
			}
			continue
		}
		switch code {
		case 0:
			if len(m.Answer) != 1 {
				t.Fatal(m)
			}
		case 3:
			if len(m.Answer) != 0 || !hasType(m.Ns, dns.TypeSOA) {
				t.Fatal(m)
			}
		default:
			t.Fatal(m, code)
		}
	}
	wg.Wait()
}

func TestDescriptorsReleased(t *testing.T) {
	d := fixtureDN(t)
	if _, _, err := serve(d, "missing.dn42.", dns.TypeTXT); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	for i := 0; i < 100; i++ {
		if _, _, err = serve(d, "child.dn42.", dns.TypeNS); err != nil {
			t.Fatal(err)
		}
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Fatalf("FDs before=%d after=%d", len(before), len(after))
	}
}
