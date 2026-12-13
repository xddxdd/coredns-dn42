package dn42

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/nonwriter"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

func TestStaticAliasNegative(t *testing.T) {
	d := fixtureDN(t)
	d.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) (int, error) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		m.Authoritative = true
		alias, _ := dns.NewRR("alias.dn42. 600 IN CNAME absent.dn42.")
		soa, _ := dns.NewRR(". 600 IN SOA ns.example. hostmaster.example. 1 2 3 4 5")
		m.Answer = []dns.RR{alias}
		m.Ns = []dns.RR{soa}
		return m.Rcode, w.WriteMsg(m)
	})
	m, code, err := serve(d, "alias.dn42.", dns.TypeA)
	if err != nil || code != 3 || !hasType(m.Answer, dns.TypeCNAME) {
		t.Fatal(m, code, err)
	}
}

var wireQueries = []struct {
	name string
	typ  uint16
}{
	{"AS4242420001.asn.example.", dns.TypeTXT},
	{"1.0.20.172.origin.asn.example.", dns.TypeTXT},
	{"200.0.20.172.origin.asn.example.", dns.TypeTXT},
	{"1.0.21.172.origin.asn.example.", dns.TypeTXT},
	{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.origin6.asn.example.", dns.TypeTXT},
	{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.0.0.0.d.f.origin6.asn.example.", dns.TypeTXT},
	{"0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", dns.TypeNS},
	{"4.3.2.1.tel.dn42.", dns.TypeNS},
	{"child.dn42.", dns.TypeNS}, {"www.child.dn42.", dns.TypeA}, {"nested.child.dn42.", dns.TypeNS},
	{"child.dn42.", dns.TypeDS}, {"unsigned.dn42.", dns.TypeDS}, {"unsigned.dn42.", dns.TypeNS},
	{"ns.child.dn42.", dns.TypeA}, {"ns.shared.dn42.", dns.TypeA},
	{"1.0.20.172.ipv4.registry-sync.dn42.", dns.TypeA},
	{"0.20.172.in-addr.arpa.", dns.TypeNS}, {"129.0.20.172.in-addr.arpa.", dns.TypePTR},
	{"0.0.21.172.in-addr.arpa.", dns.TypePTR}, {"127.0.21.172.in-addr.arpa.", dns.TypePTR},
	{"0.1.21.172.in-addr.arpa.", dns.TypePTR}, {"1.1.21.172.in-addr.arpa.", dns.TypePTR},
	{"1.2.21.172.in-addr.arpa.", dns.TypePTR}, {"0.0.0.0.0.0.d.f.ip6.arpa.", dns.TypeNS},
	{"missing.dn42.", dns.TypeA}, {"dn42.", dns.TypeTXT}, {"static.dn42.", dns.TypeTXT}, {".", dns.TypeSOA}, {".", dns.TypeNS},
	{"shared.dn42.", dns.TypeTXT}, {"asn.example.", dns.TypeTXT}, {"as4242420001.asn.example.", dns.TypeA}, {"AS9.asn.example.", dns.TypeTXT},
	{"1.0.20.172.origin.asn.example.", dns.TypeA}, {"9.0.192.origin.asn.example.", dns.TypeTXT},
	{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.origin6.asn.example.", dns.TypeA},
	{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.f.origin6.asn.example.", dns.TypeTXT},
	{"9.tel.dn42.", dns.TypeTXT}, {"3.2.1.tel.dn42.", dns.TypeTXT}, {"4.3.2.1.tel.dn42.", dns.TypeTXT},
	{"9.0.192.in-addr.arpa.", dns.TypePTR}, {"0.0.0.0.0.0.0.0.0.0.0.e.f.ip6.arpa.", dns.TypeNS},
	{"1.0.0.0.0.0.0.d.f.ip6.arpa.", dns.TypeNS}, {"a.1.0.0.0.0.0.0.d.f.ip6.arpa.", dns.TypePTR},
}

func startCore(t *testing.T, binary, config string) string {
	t.Helper()
	addr, _ := startCoreProcess(t, binary, config)
	return addr
}

func startCoreProcess(t *testing.T, binary, config string) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	dir := t.TempDir()
	core := filepath.Join(dir, "Corefile")
	if err = os.WriteFile(core, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-conf", core, "-dns.port", fmt.Sprint(port))
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		log.Close()
		b, _ := os.ReadFile(log.Name())
		t.Log(string(b))
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 100; i++ {
		c, e := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if e == nil {
			c.Close()
			return addr, cmd.Process.Pid
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("CoreDNS did not start")
	return "", 0
}

func queryWire(t *testing.T, addr, name string, typ uint16, network string, do bool) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, typ)
	if do {
		q.SetEdns0(4096, true)
	}
	r, _, err := (&dns.Client{Net: network, Timeout: 10 * time.Second}).Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReferenceWire(t *testing.T) {
	binary, dir := os.Getenv("REFERENCE_BINARY"), os.Getenv("REFERENCE_DIR")
	if binary == "" || dir == "" {
		t.Skip("REFERENCE_BINARY and REFERENCE_DIR required")
	}
	addr := startCore(t, binary, fmt.Sprintf(". {\n bind 127.0.0.1\n file %s .\n file %s asn.example.\n}\n", filepath.Join(dir, "reference.zone"), filepath.Join(dir, "reference-asn.zone")))
	results := map[string]*dns.Msg{}
	for _, q := range wireQueries {
		for _, network := range []string{"udp", "tcp"} {
			r := queryWire(t, addr, q.name, q.typ, network, false)
			r.Id = 0
			results[network+" "+q.name+" "+dns.TypeToString[q.typ]] = r
			t.Logf("%s %s %s\n%s", network, q.name, dns.TypeToString[q.typ], r)
		}
	}
	if out := os.Getenv("REFERENCE_OUT"); out != "" {
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(out, b, 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRootBases(t *testing.T) {
	for _, mode := range []string{"telephony", "asn"} {
		d := fixtureDN(t)
		d.instances = []instance{{mode, ".", d.instances[0].registry, 600}}
		name, typ := "4.3.2.1.", uint16(dns.TypeNS)
		if mode == "asn" {
			name, typ = "AS4242420001.", dns.TypeTXT
		}
		m, _, err := serve(d, name, typ)
		if err != nil || len(m.Answer)+len(m.Ns) == 0 || hasType(m.Ns, dns.TypeSOA) {
			t.Fatal(mode, m, err)
		}
		m, code, err := serve(d, ".", dns.TypeTXT)
		if err != nil || code != 0 || !hasType(m.Ns, dns.TypeSOA) {
			t.Fatal(mode, m, code, err)
		}
	}
}

func TestOrderIndependentSameBase(t *testing.T) {
	d := fixtureDN(t)
	path := d.instances[0].registry
	for _, modes := range [][]string{{"asn", "origin", "origin6"}, {"asn", "origin6", "origin"}, {"origin", "asn", "origin6"}, {"origin", "origin6", "asn"}, {"origin6", "asn", "origin"}, {"origin6", "origin", "asn"}} {
		d.instances = nil
		for _, mode := range modes {
			d.instances = append(d.instances, instance{mode, "same.example.", path, 3600})
		}
		for _, name := range []string{"AS4242420001.same.example.", "1.0.20.172.same.example.", strings.Replace(wireQueries[4].name, "origin6.asn.example.", "same.example.", 1)} {
			m, _, err := serve(d, name, dns.TypeTXT)
			if err != nil || len(m.Answer) != 1 {
				t.Fatal(modes, name, m, err)
			}
		}
	}
}

func TestProcessMemory(t *testing.T) {
	binary := os.Getenv("COREDNS_BINARY")
	if binary == "" {
		t.Skip("COREDNS_BINARY required")
	}
	for _, large := range []bool{false, true} {
		for _, signed := range []bool{false, true} {
			t.Run(fmt.Sprintf("large=%v/signed=%v", large, signed), func(t *testing.T) {
				d := fixtureDN(t)
				zones := []string{"."}
				queries := []struct {
					label, name string
					typ         uint16
				}{{"hit", "AS4242420001.asn.example.", dns.TypeTXT}, {"lpm", "1.0.20.172.origin.asn.example.", dns.TypeTXT}, {"miss", "absent.dn42.", dns.TypeA}, {"glue", "child.dn42.", dns.TypeNS}}
				if large {
					zones = []string{"dn42.", "asn.example.", "in-addr.arpa.", "ip6.arpa."}
					for i := 0; i < 2048; i++ {
						name := fmt.Sprintf("node-%04d.dn42", i)
						path := filepath.Join(d.instances[0].registry, "data/dns", name)
						if err := os.WriteFile(path, []byte("domain: "+name+"\nnserver: ns.example\n"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				signing := ""
				if signed {
					signing, _ = signConfig(t)
				}
				listener, e := net.Listen("tcp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				pprof := listener.Addr().String()
				listener.Close()
				config := strings.Join(zones, " ") + " {\nbind 127.0.0.1\npprof " + pprof + "\n" + modeConfig(t, d.instances) + signing
				for i, zone := range zones {
					path := filepath.Join(t.TempDir(), "zone")
					source := fmt.Sprintf("$ORIGIN %s\n$TTL 600\n@ IN SOA ns.example. hostmaster.example. 1 14400 3600 1209600 600\n@ IN NS ns.example.\n", zone)
					if e = os.WriteFile(path, []byte(source), 0600); e != nil {
						t.Fatal(e)
					}
					config += fmt.Sprintf("file %s %s\n", path, zones[i])
				}
				config += "}\n"
				addr, pid := startCoreProcess(t, binary, config)
				sample := func(phase string) {
					client := &http.Client{Timeout: 10 * time.Second}
					res, e := client.Get("http://" + pprof + "/debug/pprof/heap?gc=1&debug=1")
					if e != nil {
						t.Fatal(e)
					}
					b, e := io.ReadAll(res.Body)
					res.Body.Close()
					if e != nil || res.StatusCode != 200 {
						t.Fatal(e, res.StatusCode)
					}
					for _, line := range strings.Split(string(b), "\n") {
						if strings.HasPrefix(line, "# HeapAlloc =") || strings.HasPrefix(line, "# HeapObjects =") || strings.HasPrefix(line, "# HeapInuse =") {
							t.Log(phase, line)
						}
					}
					status, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
					if e != nil {
						t.Fatal(e)
					}
					for _, line := range strings.Split(string(status), "\n") {
						if strings.HasPrefix(line, "VmRSS:") || strings.HasPrefix(line, "VmHWM:") {
							t.Log(phase, line)
						}
					}
					if dir := os.Getenv("EVIDENCE_DIR"); dir != "" {
						base := fmt.Sprintf("synthetic-large-%v-signed-%v-%s", large, signed, phase)
						if e = os.WriteFile(filepath.Join(dir, base+".heap.txt"), b, 0644); e != nil {
							t.Fatal(e)
						}
						if e = os.WriteFile(filepath.Join(dir, base+".status"), status, 0644); e != nil {
							t.Fatal(e)
						}
					}
				}
				sample("startup")
				for _, q := range queries {
					durations := make([]int64, 100)
					for i := range durations {
						begin := time.Now()
						m := queryWire(t, addr, q.name, q.typ, "udp", signed)
						durations[i] = time.Since(begin).Nanoseconds()
						if m.Rcode == dns.RcodeServerFailure {
							t.Fatalf("%s: %v", q.name, m)
						}
						if q.label == "hit" || q.label == "lpm" {
							if !hasType(m.Answer, dns.TypeTXT) {
								t.Fatal(m)
							}
						}
						if q.label == "glue" && !hasType(m.Ns, dns.TypeNS) {
							t.Fatal(m)
						}
					}
					var total int64
					for _, n := range durations {
						total += n
					}
					sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
					t.Logf("latency %s n=100 concurrency=1 mean_ns=%d p50_ns=%d p95_ns=%d max_ns=%d", q.label, total/100, durations[49], durations[94], durations[99])
				}
				sample("after400")
			})
		}
	}
}

func fixtureDN(t testing.TB) *DN42 {
	t.Helper()
	path := copyFixture(t)
	d := &DN42{zones: []string{"."}, instances: []instance{{"forward", "dn42.", path, 600}, {"ipv4-reverse", "in-addr.arpa.", path, 600}, {"ipv6-reverse", "ip6.arpa.", path, 600}, {"telephony", "tel.dn42.", path, 600}, {"asn", "asn.example.", path, 3600}, {"origin", "origin.asn.example.", path, 3600}, {"origin6", "origin6.asn.example.", path, 3600}}}
	d.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) (int, error) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		m.Authoritative = true
		zone := plugin.Zones(d.zones).Matches(strings.ToLower(q.Question[0].Name))
		rr, _ := dns.NewRR(zone + " 600 IN SOA ns.example. hostmaster.example. 1 14400 3600 1209600 600")
		m.Ns = []dns.RR{rr}
		return m.Rcode, w.WriteMsg(m)
	})
	return d
}

func serve(d *DN42, name string, typ uint16) (*dns.Msg, int, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, typ)
	w := nonwriter.New(&test.ResponseWriter{})
	code, err := d.ServeDNS(context.Background(), w, q)
	return w.Msg, code, err
}

func TestDispatch(t *testing.T) {
	d := fixtureDN(t)
	path := d.instances[0].registry
	d.instances = []instance{{"origin6", "same.example.", path, 3600}, {"origin", "same.example.", path, 3600}, {"asn", "same.example.", path, 3600}}
	for _, name := range []string{"AS4242420001.same.example.", "1.0.20.172.same.example.", strings.Replace(wireQueries[4].name, "origin6.asn.example.", "same.example.", 1)} {
		m, _, err := serve(d, name, dns.TypeTXT)
		if err != nil || m == nil || len(m.Answer) != 1 {
			t.Fatalf("%s %v %v", name, m, err)
		}
	}
	d.instances = append(d.instances, instance{"asn", "child.same.example.", path, 3600})
	m, _, err := serve(d, "1.0.20.172.child.same.example.", dns.TypeTXT)
	if err != nil || m.Rcode != 3 {
		t.Fatalf("longest base fallback: %v %v", m, err)
	}
	// The shorter forward instance must enforce its cut despite a nested TXT base.
	d = fixtureDN(t)
	d.instances = append([]instance{{"asn", "child.dn42.", path, 3600}}, d.instances...)
	m, _, err = serve(d, "AS4242420001.child.dn42.", dns.TypeTXT)
	if err != nil || m.Authoritative || len(m.Answer) != 0 || m.Ns[0].Header().Name != "child.dn42." {
		t.Fatalf("cut bypass: %v %v", m, err)
	}
}

func copyFixture(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	err := filepath.WalkDir("testdata/registry", func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel("testdata/registry", path)
		// Go 模块 zip 禁止冒号，只在临时 registry 中恢复标准 IPv6 文件名。
		to := filepath.Join(root, strings.ReplaceAll(rel, "~", ":"))
		if e.IsDir() {
			return os.MkdirAll(to, 0700)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestFixturePaths(t *testing.T) {
	if err := filepath.WalkDir("testdata", func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.ContainsRune(entry.Name(), ':') {
			t.Errorf("module zip rejects fixture path %s", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	root := copyFixture(t)
	for _, kind := range []string{"inet6num", "route6"} {
		entries, err := os.ReadDir(filepath.Join(root, "data", kind))
		if err != nil || len(entries) != 2 {
			t.Fatalf("%s: entries=%d err=%v", kind, len(entries), err)
		}
		for _, entry := range entries {
			prefix, err := filePrefix(entry.Name())
			if err != nil || !prefix.Addr().Is6() || !strings.ContainsRune(entry.Name(), ':') {
				t.Fatalf("IPv6 fixture filename was not restored: %s: %v", entry.Name(), err)
			}
		}
	}
}

func TestProviderAndCancellation(t *testing.T) {
	d := fixtureDN(t)
	d.Next = nil
	if m, code, _ := serve(d, "absent.dn42.", dns.TypeA); m != nil || code != 2 {
		t.Fatal(m, code)
	}
	for _, bad := range []string{"non-authoritative", "wrong SOA", "empty", "refused"} {
		d.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Authoritative = bad != "non-authoritative"
			if bad == "wrong SOA" {
				rr, _ := dns.NewRR("elsewhere. 60 IN SOA ns. hostmaster. 1 2 3 4 5")
				m.Ns = []dns.RR{rr}
			}
			if bad == "refused" {
				m.Rcode = 5
			}
			return m.Rcode, w.WriteMsg(m)
		})
		if m, code, _ := serve(d, "absent.dn42.", dns.TypeA); m != nil || code != 2 {
			t.Fatal(bad, m, code)
		}
	}
	d = fixtureDN(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q := new(dns.Msg)
	q.SetQuestion("missing.dn42.", dns.TypeA)
	if code, err := d.ServeDNS(ctx, &test.ResponseWriter{}, q); code != 2 || err == nil {
		t.Fatal(code, err)
	}
}

func TestConcurrent(t *testing.T) {
	d := fixtureDN(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				m, _, err := serve(d, "1.0.20.172.origin.asn.example.", dns.TypeTXT)
				if err != nil || m == nil || len(m.Answer) != 1 {
					t.Errorf("%v %v", m, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkQueries(b *testing.B) {
	for _, c := range []struct {
		name, query string
		typ         uint16
	}{{"asn", "AS4242420001.asn.example.", dns.TypeTXT}, {"lpm", "1.0.20.172.origin.asn.example.", dns.TypeTXT}, {"miss", "missing.dn42.", dns.TypeA}, {"glue", "child.dn42.", dns.TypeNS}} {
		b.Run(c.name, func(b *testing.B) {
			d := fixtureDN(b)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, _, err := serve(d, c.query, c.typ); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func modeConfig(t *testing.T, instances []instance) string {
	t.Helper()
	var out strings.Builder
	for _, in := range instances {
		fmt.Fprintf(&out, "dn42 %s %s {\n registry %s\n ttl %d\n}\n", in.mode, in.base, in.registry, in.ttl)
	}
	return out.String()
}

func canonical(rrs []dns.RR, typ uint16) []string {
	var out []string
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		if typ != 0 && rr.Header().Rrtype != typ {
			continue
		}
		r := dns.Copy(rr)
		r.Header().Name = strings.ToLower(r.Header().Name)
		out = append(out, r.String())
	}
	sort.Strings(out)
	return out
}

func baseline(t *testing.T) map[string]*dns.Msg {
	t.Helper()
	b, e := os.ReadFile("testdata/reference.json")
	if e != nil {
		t.Fatal(e)
	}
	var raw map[string]struct {
		Rcode             int
		Authoritative     bool
		Answer, Ns, Extra []json.RawMessage
	}
	if e = json.Unmarshal(b, &raw); e != nil {
		t.Fatal(e)
	}
	out := map[string]*dns.Msg{}
	for key, v := range raw {
		m := &dns.Msg{}
		m.Rcode = v.Rcode
		m.Authoritative = v.Authoritative
		for i, part := range [][]json.RawMessage{v.Answer, v.Ns, v.Extra} {
			var rrs []dns.RR
			for _, rr := range part {
				var h struct{ Hdr dns.RR_Header }
				if e = json.Unmarshal(rr, &h); e != nil {
					t.Fatal(e)
				}
				r := dns.TypeToRR[h.Hdr.Rrtype]()
				if e = json.Unmarshal(rr, r); e != nil {
					t.Fatal(e)
				}
				rrs = append(rrs, r)
			}
			switch i {
			case 0:
				m.Answer = rrs
			case 1:
				m.Ns = rrs
			case 2:
				m.Extra = rrs
			}
		}
		out[key] = m
	}
	return out
}

func verifySignatures(t *testing.T, m *dns.Msg, key *dns.DNSKEY) {
	t.Helper()
	all := append(append(append([]dns.RR{}, m.Answer...), m.Ns...), m.Extra...)
	for _, rr := range all {
		sig, ok := rr.(*dns.RRSIG)
		if !ok {
			continue
		}
		var set []dns.RR
		for _, r := range all {
			if r.Header().Rrtype == sig.TypeCovered && strings.EqualFold(r.Header().Name, sig.Hdr.Name) {
				set = append(set, r)
			}
		}
		if err := sig.Verify(key, set); err != nil {
			t.Fatalf("invalid signature %s: %v", sig, err)
		}
	}
}

func hasType(rrs []dns.RR, typ uint16) bool {
	for _, r := range rrs {
		if r.Header().Rrtype == typ {
			return true
		}
	}
	return false
}

func signConfig(t *testing.T) (string, *dns.DNSKEY) {
	t.Helper()
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600}, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	private, e := key.Generate(256)
	if e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(t.TempDir(), "Kfixture")
	if e = os.WriteFile(base+".key", []byte(key.String()+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(base+".private", []byte(key.PrivateKeyString(private)), 0600); e != nil {
		t.Fatal(e)
	}
	return fmt.Sprintf("dnssec {\n key file %s\n cache_capacity 128\n}\n", base), key
}

func TestPluginWire(t *testing.T) {
	binary := os.Getenv("COREDNS_BINARY")
	if binary == "" {
		t.Skip("COREDNS_BINARY required")
	}
	golden := baseline(t)
	static, _ := filepath.Abs("testdata/static.zone")
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signed=%v", signed), func(t *testing.T) {
			signing := ""
			var key *dns.DNSKEY
			if signed {
				signing, key = signConfig(t)
			}
			addr := startCore(t, binary, ". {\nbind 127.0.0.1\n"+modeConfig(t, fixtureDN(t).instances)+signing+"file "+static+" .\n}\n")
			if signed {
				m := queryWire(t, addr, ".", dns.TypeDNSKEY, "udp", true)
				if !hasType(m.Answer, dns.TypeDNSKEY) || !hasType(m.Answer, dns.TypeRRSIG) {
					t.Fatal(m)
				}
				verifySignatures(t, m, key)
			}
			for _, q := range wireQueries {
				for _, network := range []string{"udp", "tcp"} {
					t.Run(network+"/"+q.name+dns.TypeToString[q.typ], func(t *testing.T) {
						m := queryWire(t, addr, q.name, q.typ, network, signed)
						ref := golden[network+" "+q.name+" "+dns.TypeToString[q.typ]]
						if ref == nil {
							t.Fatal("missing baseline")
						}
						if m.Rcode == dns.RcodeServerFailure {
							t.Fatal(m)
						}
						approved := q.name == "200.0.20.172.origin.asn.example." || q.name == "1.0.21.172.origin.asn.example." || q.name == "0.0.21.172.in-addr.arpa." || q.name == "127.0.21.172.in-addr.arpa."
						if len(ref.Answer) > 0 && q.typ != dns.TypeSOA && !approved {
							if !reflect.DeepEqual(canonical(m.Answer, 0), canonical(ref.Answer, 0)) {
								t.Fatalf("answer differs from measured reference\ngot %v\nref %v", m, ref)
							}
						}
						if hasType(ref.Ns, dns.TypeNS) && len(ref.Answer) == 0 {
							if m.Authoritative || !reflect.DeepEqual(canonical(m.Ns, dns.TypeNS), canonical(ref.Ns, dns.TypeNS)) {
								t.Fatalf("delegation differs\n%v\n%v", m, ref)
							}
						}
						if approved {
							if !m.Authoritative || len(canonical(m.Answer, 0)) != 1 {
								t.Fatal(m)
							}
						}
						if !signed && !approved && q.name != "." && len(ref.Answer) == 0 && !hasType(ref.Ns, dns.TypeNS) && m.Rcode != ref.Rcode {
							t.Fatalf("rcode %d != baseline %d: %v", m.Rcode, ref.Rcode, m)
						}
						if signed {
							verifySignatures(t, m, key)
							if m.Authoritative && len(m.Answer) > 0 && !hasType(m.Answer, dns.TypeRRSIG) {
								t.Fatal("unsigned answer", m)
							}
							if hasType(m.Ns, dns.TypeSOA) && (!hasType(m.Ns, dns.TypeNSEC) || !hasType(m.Ns, dns.TypeRRSIG)) {
								t.Fatal("missing denial proof", m)
							}
							if !m.Authoritative && hasType(m.Ns, dns.TypeNS) && !hasType(m.Ns, dns.TypeRRSIG) {
								t.Fatal("unsigned delegation DS/proof", m)
							}
						}
						t.Logf("rcode=%d aa=%v an=%v ns=%v ar=%v", m.Rcode, m.Authoritative, canonical(m.Answer, 0), canonical(m.Ns, 0), canonical(m.Extra, 0))
					})
				}
			}
		})
	}
}

type dataCase struct {
	name              string
	typ               uint16
	code              int
	answer, authority string
}

func testDataModes(t *testing.T, cases []dataCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name+dns.TypeToString[c.typ], func(t *testing.T) {
			m, code, err := serve(fixtureDN(t), c.name, c.typ)
			if err != nil || m == nil || code != c.code {
				t.Fatalf("code=%d err=%v msg=%v", code, err, m)
			}
			if c.answer != "" && !strings.Contains(fmt.Sprint(m.Answer), c.answer) {
				t.Fatal(m)
			}
			if c.answer == "" && len(m.Answer) != 0 {
				t.Fatal(m)
			}
			if c.authority != "" && !strings.Contains(fmt.Sprint(m.Ns), c.authority) {
				t.Fatal(m)
			}
		})
	}
}

type storageFailureCase struct {
	name    string
	mutate  func(string)
	query   string
	failure bool
}

func testStorageFailures(t *testing.T, cases []storageFailureCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := copyFixture(t)
			c.mutate(root)
			d := fixtureDN(t)
			for i := range d.instances {
				d.instances[i].registry = root
			}
			m, code, err := serve(d, c.query, dns.TypeTXT)
			if c.failure {
				if code != 2 || m != nil || err == nil {
					t.Fatalf("expected SERVFAIL got %d %v %v", code, m, err)
				}
			} else if err != nil || m == nil {
				t.Fatalf("%d %v %v", code, m, err)
			}
		})
	}
}

func testIndependentModeWire(t *testing.T, mode, name string, typ uint16) {
	t.Helper()
	binary := os.Getenv("COREDNS_BINARY")
	if binary == "" {
		t.Skip("COREDNS_BINARY required")
	}
	static, _ := filepath.Abs("testdata/static.zone")
	d := fixtureDN(t)
	for _, in := range d.instances {
		if in.mode != mode {
			continue
		}

		addr := startCore(t, binary, ". {\nbind 127.0.0.1\n"+modeConfig(t, []instance{in})+"file "+static+" .\n}\n")
		for _, network := range []string{"udp", "tcp"} {
			m := queryWire(t, addr, name, typ, network, false)
			if m.Rcode != 0 || len(m.Answer)+len(m.Ns) == 0 || hasType(m.Ns, dns.TypeSOA) {
				t.Fatal(m)
			}
		}

		return
	}
	t.Fatalf("missing mode %s", mode)
}
