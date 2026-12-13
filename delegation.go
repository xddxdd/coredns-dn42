package dn42

import (
	"encoding/hex"
	"fmt"

	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

type delegation struct {
	owner        string
	ns, ds, glue []dns.RR
}

func (in instance) delegation(obj object, owner string) (*delegation, error) {
	if len(obj["nserver"]) == 0 {
		if len(obj["ds-rdata"]) > 0 {
			return nil, fmt.Errorf("DS without NS")
		}
		return nil, nil
	}
	d := &delegation{owner: owner}
	for _, v := range obj["nserver"] {
		n, e := parseNS(v)
		if e != nil {
			return nil, e
		}
		d.ns = append(d.ns, &dns.NS{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: in.ttl}, Ns: n.name})
		if n.addr.IsValid() && dns.IsSubDomain(owner, n.name) {
			d.glue = append(d.glue, addressRR(n, in.ttl))
		}
	}
	for _, v := range obj["ds-rdata"] {
		rr, e := dns.NewRR(fmt.Sprintf("%s %d IN DS %s", owner, in.ttl, v))
		if e != nil {
			return nil, fmt.Errorf("invalid DS: %w", e)
		}
		ds := rr.(*dns.DS)
		if _, err := hex.DecodeString(ds.Digest); err != nil {
			return nil, fmt.Errorf("invalid DS digest")
		}
		size := len(ds.Digest)
		if size%2 != 0 || size == 0 || (ds.DigestType == 1 && size != 40) || (ds.DigestType == 2 && size != 64) || (ds.DigestType == 4 && size != 96) {
			return nil, fmt.Errorf("invalid DS digest")
		}
		d.ds = append(d.ds, rr)
	}
	d.ns = dns.Dedup(d.ns, nil)
	d.ds = dns.Dedup(d.ds, nil)
	d.glue = dns.Dedup(d.glue, nil)
	if len(d.ns)+len(d.ds)+len(d.glue) > maxRRs {
		return nil, fmt.Errorf("oversized delegation")
	}
	return d, nil
}

func (in instance) handleDelegations(r *reader, state request.Request, cutOnly bool, kind string, project func(string) ([]cutCandidate, error)) (lookup, error) {
	cut, target, err := in.findCut(r, kind, state.Name(), state.Zone, project)
	if err != nil || cut != nil || cutOnly {
		return lookup{cut: cut, target: target}, err
	}
	exists, err := in.descendant(r, kind, state.Name(), state.Zone, project)
	return lookup{exists: exists}, err
}
