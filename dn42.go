package dn42

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/nonwriter"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

const maxRRs = 1024

type lookup struct {
	answer []dns.RR
	exists bool
	cut    *delegation
	target string
}

func (in instance) handleQuery(r *reader, state request.Request, cutOnly bool) (lookup, error) {
	switch in.mode {
	case "forward":
		return in.handleForward(r, state, cutOnly)
	case "ipv4-reverse":
		return in.handleIPv4Reverse(r, state, cutOnly)
	case "ipv6-reverse":
		return in.handleIPv6Reverse(r, state, cutOnly)
	case "telephony":
		return in.handleTelephony(r, state, cutOnly)
	case "asn":
		return in.handleASN(r, state.Name())
	case "origin":
		return in.handleOrigin(r, state.Name())
	case "origin6":
		return in.handleOrigin6(r, state.Name())
	default:
		return lookup{}, fmt.Errorf("unknown mode %q", in.mode)
	}
}

func (d *DN42) Name() string { return "dn42" }

func (d *DN42) ServeDNS(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) (int, error) {
	if q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return dns.RcodeFormatError, nil
	}
	question := q.Question[0]
	state := request.Request{Req: q, W: w}
	name := state.Name()
	zone := plugin.Zones(d.zones).Matches(name)
	state.Zone = zone
	if zone == "" {
		return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, q)
	}
	if question.Qclass != dns.ClassINET {
		return dns.RcodeRefused, nil
	}
	if name == zone && (question.Qtype == dns.TypeSOA || question.Qtype == dns.TypeNS) {
		return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, q)
	}
	base := ""
	for _, in := range d.instances {
		if dns.IsSubDomain(in.base, name) && len(in.base) > len(base) {
			base = in.base
		}
	}
	if base == "" {
		return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, q)
	}
	if !validName(name) {
		return dns.RcodeFormatError, nil
	}
	if question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR {
		return dns.RcodeRefused, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reply := new(dns.Msg)
	reply.SetReply(q)
	reply.Authoritative = true
	exists := false
	var candidates []instance
	for _, in := range d.instances {
		if in.base == base || !isTXT(in.mode) && dns.IsSubDomain(in.base, name) {
			candidates = append(candidates, in)
		}
	}
	// A mode base is not an authority boundary: parent cuts still win.
	sort.Slice(candidates, func(i, j int) bool { return len(candidates[i].base) < len(candidates[j].base) })
	for _, in := range candidates {
		root, err := os.OpenRoot(in.registry)
		if err != nil {
			return dns.RcodeServerFailure, err
		}
		r := &reader{root: root, ctx: ctx}
		result, err := in.handleQuery(r, state, in.base != base)
		records, present := result.answer, result.exists
		if isTXT(in.mode) && question.Qtype != dns.TypeTXT && question.Qtype != dns.TypeANY {
			records = nil
		}
		if cut := result.cut; err == nil && cut != nil {
			if result.target != "" {
				reply.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: in.ttl}, Target: result.target}}
			} else if name == cut.owner && question.Qtype == dns.TypeDS {
				reply.Answer = cut.ds
				present = true
			} else {
				reply.Authoritative = false
				reply.Ns = append(reply.Ns, cut.ns...)
				if opt := q.IsEdns0(); opt != nil && opt.Do() {
					reply.Ns = append(reply.Ns, cut.ds...)
				}
				reply.Extra = cut.glue
				for _, rr := range cut.ns {
					ns := rr.(*dns.NS).Ns
					if !dns.IsSubDomain(cut.owner, ns) {
						continue
					}
					var addresses []dns.RR
					addresses, err = in.addresses(r, ns)
					if err != nil {
						break
					}
					reply.Extra = append(reply.Extra, addresses...)
				}
				reply.Extra = dns.Dedup(reply.Extra, nil)
			}
		}
		root.Close()
		if err != nil {
			return dns.RcodeServerFailure, plugin.Error("dn42", err)
		}
		exists = exists || present
		reply.Answer = append(reply.Answer, records...)
		if len(reply.Answer) > 0 || !reply.Authoritative {
			break
		}
		if present && !isTXT(in.mode) {
			break
		}
	}
	if len(reply.Answer) > 0 || !reply.Authoritative {
		if len(reply.Answer)+len(reply.Ns)+len(reply.Extra) > maxRRs {
			return dns.RcodeServerFailure, fmt.Errorf("response RR budget exceeded")
		}
		return reply.Rcode, w.WriteMsg(reply)
	}
	return d.negative(ctx, w, q, zone, exists)
}

func (d *DN42) negative(ctx context.Context, w dns.ResponseWriter, q *dns.Msg, zone string, exists bool) (int, error) {
	capture := nonwriter.New(w)
	code, err := plugin.NextOrFailure(d.Name(), d.Next, ctx, capture, q)
	if err != nil {
		return dns.RcodeServerFailure, err
	}
	m := capture.Msg
	if m == nil || !m.Response || !m.Authoritative || len(m.Question) != 1 || !strings.EqualFold(m.Question[0].Name, q.Question[0].Name) || m.Question[0].Qtype != q.Question[0].Qtype {
		return dns.RcodeServerFailure, fmt.Errorf("downstream authoritative response required (rcode %d)", code)
	}
	if m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
		return m.Rcode, w.WriteMsg(m)
	}
	if (m.Rcode != dns.RcodeNameError && m.Rcode != dns.RcodeSuccess) || len(m.Ns) != 1 {
		return dns.RcodeServerFailure, fmt.Errorf("downstream SOA negative response required")
	}
	soa, ok := m.Ns[0].(*dns.SOA)
	if !ok || !strings.EqualFold(soa.Hdr.Name, zone) {
		return dns.RcodeServerFailure, fmt.Errorf("downstream SOA must match authoritative apex %s", zone)
	}
	if len(m.Answer) > 0 {
		for _, rr := range m.Answer {
			if rr.Header().Rrtype != dns.TypeCNAME && rr.Header().Rrtype != dns.TypeDNAME {
				return dns.RcodeServerFailure, fmt.Errorf("invalid downstream negative answer")
			}
		}
		return m.Rcode, w.WriteMsg(m)
	}
	if exists {
		m.Rcode = dns.RcodeSuccess
	}
	return m.Rcode, w.WriteMsg(m)
}
