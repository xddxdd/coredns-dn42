package dn42

import (
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

func (in instance) handleForward(r *reader, state request.Request, cutOnly bool) (lookup, error) {
	name := state.Name()
	cut, err := in.findForwardCut(r, name, state.Zone)
	if err != nil || cut != nil || cutOnly {
		return lookup{cut: cut}, err
	}
	addresses, err := in.addresses(r, name)
	if err != nil {
		return lookup{}, err
	}
	result := lookup{exists: len(addresses) > 0}
	for _, rr := range addresses {
		if state.QType() == rr.Header().Rrtype || state.QType() == dns.TypeANY {
			result.answer = append(result.answer, rr)
		}
	}
	if !result.exists {
		result.exists, err = in.forwardExists(r, name, state.Zone)
	}
	return result, err
}
