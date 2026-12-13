package dn42

import (
	"fmt"
	"slices"
	"strings"

	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

func (in instance) handleTelephony(r *reader, state request.Request, cutOnly bool) (lookup, error) {
	return in.handleDelegations(r, state, cutOnly, "telephony", func(filename string) ([]cutCandidate, error) {
		digits := strings.TrimPrefix(filename, "+")
		if digits == "" || strings.Trim(digits, "0123456789") != "" {
			return nil, fmt.Errorf("invalid telephony filename")
		}
		labels := strings.Split(digits, "")
		slices.Reverse(labels)
		owner := dns.Fqdn(strings.Join(labels, ".") + "." + strings.TrimSuffix(in.base, "."))
		return []cutCandidate{{filename: filename, owner: owner}}, nil
	})
}
