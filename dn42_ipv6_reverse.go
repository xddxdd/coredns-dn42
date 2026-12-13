package dn42

import "github.com/coredns/coredns/request"

func (in instance) handleIPv6Reverse(r *reader, state request.Request, cutOnly bool) (lookup, error) {
	return in.handleReverse(r, state, cutOnly, true)
}
