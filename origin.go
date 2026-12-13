package dn42

import (
	"fmt"
	"strings"
)

func (in instance) origin(r *reader, name string, v6 bool) (lookup, error) {
	kind := "route"
	if v6 {
		kind = "route6"
	}
	query, ok := addressName(in.relative(name), v6)
	if !ok {
		return lookup{}, nil
	}
	obj, origins, err := r.route(kind, query)
	if err != nil || obj == nil {
		return lookup{}, err
	}
	if query.Bits() != query.Addr().BitLen() {
		return lookup{exists: true}, nil
	}
	source, err := obj.scalar("source", "DN42")
	if err != nil {
		return lookup{}, err
	}
	rr, err := txtRecords(name, fmt.Sprintf("%s | %s | ZZ | %s | 1970-01-01", strings.Join(origins, ", "), obj[kind][0], source), in.ttl)
	return lookup{answer: rr, exists: true}, err
}
