package dn42

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

func (in instance) handleASN(r *reader, name string) (lookup, error) {
	rel := in.relative(name)
	if rel == "" {
		exists := false
		err := r.scan("aut-num", func(n string) error {
			if _, err := asNumber(n); err != nil {
				return nil
			}
			result, err := in.handleASN(r, dns.Fqdn(strings.ToLower(n)+"."+strings.TrimSuffix(in.base, ".")))
			exists = exists || result.exists
			return err
		})
		return lookup{exists: exists}, err
	}
	if strings.Contains(rel, ".") {
		return lookup{}, nil
	}
	num, err := asNumber(rel)
	if err != nil {
		return lookup{}, nil
	}
	obj, err := r.autnum(num)
	if err != nil || obj == nil {
		return lookup{}, err
	}
	source, err := obj.scalar("source", "DN42")
	if err != nil {
		return lookup{}, err
	}
	descr := strings.Map(func(c rune) rune {
		if c > 127 {
			return '_'
		}
		return c
	}, strings.Join(obj["descr"], " "))
	rr, err := txtRecords(name, fmt.Sprintf("%s | ZZ | %s | 1970-01-01 | %s", num, source, descr), in.ttl)
	return lookup{answer: rr, exists: true}, err
}
