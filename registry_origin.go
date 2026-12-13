package dn42

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

func (r *reader) route(kind string, query netip.Prefix) (object, []string, error) {
	v6 := query.Addr().Is6()
	best := ""
	var obj object
	var err error
	if query.Bits() == query.Addr().BitLen() {
		for bits := query.Bits(); bits >= 0; bits-- {
			best = strings.ReplaceAll(netip.PrefixFrom(query.Addr(), bits).Masked().String(), "/", "_")
			obj, err = r.read(kind, best)
			if err != nil {
				return nil, nil, err
			}
			if obj != nil {
				break
			}
		}
	} else {
		bestBits := -1
		err = r.scan(kind, func(n string) error {
			p, e := filePrefix(n)
			if e != nil {
				return e
			}
			if p.Addr().Is6() != v6 {
				return fmt.Errorf("wrong address family in %s", n)
			}
			if p.Overlaps(query) && p.Bits() > bestBits {
				best = n
				bestBits = p.Bits()
			}
			return nil
		})
		if err == nil && best != "" {
			obj, err = r.read(kind, best)
		}
	}
	if err != nil || obj == nil {
		return nil, nil, err
	}
	value, err := obj.scalar(kind, "")
	if err != nil {
		return nil, nil, err
	}
	p, e := netip.ParsePrefix(value)
	expected, _ := filePrefix(best)
	if e != nil || p != expected {
		return nil, nil, fmt.Errorf("%s does not match filename", kind)
	}
	origins := []string{}
	for _, v := range obj["origin"] {
		num, e := asNumber(v)
		if e != nil {
			return nil, nil, e
		}
		if !slices.Contains(origins, num) {
			origins = append(origins, num)
		}
	}
	if len(origins) == 0 {
		return nil, nil, fmt.Errorf("missing origin")
	}
	return obj, origins, nil
}
