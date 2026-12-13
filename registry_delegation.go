package dn42

import (
	"fmt"
	"sort"

	"github.com/miekg/dns"
)

type cutCandidate struct {
	filename, owner, target string
	bits                    int
}

func (in instance) findCut(r *reader, kind, name, zone string, project func(string) ([]cutCandidate, error)) (*delegation, string, error) {
	var candidates []cutCandidate
	err := r.scan(kind, func(filename string) error {
		projected, err := project(filename)
		if err != nil {
			return err
		}
		for _, c := range projected {
			if (c.target != "" || c.owner != zone) && dns.IsSubDomain(in.base, c.owner) && dns.IsSubDomain(c.owner, name) {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) > maxRRs {
			return fmt.Errorf("too many matching allocations")
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if dns.CountLabel(a.owner) != dns.CountLabel(b.owner) {
			return dns.CountLabel(a.owner) < dns.CountLabel(b.owner)
		}
		if a.bits != b.bits {
			return a.bits < b.bits
		}
		return a.filename < b.filename
	})
	// Boundary expansion can project distinct allocations onto the same cut.
	var selected *delegation
	for _, c := range candidates {
		if selected != nil && c.owner != selected.owner {
			break
		}
		obj, err := r.read(kind, c.filename)
		if err != nil {
			return nil, "", err
		}
		if obj == nil {
			continue
		}
		if err = validateObject(obj, kind, c.filename); err != nil {
			return nil, "", err
		}
		cut, err := in.delegation(obj, c.owner)
		if err != nil {
			return nil, "", err
		}
		if cut == nil {
			continue
		}
		if c.target != "" {
			return cut, c.target, nil
		}
		if selected == nil {
			selected = cut
		} else {
			selected.ns = append(selected.ns, cut.ns...)
			selected.ds = append(selected.ds, cut.ds...)
			selected.glue = append(selected.glue, cut.glue...)
		}
		if len(selected.ns)+len(selected.ds)+len(selected.glue) > maxRRs {
			return nil, "", fmt.Errorf("oversized combined delegation")
		}
	}
	if selected != nil {
		selected.ns = dns.Dedup(selected.ns, nil)
		selected.ds = dns.Dedup(selected.ds, nil)
		selected.glue = dns.Dedup(selected.glue, nil)
	}
	return selected, "", nil
}

func (in instance) descendant(r *reader, kind, name, zone string, project func(string) ([]cutCandidate, error)) (bool, error) {
	exists := false
	err := r.scan(kind, func(filename string) error {
		candidates, err := project(filename)
		if err != nil {
			return err
		}
		for _, c := range candidates {
			if c.target != "" || c.owner == zone || !dns.IsSubDomain(in.base, c.owner) || !dns.IsSubDomain(name, c.owner) {
				continue
			}
			obj, err := r.read(kind, filename)
			if err != nil {
				return err
			}
			if obj == nil {
				continue
			}
			if err = validateObject(obj, kind, filename); err != nil {
				return err
			}
			cut, err := in.delegation(obj, c.owner)
			if err != nil {
				return err
			}
			if cut != nil {
				exists = true
			}
		}
		return nil
	})
	return exists, err
}
