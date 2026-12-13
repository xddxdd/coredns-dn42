package dn42

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

func (in instance) findForwardCut(r *reader, name, zone string) (*delegation, error) {
	labels := dns.SplitDomainName(name)
	for i := len(labels) - 1; i >= 0; i-- {
		owner := strings.Join(labels[i:], ".") + "."
		if owner == zone || !dns.IsSubDomain(in.base, owner) || strings.ContainsAny(owner, "/\\") {
			continue
		}
		filename := strings.TrimSuffix(owner, ".")
		obj, err := r.read("dns", filename)
		if err != nil {
			return nil, err
		}
		if obj == nil {
			continue
		}
		if err = validateObject(obj, "dns", filename); err != nil {
			return nil, err
		}
		cut, err := in.delegation(obj, owner)
		if err != nil || cut != nil {
			return cut, err
		}
	}
	return nil, nil
}

func (in instance) forwardExists(r *reader, name, zone string) (bool, error) {
	exists := false
	err := r.scan("dns", func(filename string) error {
		owner := filename + "."
		if !validName(owner) {
			return fmt.Errorf("invalid domain filename")
		}
		obj, err := r.read("dns", filename, "nserver")
		if err != nil {
			return err
		}
		for _, v := range obj["nserver"] {
			fields := strings.Fields(v)
			if len(fields) == 0 {
				continue
			}
			host := strings.ToLower(dns.Fqdn(fields[0]))
			if !dns.IsSubDomain(name, host) || !dns.IsSubDomain(in.base, host) {
				continue
			}
			n, err := parseNS(v)
			if err != nil {
				return err
			}
			if n.addr.IsValid() {
				exists = true
			}
		}
		if owner == zone || !dns.IsSubDomain(in.base, owner) || !dns.IsSubDomain(name, owner) {
			return nil
		}
		obj, err = r.read("dns", filename)
		if err != nil || obj == nil {
			return err
		}
		if err = validateObject(obj, "dns", filename); err != nil {
			return err
		}
		cut, err := in.delegation(obj, owner)
		if cut != nil {
			exists = true
		}
		return err
	})
	return exists, err
}
