package dn42

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

func asNumber(s string) (string, error) {
	s = strings.ToUpper(s)
	if !strings.HasPrefix(s, "AS") {
		return "", fmt.Errorf("invalid ASN")
	}
	n, err := strconv.ParseUint(s[2:], 10, 32)
	if err != nil {
		return "", fmt.Errorf("invalid ASN %q", s)
	}
	return strconv.FormatUint(n, 10), nil
}

func filePrefix(name string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.ReplaceAll(name, "_", "/"))
	if err != nil || p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("invalid prefix filename %q", name)
	}
	return p, nil
}

func validateObject(obj object, kind, name string) error {
	if kind == "telephony" {
		v, e := obj.scalar("telephony", "")
		if e != nil || v != name {
			return fmt.Errorf("telephony does not match filename")
		}
	}
	if kind == "dns" {
		v, e := obj.scalar("domain", "")
		if e != nil || strings.ToLower(dns.Fqdn(v)) != name+"." {
			return fmt.Errorf("domain does not match filename")
		}
	}
	if kind == "inetnum" || kind == "inet6num" {
		v, e := obj.scalar("cidr", "")
		if e != nil {
			return e
		}
		if v != "" {
			p, e := netip.ParsePrefix(v)
			want, err := filePrefix(name)
			if e != nil || err != nil || p != want {
				return fmt.Errorf("cidr does not match filename")
			}
		}
	}
	return nil
}
