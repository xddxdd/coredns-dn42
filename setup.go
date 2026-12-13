// Package dn42 serves registry-backed authoritative DNS data without a resident index.
package dn42

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"
)

type instance struct {
	mode, base, registry string
	ttl                  uint32
}

type DN42 struct {
	Next      plugin.Handler
	zones     []string
	instances []instance
}

func init() { plugin.Register("dn42", setup) }
func setup(c *caddy.Controller) error {
	d, err := parse(c)
	if err != nil {
		return plugin.Error("dn42", err)
	}
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler { d.Next = next; return d })
	return nil
}

func parse(c *caddy.Controller) (*DN42, error) {
	d := &DN42{zones: plugin.OriginsFromArgsOrServerBlock(nil, c.ServerBlockKeys)}
	for c.Next() {
		a := c.RemainingArgs()
		if len(a) != 2 {
			return nil, c.ArgErr()
		}
		in := instance{mode: a[0], base: strings.ToLower(a[1]), ttl: 600}
		switch in.mode {
		case "forward", "ipv4-reverse", "ipv6-reverse", "telephony":
		case "asn", "origin", "origin6":
			in.ttl = 3600
		default:
			return nil, c.Errf("unknown mode %q", in.mode)
		}
		if !dns.IsFqdn(in.base) || !validName(in.base) {
			return nil, c.Errf("base must be a complete DNS name")
		}
		if plugin.Zones(d.zones).Matches(in.base) == "" {
			return nil, c.Errf("base %s is outside server zones", in.base)
		}
		seen := map[string]bool{}
		for c.NextBlock() {
			key := c.Val()
			args := c.RemainingArgs()
			if seen[key] || len(args) != 1 {
				return nil, c.ArgErr()
			}
			seen[key] = true
			switch key {
			case "registry":
				if !filepath.IsAbs(args[0]) {
					return nil, c.Errf("registry must be absolute")
				}
				in.registry = filepath.Clean(args[0])
			case "ttl":
				n, err := strconv.ParseUint(args[0], 10, 32)
				if err != nil {
					return nil, c.Errf("invalid TTL")
				}
				in.ttl = uint32(n)
			default:
				return nil, c.Errf("unknown option %q", key)
			}
		}
		if in.registry == "" {
			return nil, c.Errf("registry is required")
		}
		for _, other := range d.instances {
			if in.base == other.base && (in.mode == other.mode || !isTXT(in.mode) || !isTXT(other.mode)) {
				return nil, fmt.Errorf("ambiguous handlers for %s", in.base)
			}
		}
		d.instances = append(d.instances, in)
	}
	return d, nil
}
func isTXT(mode string) bool { return mode == "asn" || mode == "origin" || mode == "origin6" }

func validName(s string) bool {
	if _, ok := dns.IsDomainName(s); !ok {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_/", c)) {
			return false
		}
	}
	return true
}
