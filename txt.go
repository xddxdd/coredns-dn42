package dn42

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

func txtRecords(name, text string, ttl uint32) ([]dns.RR, error) {
	var chunks []string
	for len(text) > 200 {
		chunks = append(chunks, strconv.Quote(text[:200]))
		text = text[200:]
	}
	chunks = append(chunks, strconv.Quote(text))
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN TXT %s", name, ttl, strings.Join(chunks, " ")))
	if err != nil {
		return nil, err
	}
	return []dns.RR{rr}, nil
}
