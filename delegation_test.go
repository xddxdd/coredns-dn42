package dn42

import (
	"os"
	"strings"
	"testing"
)

func TestDelegationWithoutNS(t *testing.T) {
	for _, obj := range []object{{}, {"ds-rdata": {"12345 13 2 " + strings.Repeat("00", 32)}}} {
		cut, err := (instance{ttl: 600}).delegation(obj, "child.dn42.")
		if cut != nil || (err != nil) != (len(obj["ds-rdata"]) > 0) {
			t.Fatal(obj, cut, err)
		}
	}
}

func TestDelegationStorageFailures(t *testing.T) {
	testStorageFailures(t, []storageFailureCase{
		{"malformed DS", func(r string) {
			os.WriteFile(r+"/data/dns/child.dn42", []byte("domain: child.dn42\nnserver: ns.child.dn42\nds-rdata: bad\n"), 0600)
		}, "child.dn42.", true},
	})
}
