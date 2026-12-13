package dn42

import (
	"os"
	"testing"
)

func TestRegistryDelegationStorageFailures(t *testing.T) {
	testStorageFailures(t, []storageFailureCase{
		{"unclassifiable scan entry", func(r string) { os.WriteFile(r+"/data/inet6num/not-a-prefix", []byte("nserver: ns.example\n"), 0600) }, "f.e.ip6.arpa.", true},
	})
}
