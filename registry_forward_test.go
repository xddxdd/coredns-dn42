package dn42

import (
	"os"
	"testing"
)

func TestRegistryForwardStorageFailures(t *testing.T) {
	testStorageFailures(t, []storageFailureCase{
		{"missing scan directory", func(r string) { os.Rename(r+"/data/dns", r+"/data/dns-old") }, "missing.dn42.", true},
		{"unrelated malformed descr", func(r string) {
			os.WriteFile(r+"/data/dns/broken.dn42", []byte("domain: broken.dn42\ndescr:\nnserver: ns.broken.dn42 172.20.0.99\n"), 0600)
		}, "ns.shared.dn42.", false},
	})
}
