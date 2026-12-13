package dn42

import (
	"os"
	"testing"
)

func TestRegistryOriginStorageFailures(t *testing.T) {
	testStorageFailures(t, []storageFailureCase{
		{"missing LPM directory", func(r string) { os.Rename(r+"/data/route", r+"/data/route-old") }, "1.0.20.172.origin.asn.example.", true},
		{"unrelated malformed route", func(r string) { os.WriteFile(r+"/data/route/192.0.2.0_24", []byte("route: invalid\n"), 0600) }, "1.0.20.172.origin.asn.example.", false},
	})
}
