package dn42

import (
	"os"
	"testing"
)

func TestRegistryASNStorageFailures(t *testing.T) {
	testStorageFailures(t, []storageFailureCase{
		{"bad relevant ASN", func(r string) { os.WriteFile(r+"/data/aut-num/AS4242420001", []byte("aut-num: wrong\n"), 0600) }, "AS4242420001.asn.example.", true},
		{"unreadable candidate", func(r string) {
			os.Remove(r + "/data/aut-num/AS4242420001")
			os.Mkdir(r+"/data/aut-num/AS4242420001", 0700)
		}, "AS4242420001.asn.example.", true},
		{"namespace must read", func(r string) { os.WriteFile(r+"/data/aut-num/AS4242420001", []byte("aut-num: wrong\n"), 0600) }, "asn.example.", true},
		{"vanished candidate", func(r string) { os.Remove(r + "/data/aut-num/AS4242420001") }, "AS4242420001.asn.example.", false},
		{"symlink escape", func(r string) {
			os.Remove(r + "/data/aut-num/AS4242420001")
			os.Symlink("/etc/passwd", r+"/data/aut-num/AS4242420001")
		}, "AS4242420001.asn.example.", true},
	})
}
