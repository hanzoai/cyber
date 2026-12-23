package main

import (
	"strings"
	"testing"
)

// Standalone treats a caller with no identity as this machine's org, so it may only
// be served to this machine.
func TestStandaloneStaysOnThisMachine(t *testing.T) {
	for _, addr := range []string{":8787", "0.0.0.0:8787", "http://192.0.2.1:8787", "[::]:8787"} {
		err := runServe([]string{"-addr", addr, "-data-dir", t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"", "127.0.0.1:8787", "http://localhost:8787", "[::1]:8787"} {
		if !loopback(addr) {
			t.Errorf("%q is this machine", addr)
		}
	}
}
