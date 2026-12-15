package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hanzoai/cyber/pkg/scan"
)

// A decision counts once it is signed and on the ledger, and stops counting when either is
// touched.
func TestDecisionsComeBackFromTheLedger(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	key, ask := filepath.Join(dir, "k"), filepath.Join(dir, "ask")
	run := func(env []string, args ...string) {
		t.Helper()
		c := exec.Command(args[0], args[1:]...)
		c.Env = append(os.Environ(), env...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	run(nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "test-phrase", "-f", key)
	_ = os.WriteFile(ask, []byte("#!/bin/sh\necho test-phrase\n"), 0o700)
	pub, _ := os.ReadFile(key + ".pub")
	cfg := scanConfig{Ledger: filepath.Join(dir, "ledger"), Signers: filepath.Join(dir, "signers")}
	_ = os.WriteFile(cfg.Signers, append([]byte("org/ana "), pub...), 0o600)

	hash := strings.Repeat("a", 64)
	unit := scan.Item{Host: "h", Kind: "unit", Name: "a.service", Digest: hash}
	login := scan.Item{Host: "h", Kind: "ssh-key", Name: "k1"}
	b := scan.Batch{By: "org/ana", At: "2026-01-02T03:04:05Z", Why: "ours", Decisions: []scan.Decision{
		{Host: "h", Kind: "unit", Name: "a.service", Digest: hash, State: scan.Approved}, {Host: "h", Kind: "ssh-key", Name: "k1", State: scan.Approved}}}
	doc := filepath.Join(dir, "doc")
	_ = os.WriteFile(doc, b.Text(), 0o600)
	run([]string{"SSH_AUTH_SOCK=", "SSH_ASKPASS=" + ask, "SSH_ASKPASS_REQUIRE=force"}, "ssh-keygen", "-Y", "sign", "-f", key, "-n", "hanzo-cyber-approval", doc)
	sig, _ := os.ReadFile(doc + ".sig")
	b.Signature = string(sig)
	if err := record(ctx, cfg.Ledger, b); err != nil {
		t.Fatal(err)
	}
	state := func() (string, string, []string) {
		d, warn, err := standing(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := d.Of(unit)
		k, _ := d.Of(login)
		return a, k, warn
	}
	if a, k, warn := state(); a != scan.Approved || k != scan.Approved || len(warn) != 0 {
		t.Fatalf("%s %s %v", a, k, warn)
	}
	// A signature that was made for nothing: the same items with the state changed.
	forged := b
	forged.Why = "forged"
	forged.Decisions = []scan.Decision{{Host: "h", Kind: "unit", Name: "evil.service", Digest: hash, State: scan.Approved}}
	if err := record(ctx, cfg.Ledger, forged); err != nil {
		t.Fatal(err)
	}
	d, warn, _ := standing(ctx, cfg)
	if s, _ := d.Of(scan.Item{Host: "h", Kind: "unit", Name: "evil.service", Digest: hash}); s != scan.Pending || len(warn) != 1 {
		t.Errorf("a forged decision counted: %s %v", s, warn)
	}
	// Someone who is no longer a signer no longer has standing.
	_ = os.WriteFile(cfg.Signers, nil, 0o600)
	if a, _, _ := state(); a != scan.Pending {
		t.Errorf("a removed signer still counts: %s", a)
	}
}

func TestOnlyRootSaysWhoMayDecide(t *testing.T) {
	f := filepath.Join(t.TempDir(), "signers")
	_ = os.WriteFile(f, nil, 0o600)
	if os.Getuid() != 0 && rootOnly(f) == nil {
		t.Error("a file I can write was trusted")
	}
	if err := rootOnly("/etc/hosts"); err != nil && !strings.Contains(err.Error(), "/etc") {
		t.Error(err)
	}
}

func TestAProgramCannotDecide(t *testing.T) {
	if err := runDecide("approve", []string{"--why", "x"}); err == nil || !strings.Contains(err.Error(), "a person decides") {
		t.Errorf("%v", err)
	}
}
