package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signer makes a key with a passphrase, and signs as ssh-keygen would after it is typed.
func signer(t *testing.T, dir, name string) string {
	t.Helper()
	key := filepath.Join(dir, name)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "test-phrase", "-C", name, "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return key
}

func signed(t *testing.T, key string, b Batch) Batch {
	t.Helper()
	dir := t.TempDir()
	ask := filepath.Join(dir, "ask")
	doc := filepath.Join(dir, "doc")
	_ = os.WriteFile(ask, []byte("#!/bin/sh\necho test-phrase\n"), 0o700)
	_ = os.WriteFile(doc, b.Text(), 0o600)
	c := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", signing, doc)
	c.Env = append(withoutAgent(), "SSH_ASKPASS="+ask, "SSH_ASKPASS_REQUIRE=force")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	sig, _ := os.ReadFile(doc + ".sig")
	b.Signature = string(sig)
	return b
}

func allow(t *testing.T, dir, who, key string) string {
	t.Helper()
	pub, _ := os.ReadFile(key + ".pub")
	f := filepath.Join(dir, "signers-"+strings.ReplaceAll(who, "/", "-"))
	if err := os.WriteFile(f, []byte(who+" "+string(pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOnlyASignedDecisionCounts(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	ana, eve := signer(t, dir, "ana"), signer(t, dir, "eve")
	signers := allow(t, dir, "ana", ana)
	b := Batch{By: "ana", At: "2026-01-02T03:04:05Z", Why: "ours", Decisions: []Decision{{"h", "unit", "a.service", good, Approved}}}
	ok := signed(t, ana, b)
	if err := ok.Verify(ctx, signers); err != nil {
		t.Fatal(err)
	}
	change := func(f func(*Batch)) Batch {
		x := ok
		x.Decisions = append([]Decision{}, ok.Decisions...)
		f(&x)
		return x
	}
	for name, x := range map[string]Batch{
		"not signed":             b,
		"signed by someone else": signed(t, eve, b),
		"another hash":           change(func(b *Batch) { b.Decisions[0].Digest = odd }),
		"another host":           change(func(b *Batch) { b.Decisions[0].Host = "h2" }),
		"an item added":          change(func(b *Batch) { b.Decisions = append(b.Decisions, Decision{"h", "unit", "evil", odd, Approved}) }),
		"a reason changed":       change(func(b *Batch) { b.Why = "other" }),
		"a name not allowed":     change(func(b *Batch) { b.By = "eve" }),
	} {
		if err := x.Verify(ctx, signers); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestAKeyAnyoneCouldUseCannotApprove(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	open := filepath.Join(dir, "open")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", open).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	b := Batch{By: "ana", At: "2026-01-02T03:04:05Z", Why: "x", Decisions: []Decision{{"h", "unit", "a", good, Approved}}}
	if err := b.Sign(ctx, open); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("%v", err)
	}
	if err := Guarded(ctx, signer(t, dir, "locked")); err != nil {
		t.Errorf("a key with a passphrase: %v", err)
	}
}

func TestADecisionIsAboutOneExactThing(t *testing.T) {
	d := Standing([]Batch{
		{By: "ana", At: "1", Why: "ours", Decisions: []Decision{{"h", "file", "/opt/a", good, Approved}, {Everywhere, "file", "/opt/b", good, Approved}, {"h", "key", "k1", "", Approved}}},
		{By: "ana", At: "2", Why: "no", Decisions: []Decision{{"h2", "file", "/opt/b", good, Denied}}},
	})
	for _, c := range []struct {
		i    Item
		want string
	}{
		{Item{Host: "h", Kind: "file", Name: "/opt/a", Digest: good}, Approved},
		{Item{Host: "h", Kind: "file", Name: "/opt/a", Digest: odd}, Pending},
		{Item{Host: "h2", Kind: "file", Name: "/opt/a", Digest: good}, Pending},
		{Item{Host: "h", Kind: "process", Name: "/opt/a", Digest: good}, Pending},
		{Item{Host: "h", Kind: "file", Name: "/opt/b", Digest: good}, Approved},
		{Item{Host: "h2", Kind: "file", Name: "/opt/b", Digest: good}, Denied},
		{Item{Host: "h", Kind: "key", Name: "k1"}, Approved},
		{Item{Host: "h", Kind: "key", Name: "k2"}, Pending},
	} {
		if got, why := d.Of(c.i); got != c.want || why == "" {
			t.Errorf("%+v: %s (%s), want %s", c.i, got, why, c.want)
		}
	}
	if _, why := d.Of(Item{Host: "h", Kind: "file", Name: "/opt/a", Digest: odd}); !strings.Contains(why, "another hash") {
		t.Error(why)
	}
	deny := Standing([]Batch{{Decisions: []Decision{{Everywhere, "file", "/x", good, Denied}, {"h", "file", "/x", good, Approved}}}})
	if got, _ := deny.Of(Item{Host: "h", Kind: "file", Name: "/x", Digest: good}); got != Denied {
		t.Errorf("an approval for one host lifted a denial for all: %s", got)
	}
	if err := (Batch{By: "ana", At: "2026-01-02T03:04:05Z", Why: "x", Decisions: []Decision{{Everywhere, "key", "k", "", Approved}}}).check(); err == nil {
		t.Error("approved everywhere with no hash")
	}
}
