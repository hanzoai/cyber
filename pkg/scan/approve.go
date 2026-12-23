package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// States an item can be in. Everything starts pending, and nothing but a person's signed
// decision moves it.
const (
	Pending  = "pending"
	Approved = "approved"
	Denied   = "denied"
	Flagged  = "flagged"
)

// Everywhere is the host of a decision that holds on every host.
const Everywhere = "*"

// signing is the namespace of a signature, so one made for another purpose is no decision.
const signing = "hanzo-cyber-approval"

// Decision is what one person decided about one exact thing.
type Decision struct {
	Host   string `json:"host"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
	State  string `json:"state"`
}

// Batch is decisions made together, under one signature.
type Batch struct {
	By        string     `json:"by"`
	At        string     `json:"at"`
	Why       string     `json:"why"`
	Decisions []Decision `json:"decisions"`
	Signature string     `json:"signature"`
}

// Text is exactly what the person signs: who, when, why, and every item.
func (b Batch) Text() []byte {
	lines := make([]string, len(b.Decisions))
	for i, d := range b.Decisions {
		lines[i] = fmt.Sprintf("%q %q %q %q %q", d.State, d.Host, d.Kind, d.Name, d.Digest)
	}
	slices.Sort(lines)
	return fmt.Appendf(nil, "by %q\nat %q\nwhy %q\nitems %d\n%s\n", b.By, b.At, b.Why, len(lines), strings.Join(lines, "\n"))
}

// ID names the batch by what was signed.
func (b Batch) ID() string { s := sha256.Sum256(b.Text()); return hex.EncodeToString(s[:]) }

var signerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/@-]{0,63}$`)

func (b Batch) check() error {
	if !signerRe.MatchString(b.By) {
		return errors.New("who decides must be a plain name")
	}
	if strings.TrimSpace(b.Why) == "" {
		return errors.New("a decision says why")
	}
	if _, err := time.Parse(time.RFC3339, b.At); err != nil {
		return err
	}
	if len(b.Decisions) == 0 {
		return errors.New("nothing to decide")
	}
	for _, d := range b.Decisions {
		if !slices.Contains([]string{Approved, Denied, Flagged}, d.State) {
			return fmt.Errorf("%q is not a decision", d.State)
		}
		if d.Host == "" || d.Kind == "" || d.Name == "" {
			return errors.New("a decision names its host, kind and item")
		}
		if d.Host == Everywhere && d.Digest == "" {
			return fmt.Errorf("%s has no hash, so it can be decided for one host only", d.Name)
		}
	}
	return nil
}

// Sign has ssh-keygen sign the batch with the person's key. It asks for the passphrase or
// the touch itself, on the terminal; an agent holding the key is left out, since anything
// running as that person could use it.
func (b *Batch) Sign(ctx context.Context, key string) error {
	if err := b.check(); err != nil {
		return err
	}
	if err := Guarded(ctx, key); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "approve-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	doc := filepath.Join(dir, "decision")
	if err := os.WriteFile(doc, b.Text(), 0o600); err != nil {
		return err
	}
	c := exec.CommandContext(ctx, "ssh-keygen", "-Y", "sign", "-f", key, "-n", signing, doc)
	c.Env = withoutAgent()
	c.Stdin, c.Stderr = os.Stdin, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("not signed: %w", err)
	}
	sig, err := os.ReadFile(doc + ".sig")
	b.Signature = string(sig)
	return err
}

// Guarded refuses a key file that opens with no passphrase and needs no touch: whoever can
// read it could approve.
func Guarded(ctx context.Context, key string) error {
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		return err
	}
	if bytes.HasPrefix(pub, []byte("sk-")) {
		return nil
	}
	c := exec.CommandContext(ctx, "ssh-keygen", "-y", "-P", "", "-f", key)
	c.Env = withoutAgent()
	if c.Run() == nil {
		return errors.New("this key has no passphrase, so anything on this machine could approve with it; add one with ssh-keygen -p")
	}
	return nil
}

func withoutAgent() []string {
	return slices.DeleteFunc(os.Environ(), func(v string) bool {
		return strings.HasPrefix(v, "SSH_AUTH_SOCK=") || strings.HasPrefix(v, "SSH_ASKPASS")
	})
}

// Verify checks the batch against the file of people who may decide, in ssh's
// allowed_signers format.
func (b Batch) Verify(ctx context.Context, signers string) error {
	if err := b.check(); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "verify-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sig := filepath.Join(dir, "sig")
	if err := os.WriteFile(sig, []byte(b.Signature), 0o600); err != nil {
		return err
	}
	c := exec.CommandContext(ctx, "ssh-keygen", "-Y", "verify", "-f", signers, "-I", b.By, "-n", signing, "-s", sig)
	c.Stdin = bytes.NewReader(b.Text())
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("the signature of %s does not verify: %s", b.By, strings.TrimSpace(string(out)))
	}
	return nil
}

// Decisions is every verified decision, the latest for each exact thing.
type Decisions struct {
	last map[Decision]verdict
	// names remembers that a thing was decided at another hash.
	names map[[3]string]bool
}

type verdict struct{ state, by, at, why string }

// Standing folds verified batches in the order given: a later one replaces an earlier one.
func Standing(batches []Batch) Decisions {
	d := Decisions{map[Decision]verdict{}, map[[3]string]bool{}}
	for _, b := range batches {
		for _, x := range b.Decisions {
			d.last[Decision{Host: x.Host, Kind: x.Kind, Name: x.Name, Digest: x.Digest}] = verdict{x.State, b.By, b.At, b.Why}
			d.names[[3]string{x.Host, x.Kind, x.Name}] = true
		}
	}
	return d
}

// Of answers an item's state and why. A decision about the host itself comes before one
// about every host, and a denial anywhere that covers the item wins over both.
func (d Decisions) Of(i Item) (state, why string) {
	here, okHere := d.last[Decision{Host: i.Host, Kind: i.Kind, Name: i.Name, Digest: i.Digest}]
	all, okAll := d.last[Decision{Host: Everywhere, Kind: i.Kind, Name: i.Name, Digest: i.Digest}]
	okAll = okAll && i.Digest != ""
	say := func(v verdict) (string, string) {
		return v.state, v.state + " by " + v.by + " at " + v.at + ": " + v.why
	}
	switch {
	case okHere && here.state == Denied, okHere && !(okAll && all.state == Denied):
		return say(here)
	case okAll:
		return say(all)
	}
	if d.names[[3]string{i.Host, i.Kind, i.Name}] || d.names[[3]string{Everywhere, i.Kind, i.Name}] {
		return Pending, "decided before at another hash; this one is new"
	}
	return Pending, "nobody has decided"
}
