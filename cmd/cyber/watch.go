package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanzoai/cyber/pkg/control"
	"github.com/hanzoai/cyber/pkg/scan"
)

// decisions is the case that holds every decision.
const decisions = "decisions"

// standing reads the ledger and answers the decisions whose signatures verify. A chain
// that does not verify gives none, and says so: everything is then pending.
func standing(ctx context.Context, cfg scanConfig) (scan.Decisions, []string, error) {
	none := scan.Standing(nil)
	if cfg.Ledger == "" || cfg.Signers == "" {
		return none, nil, nil
	}
	dir := expandHome(cfg.Ledger)
	if _, err := os.Stat(filepath.Join(dir, "cyber.db")); errors.Is(err, os.ErrNotExist) {
		return none, nil, nil
	}
	store, err := control.OpenStore(dir)
	if err != nil {
		return none, nil, err
	}
	defer func() { _ = store.Close() }()
	entries, err := store.ReadCase(ctx, "local", decisions)
	if err != nil || len(entries) == 0 {
		return none, nil, err
	}
	if rep, err := store.VerifyCase(ctx, "local", decisions, control.CaseHead{}); err != nil || !rep.Valid {
		return none, []string{"LEDGER the decisions do not verify, so none of them count: " + rep.Error}, err
	}
	batches := map[string]*scan.Batch{}
	var order []string
	for _, e := range entries {
		f := e.Fields
		b := batches[f["batch"]]
		if b == nil {
			b = &scan.Batch{}
			batches[f["batch"]] = b
		}
		switch e.Kind {
		case "decision":
			b.Decisions = append(b.Decisions, scan.Decision{Host: f["host"], Kind: f["item_kind"], Name: f["item"], Digest: digestOf(f["digest"]), State: f["state"]})
		case "signature":
			b.By, b.At, b.Why, b.Signature = f["by"], e.At, e.Detail, f["signature"]
			order = append(order, f["batch"])
		}
	}
	var good []scan.Batch
	var warn []string
	for _, id := range order {
		b := batches[id]
		if b.ID() != id {
			warn = append(warn, "LEDGER decision "+id[:min(12, len(id))]+" is not what was signed, so it does not count")
		} else if err := b.Verify(ctx, expandHome(cfg.Signers)); err != nil {
			warn = append(warn, "LEDGER decision "+id[:min(12, len(id))]+" does not count: "+err.Error())
		} else {
			good = append(good, *b)
		}
	}
	return scan.Standing(good), warn, nil
}

func saveJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	conf := fs.String("config", filepath.Join(defaultDataDir(), "scan.json"), "what to watch")
	dir := fs.String("out", filepath.Join(defaultDataDir(), "watch"), "directory of what is remembered")
	per := fs.Duration("timeout", 45*time.Second, "how long one host may take")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := readScanConfig(*conf)
	if err != nil {
		return err
	}
	out := expandHome(*dir)
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	// One look at a time: a slow one must not be overtaken by the next.
	lock, err := os.OpenFile(filepath.Join(out, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another look is still running")
	}
	var seen scan.Seen
	state := filepath.Join(out, "seen.json")
	if b, err := os.ReadFile(state); err == nil {
		if err := json.Unmarshal(b, &seen); err != nil {
			return fmt.Errorf("%s: %w", state, err)
		}
	}
	ctx := context.Background()
	d, tell, err := standing(ctx, cfg)
	if err != nil {
		tell = append(tell, "LEDGER could not be read, so nothing counts as approved: "+err.Error())
	}
	began := time.Now()
	type result struct {
		items []scan.Item
		err   error
	}
	got := make([]result, len(cfg.Hosts))
	var wg sync.WaitGroup
	for i, h := range cfg.Hosts {
		wg.Go(func() {
			c, cancel := context.WithTimeout(ctx, *per)
			defer cancel()
			script := h.script(scan.Watcher(), scan.WindowsWatcher())
			if h.Name == cfg.Cluster {
				set := []byte("PODS=1\n")
				if h.Windows {
					set = []byte("$env:PODS=1\n")
				}
				script = append(set, script...)
			}
			raw, err := remote(c, h, script)
			if err == nil {
				got[i].items, err = scan.ReadWatch(h.Name, raw)
			}
			got[i].err = err
		})
	}
	wg.Wait()
	at := began.UTC().Format(time.RFC3339)
	for i, h := range cfg.Hosts {
		tell = append(tell, seen.Look(h.Name, at, got[i].items, got[i].err, d)...)
	}
	// Told first, remembered after: a run that dies between the two tells twice, not never.
	if len(tell) > 0 {
		f, err := os.OpenFile(filepath.Join(out, "alerts.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		for _, l := range tell {
			_, _ = fmt.Fprintln(f, at, l)
			fmt.Println(l)
		}
		if err := f.Close(); err != nil {
			return err
		}
		if len(cfg.Alert) > 0 {
			c := exec.CommandContext(ctx, cfg.Alert[0], cfg.Alert[1:]...)
			c.Stdin = strings.NewReader(strings.Join(tell, "\n") + "\n")
			if b, err := c.CombinedOutput(); err != nil {
				return fmt.Errorf("the alert command failed, so this look will be told again: %v %s", err, b)
			}
		}
	}
	if err := saveJSON(state, seen); err != nil {
		return err
	}
	fmt.Printf("%s looked at %d hosts in %.0fs, %d alerts\n", at, len(cfg.Hosts), time.Since(began).Seconds(), len(tell))
	return nil
}

type found struct {
	scan.Item
	State string `json:"state"`
	Why   string `json:"why"`
}

// everything is what the watch last saw and the last scan found, with each one's state.
func everything(ctx context.Context, cfg scanConfig, watch, scans string) ([]found, []string, error) {
	var items []scan.Item
	var seen scan.Seen
	if b, err := os.ReadFile(filepath.Join(expandHome(watch), "seen.json")); err == nil {
		if err := json.Unmarshal(b, &seen); err != nil {
			return nil, nil, err
		}
	}
	for _, l := range seen.Items {
		items = append(items, l...)
	}
	if names, _ := filepath.Glob(filepath.Join(expandHome(scans), "2*.json")); len(names) > 0 {
		slices.Sort(names)
		var s snapshot
		b, err := os.ReadFile(names[len(names)-1])
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, nil, err
		}
		items = append(items, s.items()...)
	}
	d, warn, err := standing(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	had := map[string]bool{}
	var out []found
	for _, i := range items {
		if had[i.Key()] {
			continue
		}
		had[i.Key()] = true
		state, why := d.Of(i)
		out = append(out, found{i, state, why})
	}
	slices.SortFunc(out, func(a, b found) int { return strings.Compare(a.Key(), b.Key()) })
	return out, warn, nil
}

type pick struct {
	conf, watch, scans, host, kind, name, digest, origin, state *string
}

func picking(fs *flag.FlagSet) pick {
	return pick{
		fs.String("config", filepath.Join(defaultDataDir(), "scan.json"), "what is scanned"),
		fs.String("watch", filepath.Join(defaultDataDir(), "watch"), "directory the watch remembers in"),
		fs.String("scans", filepath.Join(defaultDataDir(), "scans"), "directory of scan results"),
		fs.String("host", "", "only this host"), fs.String("kind", "", "only this kind"),
		fs.String("name", "", "only names that contain this"), fs.String("digest", "", "only this hash, or its start"),
		fs.String("origin", "", "only this origin: os, declared, vendor or unexplained"), fs.String("state", "", "only this state"),
	}
}

func (p pick) from(all []found) []found {
	return slices.DeleteFunc(all, func(i found) bool {
		return *p.host != "" && i.Host != *p.host || *p.kind != "" && i.Kind != *p.kind || *p.state != "" && i.State != *p.state ||
			*p.origin != "" && i.Origin != *p.origin || !strings.Contains(i.Name, *p.name) || !strings.HasPrefix(i.Digest, *p.digest)
	})
}

func runItems(args []string) error {
	fs := flag.NewFlagSet("items", flag.ContinueOnError)
	p := picking(fs)
	asJSON, limit := fs.Bool("json", false, "print JSON"), fs.Int("limit", 50, "how many to print")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := readScanConfig(*p.conf)
	if err != nil {
		return err
	}
	all, warn, err := everything(context.Background(), cfg, *p.watch, *p.scans)
	if err != nil {
		return err
	}
	for _, w := range warn {
		fmt.Fprintln(os.Stderr, w)
	}
	all = p.from(all)
	count := map[string]int{}
	for _, i := range all {
		count[i.State]++
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"total": len(all), "states": count, "items": all[:min(*limit, len(all))]})
	}
	for _, i := range all[:min(*limit, len(all))] {
		fmt.Printf("%-9s %s %s %s", i.State, i.Host, i.Kind, i.Name)
		if i.Digest != "" {
			fmt.Printf(" [%s]", i.Digest[:min(12, len(i.Digest))])
		}
		fmt.Println()
	}
	fmt.Printf("%d items: %d pending, %d approved, %d denied, %d flagged\n", len(all), count[scan.Pending], count[scan.Approved], count[scan.Denied], count[scan.Flagged])
	return nil
}

// rootOnly refuses a file that anyone but root could change. Whoever can add a signer can
// approve.
func rootOnly(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid != 0 || st.Mode().Perm()&0o022 != 0 || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s can be changed by someone other than root, so it cannot say who may decide", p)
		}
	}
	return nil
}

// signedIn asks the configured command who is signed in and answers the name in org/name.
func signedIn(ctx context.Context, cmd []string) (string, error) {
	if len(cmd) == 0 {
		return "", errors.New("no identity command is configured")
	}
	b, err := exec.CommandContext(ctx, cmd[0], cmd[1:]...).Output()
	if err != nil {
		return "", errors.New("not signed in")
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "identity:"); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", errors.New("the identity command named nobody")
}

func terminal() bool {
	in, e1 := os.Stdin.Stat()
	out, e2 := os.Stdout.Stat()
	return e1 == nil && e2 == nil && in.Mode()&os.ModeCharDevice != 0 && out.Mode()&os.ModeCharDevice != 0
}

// runDecide records a person's decision. What makes it theirs is the signature: the prompt
// and the sign-in only catch mistakes, since a program could answer both.
func runDecide(verb string, args []string) error {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	p := picking(fs)
	why := fs.String("why", "", "the reason, which is recorded")
	key := fs.String("key", "", "your signing key: one with a passphrase or a hardware key")
	everywhere := fs.Bool("everywhere", false, "decide for every host, not only the one it was found on")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !terminal() || os.Getenv("HANZO_AGENT_EXEC") != "" || os.Getenv("HANZO_AGENT_PARENT") != "" {
		return errors.New("a person decides this, at a terminal")
	}
	cfg, err := readScanConfig(*p.conf)
	if err != nil {
		return err
	}
	signers := expandHome(cfg.Signers)
	if err := rootOnly(signers); err != nil {
		return err
	}
	ctx := context.Background()
	who, err := signedIn(ctx, cfg.Identity)
	if err != nil {
		return err
	}
	all, warn, err := everything(ctx, cfg, *p.watch, *p.scans)
	if err != nil {
		return err
	}
	for _, w := range warn {
		fmt.Println(w)
	}
	state := map[string]string{"approve": scan.Approved, "deny": scan.Denied, "flag": scan.Flagged}[verb]
	b := scan.Batch{By: who, At: time.Now().UTC().Format(time.RFC3339), Why: *why}
	had := map[scan.Decision]bool{}
	for _, i := range p.from(all) {
		d := scan.Decision{Host: i.Host, Kind: i.Kind, Name: i.Name, Digest: i.Digest, State: state}
		if *everywhere {
			d.Host = scan.Everywhere
		}
		if i.State != state && !had[d] {
			had[d] = true
			b.Decisions = append(b.Decisions, d)
			fmt.Printf("  %s %s %s [%s] %s\n", d.Host, d.Kind, d.Name, d.Digest[:min(12, len(d.Digest))], i.Evidence)
		}
	}
	if len(b.Decisions) == 0 {
		return errors.New("nothing matches that is not already " + state)
	}
	confirm := verb + " " + strconv.Itoa(len(b.Decisions))
	fmt.Printf("\n%s, as %s, because: %s\nType %q to go on: ", confirm, who, *why, confirm)
	var a, n string
	if _, err := fmt.Scanln(&a, &n); err != nil || a+" "+n != confirm {
		return errors.New("nothing was decided")
	}
	if err := b.Sign(ctx, expandHome(*key)); err != nil {
		return err
	}
	if err := b.Verify(ctx, signers); err != nil {
		return err
	}
	return record(ctx, expandHome(cfg.Ledger), b)
}

// record puts a signed batch on the ledger: every item, then the signature over them all.
func record(ctx context.Context, dir string, b scan.Batch) error {
	store, err := control.OpenStore(dir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	cases, err := store.ListCases(ctx, "local")
	if err != nil {
		return err
	}
	if _, ok := cases[decisions]; !ok {
		if _, err := store.OpenCase(ctx, "local", decisions, b.By, "Decisions on what scans and the watch find", "cyber approve"); err != nil {
			return err
		}
	}
	id := b.ID()
	entry := func(kind, title, detail string, f map[string]string) control.CaseEntryReq {
		return control.CaseEntryReq{Kind: kind, At: b.At, Title: title, Detail: detail, Source: "cyber approve", Confidence: "confirmed", Fields: f}
	}
	reqs := make([]control.CaseEntryReq, 0, len(b.Decisions)+1)
	for _, d := range b.Decisions {
		reqs = append(reqs, entry("decision", d.State+" "+d.Kind+" on "+d.Host, "", map[string]string{"host": d.Host, "item_kind": d.Kind, "item": d.Name, "digest": digestText(d.Digest), "state": d.State, "batch": id}))
	}
	reqs = append(reqs, entry("signature", "Signed by "+b.By, b.Why, map[string]string{"batch": id, "by": b.By, "items": strconv.Itoa(len(b.Decisions)), "signature": b.Signature}))
	out, err := store.AddCase(ctx, "local", decisions, b.By, reqs)
	if err != nil {
		return err
	}
	last := out[len(out)-1]
	fmt.Printf("Recorded %d decisions. Ledger head: %d %s\n", len(b.Decisions), last.Seq, last.Hash)
	return nil
}

// A required field is never empty, so an item with no hash says "none".
func digestText(d string) string {
	if d == "" {
		return "none"
	}
	return d
}

func digestOf(s string) string {
	if s == "none" {
		return ""
	}
	return s
}
