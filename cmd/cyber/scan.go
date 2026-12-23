package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/cyber/pkg/scan"
)

// scanConfig says what to scan and what an origin may rest on.
type scanConfig struct {
	Hosts []scanHost `json:"hosts"`
	// Cluster is the host whose kubectl is asked, or empty for none.
	Cluster string `json:"cluster"`
	// Declared maps the name a declaration repository is cited by to its directory.
	Declared map[string]string `json:"declared"`
	// Lock is the one file, as name:path, whose images are all expected to run.
	Lock string `json:"lock"`
	// Approved is the file a person keeps of third-party programs.
	Approved string `json:"approved"`
	// Builds is a file of what is known of programs by digest: {digest: {kind, detail}}.
	Builds string `json:"builds"`
	// RegistryLogin is a command that prints a password for ghcr.io, such as ["gh","auth","token"].
	RegistryLogin []string `json:"registry_login"`
	TimeoutSec    int      `json:"timeout_s"`
	// Ledger is the directory of the store that keeps decisions.
	Ledger string `json:"ledger"`
	// Signers names who may decide, in ssh's allowed_signers format. Only root may write it.
	Signers string `json:"signers"`
	// Identity is a command that prints "identity: org/name" for who is signed in.
	Identity []string `json:"identity"`
	// Alert is a command that is given each alert on its stdin.
	Alert []string `json:"alert"`
}

type snapshot struct {
	At       string            `json:"at"`
	Hosts    []scan.Host       `json:"hosts"`
	Images   []scan.Item       `json:"images"`
	Drift    []scan.Drift      `json:"drift"`
	Missed   map[string]string `json:"missed"`
	Pods     []string          `json:"pods"`
	Problems []string          `json:"problems"`
}

func (s snapshot) items() []scan.Item {
	out := slices.Clone(s.Images)
	for _, h := range s.Hosts {
		out = append(out, h.Items...)
	}
	return out
}

const podTemplate = `{{range .items}}{{$n:=.metadata.namespace}}{{$p:=.metadata.name}}{{$h:=.spec.nodeName}}{{range .status.containerStatuses}}{{$n}}|{{$p}}|{{$h}}|{{.name}}|{{.containerID}}|{{.image}}|{{.imageID}}|{{.ready}}|{{.restartCount}}{{"\n"}}{{end}}{{end}}`

var sshTarget = regexp.MustCompile(`^[a-zA-Z0-9][\w.-]*(@[\w.-]+)?$`)

// scanHost is one machine to read.
type scanHost struct {
	Name string `json:"name"`
	// SSH is user@host, or empty for this machine.
	SSH string `json:"ssh"`
	// Windows says the host has no sh, so it is read with PowerShell instead.
	Windows bool `json:"windows"`
}

// script answers the collector or watcher this host can actually run.
func (h scanHost) script(posix, windows []byte) []byte {
	if h.Windows {
		return windows
	}
	return posix
}

// winShell reads the script from stdin and runs nothing else; -NoProfile so a profile
// cannot add output, -NonInteractive so nothing can stop and wait for a person.
const winShell = "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"

// remote runs a script on a host with nothing but the script on its stdin.
func remote(ctx context.Context, h scanHost, script []byte) ([]byte, error) {
	var c *exec.Cmd
	switch {
	case h.SSH == "" && h.Windows:
		c = exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")
	case h.SSH == "":
		c = exec.CommandContext(ctx, "nice", "-n", "19", "sh", "-s")
	default:
		if !sshTarget.MatchString(h.SSH) {
			return nil, fmt.Errorf("%q is not user@host", h.SSH)
		}
		run := "nice -n 19 sh -s"
		if h.Windows {
			run = winShell
		}
		c = exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", h.SSH, run)
	}
	c.Stdin = bytes.NewReader(script)
	out, err := c.Output()
	if ctx.Err() != nil {
		return nil, errors.New("did not answer in time")
	}
	return out, err
}

func readScanConfig(path string) (scanConfig, error) {
	var cfg scanConfig
	raw, err := os.ReadFile(expandHome(path))
	if err != nil {
		return cfg, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.TimeoutSec == 0 {
		cfg.TimeoutSec = 600
	}
	for n, d := range cfg.Declared {
		cfg.Declared[n] = expandHome(d)
	}
	return cfg, nil
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	conf := fs.String("config", filepath.Join(defaultDataDir(), "scan.json"), "what to scan")
	dir := fs.String("out", filepath.Join(defaultDataDir(), "scans"), "directory of results")
	asJSON := fs.Bool("json", false, "print the whole result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := readScanConfig(*conf)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.TimeoutSec)*time.Second)
	defer cancel()

	decl, err := scan.Declare(cfg.Declared)
	if err != nil {
		return err
	}
	known := scan.Known{Pins: decl.Pins, Units: decl.Units, Containers: map[string]scan.Item{}}
	if cfg.Approved != "" {
		b, err := os.ReadFile(expandHome(cfg.Approved))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &known.Approved); err != nil {
			return fmt.Errorf("%s: %w", cfg.Approved, err)
		}
	}
	if cfg.Builds != "" {
		b, err := os.ReadFile(expandHome(cfg.Builds))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &known.Builds); err != nil {
			return fmt.Errorf("%s: %w", cfg.Builds, err)
		}
	}
	snap := snapshot{At: time.Now().UTC().Format(time.RFC3339), Missed: map[string]string{}}

	// The cluster first: a host's container listeners are judged by their images.
	var running []scan.Container
	for _, h := range cfg.Hosts {
		if h.Name != cfg.Cluster || cfg.Cluster == "" {
			continue
		}
		ask := "PATH=$PATH:/usr/local/bin:/snap/bin:$HOME/.local/bin\nkubectl get pods -A -o go-template='" + podTemplate + "'\n"
		if h.Windows {
			ask = "kubectl get pods -A -o go-template='" + podTemplate + "'\n"
		}
		out, err := remote(ctx, h, []byte(ask))
		if err != nil {
			snap.Missed["cluster"] = err.Error()
			break
		}
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Split(l, "|")
			if len(f) != 9 {
				continue
			}
			c := scan.Container{Namespace: f[0], Pod: f[1], Node: f[2], Name: f[3], Image: f[5], ImageID: f[6], Ready: f[7] == "true"}
			_, c.ID, _ = strings.Cut(f[4], "://")
			_, _ = fmt.Sscan(f[8], &c.Restarts)
			running = append(running, c)
		}
	}
	confirm(ctx, known, running, cfg.RegistryLogin)
	for _, c := range running {
		known.Containers[c.ID] = known.Image(c)
		snap.Pods = append(snap.Pods, c.Namespace+"/"+c.Pod+" on "+c.Node)
		if !c.Ready {
			snap.Problems = append(snap.Problems, "not ready: "+c.Namespace+"/"+c.Pod+" "+c.Name)
		} else if c.Restarts > 20 {
			snap.Problems = append(snap.Problems, fmt.Sprintf("restarted %d times: %s/%s %s", c.Restarts, c.Namespace, c.Pod, c.Name))
		}
	}
	snap.Images = known.Images(running)

	var wg sync.WaitGroup
	var mu sync.Mutex
	hashes := map[string][]string{}
	for _, h := range cfg.Hosts {
		wg.Go(func() {
			out, err := remote(ctx, h, h.script(scan.Collector(), scan.WindowsCollector()))
			var got scan.Host
			if err == nil {
				got, err = scan.Read(h.Name, out, known)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				snap.Missed[h.Name] = err.Error()
				return
			}
			snap.Hosts = append(snap.Hosts, got)
			for _, i := range got.Items {
				if i.Kind == "unit" {
					_, name, _ := strings.Cut(i.Name, " ")
					hashes[name] = append(hashes[name], i.Digest)
				}
			}
			for _, u := range got.Failed {
				snap.Problems = append(snap.Problems, h.Name+": unit failed: "+u)
			}
			for _, u := range got.Use {
				switch {
				case u.Total == 0:
				case u.What == "cpu" && u.Used > 2*u.Total:
					snap.Problems = append(snap.Problems, fmt.Sprintf("%s: load %.0f on %.0f cores", h.Name, u.Used, u.Total))
				case (u.What == "disk" || u.What == "memory") && u.Used/u.Total > .95:
					snap.Problems = append(snap.Problems, fmt.Sprintf("%s: %s %.0f%% full", h.Name, u.What, 100*u.Used/u.Total))
				}
			}
		})
	}
	wg.Wait()
	slices.SortFunc(snap.Hosts, func(a, b scan.Host) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(snap.Problems)
	snap.Drift = append(scan.Missing(decl.Images, cfg.Lock, running), scan.MissingUnits(decl.Units, hashes)...)

	// Compared with the last scan that saw each host, so one that was missed is not all new.
	out := expandHome(*dir)
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	last := filepath.Join(out, "known.json")
	var before []scan.Item
	first := true
	if b, err := os.ReadFile(last); err == nil {
		first = false
		if err := json.Unmarshal(b, &before); err != nil {
			return err
		}
	}
	fresh := scan.New(before, snap.items())
	b, _ := json.Marshal(append(before, fresh...))
	if err := os.WriteFile(last, b, 0o600); err != nil {
		return err
	}
	b, _ = json.MarshalIndent(snap, "", " ")
	name := filepath.Join(out, strings.NewReplacer(":", "", "-", "").Replace(snap.At)+".json")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		return err
	}
	if *asJSON {
		_, err := os.Stdout.Write(append(b, '\n'))
		return err
	}
	summarize(os.Stdout, snap, fresh, first, name)
	return nil
}

func summarize(w io.Writer, s snapshot, fresh []scan.Item, first bool, file string) {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(w, f+"\n", a...) }
	all := s.items()
	m := scan.Mapped(all)
	say("Scan of %s", s.At)
	say("%d of %d items have a shown origin (%d%%); %d are unexplained.", m.Mapped, m.Total, m.Percent(), m.Total-m.Mapped)
	say("\n%-10s%10s%10s%10s%13s%8s", "", "os", "declared", "vendor", "unexplained", "mapped")
	row := func(name string, items []scan.Item) {
		n := map[string]int{}
		for _, i := range items {
			n[i.Origin]++
		}
		say("%-10s%10d%10d%10d%13d%7d%%", name, n[scan.OS], n[scan.Declared], n[scan.Vendor], n[scan.Unexplained], scan.Mapped(items).Percent())
	}
	for _, h := range s.Hosts {
		row(h.Name, h.Items)
	}
	if len(s.Images) > 0 {
		row("images", s.Images)
	}
	for n, why := range s.Missed {
		say("%-10s  NOT SCANNED: %s", n, why)
	}
	list := func(title string, lines []string, most int) {
		say("\n%s: %d", title, len(lines))
		for i, l := range lines {
			if i == most {
				say("  and %d more in the file", len(lines)-most)
				break
			}
			say("  %s", l)
		}
	}
	built := map[string]map[string]bool{}
	for _, i := range all {
		if i.Build != "" {
			if built[i.Build] == nil {
				built[i.Build] = map[string]bool{}
			}
			built[i.Build][i.Digest] = true
		}
	}
	if len(built) > 0 {
		kinds := make([]string, 0, len(built))
		for k := range built {
			kinds = append(kinds, k)
		}
		slices.Sort(kinds)
		say("\nPrograms whose build was looked into, by distinct file:")
		for _, k := range kinds {
			say("  %-16s%d", k, len(built[k]))
		}
	}
	if first {
		say("\nNew: this is the first scan, so there is nothing to compare with.")
	} else {
		var l []string
		for _, i := range fresh {
			l = append(l, i.Host+" "+i.Kind+" "+i.Name+" ("+i.Origin+")")
		}
		list("New since the last scan", l, 20)
	}
	var open []string
	for _, i := range all {
		if i.Exposed() && i.Origin == scan.Unexplained {
			open = append(open, i.Host+" "+i.Name+": "+i.Evidence)
		}
	}
	list("Unexplained and listening beyond its own host", open, 25)
	list("Unhealthy", s.Problems, 25)
	var l []string
	for _, d := range s.Drift {
		l = append(l, d.What+": "+d.State)
	}
	list("Declared, but not what runs", l, 25)
	n := 0
	for _, h := range s.Hosts {
		n += h.InContainers
		for _, g := range h.Gaps {
			say("\nNot seen on %s: %s", h.Name, g)
		}
	}
	say("\n%d processes run inside containers. Their images are judged above; the programs running inside were not compared with the image.", n)
	say("Full result: %s", file)
}

// confirm asks each running image's registry whether it holds the pinned digest. A
// registry that does not answer confirms nothing.
func confirm(ctx context.Context, known scan.Known, running []scan.Container, login []string) {
	password := ""
	if len(login) > 0 {
		if b, err := exec.CommandContext(ctx, login[0], login[1:]...).Output(); err == nil {
			password = strings.TrimSpace(string(b))
		}
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	asked := map[string]bool{}
	for _, c := range running {
		repo, digest, ok := strings.Cut(c.ImageID, "@sha256:")
		pin, pinned := known.Pins[digest]
		host, path, _ := strings.Cut(repo, "/")
		if !ok || !pinned || asked[c.ImageID] || host != "ghcr.io" {
			continue
		}
		asked[c.ImageID] = true
		for _, pw := range []string{"", password} {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://ghcr.io/token?service=ghcr.io&scope="+url.QueryEscape("repository:"+path+":pull"), nil)
			if pw != "" {
				req.SetBasicAuth("token", pw)
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			var t struct{ Token string }
			_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t)
			_ = resp.Body.Close()
			if t.Token == "" {
				continue
			}
			req, _ = http.NewRequestWithContext(ctx, http.MethodHead, "https://ghcr.io/v2/"+path+"/manifests/sha256:"+digest, nil)
			req.Header.Set("Authorization", "Bearer "+t.Token)
			req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json")
			resp, err = client.Do(req)
			if err != nil {
				continue
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				pin.Published = "ghcr.io holds that digest"
				known.Pins[digest] = pin
				break
			}
		}
	}
}
