// Copyright © 2026 Hanzo AI. MIT License.

// Package scan inventories hosts and a cluster and gives each thing it finds one
// origin, with the evidence for it: the operating system, a pinned declaration, an
// approved vendor, or none. What cannot be shown is unexplained; nothing is given the
// benefit of the doubt.
package scan

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

//go:embed collect.sh
var collector []byte

//go:embed collect.ps1
var collectorWindows []byte

// Collector is the read-only script a host runs. It writes tab-separated facts.
func Collector() []byte { return bytes.Clone(collector) }

// WindowsCollector is the same inventory in PowerShell, for a host that has no sh.
func WindowsCollector() []byte { return bytes.Clone(collectorWindows) }

// Origins, the only four there are.
const (
	OS          = "os"
	Declared    = "declared"
	Vendor      = "vendor"
	Unexplained = "unexplained"
)

// Item is one thing running or installed, and where it came from.
type Item struct {
	Host string `json:"host"`
	// Kind is file, unit, cron, listener, process or image.
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Digest string `json:"digest,omitempty"`
	Origin string `json:"origin"`
	// Evidence says what the origin rests on, or why there is none.
	Evidence string `json:"evidence"`
	// Build is what is known of how it was built. It explains and never counts as an origin.
	Build string `json:"build,omitempty"`
}

// Build is what a person's tooling found out about a program: the release that holds the
// same file, or the source it names.
type Build struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// Key is what an item is across scans: the same thing with another digest is another thing.
func (i Item) Key() string { return i.Host + "|" + i.Kind + "|" + i.Name + "|" + i.Digest }

// Pin is a digest a declaration repository names.
type Pin struct {
	// Where is the repository and file that states it.
	Where string `json:"where"`
	// Published says what showed that this digest was published, empty when nothing did.
	Published string `json:"published,omitempty"`
}

// Approval is one entry of the file a person keeps of third-party programs.
type Approval struct {
	Name string `json:"name"`
	// SHA256 approves one exact file. Team approves what an Apple developer team signed,
	// Publisher what a Windows Authenticode publisher signed.
	SHA256    string `json:"sha256,omitempty"`
	Team      string `json:"team,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	// By and Why are required: an approval is somebody's decision.
	By  string `json:"by"`
	Why string `json:"why"`
}

// Known is everything an origin can rest on besides the host itself.
type Known struct {
	// Pins by digest, without the sha256: prefix.
	Pins map[string]Pin
	// Units by name: the hash of the unit file a declaration repository holds.
	Units    map[string][]string
	Approved []Approval
	// Containers maps a container's id to its image, already judged.
	Containers map[string]Item
	// Builds is what is known of programs by digest.
	Builds map[string]Build
}

func (k Known) approval(digest, owner string) (Approval, bool) {
	for _, a := range k.Approved {
		if a.By == "" || a.Why == "" {
			continue
		}
		if a.SHA256 != "" && a.SHA256 == digest ||
			a.Team != "" && owner == "team:"+a.Team ||
			a.Publisher != "" && owner == "publisher:"+a.Publisher {
			return a, true
		}
	}
	return Approval{}, false
}

// Use is one reading of a resource.
type Use struct {
	What  string  `json:"what"`
	Used  float64 `json:"used"`
	Total float64 `json:"total"`
}

// Conn is one live connection, by the host's own account.
type Conn struct {
	Local   string `json:"local"`
	Remote  string `json:"remote"`
	Program string `json:"program"`
}

// Host is what one collector run said.
type Host struct {
	Name  string `json:"name"`
	OS    string `json:"os"`
	Items []Item `json:"items"`
	Use   []Use  `json:"use"`
	Conns []Conn `json:"conns"`
	// Failed names units the host reports as failed.
	Failed []string `json:"failed,omitempty"`
	// Gaps says what the run could not see.
	Gaps []string `json:"gaps,omitempty"`
	// InContainers counts processes that run inside containers. Their images are judged;
	// what is running inside them is not compared with the image.
	InContainers int `json:"inContainers"`
}

type fact struct{ digest, owner, state string }

// Read turns a collector's output into a host. A run that did not finish is an error.
func Read(name string, out []byte, k Known) (Host, error) {
	h := Host{Name: name}
	files, procs := map[string]fact{}, map[string]string{}
	var rows [][]string
	ended, sealed := false, false
	in := bufio.NewScanner(bytes.NewReader(out))
	in.Buffer(make([]byte, 64*1024), 4<<20)
	at := func(r []string, i int) string {
		if i < len(r) {
			return r[i]
		}
		return ""
	}
	for in.Scan() {
		// PowerShell ends a line with CR LF; left alone the CR lands in the last field.
		r := strings.Split(strings.TrimSuffix(in.Text(), "\r"), "\t")
		rows = append(rows, r)
		switch r[0] {
		case "host":
			h.OS = at(r, 1)
		case "sealed":
			sealed = at(r, 1) == "1"
		case "file":
			files[at(r, 1)] = fact{at(r, 2), at(r, 3), at(r, 4)}
		case "end":
			ended = true
		}
	}
	if err := in.Err(); err != nil {
		return h, err
	}
	if !ended {
		return h, fmt.Errorf("%s: the collector did not finish", name)
	}
	judge := func(path string) (string, string, string) { return k.file(path, files, sealed) }
	add := func(kind, name, digest, origin, evidence string) {
		it := Item{Host: h.Name, Kind: kind, Name: name, Digest: digest, Origin: origin, Evidence: evidence}
		if b, ok := k.Builds[digest]; ok && digest != "" {
			it.Build, it.Evidence = b.Kind, evidence+"; "+b.Detail
		}
		h.Items = append(h.Items, it)
	}
	for p := range files {
		o, why, d := judge(p)
		add("file", p, d, o, why)
	}
	seen := map[string]bool{}
	once := func(k string) bool { was := seen[k]; seen[k] = true; return !was }
	for _, r := range rows {
		switch r[0] {
		case "gap":
			h.Gaps = append(h.Gaps, at(r, 2))
		case "bad":
			h.Failed = append(h.Failed, at(r, 2))
		case "use":
			u, _ := strconv.ParseFloat(at(r, 2), 64)
			t, _ := strconv.ParseFloat(at(r, 3), 64)
			h.Use = append(h.Use, Use{at(r, 1), u, t})
		case "proc":
			exe := at(r, 3)
			if c := at(r, 4); c != "" && c != "-" {
				h.InContainers++
				procs[at(r, 1)] = "container " + c
				continue
			}
			procs[at(r, 1)] = exe
			if once("proc|" + exe + "|" + at(r, 2)) {
				o, why, d := judge(exe)
				add("process", exe+" as "+at(r, 2), d, o, why)
			}
		case "unit", "cron":
			if r[0] == "cron" {
				o, why, d := judge(at(r, 1))
				add("cron", at(r, 1), d, o, why)
				continue
			}
			o, why := k.unit(r, judge, at)
			add("unit", at(r, 1)+" "+at(r, 2), at(r, 4), o, why)
		}
	}
	// Listeners and connections name a process, so they come after all of them are read.
	for _, r := range rows {
		switch r[0] {
		case "listen":
			exe := procs[at(r, 3)]
			addr := at(r, 2)
			if id, in := strings.CutPrefix(exe, "container "); in || exe == "" {
				img := Item{Origin: Unexplained, Evidence: "the process behind it was not seen"}
				if in {
					img = Item{Name: "a container", Origin: Unexplained, Evidence: "a container the cluster does not list"}
					if known, ok := k.Containers[id]; ok {
						img = known
					}
				}
				if once("l|" + addr + img.Name) {
					add("listener", strings.TrimSpace(at(r, 1)+" "+addr+" "+img.Name), img.Digest, img.Origin, "image: "+img.Evidence)
				}
				continue
			}
			if once("l|" + addr + exe) {
				o, why, d := judge(exe)
				add("listener", at(r, 1)+" "+addr+" "+exe, d, o, why)
			}
		case "conn":
			p := procs[at(r, 3)]
			if id, in := strings.CutPrefix(p, "container "); in {
				p = "container " + k.Containers[id].Name
			}
			h.Conns = append(h.Conns, Conn{at(r, 1), at(r, 2), p})
		}
	}
	sort.Slice(h.Items, func(i, j int) bool { return h.Items[i].Key() < h.Items[j].Key() })
	return h, nil
}

// file judges one path by what the host and the declarations say of it.
func (k Known) file(path string, files map[string]fact, sealed bool) (origin, why, digest string) {
	f, ok := files[path]
	switch {
	case !ok && sealed && (strings.HasPrefix(path, "/System/") || strings.HasPrefix(path, "/usr/libexec/") || strings.HasPrefix(path, "/usr/sbin/") || strings.HasPrefix(path, "/usr/bin/")):
		return OS, "on the sealed system volume", ""
	case !ok:
		return Unexplained, "its file was not read", ""
	case f.state == "deleted":
		return Unexplained, "running from a file that has been deleted or replaced", ""
	case f.state == "ok" && strings.HasPrefix(f.owner, "dpkg:"):
		return OS, "package " + f.owner[5:] + "; its md5 matches this host's package record", f.digest
	case f.state == "ok" && f.owner == "apple":
		return OS, "signed by Apple", f.digest
	case f.state == "ok" && f.owner == "microsoft":
		return OS, "signed by Microsoft", f.digest
	}
	if p, ok := k.Pins[f.digest]; ok && f.digest != "" {
		if p.Published != "" {
			return Declared, "pinned in " + p.Where + "; " + p.Published, f.digest
		}
		return Unexplained, "pinned in " + p.Where + ", but no published release or registry shows that digest", f.digest
	}
	if a, ok := k.approval(f.digest, f.owner); ok && f.state != "bad" {
		return Vendor, "approved by " + a.By + ": " + a.Why, f.digest
	}
	switch f.state {
	case "bad":
		return Unexplained, "belongs to " + f.owner + " but does not match it", f.digest
	case "unlisted":
		return Unexplained, "belongs to " + f.owner + ", which records no hash for it", f.digest
	case "ok":
		return Unexplained, "signed by " + f.owner + ", not on the approved list", f.digest
	}
	return Unexplained, "no package, pin or approval covers it", f.digest
}

// unit judges a service by both halves: the file that defines it and the program it runs.
func (k Known) unit(r []string, judge func(string) (string, string, string), at func([]string, int) string) (string, string) {
	name, frag, hash, exe, drop := at(r, 2), at(r, 3), at(r, 4), at(r, 5), at(r, 7)
	if drop != "" {
		return Unexplained, "changed by drop-in files: " + drop
	}
	defined, why, _ := judge(frag)
	for _, d := range k.Units[name] {
		if d == hash && hash != "" {
			defined, why = Declared, "unit file matches the declared one"
		}
	}
	if defined == Unexplained {
		return Unexplained, "unit file: " + why
	}
	if exe == "" || exe == "-" {
		return defined, "unit file: " + why + "; runs no program of its own"
	}
	runs, what, _ := judge(exe)
	if runs == Unexplained {
		return Unexplained, "program: " + what
	}
	if runs == Declared || runs == Vendor {
		defined = runs
	}
	return defined, "unit file: " + why + "; program: " + what
}

// Container is one running container as the cluster reports it.
type Container struct {
	Namespace, Pod, Node, Name, ID, Image, ImageID string
	Ready                                          bool
	Restarts                                       int
}

// Image judges one container's image.
func (k Known) Image(c Container) Item { return k.Images([]Container{c})[0] }

// Images judges the images the cluster runs, one item for each digest and namespace.
func (k Known) Images(cs []Container) []Item {
	seen := map[string]bool{}
	var out []Item
	for _, c := range cs {
		repo, digest, _ := strings.Cut(c.ImageID, "@sha256:")
		name := c.Namespace + "/" + c.Name + " " + repo
		if digest == "" {
			name = c.Namespace + "/" + c.Name + " " + c.Image
		}
		it := Item{Host: "cluster", Kind: "image", Name: name, Digest: digest, Origin: Unexplained, Evidence: "no pin or approval covers it"}
		if digest == "" {
			it.Evidence = "the cluster reports no registry digest for it"
		} else if p, ok := k.Pins[digest]; ok && p.Published != "" {
			it.Origin, it.Evidence = Declared, "pinned in "+p.Where+"; "+p.Published
		} else if ok {
			it.Evidence = "pinned in " + p.Where + ", but no registry answer shows that digest"
		} else if a, ok := k.approval(digest, ""); ok {
			it.Origin, it.Evidence = Vendor, "approved by "+a.By+": "+a.Why
		}
		if !seen[it.Key()] {
			seen[it.Key()] = true
			out = append(out, it)
		}
	}
	return out
}

// Share is how much of a set has an origin.
type Share struct {
	Mapped, Total int
}

// Percent is rounded down, so nothing short of all of it reads as 100.
func (s Share) Percent() int {
	if s.Total == 0 {
		return 0
	}
	return s.Mapped * 100 / s.Total
}

// Mapped counts items with an origin.
func Mapped(items []Item) Share {
	s := Share{Total: len(items)}
	for _, i := range items {
		if i.Origin != Unexplained {
			s.Mapped++
		}
	}
	return s
}

// New answers the items of now that were not in before.
func New(before, now []Item) []Item {
	was := map[string]bool{}
	for _, i := range before {
		was[i.Key()] = true
	}
	var out []Item
	for _, i := range now {
		if !was[i.Key()] {
			out = append(out, i)
		}
	}
	return out
}

// Exposed reports whether a listener answers more than its own host.
func (i Item) Exposed() bool {
	if i.Kind != "listener" {
		return false
	}
	_, addr, _ := strings.Cut(i.Name, " ")
	return !strings.HasPrefix(addr, "127.") && !strings.HasPrefix(addr, "[::1]") && !strings.Contains(addr, "%lo") && !strings.HasPrefix(addr, "localhost") && !strings.HasPrefix(addr, "[::ffff:127.")
}
