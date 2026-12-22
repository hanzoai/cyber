package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Image is an image a declaration repository pins.
type Image struct {
	Repository, Digest, Where string
}

// Declarations is what the declaration repositories state.
type Declarations struct {
	Pins   map[string]Pin
	Units  map[string][]string
	Images []Image
}

var (
	digestRe = regexp.MustCompile(`\bsha256:([a-f0-9]{64})\b`)
	imageRe  = regexp.MustCompile(`([a-z0-9.-]+\.[a-z]{2,}(?:/[a-zA-Z0-9._-]+)+)(?::[A-Za-z0-9._-]+)?@sha256:([a-f0-9]{64})`)
)

// Declare reads pins and unit files from directories, each with the name it is cited by.
// Prose is not a declaration, so only configuration files are read.
func Declare(dirs map[string]string) (Declarations, error) {
	d := Declarations{Pins: map[string]Pin{}, Units: map[string][]string{}}
	names := make([]string, 0, len(dirs))
	for n := range dirs {
		names = append(names, n)
	}
	slices.Sort(names)
	seen := map[string]bool{}
	for _, name := range names {
		err := filepath.WalkDir(dirs[name], func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				if n := e.Name(); n == ".git" || n == "node_modules" || n == "target" || n == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			ext := filepath.Ext(path)
			if !e.Type().IsRegular() || !slices.Contains([]string{".yaml", ".yml", ".json", ".toml", ".service", ".timer"}, ext) {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dirs[name], path)
			where := name + ":" + filepath.ToSlash(rel)
			if ext == ".service" || ext == ".timer" {
				sum := sha256.Sum256(raw)
				d.Units[e.Name()] = append(d.Units[e.Name()], hex.EncodeToString(sum[:]))
				return nil
			}
			for _, m := range digestRe.FindAllSubmatch(raw, -1) {
				if _, ok := d.Pins[string(m[1])]; !ok {
					d.Pins[string(m[1])] = Pin{Where: where}
				}
			}
			for _, m := range imageRe.FindAllSubmatch(raw, -1) {
				i := Image{string(m[1]), string(m[2]), where}
				if !seen[i.Repository+i.Digest] {
					seen[i.Repository+i.Digest] = true
					d.Images = append(d.Images, i)
				}
			}
			return nil
		})
		if err != nil {
			return d, err
		}
	}
	return d, nil
}

// Drift is something declared that is not what runs.
type Drift struct {
	What  string `json:"what"`
	Where string `json:"where,omitempty"`
	State string `json:"state"`
}

// Missing answers the images of lock that no container runs, and says when the same
// repository runs at another digest. Only lock is asked: a repository of declarations
// also holds old and optional ones, which are not expected to run.
func Missing(declared []Image, lock string, running []Container) []Drift {
	have := map[string][]string{}
	for _, c := range running {
		if repo, digest, ok := strings.Cut(c.ImageID, "@sha256:"); ok && !slices.Contains(have[repo], digest) {
			have[repo] = append(have[repo], digest)
		}
	}
	var out []Drift
	for _, i := range declared {
		if i.Where != lock || slices.Contains(have[i.Repository], i.Digest) {
			continue
		}
		state := "declared, not running"
		if got := have[i.Repository]; len(got) > 0 {
			state = "another version runs: " + short(got)
		}
		out = append(out, Drift{i.Repository + "@" + i.Digest[:12], i.Where, state})
	}
	return out
}

// MissingUnits answers declared unit files no host has as they are declared.
func MissingUnits(declared, hashes map[string][]string) []Drift {
	var out []Drift
	for name, want := range declared {
		got := hashes[name]
		if slices.ContainsFunc(got, func(h string) bool { return slices.Contains(want, h) }) {
			continue
		}
		state := "declared, on no host that was scanned"
		if len(got) > 0 {
			state = "installed, but its file differs from the declared one"
		}
		out = append(out, Drift{What: name, State: state})
	}
	slices.SortFunc(out, func(a, b Drift) int { return strings.Compare(a.What, b.What) })
	return out
}

func short(d []string) string {
	s := make([]string, len(d))
	for i := range d {
		s[i] = d[i][:12]
	}
	return strings.Join(s, ", ")
}
