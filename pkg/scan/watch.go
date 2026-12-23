package scan

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strings"
)

//go:embed watch.sh
var watcher []byte

//go:embed watch.ps1
var watcherWindows []byte

// Watcher is the fast read-only script: the few facts that show an intrusion.
func Watcher() []byte { return bytes.Clone(watcher) }

// WindowsWatcher is the same check in PowerShell, for a host that has no sh.
func WindowsWatcher() []byte { return bytes.Clone(watcherWindows) }

// ReadWatch turns the fast script's output into items. They carry no origin: whether one
// is wanted is a person's decision, not something the host can say. A run that did not
// finish is an error.
func ReadWatch(host string, out []byte) ([]Item, error) {
	var items []Item
	ended := false
	in := bufio.NewScanner(bytes.NewReader(out))
	in.Buffer(make([]byte, 64*1024), 1<<20)
	for in.Scan() {
		// PowerShell ends a line with CR LF; left alone the CR lands in the digest.
		f := strings.Split(strings.TrimSuffix(in.Text(), "\r"), "\t")
		switch {
		case f[0] == "item" && len(f) == 4 && f[1] != "" && f[2] != "":
			items = append(items, Item{Host: host, Kind: f[1], Name: f[2], Digest: f[3]})
		case f[0] == "end":
			ended = true
		}
	}
	if err := in.Err(); err != nil {
		return nil, err
	}
	if !ended {
		return nil, fmt.Errorf("%s: the check did not finish", host)
	}
	return items, nil
}

// Seen is what the watch remembers between runs.
type Seen struct {
	// Known holds each item's key and whether the last look at its host still had it.
	Known map[string]bool `json:"known"`
	// Missed counts looks at a host that failed in a row.
	Missed map[string]int `json:"missed"`
	// LastOK is when each host last answered.
	LastOK map[string]string `json:"lastOk"`
	// Items is what each host had when it last answered.
	Items map[string][]Item `json:"items"`
}

// Silence is how many looks in a row may fail before a host counts as silent. One can be a
// network hiccup; a collector that was stopped fails every time.
const Silence = 2

// again names the kinds worth telling a second time when one comes back after it was gone.
// Listeners and connections come and go by themselves.
var again = []string{"ssh-key", "admin", "sudoers", "sshd", "unit", "cron", "startup", "bridge", "tunnel"}

// Look folds one host's result into what is remembered, and answers what to tell a person.
func (s *Seen) Look(host, at string, items []Item, failed error, d Decisions) []string {
	if s.Known == nil {
		*s = Seen{map[string]bool{}, map[string]int{}, map[string]string{}, map[string][]Item{}}
	}
	if failed != nil {
		s.Missed[host]++
		if s.Missed[host] == Silence {
			last := s.LastOK[host]
			if last == "" {
				last = "never"
			}
			return []string{fmt.Sprintf("SILENT %s: %v. Last answer: %s", host, failed, last)}
		}
		return nil
	}
	var out []string
	if s.Missed[host] >= Silence {
		out = append(out, "BACK "+host+" answers again")
	}
	_, met := s.LastOK[host]
	now, undecided := map[string]bool{}, 0
	for _, i := range items {
		k := i.Key()
		if now[k] {
			continue
		}
		now[k] = true
		present, known := s.Known[k]
		state, why := d.Of(i)
		if state != Approved {
			undecided++
		}
		s.Known[k] = true
		fresh := !known || !present && slices.Contains(again, i.Kind)
		// Whatever a person denied is told on the first look too.
		if state == Approved || met && !fresh && !(state == Denied && !present) || !met && state != Denied {
			continue
		}
		word := "NEW"
		if state == Denied {
			word = "DENIED AND PRESENT"
		} else if known {
			word = "CAME BACK"
		}
		line := word + " " + host + " " + i.Kind + ": " + i.Name
		if i.Digest != "" {
			line += " [" + i.Digest[:min(12, len(i.Digest))] + "]"
		}
		out = append(out, line+" ("+why+")")
	}
	for k := range s.Known {
		if strings.HasPrefix(k, host+"|") && !now[k] {
			s.Known[k] = false
		}
	}
	if !met {
		out = append(out, fmt.Sprintf("FIRST LOOK %s: %d items, %d not approved", host, len(now), undecided))
	}
	s.Missed[host], s.LastOK[host], s.Items[host] = 0, at, items
	sort.Strings(out)
	return out
}
