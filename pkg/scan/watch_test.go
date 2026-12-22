package scan

import (
	"errors"
	"strings"
	"testing"
)

func look(s *Seen, d Decisions, items ...Item) string {
	return strings.Join(s.Look("h", "t", items, nil, d), "\n")
}

func TestWhatIsNewIsToldOnce(t *testing.T) {
	var s Seen
	none := Standing(nil)
	key := func(n string) Item { return Item{Host: "h", Kind: "ssh-key", Name: n} }
	unit := func(d string) Item {
		return Item{Host: "h", Kind: "unit", Name: "/etc/systemd/system/a.service", Digest: d}
	}
	port := Item{Host: "h", Kind: "listener", Name: "0.0.0.0:1 x"}

	if got := look(&s, none, key("a"), unit(good), port); !strings.Contains(got, "FIRST LOOK h: 3 items, 3 not approved") || strings.Contains(got, "NEW") {
		t.Errorf("first look: %s", got)
	}
	if got := look(&s, none, key("a"), unit(good), port); got != "" {
		t.Errorf("nothing changed: %s", got)
	}
	if got := look(&s, none, key("a"), key("rogue"), unit(good), port); !strings.Contains(got, "NEW h ssh-key: rogue") {
		t.Errorf("a new key: %q", got)
	}
	if got := look(&s, none, key("a"), key("rogue"), unit(odd), port); !strings.Contains(got, "NEW h unit") {
		t.Errorf("a unit whose file changed: %q", got)
	}
	_ = look(&s, none, key("a"), unit(odd))
	if got := look(&s, none, key("a"), key("rogue"), unit(odd), port); !strings.Contains(got, "CAME BACK h ssh-key: rogue") || strings.Contains(got, "listener") {
		t.Errorf("a key that came back: %q", got)
	}
}

func TestDecisionsQuietAndSharpenTheWatch(t *testing.T) {
	a, b := Item{Host: "h", Kind: "unit", Name: "a", Digest: good}, Item{Host: "h", Kind: "unit", Name: "b", Digest: odd}
	d := Standing([]Batch{{By: "ana", Decisions: []Decision{{"h", "unit", "a", good, Approved}, {"h", "unit", "b", odd, Denied}}}})
	var s Seen
	if got := look(&s, d, b); !strings.Contains(got, "DENIED AND PRESENT") {
		t.Errorf("a denied item on the first look: %q", got)
	}
	if got := look(&s, d, a, b); got != "" {
		t.Errorf("an approved item was told: %q", got)
	}
	changed := a
	changed.Digest = ours
	if got := look(&s, d, changed, b); !strings.Contains(got, "another hash") {
		t.Errorf("an approved item that changed: %q", got)
	}
}

func TestSilenceIsToldOnce(t *testing.T) {
	var s Seen
	_ = look(&s, Standing(nil))
	tell := func(err error) string { return strings.Join(s.Look("h", "t2", nil, err, Standing(nil)), "\n") }
	down := errors.New("no answer")
	if got := tell(down); got != "" {
		t.Errorf("one miss: %q", got)
	}
	if got := tell(down); !strings.Contains(got, "SILENT h") || !strings.Contains(got, "Last answer: t") {
		t.Errorf("two misses: %q", got)
	}
	if got := tell(down); got != "" {
		t.Errorf("told again: %q", got)
	}
	if got := tell(nil); !strings.Contains(got, "BACK h") {
		t.Errorf("back: %q", got)
	}
}

func TestACutShortCheckIsNotAnEmptyHost(t *testing.T) {
	if _, err := ReadWatch("h", []byte("item\tssh-key\tk\t\n")); err == nil {
		t.Error("accepted")
	}
	got, err := ReadWatch("h", []byte("item\tssh-key\tk\t\nitem\tbroken\nend\tok\n"))
	if err != nil || len(got) != 1 {
		t.Errorf("%+v %v", got, err)
	}
}
