package scan

import (
	"strings"
	"testing"
)

var (
	good = strings.Repeat("a", 64)
	ours = strings.Repeat("b", 64)
	tool = strings.Repeat("c", 64)
	odd  = strings.Repeat("d", 64)
)

func host(t *testing.T, k Known, rows ...string) map[string]Item {
	t.Helper()
	h, err := Read("h", []byte("host\tLinux\t6\tx\n"+strings.Join(rows, "\n")+"\nend\tok\n"), k)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Item{}
	for _, i := range h.Items {
		out[i.Kind+" "+i.Name] = i
	}
	return out
}

func TestAnOriginNeedsItsEvidence(t *testing.T) {
	k := Known{Pins: map[string]Pin{ours: {Where: "repo:lock", Published: "in release v1"}, odd: {Where: "repo:lock"}},
		Approved: []Approval{{Name: "tool", SHA256: tool, By: "ana", Why: "used daily"}, {Name: "nobody's", SHA256: strings.Repeat("e", 64)}, {Name: "team", Team: "T1", By: "ana", Why: "browser"}}}
	for _, c := range []struct{ name, row, want string }{
		{"a package file that matches", "file\t/usr/bin/ls\t" + good + "\tdpkg:coreutils\tok", OS},
		{"a package file that was changed", "file\t/usr/bin/ls\t" + good + "\tdpkg:coreutils\tbad", Unexplained},
		{"a package file with no recorded hash", "file\t/etc/x\t" + good + "\tdpkg:x\tunlisted", Unexplained},
		{"signed by Apple", "file\t/x\t" + good + "\tapple\tok", OS},
		{"pinned and published", "file\t/opt/a\t" + ours + "\t\t", Declared},
		{"pinned, never shown to be published", "file\t/opt/a\t" + odd + "\t\t", Unexplained},
		{"approved by hash", "file\t/opt/t\t" + tool + "\t\t", Vendor},
		{"an approval nobody signed", "file\t/opt/t\t" + strings.Repeat("e", 64) + "\t\t", Unexplained},
		{"approved team", "file\t/Applications/B\t" + good + "\tteam:T1\tok", Vendor},
		{"approved team, broken signature", "file\t/Applications/B\t" + good + "\tteam:T1\tbad", Unexplained},
		{"another team", "file\t/Applications/B\t" + good + "\tteam:T2\tok", Unexplained},
		{"nothing known", "file\t/tmp/x\t" + good + "\t\t", Unexplained},
		{"deleted while running", "file\t/tmp/x (deleted)\t\t\tdeleted", Unexplained},
	} {
		for _, i := range host(t, k, c.row) {
			if i.Origin != c.want || i.Evidence == "" {
				t.Errorf("%s: %s (%s), want %s", c.name, i.Origin, i.Evidence, c.want)
			}
		}
	}
}

func TestAServiceIsNoBetterThanItsProgram(t *testing.T) {
	k := Known{Units: map[string][]string{"a.service": {ours}}}
	sh, bad := "file\t/usr/bin/sh\t"+good+"\tdpkg:dash\tok", "file\t/opt/evil\t"+odd+"\t\t"
	frag := "file\t/etc/systemd/system/a.service\t" + ours + "\t\t"
	unit := func(hash, exe, drop string) string {
		return "unit\tsystem\ta.service\t/etc/systemd/system/a.service\t" + hash + "\t" + exe + "\tactive\t" + drop
	}
	for name, c := range map[string]struct {
		unit, want string
	}{
		"declared file, package program": {unit(ours, "/usr/bin/sh", ""), Declared},
		"declared file, unknown program": {unit(ours, "/opt/evil", ""), Unexplained},
		"edited file":                    {unit(odd, "/usr/bin/sh", ""), Unexplained},
		"a drop-in":                      {unit(ours, "/usr/bin/sh", "/etc/x.conf"), Unexplained},
	} {
		if got := host(t, k, sh, bad, frag, c.unit)["unit system a.service"]; got.Origin != c.want {
			t.Errorf("%s: %s (%s), want %s", name, got.Origin, got.Evidence, c.want)
		}
	}
}

func TestAListenerIsItsProcess(t *testing.T) {
	k := Known{Containers: map[string]Item{ours: {Name: "n/web r/web", Digest: ours, Origin: Declared, Evidence: "pinned"}}}
	got := host(t, k, "proc\t12\troot\t/app\t"+ours+"\t-\t1", "listen\ttcp\t0.0.0.0:81\t12", "file\t/usr/sbin/sshd\t"+good+"\tdpkg:openssh-server\tok", "proc\t10\troot\t/usr/sbin/sshd\t-\t-\t1", "proc\t11\troot\t/app\t"+good+"\t-\t1",
		"listen\ttcp\t0.0.0.0:22\t10", "listen\ttcp\t0.0.0.0:80\t11", "listen\ttcp\t127.0.0.1:99\t?")
	if i := got["listener tcp 0.0.0.0:22 /usr/sbin/sshd"]; i.Origin != OS || !i.Exposed() {
		t.Errorf("%+v", i)
	}
	if i := got["listener tcp 0.0.0.0:81 n/web r/web"]; i.Origin != Declared || i.Digest != ours {
		t.Errorf("%+v", i)
	}
	if i := got["listener tcp 0.0.0.0:80 a container"]; i.Origin != Unexplained || !strings.Contains(i.Evidence, "container") {
		t.Errorf("%+v", i)
	}
	if i := got["listener tcp 127.0.0.1:99"]; i.Origin != Unexplained || i.Exposed() {
		t.Errorf("%+v", i)
	}
}

func TestARunThatStoppedIsNotAResult(t *testing.T) {
	if _, err := Read("h", []byte("host\tLinux\nfile\t/x\t\t\t\n"), Known{}); err == nil {
		t.Error("half a run was accepted")
	}
}

func TestImagesNeedAPinAndARegistry(t *testing.T) {
	k := Known{Pins: map[string]Pin{ours: {Where: "lock", Published: "the registry has it"}, odd: {Where: "lock"}}}
	for id, want := range map[string]string{"r/a@sha256:" + ours: Declared, "r/a@sha256:" + odd: Unexplained, "r/a@sha256:" + good: Unexplained, "": Unexplained} {
		if got := k.Images([]Container{{Namespace: "n", Name: "c", ImageID: id}}); got[0].Origin != want {
			t.Errorf("%q: %+v", id, got[0])
		}
	}
}

func TestThePercentageIsNeverRoundedUp(t *testing.T) {
	if p := (Share{999, 1000}).Percent(); p != 99 {
		t.Errorf("%d", p)
	}
	if p := (Share{0, 0}).Percent(); p != 0 {
		t.Errorf("nothing seen reads as %d%%", p)
	}
}

func TestHowItWasBuiltIsNotWhereItCameFrom(t *testing.T) {
	k := Known{Builds: map[string]Build{odd: {"release", "same file as r v1"}}}
	if i := host(t, k, "file\t/opt/a\t"+odd+"\t\t")["file /opt/a"]; i.Origin != Unexplained || i.Build != "release" || !strings.Contains(i.Evidence, "r v1") {
		t.Errorf("%+v", i)
	}
}
