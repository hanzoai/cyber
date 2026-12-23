package scan

import (
	"strings"
	"testing"
)

// The Windows collector is PowerShell and cannot run here, so what is checked is the
// contract between the two: the exact lines it writes, ended the way PowerShell ends
// them, judged the way a Windows host should be judged.

const winOut = "host\tWindows\t10.0.20348\tAMD64\r\n" +
	"gap\troot\tnot elevated: other users' processes and files are partly unseen\r\n" +
	"gap\tregistry\tservice configuration lives in the registry and is not hashed; the service binary is\r\n" +
	"proc\t4\tNT AUTHORITY\\SYSTEM\tC:\\Windows\\System32\\svchost.exe\t-\t-\t8192\r\n" +
	"proc\t900\tCONTOSO\\z\tC:\\Tools\\agent.exe\t-\t-\t4096\r\n" +
	"proc\t901\tCONTOSO\\z\tC:\\Tools\\vendor.exe\t-\t-\t2048\r\n" +
	"listen\ttcp\t0.0.0.0:445\t4\r\n" +
	"listen\ttcp\t127.0.0.1:5985\t900\r\n" +
	"listen\ttcp\t[::1]:5986\t900\r\n" +
	"unit\tservice\tW32Time\tC:\\Windows\\System32\\svchost.exe\t\tC:\\Windows\\System32\\svchost.exe\tRunning\t\r\n" +
	"unit\tservice\tAgent\tC:\\Tools\\agent.exe\t\tC:\\Tools\\agent.exe\tRunning\t\r\n" +
	"bad\tunit\tStoppedAuto\r\n" +
	"file\tC:\\Windows\\System32\\svchost.exe\taaaa\tmicrosoft\tok\r\n" +
	"file\tC:\\Tools\\agent.exe\tbbbb\tpublisher:Contoso Ltd\tok\r\n" +
	"file\tC:\\Tools\\vendor.exe\tcccc\tpublisher:Acme Inc\tok\r\n" +
	"use\tcpu\t12\t100\r\n" +
	"end\tok\r\n"

func winHost(t *testing.T, k Known) Host {
	t.Helper()
	h, err := Read("win", []byte(winOut), k)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if h.OS != "Windows" {
		t.Fatalf("OS = %q, want Windows", h.OS)
	}
	return h
}

func find(t *testing.T, h Host, kind, contains string) Item {
	t.Helper()
	for _, i := range h.Items {
		if i.Kind == kind && strings.Contains(i.Name, contains) {
			return i
		}
	}
	t.Fatalf("no %s item containing %q in %d items", kind, contains, len(h.Items))
	return Item{}
}

// A carriage return must not reach a field: a digest with one in it matches nothing ever
// again, and every item silently becomes new on the next look.
func TestWindowsCarriageReturnIsNotAField(t *testing.T) {
	h := winHost(t, Known{})
	for _, i := range h.Items {
		if strings.ContainsAny(i.Name+i.Digest+i.Evidence+i.Origin, "\r") {
			t.Fatalf("carriage return survived in %+v", i)
		}
	}
	if d := find(t, h, "file", "svchost.exe").Digest; d != "aaaa" {
		t.Fatalf("digest = %q, want aaaa", d)
	}
}

// What Microsoft signed is the operating system's, the same way Apple's signature is.
func TestWindowsMicrosoftSignatureIsTheOS(t *testing.T) {
	h := winHost(t, Known{})
	if got := find(t, h, "file", "svchost.exe"); got.Origin != OS {
		t.Fatalf("origin = %q (%s), want %q", got.Origin, got.Evidence, OS)
	}
}

// Another publisher's signature is not an approval. Being signed says who made it, not
// that anybody decided to run it.
func TestWindowsOtherPublisherIsUnexplainedUntilApproved(t *testing.T) {
	h := winHost(t, Known{})
	got := find(t, h, "file", "agent.exe")
	if got.Origin != Unexplained {
		t.Fatalf("origin = %q, want %q", got.Origin, Unexplained)
	}

	ok := Known{Approved: []Approval{{
		Name: "agent", Publisher: "Contoso Ltd", By: "z", Why: "the fleet agent we deploy",
	}}}
	got = find(t, winHost(t, ok), "file", "agent.exe")
	if got.Origin != Vendor {
		t.Fatalf("after approval origin = %q (%s), want %q", got.Origin, got.Evidence, Vendor)
	}
	// Approving one publisher must not approve another.
	if other := find(t, winHost(t, ok), "file", "vendor.exe"); other.Origin != Unexplained {
		t.Fatalf("unrelated publisher got %q, want %q", other.Origin, Unexplained)
	}
}

// A service has no unit file, so it is judged by the binary it runs.
func TestWindowsServiceIsJudgedByItsBinary(t *testing.T) {
	h := winHost(t, Known{})
	if got := find(t, h, "unit", "W32Time"); got.Origin != OS {
		t.Fatalf("W32Time origin = %q (%s), want %q", got.Origin, got.Evidence, OS)
	}
	if got := find(t, h, "unit", "Agent"); got.Origin != Unexplained {
		t.Fatalf("Agent origin = %q, want %q", got.Origin, Unexplained)
	}
}

// Loopback answers only this host; 0.0.0.0 answers everyone. An IPv6 loopback is written
// [::1] so it reads as loopback and not as an address the world can reach.
func TestWindowsExposedListeners(t *testing.T) {
	h := winHost(t, Known{})
	for _, c := range []struct {
		addr string
		want bool
	}{{"0.0.0.0:445", true}, {"127.0.0.1:5985", false}, {"[::1]:5986", false}} {
		got := find(t, h, "listener", c.addr)
		if got.Exposed() != c.want {
			t.Fatalf("%s exposed = %v, want %v (name %q)", c.addr, got.Exposed(), c.want, got.Name)
		}
	}
}

// What the run could not see is said out loud, and a service that should be running and
// is not is reported rather than passed over.
func TestWindowsGapsAndFailures(t *testing.T) {
	h := winHost(t, Known{})
	if len(h.Gaps) != 2 {
		t.Fatalf("gaps = %v, want 2", h.Gaps)
	}
	if len(h.Failed) != 1 || h.Failed[0] != "StoppedAuto" {
		t.Fatalf("failed = %v, want [StoppedAuto]", h.Failed)
	}
}

// A run that stopped early is an error, not a host with fewer things on it: the whole
// point is that a missing item means something.
func TestWindowsUnfinishedRunIsAnError(t *testing.T) {
	cut := winOut[:strings.Index(winOut, "end\tok")]
	if _, err := Read("win", []byte(cut), Known{}); err == nil {
		t.Fatal("a collector that did not finish was accepted")
	}
}

// The watcher writes the same four fields, ended the same way.
func TestWindowsWatchOutput(t *testing.T) {
	out := "item\tadmin\tCONTOSO\\z in Administrators\t\r\n" +
		"item\tlistener\t0.0.0.0:3389 TermService\t\r\n" +
		"item\tunit\tservice Agent C:\\Tools\\agent.exe\tbbbb\r\n" +
		"end\tok\r\n"
	items, err := ReadWatch("win", []byte(out))
	if err != nil {
		t.Fatalf("ReadWatch: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3", len(items))
	}
	if items[2].Digest != "bbbb" {
		t.Fatalf("digest = %q, want bbbb (a carriage return reached the field)", items[2].Digest)
	}
}

// Both scripts must actually be embedded, and must be the right language: a POSIX
// collector sent to PowerShell produces a host full of nothing, scanned successfully.
func TestWindowsScriptsAreEmbedded(t *testing.T) {
	if c := string(WindowsCollector()); !strings.Contains(c, "Get-AuthenticodeSignature") {
		t.Fatal("the Windows collector is not PowerShell")
	}
	if w := string(WindowsWatcher()); !strings.Contains(w, "Get-NetTCPConnection") {
		t.Fatal("the Windows watcher is not PowerShell")
	}
	if strings.Contains(string(Collector()), "Get-AuthenticodeSignature") {
		t.Fatal("the POSIX collector is PowerShell")
	}
}
