package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Windows scripts cannot be run end to end anywhere but Windows, but most of what can
// go wrong in them is not Windows-specific: a syntax error, a command line that leaks its
// arguments, an address that stops reading as a loopback, or a field separator that a
// hostile name can forge. pwsh runs on every platform, so those are checked wherever it is
// installed and skipped where it is not.

func pwsh(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed; install PowerShell to check the Windows scripts")
	}
	return p
}

func runPS(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	f := filepath.Join(dir, "check.ps1")
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(pwsh(t), "-NoProfile", "-NonInteractive", "-File", f, dir)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	return string(out)
}

// load defines the named functions out of the shipped script, so what is tested is the
// text that ships and not a copy of it that can drift. $Dir is this package's directory,
// which is where go test already runs.
// Source returns the named functions' own text; the caller dot-sources it at script scope,
// because dot-sourcing inside a function would define them only in that function.
const load = `
param([string]$Dir)
function Source([string]$file, [string[]]$names) {
  $errors = $null; $tokens = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile("$Dir/$file", [ref]$tokens, [ref]$errors)
  if ($errors -and $errors.Count -gt 0) { throw "$file does not parse" }
  $out = ''
  foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    if ($names -contains $f.Name) { $out += $f.Extent.Text + "` + "`n" + `" }
  }
  return $out
}
`

// A script that does not parse cannot be found out by reading it carefully; it is found
// out when a host answers nothing and looks clean.
func TestPowerShellScriptsParse(t *testing.T) {
	out := runPS(t, load+`
foreach ($f in @('collect.ps1','watch.ps1')) {
  $errors = $null; $tokens = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile("$Dir/$f", [ref]$tokens, [ref]$errors)
  if ($errors -and $errors.Count -gt 0) {
    foreach ($e in $errors) { Write-Output ("BAD {0} line {1}: {2}" -f $f, $e.Extent.StartLineNumber, $e.Message) }
  } else { Write-Output "OK $f" }
}
`)
	for _, f := range []string{"collect.ps1", "watch.ps1"} {
		if !strings.Contains(out, "OK "+f) {
			t.Fatalf("%s did not parse:\n%s", f, out)
		}
	}
}

// Only the program is taken out of a command line. An argument can be a credential, and a
// collector that prints one has turned an inventory into a breach.
func TestPowerShellExePathKeepsArgumentsOut(t *testing.T) {
	out := runPS(t, load+`
. ([scriptblock]::Create((Source 'collect.ps1' @('ExePath'))))
foreach ($c in @(
  @('"C:\Program Files\Acme\agent.exe" --flag x', 'C:\Program Files\Acme\agent.exe'),
  @('C:\Windows\System32\svchost.exe -k netsvcs',  'C:\Windows\System32\svchost.exe'),
  @('C:\tool\run.exe',                             'C:\tool\run.exe'),
  @('   C:\a\b.exe  -v',                           'C:\a\b.exe'),
  @('C:\a.exe --password hunter2 --token abc123',  'C:\a.exe'),
  @('"C:\Program Files\a.exe" -p "s3cr3t"',        'C:\Program Files\a.exe'),
  @('C:\odd\thing -x',                             'C:\odd\thing'),
  @('',                                            ''))) {
  $got = ExePath $c[0]
  if ($got -cne $c[1]) { Write-Output ("BAD [{0}] -> [{1}] want [{2}]" -f $c[0], $got, $c[1]) }
}
Write-Output DONE
`)
	if strings.Contains(out, "BAD") {
		t.Fatalf("ExePath:\n%s", out)
	}
	for _, leak := range []string{"hunter2", "s3cr3t", "abc123", "netsvcs"} {
		if strings.Contains(out, leak) {
			t.Fatalf("an argument reached the output: %q\n%s", leak, out)
		}
	}
}

// Item.Exposed() decides on the written shape of the address, so an IPv6 loopback has to
// come back bracketed or every Windows host reports its own loopback as reachable.
func TestPowerShellAddrMatchesTheJudge(t *testing.T) {
	out := runPS(t, load+`
. ([scriptblock]::Create((Source 'collect.ps1' @('Addr'))))
Write-Output (Addr '0.0.0.0' 445)
Write-Output (Addr '127.0.0.1' 5985)
Write-Output (Addr '::1' 5986)
Write-Output (Addr '2001:db8::1' 22)
`)
	got := strings.Fields(strings.TrimSpace(out))
	want := []string{"0.0.0.0:445", "127.0.0.1:5985", "[::1]:5986", "[2001:db8::1]:22"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got[i], want[i])
		}
	}
	// The same strings, judged the way a real listener would be.
	for _, c := range []struct {
		addr string
		want bool
	}{{got[0], true}, {got[1], false}, {got[2], false}, {got[3], true}} {
		i := Item{Kind: "listener", Name: "tcp " + c.addr + " svchost.exe"}
		if i.Exposed() != c.want {
			t.Fatalf("%s exposed = %v, want %v", c.addr, i.Exposed(), c.want)
		}
	}
}

// A file name is attacker-controlled. If a tab in one became a field separator, a host
// could describe itself however it liked.
func TestPowerShellPutCannotBeForged(t *testing.T) {
	out := runPS(t, load+"\n. ([scriptblock]::Create((Source 'collect.ps1' @('Put'))))\n"+
		"Put file \"C:\\a`tb.exe\" 'deadbeef' \"publisher:Acme`r`nEvil\" 'ok'\n"+
		"Put host Windows \"10.0`t20348\" AMD64\n")

	if strings.Contains(out, "\r") {
		t.Fatalf("a carriage return was written; it would land in the last field:\n%q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("a value broke the line count: got %d lines, want 2:\n%q", len(lines), out)
	}
	if n := len(strings.Split(lines[0], "\t")); n != 5 {
		t.Fatalf("a tab in a file name forged a field: got %d, want 5: %q", n, lines[0])
	}
	if n := len(strings.Split(lines[1], "\t")); n != 4 {
		t.Fatalf("a tab in a value forged a field: got %d, want 4: %q", n, lines[1])
	}
	// What the Go side would then read back must still be one coherent host row.
	if !strings.HasPrefix(lines[1], "host\tWindows\t") {
		t.Fatalf("host row malformed: %q", lines[1])
	}
}
