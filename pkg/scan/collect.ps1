# Read-only inventory of one Windows host, as tab-separated facts, in the same shape
# collect.sh writes. Runs as an ordinary user and sees more when elevated. Command lines
# are never printed: a service's PathName holds arguments, and arguments hold secrets, so
# only the executable is taken out of it.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Put { param([Parameter(ValueFromRemainingArguments = $true)][string[]]$f)
  [Console]::Out.Write((($f | ForEach-Object { ($_ -replace "[`t`r`n]", ' ') }) -join "`t") + "`n") }

$os = Get-CimInstance Win32_OperatingSystem
Put host Windows $os.Version $env:PROCESSOR_ARCHITECTURE

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) { Put gap root "not elevated: other users' processes and files are partly unseen" }
# A service is defined in the registry, not in a file. Its binary is hashed and judged; the
# configuration around it is not, and saying so is better than implying it was checked.
Put gap registry "service configuration lives in the registry and is not hashed; the service binary is"

# ExePath takes the program out of a command line and leaves the arguments behind.
function ExePath([string]$cmd) {
  if (-not $cmd) { return '' }
  $c = $cmd.Trim()
  if ($c.StartsWith('"')) { $i = $c.IndexOf('"', 1); if ($i -gt 0) { return $c.Substring(1, $i - 1) } }
  $m = [regex]::Match($c, '^(.*?\.exe)(\s|$)', 'IgnoreCase')
  if ($m.Success) { return $m.Groups[1].Value }
  return ($c -split '\s+')[0]
}

# Addr brackets an IPv6 address, so a loopback reads as [::1] the way the judge expects.
function Addr([string]$a, $port) { if ($a -match ':') { return "[$a]:$port" } return "${a}:${port}" }

$paths = New-Object 'System.Collections.Generic.HashSet[string]'
function Want([string]$p) { if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { [void]$paths.Add($p) } }

# ---------------------------------------------------------------- processes
$procs = Get-CimInstance Win32_Process
foreach ($p in $procs) {
  $exe = $p.ExecutablePath
  if (-not $exe) { continue }
  Want $exe
  $user = 'unknown'
  $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
  if ($o -and $o.User) { $user = "$($o.Domain)\$($o.User)" }
  Put proc $p.ProcessId $user $exe '-' '-' ([string][math]::Round($p.WorkingSetSize / 1024))
}

# ---------------------------------------------------------------- listeners and connections
foreach ($c in (Get-NetTCPConnection -State Listen)) {
  Put listen tcp (Addr $c.LocalAddress $c.LocalPort) $c.OwningProcess
}
foreach ($c in (Get-NetTCPConnection -State Established)) {
  Put conn (Addr $c.LocalAddress $c.LocalPort) (Addr $c.RemoteAddress $c.RemotePort) $c.OwningProcess
}

# ---------------------------------------------------------------- services and scheduled tasks
$svcs = Get-CimInstance Win32_Service
foreach ($s in $svcs) {
  $exe = ExePath $s.PathName
  Want $exe
  # The service's own file is its binary: there is no unit file to hash, as the gap above says.
  Put unit service $s.Name $exe '' $exe $s.State ''
  if ($s.StartMode -eq 'Auto' -and $s.State -ne 'Running') { Put bad unit $s.Name }
}

foreach ($t in (Get-ScheduledTask)) {
  if ($t.State -eq 'Disabled') { continue }
  $name = ($t.TaskPath + $t.TaskName)
  $xml = Join-Path $env:SystemRoot ('System32\Tasks' + $name)
  Want $xml
  foreach ($a in $t.Actions) {
    $exe = ExePath $a.Execute
    if (-not $exe) { continue }
    Want $exe
    Put unit task $name $xml '' $exe $t.State ''
  }
}

# ---------------------------------------------------------------- what starts with the machine
foreach ($k in @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
  $item = Get-ItemProperty -LiteralPath $k
  if (-not $item) { continue }
  foreach ($v in $item.PSObject.Properties) {
    if ($v.Name -like 'PS*') { continue }
    $exe = ExePath ([string]$v.Value)
    if (-not $exe) { continue }
    Want $exe
    Put unit run "$k\$($v.Name)" $exe '' $exe enabled ''
  }
}

# ---------------------------------------------------------------- files, one pass each
$list = @($paths)
if ($list.Count -gt 0) {
  $hash = @{}
  foreach ($h in (Get-FileHash -LiteralPath $list -Algorithm SHA256)) { $hash[$h.Path] = $h.Hash.ToLower() }
  $sign = @{}
  foreach ($s in (Get-AuthenticodeSignature -LiteralPath $list)) { $sign[$s.Path] = $s }
  foreach ($f in $list) {
    $owner = ''; $state = ''
    $s = $sign[$f]
    if ($s -and $s.SignerCertificate) {
      $subject = $s.SignerCertificate.Subject
      if ($subject -match 'O=Microsoft Corporation') { $owner = 'microsoft' }
      else {
        $cn = 'unknown'
        $m = [regex]::Match($subject, 'CN=(?:")?([^",]+)')
        if ($m.Success) { $cn = $m.Groups[1].Value.Trim() }
        $owner = "publisher:$cn"
      }
      switch ($s.Status) {
        'Valid' { $state = 'ok' }
        'HashMismatch' { $state = 'bad' }
        default { $state = 'bad' }
      }
    }
    Put file $f $hash[$f] $owner $state
  }
}

# ---------------------------------------------------------------- what is being used
$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
if ($null -ne $cpu) { Put use cpu ([string]$cpu) 100 }
Put use memory ([string]($os.TotalVisibleMemorySize - $os.FreePhysicalMemory)) ([string]$os.TotalVisibleMemorySize)
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
if ($disk) { Put use disk ([string][math]::Round(($disk.Size - $disk.FreeSpace) / 1024)) ([string][math]::Round($disk.Size / 1024)) }

Put end ok
