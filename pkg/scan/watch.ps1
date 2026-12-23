# The few facts that show an intrusion on a Windows host, read in seconds. Read-only, no
# command lines, no secrets. Writes "item<TAB>kind<TAB>name<TAB>digest", the same shape
# watch.sh writes.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Put { param([string]$kind, [string]$name, [string]$digest = '')
  if (-not $name) { return }
  [Console]::Out.Write(('item', ($kind -replace "[`t`r`n]", ' '), ($name -replace "[`t`r`n]", ' '), ($digest -replace "[`t`r`n]", ' ')) -join "`t")
  [Console]::Out.Write("`n") }

function Sum([string]$p) {
  if (-not $p) { return '' }
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return '' }
  $h = Get-FileHash -LiteralPath $p -Algorithm SHA256
  if ($h) { return $h.Hash.ToLower() }
  return '' }

function ExePath([string]$cmd) {
  if (-not $cmd) { return '' }
  $c = $cmd.Trim()
  if ($c.StartsWith('"')) { $i = $c.IndexOf('"', 1); if ($i -gt 0) { return $c.Substring(1, $i - 1) } }
  $m = [regex]::Match($c, '^(.*?\.exe)(\s|$)', 'IgnoreCase')
  if ($m.Success) { return $m.Groups[1].Value }
  return ($c -split '\s+')[0] }

function Addr([string]$a, $port) { if ($a -match ':') { return "[$a]:$port" } return "${a}:${port}" }

# ---------------------------------------------------------------- who may act as administrator
foreach ($m in (Get-LocalGroupMember -Group 'Administrators')) { Put admin "$($m.Name) in Administrators" }

# ---------------------------------------------------------------- keys that let someone in
$keyFiles = @(Join-Path $env:ProgramData 'ssh\administrators_authorized_keys')
foreach ($u in (Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory)) {
  $keyFiles += (Join-Path $u.FullName '.ssh\authorized_keys')
}
foreach ($f in $keyFiles) {
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
  foreach ($line in (Get-Content -LiteralPath $f)) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    # The key's own bytes name it; the comment at the end is a label, not an identity.
    $parts = $t -split '\s+'
    if ($parts.Count -lt 2) { continue }
    $fp = ''
    try {
      $sha = [Security.Cryptography.SHA256]::Create()
      $fp = 'SHA256:' + [Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String($parts[1]))).TrimEnd('=')
    } catch { continue }
    $label = ''
    if ($parts.Count -ge 3) { $label = $parts[2] }
    Put ssh-key "$f $fp $label ($($parts[0]))"
  }
}

# ---------------------------------------------------------------- how the host may be reached
$sshd = Join-Path $env:ProgramData 'ssh\sshd_config'
if (Test-Path -LiteralPath $sshd -PathType Leaf) {
  foreach ($line in (Get-Content -LiteralPath $sshd)) {
    if ($line -match '^\s*(AuthorizedKeysFile|AuthorizedKeysCommand|Port|PermitRootLogin|PasswordAuthentication|ListenAddress)\s+(.+)$') {
      Put sshd ("$($Matches[1]) $($Matches[2])".Trim())
    }
  }
}

# ---------------------------------------------------------------- what runs on its own
foreach ($s in (Get-CimInstance Win32_Service)) {
  if ($s.StartMode -eq 'Disabled') { continue }
  $exe = ExePath $s.PathName
  Put unit "service $($s.Name) $exe" (Sum $exe)
}
foreach ($t in (Get-ScheduledTask)) {
  if ($t.State -eq 'Disabled') { continue }
  foreach ($a in $t.Actions) {
    $exe = ExePath $a.Execute
    if (-not $exe) { continue }
    Put cron "task $($t.TaskPath)$($t.TaskName) $exe" (Sum $exe)
  }
}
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
    Put startup "$k\$($v.Name) $exe" (Sum $exe)
  }
}
foreach ($d in @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'),
                 (Join-Path $env:AppData 'Microsoft\Windows\Start Menu\Programs\Startup'))) {
  foreach ($f in (Get-ChildItem -LiteralPath $d -File)) { Put startup $f.FullName (Sum $f.FullName) }
}

# ---------------------------------------------------------------- what answers from outside
foreach ($c in (Get-NetTCPConnection -State Listen)) {
  $a = $c.LocalAddress
  if ($a -eq '127.0.0.1' -or $a -eq '::1') { continue }
  $who = '?'
  $p = Get-Process -Id $c.OwningProcess
  if ($p) { $who = $p.ProcessName }
  $port = $c.LocalPort
  if ($port -ge 49152) { $port = 'high' }
  Put listener "$(Addr $a $port) $who"
}
foreach ($c in (Get-NetTCPConnection -State Established)) {
  if ($c.RemotePort -ne 22 -and $c.RemotePort -ne 2222 -and $c.RemotePort -ne 22222) { continue }
  if ($c.LocalPort -eq 22) { continue }
  $who = '?'
  $p = Get-Process -Id $c.OwningProcess
  if ($p) { $who = $p.ProcessName }
  Put ssh-out "$who to $(Addr $c.RemoteAddress $c.RemotePort)"
}

# ---------------------------------------------------------------- ways out that bypass the edge
foreach ($n in @('cloudflared', 'ngrok')) {
  if (Get-Process -Name $n) { Put tunnel "$n is running" }
}

[Console]::Out.Write("end`tok`n")
