# Read-only inventory of one host, as tab-separated facts. Runs as an ordinary user and uses
# `sudo -n` for reads when it is allowed. Command lines are never printed: they can hold secrets.
export LC_ALL=C PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin:/snap/bin:/opt/homebrew/bin:$HOME/.local/bin
O=$(uname -s); S=; if sudo -n true 2>/dev/null; then S="sudo -n"; else echo "gap	root	no passwordless sudo: other users' processes and files are partly unseen"; fi
export S
put() { printf '%s' "$1"; shift; for a; do printf '\t%s' "$a"; done; echo; }
sha() { if [ $O = Darwin ]; then $S shasum -a 256 "$1" 2>/dev/null; else $S sha256sum "$1" 2>/dev/null; fi | sed 's/^\\//' | cut -c1-64; }
put host "$O" "$(uname -r)" "$(uname -m)"

# files: reads paths, answers each one's hash and what the system's own records say of it.
files() {
  if [ $O = Darwin ]; then l=$(cat)
    printf '%s\n' "$l" | grep ' (deleted)$' | while IFS= read -r f; do put file "$f" "" "" deleted; done
    # Each file costs up to two codesign calls and a hash, and a developer's machine has
    # thousands, so they are answered in parallel. One line is written per file, short
    # enough that a pipe keeps it whole.
    printf '%s\n' "$l" | grep -v ' (deleted)$' | tr '\n' '\0' | xargs -0 -P 8 -n 1 sh -c '
      f=$1; [ -f "$f" ] || exit 0; owner=; state=
      if codesign --verify -R="anchor apple" "$f" 2>/dev/null; then owner=apple; state=ok
      else t=$(codesign -dv "$f" 2>&1 | sed -n "s/^TeamIdentifier=//p"); if [ -n "$t" ] && [ "$t" != "not set" ]; then owner=team:$t; codesign --verify "$f" 2>/dev/null && state=ok || state=bad; fi; fi
      printf "file\t%s\t%s\t%s\t%s\n" "$f" "$($S shasum -a 256 "$f" 2>/dev/null | sed "s/^\\\\//" | cut -c1-64)" "$owner" "$state"' _
    return; fi
  # One pass each over the package lists, the packages' md5sums and the files themselves.
  l=$(cat)
  printf '%s\n' "$l" | grep ' (deleted)$' | while IFS= read -r f; do put file "$f" "" "" deleted; done
  l=$(printf '%s\n' "$l" | grep -v ' (deleted)$')
  { printf '%s\n' "$l" | sed 's/^/P /'
    if command -v dpkg >/dev/null; then printf '%s\n' "$l" | awk '{print; if(sub(/^\/usr/,"")) print}' | tr '\n' '\0' | xargs -0 dpkg -S 2>/dev/null | grep -v '^diversion' | sed -nE 's/^([^:, ]+)(:[a-z0-9]+)?(, [^:]+(:[a-z0-9]+)?)*: (.*)$/O \1 \5/p'
      printf '%s\n' "$l" | awk '{sub(/^\//,""); print; if(sub(/^usr\//,"")) print}' > "${TMPDIR:-/tmp}/scan.$$"
      grep -hFf "${TMPDIR:-/tmp}/scan.$$" /var/lib/dpkg/info/*.md5sums 2>/dev/null | sed -nE 's/^([0-9a-f]{32}) +(.*)$/M \1 \/\2/p'; rm -f "${TMPDIR:-/tmp}/scan.$$"; fi
    printf '%s\n' "$l" | tr '\n' '\0' | $S xargs -0 md5sum 2>/dev/null | sed -nE 's/^\\?([0-9a-f]{32})  (.*)$/D \1 \2/p'
    printf '%s\n' "$l" | tr '\n' '\0' | $S xargs -0 sha256sum 2>/dev/null | sed -nE 's/^\\?([0-9a-f]{64})  (.*)$/H \1 \2/p'
  } | awk '{k=$1; if(k=="P"){sub(/^P /,""); n++; path[n]=$0; next} v=$2; sub(/^. [^ ]+ /,""); if(k=="O")own[$0]=v; else if(k=="M")want[$0]=want[$0] " " v; else if(k=="D")md[$0]=v; else if(k=="H")sh[$0]=v}
    END{for(i=1;i<=n;i++){f=path[i]; if(!(f in sh)) continue; u=f; sub(/^\/usr/,"",u); o=(f in own)?own[f]:((u in own)?own[u]:""); w=want[f] want[u]; s=""; if(o!=""){o="dpkg:" o; s=(w=="")?"unlisted":(index(w,md[f])?"ok":"bad")} print "file\t" f "\t" sh[f] "\t" o "\t" s}}'
}

if [ $O = Darwin ]; then
  ps -axo pid=,user=,%cpu=,rss=,comm= | awk '{p=$1;u=$2;c=$3;r=$4; sub(/^ *[0-9]+ +[^ ]+ +[0-9.]+ +[0-9]+ +/,""); print "proc\t" p "\t" u "\t" $0 "\t-\t" c "\t" r}'
  $S lsof -nP -iTCP -sTCP:LISTEN -Fpcn 2>/dev/null | awk '/^p/{p=substr($0,2)} /^n/{n=substr($0,2); print "listen\ttcp\t" n "\t" p}' | sort -u
  $S lsof -nP -iTCP -sTCP:ESTABLISHED -Fpn 2>/dev/null | awk '/^p/{p=substr($0,2)} /->/{n=substr($0,2); split(n,a,"->"); print "conn\t" a[1] "\t" a[2] "\t" p}' | sort -u
  put sealed "$(csrutil authenticated-root status 2>/dev/null | grep -c enabled)"
  for f in "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do [ -f "$f" ] || continue
    x=$(plutil -extract Program raw -o - "$f" 2>/dev/null || plutil -extract ProgramArguments.0 raw -o - "$f" 2>/dev/null)
    put unit launchd "$(basename "$f" .plist)" "$f" "$(sha "$f")" "$x" "$(launchctl list "$(basename "$f" .plist)" >/dev/null 2>&1 && echo loaded || echo not-loaded)"; done
  put use cpu "$(sysctl -n vm.loadavg | awk '{print $2}')" "$(sysctl -n hw.ncpu)"
  put use disk "$(df -k /System/Volumes/Data | awk 'NR==2{print $3"\t"$2}')"
  exes() { ps -axo comm= | grep '^/' | sort -u; }
else
  for d in /proc/[0-9]*; do p=${d#/proc/}; echo $p; done | $S sh -c 'while read p; do x=$(readlink /proc/$p/exe 2>/dev/null) || continue; [ -n "$x" ] || continue
    c=$(sed -nE "s#.*(cri-containerd-|/)([0-9a-f]{64}).*#\2#p" /proc/$p/cgroup 2>/dev/null | head -1); printf "proc\t%s\t%s\t%s\t%s\t-\t%s\n" $p "$(stat -c %U /proc/$p 2>/dev/null)" "$x" "${c:--}" "$(awk "/^VmRSS/{print \$2}" /proc/$p/status 2>/dev/null)"; done'
  $S ss -Hltnup 2>/dev/null | awk '{p="?"; if(match($0,/pid=[0-9]+/)) p=substr($0,RSTART+4,RLENGTH-4); print "listen\t" $1 "\t" $5 "\t" p}' | sort -u
  $S ss -Htnp state established 2>/dev/null | awk '{p="?"; if(match($0,/pid=[0-9]+/)) p=substr($0,RSTART+4,RLENGTH-4); print "conn\t" $3 "\t" $4 "\t" p}' | sort -u
  for s in system user; do a=; [ $s = user ] && a=--user
    systemctl $a list-unit-files --type=service,timer --no-legend --plain 2>/dev/null | awk '$2!="static"&&$2!="masked"&&$2!="alias"&&$1!~/@\./{print $1}' | xargs -r systemctl $a show -p Id,FragmentPath,DropInPaths,ActiveState,ExecStart 2>/dev/null |
      awk -v s=$s 'function out(){if(id!="")print s "\t" id "\t" f "\t" x "\t" st "\t" d; id=f=x=st=d=""} /^$/{out()} /^Id=/{id=substr($0,4)} /^FragmentPath=/{f=substr($0,14)} /^DropInPaths=/{d=substr($0,13)} /^ActiveState=/{st=substr($0,13)} /^ExecStart=/{if(match($0,/path=[^ ;]+/))x=substr($0,RSTART+5,RLENGTH-5)} END{out()}'
  done | sort -u | while IFS='	' read -r s id f x st d; do put unit "$s" "$id" "$f" "$(sha "$f")" "$x" "$st" "$d"; done
  for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && put cron "$f" "$(sha "$f")"; done
  systemctl --failed --no-legend --plain 2>/dev/null | awk '{print "bad\tunit\t" $1}'
  put use cpu "$(cut -d' ' -f1 /proc/loadavg)" "$(nproc)"
  awk '/^MemTotal/{t=$2}/^MemAvailable/{a=$2}END{print "use\tmemory\t" t-a "\t" t}' /proc/meminfo
  put use disk "$(df -k / | awk 'NR==2{print $3"\t"$2}')"
  nvidia-smi --query-gpu=utilization.gpu --format=csv,noheader,nounits 2>/dev/null | awk '$1~/^[0-9]+$/{print "use\tgpu\t" $1 "\t100"}'
  for g in /sys/class/drm/card*/device/gpu_busy_percent; do [ -r "$g" ] && put use gpu "$(cat "$g")" 100; done
  # Executables on this host's own disk: a container's live in its image.
  exes() { for d in /proc/[0-9]*; do echo ${d#/proc/}; done | $S sh -c 'me=$(readlink /proc/1/ns/mnt); while read p; do [ "$(readlink /proc/$p/ns/mnt)" = "$me" ] || grep -q "cri-containerd\|kubepods" /proc/$p/cgroup 2>/dev/null && [ "$(readlink /proc/$p/ns/mnt)" != "$me" ] && continue; readlink /proc/$p/exe; done 2>/dev/null' | grep '^/' | sort -u; }
fi
{ exes; if [ $O = Darwin ]; then for f in "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do [ -f "$f" ] && { plutil -extract Program raw -o - "$f" 2>/dev/null || plutil -extract ProgramArguments.0 raw -o - "$f" 2>/dev/null; }; done
  else for a in "" --user; do systemctl $a list-unit-files --type=service --no-legend --plain 2>/dev/null | awk '$2!="static"&&$2!="masked"&&$2!="alias"&&$1!~/@\./{print $1}' | xargs -r systemctl $a show -p ExecStart,FragmentPath 2>/dev/null | sed -nE 's/^ExecStart=.*path=([^ ;]+).*/\1/p; s/^FragmentPath=(.+)/\1/p'; done; ls /etc/cron.d/* /etc/crontab 2>/dev/null; fi
  for d in "$HOME/.local/bin" "$HOME/.hanzo/bin" /usr/local/bin /usr/local/sbin /opt/*/bin; do [ -d "$d" ] && find "$d" -maxdepth 1 -type f -perm -u+x 2>/dev/null; done; } | sort -u | files
put end ok
