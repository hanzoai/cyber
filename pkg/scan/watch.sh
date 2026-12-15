# The few facts that show an intrusion, read in seconds. Read-only, no command lines, no
# secrets. "item<TAB>kind<TAB>name<TAB>digest".
export LC_ALL=C PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin:/snap/bin:/opt/homebrew/bin:$HOME/.local/bin
O=$(uname -s); S=; sudo -n true 2>/dev/null && S="sudo -n"
put() { printf 'item\t%s\t%s\t%s\n' "$1" "$2" "$3"; }
if [ $O = Darwin ]; then H="shasum -a 256"; else H=sha256sum; fi
sum() { $S $H "$1" 2>/dev/null | sed 's/^\\//' | cut -c1-64; }
# An IPv6 neighbour changes its address every day: one on a network this host is on is named by the network.
near() { own=$( { ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}'; ifconfig 2>/dev/null | awk '/inet6 [23]/{print $2}'; } | cut -d: -f1-4 | sort -u | tr '\n' ' ')
  awk -F'\t' -v own="$own" 'BEGIN{n=split(own,o," "); for(i=1;i<=n;i++) mine[o[i]]=1} {r=$2; gsub(/[\[\]]/,"",r); split(r,a,":"); p=a[1]":"a[2]":"a[3]":"a[4]; if((p in mine) && a[1]~/^[23]/){q=$2; sub(/.*:/,"",q); $2="this IPv6 network:" q} print $1 "\t" $2}' | sort -u; }
each() { k=$1; shift; for f; do [ -f "$f" ] && [ ! -L "$f" ] && put "$k" "$f" "$(sum "$f")"; done; }

for d in "$HOME" /root /var/root /home/* /Users/*; do for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2" ; do
  $S cat "$f" 2>/dev/null | ssh-keygen -lf - 2>/dev/null | while read -r b fp rest; do put ssh-key "$f $fp $rest" ""; done; done; done | sort -u
$S grep -hiE '^ *(AuthorizedKeysFile|AuthorizedKeysCommand|Port|PermitRootLogin|PasswordAuthentication|ListenAddress) ' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null | while read -r a b; do put sshd "$a $b" ""; done
if [ $O = Darwin ]; then
  for u in $(dscl . -read /Groups/admin GroupMembership 2>/dev/null | cut -d: -f2); do put admin "$u in admin" ""; done
  each unit "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist
  $S lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{n=$9; p=n; sub(/.*:/,"",p); a=n; sub(/:[0-9]+$/,"",a); if(a!="127.0.0.1"&&a!="[::1]") print $1 "\t" a ":" (p>=49152?"high":p)}' | sort -u | while IFS='	' read -r w a; do put listener "$a $w" ""; done
  $S lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR>1{split($9,a,"->"); l=a[1]; r=a[2]; sub(/.*:/,"",l); p=r; sub(/.*:/,"",p); sub(/:[0-9]+$/,"",r); if(l!=22 && (p==22||p==2222||p==22222||$1~/^(ssh|autossh|dropbear)$/)) print $1 "\t" r ":" p}' | near | while IFS='	' read -r w r; do put ssh-out "$w to $r" ""; done
else
  awk -F: '$3==0{print $1}' /etc/passwd | while read -r u; do put admin "$u has uid 0" ""; done
  for g in sudo admin wheel docker lxd; do getent group $g 2>/dev/null | cut -d: -f4 | tr ',' '\n' | while read -r u; do [ -n "$u" ] && put admin "$u in $g" ""; done; done
  for f in $($S sh -c 'find /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /etc/systemd/user /root/.config/systemd/user /home/*/.config/systemd/user -type f \( -name "*.service" -o -name "*.timer" -o -name "*.socket" -o -name "*.path" -o -name "*.conf" \) 2>/dev/null' | grep -vE '/(cri-containerd|run-|snap[.-]|user@|session-|netplan-|mnt-)' | sort -u); do put unit "$f" "$(sum "$f")"; done
  $S ss -Hltnp 2>/dev/null | awk '{n=$4; p=n; sub(/.*:/,"",p); a=n; sub(/:[0-9]+$/,"",a); if(a~/^127\./||a=="[::1]"||a~/%lo$/||a~/ffff:127\./)next; w="?"; if(match($0,/\(\("[^"]+"/))w=substr($0,RSTART+3,RLENGTH-4); print w "\t" a ":" (p>=32768?"high":p)}' | sort -u | while IFS='	' read -r w a; do put listener "$a $w" ""; done
  $S ss -Htnp state established 2>/dev/null | awk '{l=$3; r=$4; sub(/.*:/,"",l); p=r; sub(/.*:/,"",p); sub(/:[0-9]+$/,"",r); gsub(/[\[\]]|::ffff:/,"",r); w="?"; if(match($0,/\(\("[^"]+"/))w=substr($0,RSTART+3,RLENGTH-4); if(l!=22 && (p==22||p==2222||p==22222||w~/^(ssh|autossh|dropbear)$/)) print w "\t" r ":" p}' | near | while IFS='	' read -r w r; do put ssh-out "$w to $r" ""; done
fi
for f in $($S sh -c 'ls /etc/sudoers /etc/sudoers.d/* /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /etc/ld.so.preload /etc/rc.local /root/.bashrc /root/.profile 2>/dev/null') "$HOME/.bashrc" "$HOME/.profile" "$HOME/.zshrc" "$HOME/.zprofile" "$HOME/.zshenv"; do
  case $f in *sudoers*) k=sudoers;; *cron*) k=cron;; *) k=startup;; esac; h=$(sum "$f"); [ -n "$h" ] && put $k "$f" "$h"; done
for f in $($S sh -c 'ls /etc/pam.d/* 2>/dev/null'); do h=$(sum "$f"); [ -n "$h" ] && put startup "$f" "$h"; done
for f in /etc/cloudflared/config.yml "$HOME/.cloudflared/config.yml"; do $S cat "$f" 2>/dev/null | awk '/hostname:/{h=$NF} /service:/{print (h==""?"default":h) " to " $NF; h=""}' | tr -d '"' | while read -r l; do put tunnel "$f $l" ""; done; done
$S pgrep -x cloudflared >/dev/null 2>&1 && put tunnel "cloudflared is running" ""
$S pgrep -x ngrok >/dev/null 2>&1 && put tunnel "ngrok is running" ""
ps -axo comm=,args= 2>/dev/null | awk '$1~/hanzo-mcp$/ && / connect( |$)/{f=1} END{exit !f}' && put bridge "hanzo-mcp connect is running" ""
if [ -n "$PODS" ]; then kubectl get pods -A --field-selector=status.phase!=Succeeded -o go-template='{{range .items}}{{$n:=.metadata.namespace}}{{$r:=.spec.runtimeClassName}}{{$h:=.spec.hostNetwork}}{{$o:=.metadata.name}}{{range .metadata.ownerReferences}}{{$o = .name}}{{end}}{{range .status.containerStatuses}}{{$n}}|{{$o}}|{{.name}}|{{$r}}|{{$h}}|{{.imageID}}{{"\n"}}{{end}}{{end}}' 2>/dev/null | awk -F'|' '$4!="visor"{o=$2; sub(/-[a-z0-9]{8,10}$/,"",o); sub(/-[0-9]{6,}$/,"",o); d=$6; sub(/.*sha256:/,"",d); print "item\tpod\t" $1 "/" o " " $3 ($5=="true"?" on the host network":"") "\t" d}' | sort -u; fi
printf 'end\tok\n'
