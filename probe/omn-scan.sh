#!/usr/bin/env bash
# =============================================================================
#  OMN Server Monitor — scan (read-only)
#  Run by the dashboard once a day (all sections) and for the AI chat (only the
#  sections a question needs: omn-scan.sh --only mem,cpunow). It changes nothing
#  and installs nothing; the dashboard runs it at the lowest CPU and disk priority
#  (nice 19, ionice idle) under a time limit. When the server is busy the heavy
#  sections (folder sizes, file searches, logs, package cache) are skipped.
#
#  Output: sections "@@NAME", then tab-separated lines. Every list is capped.
# =============================================================================
set -u
export LC_ALL=C
ONLY=""
[ "${1:-}" = "--only" ] && ONLY=",${2:-},"
want() { [ -z "$ONLY" ] || [[ "$ONLY" == *",$1,"* ]]; }
T() { if command -v timeout >/dev/null 2>&1; then timeout -k 5 "$@"; else shift; "$@"; fi; }

cores=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo)
read -r l1 _ < /proc/loadavg
BUSY=false
awk -v l="$l1" -v c="$cores" 'BEGIN{exit !(l > c * 0.8)}' && BUSY=true
# heavy sections wait for a quiet moment: the scan must never add to a peak
heavy() { want "$1" && { [ "$BUSY" = false ] || { echo "@@BUSY"; printf '%s\t%s\t%s\n' "$1" "$l1" "$cores"; return 1; }; }; }
SEARCH=""; for d in /var/log /var/lib /var/www /var/backups /home /opt /srv /tmp /root /usr/local; do [ -d "$d" ] && SEARCH="$SEARCH $d"; done

if want info; then
  echo "@@INFO"
  printf 'cores\t%s\nload1\t%s\n' "$cores" "$l1"
  awk '/^MemTotal:/{print "mem_kb\t"$2} /^MemAvailable:/{print "mem_avail_kb\t"$2} /^SwapTotal:/{print "swap_kb\t"$2} /^SwapFree:/{print "swap_free_kb\t"$2}' /proc/meminfo
  printf 'uptime_s\t%s\n' "$(cut -d. -f1 /proc/uptime)"
  printf 'os\t%s\n' "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-$(uname -s)}")"
  printf 'kernel\t%s\n' "$(uname -r)"
  printf 'root\t%s\n' "$([ "$(id -u)" -eq 0 ] && echo yes || echo no)"
  [ -f /var/run/reboot-required ] && printf 'reboot_required\tyes\n'
fi

if want mem; then   # memory by program (all its processes together): RSS KB, process count, name
  echo "@@MEM"
  ps -eo comm=,rss= 2>/dev/null | awk '{s[$1]+=$2; n[$1]++} END{for (k in s) print s[k] "\t" n[k] "\t" k}' | sort -rn | head -12
fi

if want cpunow; then  # CPU right now: a 1-second sample (top's second round); the summary line has iowait / steal
  echo "@@CPUNOW"
  T 10 top -b -n 2 -d 1 -w 512 2>/dev/null | awk '/^top -/{n++} n==2 && /^%Cpu/{print "summary\t" $0} n==2 && /^ *[0-9]+ /{print $1 "\t" $2 "\t" $9 "\t" $10 "\t" $12}' \
    | awk -F'\t' '$1=="summary" || $3+0 >= 0.5' | head -13
fi

if want ports; then  # proto, local address:port, process (process names need root)
  echo "@@PORTS"
  T 20 ss -H -tulnp 2>/dev/null | awk '{p=""; for(i=7;i<=NF;i++) p=p $i " "; print $1 "\t" $5 "\t" p}' | head -100
fi

if want net; then    # connections by state, and the remote addresses with most open connections
  echo "@@NET"
  T 20 ss -Htan 2>/dev/null | awk '{c[$1]++} END{for (k in c) print "state\t" k "\t" c[k]}'
  T 20 ss -Htn state established 2>/dev/null | awk '{print $4}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' | sort | uniq -c | sort -rn | head -10 | awk '{print "peer\t" $2 "\t" $1}'
fi

if want fw; then
  echo "@@FW"
  if command -v ufw >/dev/null 2>&1; then printf 'ufw\t%s\n' "$(T 10 ufw status 2>/dev/null | head -1 | sed 's/Status: //')"; fi
  if command -v firewall-cmd >/dev/null 2>&1; then printf 'firewalld\t%s\n' "$(T 10 firewall-cmd --state 2>/dev/null)"; fi
  if command -v nft >/dev/null 2>&1; then printf 'nft_rules\t%s\n' "$(T 10 nft list ruleset 2>/dev/null | grep -cE '^\s+(ip|tcp|udp|ct|iif|meta|counter|accept|drop|reject)')"; fi
  if command -v iptables >/dev/null 2>&1; then printf 'iptables_rules\t%s\n' "$(T 10 iptables -S 2>/dev/null | grep -c '^-A')"; fi
fi

if want sshd; then
  echo "@@SSHD"
  T 10 sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|port|maxauthtries|permitemptypasswords|x11forwarding) ' | awk '{print $1 "\t" $2}'
fi

if heavy auth; then  # failed SSH logins in the last 24 hours, and the addresses trying most
  echo "@@AUTH"
  {
    if command -v journalctl >/dev/null 2>&1; then T 60 journalctl -q --no-pager --since "-24h" _COMM=sshd 2>/dev/null
    elif [ -r /var/log/auth.log ]; then T 60 tail -n 200000 /var/log/auth.log
    elif [ -r /var/log/secure ]; then T 60 tail -n 200000 /var/log/secure; fi
  } | grep -E 'Failed password|Invalid user|authentication failure' | grep -oE 'from [0-9a-fA-F.:]+' | awk '{print $2}' \
    | sort | uniq -c | sort -rn | awk 'NR<=5{print "ip\t"$2"\t"$1} {t+=$1} END{print "total\t" t+0}'
fi

if heavy upd; then   # from the package cache only: nothing is downloaded
  echo "@@UPD"
  if command -v apt-get >/dev/null 2>&1; then
    T 60 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | awk '/^Inst /{n++; if (/-security/) s++} END{print "apt\t" n+0 "\t" s+0}'
  elif command -v dnf >/dev/null 2>&1; then
    printf 'dnf\t%s\t%s\n' "$(T 60 dnf -q -C check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]')" "$(T 60 dnf -q -C updateinfo list --security 2>/dev/null | wc -l)"
  elif command -v yum >/dev/null 2>&1; then
    printf 'yum\t%s\t%s\n' "$(T 60 yum -q -C check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]')" "$(T 60 yum -q -C updateinfo list security 2>/dev/null | wc -l)"
  fi
fi

if want cert; then   # certificates of the sites that are switched on: file, expiry (unix s), subject, the site configs using it
  echo "@@CERT"
  # only the configuration the web server loads: Apache / nginx sites-enabled (symlinks followed: -R), and on RHEL-type
  # systems /etc/httpd/conf.d/*.conf and /etc/nginx/conf.d/*.conf. sites-available and disabled copies are not read.
  confs=""
  for d in /etc/apache2/sites-enabled /etc/nginx/sites-enabled; do [ -d "$d" ] && confs="$confs $d"; done
  for d in /etc/httpd/conf.d /etc/nginx/conf.d; do [ -d "$d" ] && confs="$confs $d/*.conf"; done
  # shellcheck disable=SC2086
  [ -n "$confs" ] && grep -RHE '^[[:space:]]*(SSLCertificateFile|ssl_certificate)[[:space:]]+' $confs 2>/dev/null \
    | awk '{i=index($0, ":"); site=substr($0, 1, i-1); sub(/.*\//, "", site); l=substr($0, i+1)
            sub(/^[[:space:]]*[A-Za-z_]+[[:space:]]+/, "", l); gsub(/[";]/, "", l); sub(/[[:space:]].*/, "", l); print l "\t" site}' \
    | sort -u | awk -F'\t' '{s[$1] = ($1 in s) ? s[$1] "," $2 : $2} END{for (c in s) print c "\t" s[c]}' | head -30 \
    | while IFS=$'\t' read -r f sites; do
      [ -r "$f" ] || continue
      end=$(openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2)
      [ -n "$end" ] || continue
      printf '%s\t%s\t%s\t%s\n' "$f" "$(date -d "$end" +%s 2>/dev/null)" "$(openssl x509 -subject -noout -in "$f" 2>/dev/null | sed 's/^subject= *//' | cut -c1-120)" "$sites"
    done
fi

if want users; then
  echo "@@USERS"
  awk -F: '$3==0 && $1!="root"{print "uid0\t"$1}' /etc/passwd
  for g in sudo wheel admin; do m=$(getent group "$g" 2>/dev/null | cut -d: -f4); [ -n "$m" ] && printf 'group\t%s\t%s\n' "$g" "$m"; done
fi

# processes: %CPU is the average over each process's whole life (CPU time / time running), memory = RSS
if want topcpu; then
  echo "@@TOPCPU"
  ps -eo pid=,user=,pcpu=,rss=,etimes=,comm= --sort=-pcpu 2>/dev/null | head -14 | awk '{print $1"\t"$2"\t"$3"\t"$4"\t"$5"\t"$6}'
fi
if want topmem; then
  echo "@@TOPMEM"
  ps -eo pid=,user=,pcpu=,rss=,etimes=,comm= --sort=-rss 2>/dev/null | head -10 | awk '{print $1"\t"$2"\t"$3"\t"$4"\t"$5"\t"$6}'
fi

if want failed; then  # systemd units that failed
  echo "@@FAILED"
  command -v systemctl >/dev/null 2>&1 && T 10 systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | head -20
fi

if want df; then      # mount, type, size KB, used KB, inode use %
  echo "@@DF"
  df -PkT -x tmpfs -x devtmpfs -x squashfs -x overlay -x fuse.snapfuse -x 9p -x rootfs -x efivarfs 2>/dev/null | awk 'NR>1{print $7"\t"$2"\t"$3"\t"$4}' | while IFS=$'\t' read -r m t s u; do
    printf '%s\t%s\t%s\t%s\t%s\n' "$m" "$t" "$s" "$u" "$(df -Pi "$m" 2>/dev/null | awk 'NR==2{print $5+0}')"
  done | head -20
fi

if heavy du; then     # size (KB) of the folders that usually grow, one level deep
  echo "@@DU"
  # shellcheck disable=SC2086
  [ -n "$SEARCH" ] && T 120 du -x -k -d 1 $SEARCH 2>/dev/null | sort -rn | head -30 | awk '{print $1"\t"$2}'
fi

if heavy big; then    # files over 200 MB: size KB, modified (unix s), path
  echo "@@BIG"
  # shellcheck disable=SC2086
  [ -n "$SEARCH" ] && T 90 find $SEARCH -xdev -type f -size +200M -printf '%k\t%T@\t%p\n' 2>/dev/null | sort -rn | head -20 | awk -F'\t' '{split($2,a,"."); print $1"\t"a[1]"\t"$3}'
fi

if heavy oldlogs; then  # rotated / compressed logs under /var/log: count and total KB
  echo "@@OLDLOGS"
  [ -d /var/log ] && T 60 find /var/log -xdev -type f \( -name '*.gz' -o -name '*.[0-9]' -o -name '*.[0-9].log' -o -name '*.old' -o -name '*-[0-9]*[0-9]' \) -printf '%k\n' 2>/dev/null \
    | awk '{n++; s+=$1} END{print n+0 "\t" s+0}'
fi

if heavy rotate; then   # log files over 100 MB: size KB, modified (unix s), rotated by (logrotate | pm2-logrotate | none), path
  echo "@@ROTATE"
  # the paths logrotate handles (outside its scripts), and whether pm2-logrotate is installed for a PM2 home
  pats=$(awk '/^[[:space:]]*(postrotate|prerotate|firstaction|lastaction|preremove)/{s=1} /^[[:space:]]*endscript/{s=0; next}
              !s && $1 ~ /^\// {for (i=1; i<=NF; i++) {t=$i; gsub(/[{"]/, "", t); if (t ~ /^\//) print t}}' /etc/logrotate.conf /etc/logrotate.d/* 2>/dev/null | sort -u)
  # shellcheck disable=SC2086
  [ -n "$SEARCH" ] && T 90 find $SEARCH -xdev -type f \( -name '*.log' -o -name '*.out' -o -name '*.err' -o -name '*_log' -o -name '*.txt' -path '*log*' \) -size +100M \
    -printf '%k\t%T@\t%p\n' 2>/dev/null | sort -rn | head -40 | while IFS=$'\t' read -r kb mt f; do
      by=none
      while IFS= read -r p; do [ -n "$p" ] || continue; # shellcheck disable=SC2053
        if [[ "$f" == $p ]]; then by=logrotate; break; fi; done <<< "$pats"
      if [ "$by" = none ] && [[ "$f" == */.pm2/logs/* ]] && [ -d "${f%/logs/*}/modules/pm2-logrotate" ]; then by=pm2-logrotate; fi
      printf '%s\t%s\t%s\t%s\n' "$kb" "${mt%.*}" "$by" "$f"
    done
fi
echo "@@END"
