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
  printf 'cores\t%s\nload1\t%s\nscan_v\t2\n' "$cores" "$l1"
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

if want dbconf; then  # who may reach a database that listens on the network: key (port or database), source, line
  echo "@@DBCONF"
  DBP='^(3306|33060|5432|5433|6432|6379|27017|27018|1433|1521|9042|9200|5984|11211|8123|7687)$'
  pre() { tr '\t' ' ' | sed -E 's/^[[:space:]]+//' | cut -c1-300 | head -${3:-20} | sed "s|^|$1\t$2\t|"; }
  for p in $(T 10 ss -H -ltn 2>/dev/null | awk '{a=$4; p=a; sub(/.*:/, "", p); h=a; sub(/:[0-9]+$/, "", h); if (h !~ /^(127\.|\[::1\]$|::1$|\[::ffff:127\.)/) print p}' | sort -u | grep -E "$DBP"); do
    # the firewall's rules for that port (reading them needs root; without it nothing is printed)
    command -v ufw >/dev/null 2>&1 && T 10 ufw status 2>/dev/null | grep -E "(^|[ ,])$p(/tcp)?([ ,]|$)" | pre "$p" ufw
    command -v iptables >/dev/null 2>&1 && T 10 iptables -S 2>/dev/null | grep -E -- "--dports? ([0-9,:]*[,:])?$p([,:]|[[:space:]]|$)" | pre "$p" iptables
    command -v nft >/dev/null 2>&1 && T 10 nft list ruleset 2>/dev/null | grep -E "dport (\{[^}]*\b$p\b[^}]*\}|$p\b)" | pre "$p" nft
    command -v firewall-cmd >/dev/null 2>&1 && T 10 firewall-cmd --list-all 2>/dev/null | grep -E "($p/tcp|rule .*port=\"$p\")" | pre "$p" firewalld
  done
  # each database's own setting of who may connect (password values are never printed)
  grep -RhiE '^[[:space:]]*(bind[-_]address|skip[-_]networking)\b' /etc/mysql /etc/my.cnf /etc/my.cnf.d 2>/dev/null | pre MySQL my.cnf
  for f in /etc/postgresql/*/*/postgresql.conf /var/lib/pgsql/data/postgresql.conf /var/lib/pgsql/*/data/postgresql.conf; do
    [ -r "$f" ] && grep -hE '^[[:space:]]*listen_addresses' "$f" | pre PostgreSQL postgresql.conf
    h="${f%/*}/pg_hba.conf"; [ -r "$h" ] && grep -hE '^[[:space:]]*host' "$h" | pre PostgreSQL pg_hba.conf 40
  done
  grep -hE '^[[:space:]]*(bind|protected-mode|requirepass)\b' /etc/redis/*.conf /etc/redis.conf 2>/dev/null | sed -E 's/^([[:space:]]*requirepass).*/\1 (set)/' | pre Redis redis.conf
  grep -hE '^[[:space:]]*(bindIp|bindIpAll|authorization)[[:space:]]*:' /etc/mongod.conf 2>/dev/null | pre MongoDB mongod.conf
fi

if want sshd; then
  echo "@@SSHD"
  T 10 sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|port|maxauthtries|permitemptypasswords|x11forwarding|logingracetime|allowusers|allowgroups) ' \
    | awk '{k=$1; $1=""; sub(/^ /, ""); print k "\t" $0}'
fi

if want harden; then  # the hardening checklist: settings only (key, value), never a file's content
  echo "@@HARDEN"
  # Apache: the files it loads, in its own order (the last value set wins)
  ac=""
  for f in /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf /etc/apache2/sites-enabled/* /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf; do [ -r "$f" ] && ac="$ac $f"; done
  if [ -n "$ac" ]; then
    printf 'apache\tyes\n'
    # shellcheck disable=SC2086
    for k in ServerTokens ServerSignature TraceEnable; do
      v=$(grep -hiE "^[[:space:]]*$k[[:space:]]" $ac 2>/dev/null | tail -1 | awk '{print $2}')
      printf 'apache_%s\t%s\n' "$(echo "$k" | tr 'A-Z' 'a-z')" "${v:-default}"
    done
    # folder listings switched on (Options with Indexes, not -Indexes): the files that do it
    # shellcheck disable=SC2086
    printf 'apache_indexes\t%s\n' "$(grep -liE '^[[:space:]]*Options[[:space:]](.*[[:space:]])?\+?Indexes([[:space:]]|$)' $ac 2>/dev/null | grep -v '^$' | head -5 | tr '\n' ' ')"
    # a rule that keeps hidden files (.env, .git) from being served (the stock rule covers .ht* only)
    # shellcheck disable=SC2086
    grep -hE '(RedirectMatch|RewriteRule|LocationMatch|FilesMatch|DirectoryMatch)[^#]*(\^|/|\))\\\.([^a-zA-Z0-9_]|$)' $ac 2>/dev/null | grep -q . \
      && printf 'apache_dotfiles\tyes\n' || printf 'apache_dotfiles\tno\n'
    # the whole disk refused outside the site folders (<Directory /> ... Require all denied): what stops ../ tricks reaching /etc
    # shellcheck disable=SC2086
    awk 'tolower($0) ~ /^[[:space:]]*<directory[[:space:]]+\/>/ {d=1; next} d && tolower($0) ~ /<\/directory>/ {d=0} d && tolower($0) ~ /require[[:space:]]+all[[:space:]]+denied|deny[[:space:]]+from[[:space:]]+all/ {f=1} END {exit !f}' $ac 2>/dev/null \
      && printf 'apache_rootdeny\tyes\n' || printf 'apache_rootdeny\tno\n'
    # the folders it serves, for the secrets check below
    # shellcheck disable=SC2086
    ROOTS=$(grep -hiE '^[[:space:]]*DocumentRoot[[:space:]]' $ac 2>/dev/null | awk '{gsub(/"/, "", $2); print $2}' | sort -u | head -20)
    # ModSecurity: loaded, its mode, and whether the OWASP Core Rule Set is in
    ms=no; { ls /etc/apache2/mods-enabled/security2.load /etc/httpd/conf.modules.d/*security* >/dev/null 2>&1; } && ms=yes
    printf 'modsec\t%s\n' "$ms"
    if [ "$ms" = yes ]; then
      printf 'modsec_engine\t%s\n' "$(grep -hiE '^[[:space:]]*SecRuleEngine[[:space:]]' /etc/modsecurity/*.conf /etc/httpd/modsecurity.d/*.conf /etc/apache2/mods-enabled/security2.conf $ac 2>/dev/null | tail -1 | awk '{print $2}')"
      grep -RqiE 'crs-setup\.conf|coreruleset|owasp-modsecurity-crs|modsecurity-crs' /etc/apache2/mods-enabled/security2.conf /etc/modsecurity /etc/httpd/conf.d /etc/httpd/modsecurity.d 2>/dev/null \
        && printf 'modsec_crs\tyes\n' || printf 'modsec_crs\tno\n'
    fi
  else printf 'apache\tno\n'; fi
  # secret files inside the folders a web server serves (names only)
  for d in ${ROOTS:-} /var/www/html; do
    [ -d "$d" ] && T 15 find "$d" -maxdepth 4 -xdev -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name 'id_rsa*' -o -name '*.sql' -o -name '*.sql.gz' -o -name '.git-credentials' -o -name '.htpasswd' -o -path '*/.git/config' \) 2>/dev/null
  done | sort -u | head -15 | sed 's/^/webroot_secret\t/'
  # default policy of the firewall for traffic coming in (needs root)
  if command -v ufw >/dev/null 2>&1; then d=$(T 10 ufw status verbose 2>/dev/null | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p'); [ -n "$d" ] && printf 'fw_default\tufw %s\n' "$d"; fi
  command -v iptables >/dev/null 2>&1 && { d=$(T 10 iptables -S INPUT 2>/dev/null | awk '$1=="-P"{print $3}'); [ -n "$d" ] && printf 'fw_default\tiptables %s\n' "$d"; }
  # automatic security updates
  if [ -r /etc/apt/apt.conf.d/20auto-upgrades ]; then grep -qE 'Unattended-Upgrade[^0-9]*"1"' /etc/apt/apt.conf.d/20auto-upgrades && printf 'autoupd\tyes\n' || printf 'autoupd\tno\n'
  elif command -v apt-get >/dev/null 2>&1; then printf 'autoupd\tno\n'
  elif command -v systemctl >/dev/null 2>&1 && systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then printf 'autoupd\tyes\n'
  elif command -v dnf >/dev/null 2>&1; then printf 'autoupd\tno\n'; fi
  # scheduled backups on this server (database dumps, rsync, borg, restic, ...): how many jobs mention one
  printf 'backup_jobs\t%s\n' "$(cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null | grep -vE '^[[:space:]]*#' \
    | grep -ciE 'mysqldump|pg_dump|pg_basebackup|mongodump|rsync|borg|restic|duplicity|rclone|tar .*(backup|bak)|backup')"
fi

if heavy auth; then  # failed SSH logins in the last 24 hours, and the addresses trying most
  echo "@@AUTH"
  {
    if command -v journalctl >/dev/null 2>&1; then T 60 journalctl -q --no-pager --since "-24h" _COMM=sshd _COMM=sshd-session 2>/dev/null
    elif [ -r /var/log/auth.log ]; then T 60 tail -n 200000 /var/log/auth.log
    elif [ -r /var/log/secure ]; then T 60 tail -n 200000 /var/log/secure; fi
  } | grep -E 'Failed password|Invalid user|authentication failure' | grep -oE 'from [0-9a-fA-F.:]+' | awk '{print $2}' \
    | sort | uniq -c | sort -rn | awk 'NR<=5{print "ip\t"$2"\t"$1} {t+=$1} END{print "total\t" t+0}'
fi

if heavy upd; then   # from the package cache only: nothing is downloaded
  echo "@@UPD"
  if command -v apt-get >/dev/null 2>&1; then
    # (apt list: about a tenth of the CPU time of a simulated upgrade)
    T 60 apt list --upgradable 2>/dev/null | awk '/upgradable from/{n++; if (/-security/) s++} END{print "apt\t" n+0 "\t" s+0}'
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

if heavy du; then     # size (KB) of the folders that usually grow, two levels deep, from 10 MB
  echo "@@DU"
  # shellcheck disable=SC2086
  DUO=$([ -n "$SEARCH" ] && { T 120 du -x -k -d 2 $SEARCH 2>/dev/null; [ $? -eq 124 ] && printf '99999999999\tCUT\n'; } | awk -F'\t' '$1 >= 10240' | sort -rn | head -151)
  CUT=false; [[ "$DUO" == *CUT* ]] && CUT=true && DUO=$(printf '%s\n' "$DUO" | grep -v 'CUT$')
  printf '%s\n' "$DUO" | awk 'NF'
  # stopped by its time limit: the list is not complete
  $CUT && printf '@@CUT\ndu\n'
fi

# folders and files that running programs, web sites, services and scheduled jobs refer to (read here, never printed)
refs() {
  { ls -l /proc/[0-9]*/cwd /proc/[0-9]*/exe 2>/dev/null | sed -n 's/.* -> //p'
    cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0=' '\n\n' | grep -a '^/'
    grep -rhoE '/[A-Za-z0-9._/-]+' /etc/apache2/sites-enabled/ /etc/nginx/sites-enabled/ /etc/httpd/conf.d /etc/nginx/conf.d /etc/systemd/system \
      /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /etc/fstab /etc/exports /etc/samba/smb.conf 2>/dev/null
    find /etc/apache2/sites-enabled /etc/nginx/sites-enabled -type l -exec cat {} + 2>/dev/null | grep -oE '/[A-Za-z0-9._/-]+'; } \
    | sed 's:/*$::' | awk '{print} /\/[^\/]+\.[A-Za-z0-9]+$/ {sub(/\/[^\/]+$/, ""); print}' | sort -u \
    | grep -avE '^$|^/(home|opt|srv|root|tmp|usr|var|etc|bin|lib|proc|sys|dev|var/www|var/log|var/lib|usr/bin|usr/lib|usr/local|usr/local/bin)$|^/home/[^/]+$'
}
if want big || want idle; then REFS=$(refs); fi

if heavy big; then    # files over 100 MB, largest first: size KB, modified and last read (unix s), use (1 = open now, 2 = in a folder a running program or site uses, 0 = neither), path
  echo "@@BIG"
  # shellcheck disable=SC2086
  [ -n "$SEARCH" ] && { T 90 find $SEARCH -xdev -type f -size +100M -printf '%k\t%T@\t%A@\t%p\n' 2>/dev/null; [ $? -eq 124 ] && printf '99999999999\tCUT\n'; } | sort -rn | head -101 \
    | awk -F'\t' '
        FILENAME == ARGV[1] {open[$0] = 1; next}
        FILENAME == ARGV[2] {ref[$0] = 1; next}
        $2 == "CUT" {cut = 1; next}
        {split($2, a, "."); split($3, b, "."); use = 0
         if ($4 in open) use = 1; else {d = $4; while (sub(/\/[^\/]+$/, "", d) && d != "") if (d in ref) {use = 2; break}}
         print $1 "\t" a[1] "\t" b[1] "\t" use "\t" $4}
        END {if (cut) print "@@CUT\nbig"}' <(T 20 find /proc/[0-9]*/fd -lname '/*' -printf '%l\n' 2>/dev/null | sort -u) <(printf '%s\n' "$REFS") -
fi

if heavy open; then   # deleted files a program still holds open (their space is not freed), over 100 MB: size KB, program, path
  echo "@@OPEN"
  T 20 find /proc/[0-9]*/fd -lname '/* (deleted)' ! -lname '/dev/*' ! -lname '/memfd:*' ! -lname '/SYSV*' -printf '%p\t%l\n' 2>/dev/null | head -300 | while IFS=$'\t' read -r fd to; do
    s=$(stat -L -c '%b %d:%i' "$fd" 2>/dev/null) || continue
    [ "${s%% *}" -ge 204800 ] || continue
    pid=${fd#/proc/}; pid=${pid%%/*}
    printf '%s\t%s\t%s\t%s\n' "${s#* }" "$((${s%% *} / 2))" "$(cat "/proc/$pid/comm" 2>/dev/null)" "${to% (deleted)}"
  done | sort -u -t$'\t' -k1,1 | cut -f2- | sort -rn | head -20
fi

if heavy cache; then  # caches and system journals that can be emptied safely, from 50 MB: size KB, kind, path
  echo "@@CACHE"
  cz() { [ -d "$2" ] || return; s=$(T 10 du -xsk "$2" 2>/dev/null | cut -f1); [ "${s:-0}" -ge 51200 ] && printf '%s\t%s\t%s\n' "$s" "$1" "$2"; }
  cz journal /var/log/journal; cz apt /var/cache/apt/archives; cz dnf /var/cache/dnf; cz yum /var/cache/yum; cz snap /var/lib/snapd/cache
  for h in /root /home/*; do cz npm "$h/.npm/_cacache"; cz pip "$h/.cache/pip"; cz yarn "$h/.cache/yarn"; cz playwright "$h/.cache/ms-playwright"; done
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
# folders over 200 MB of apps, sites and users where no file was changed or read for 90 days, and that no running
# program, web site, service or scheduled job refers to: size KB, newest change (unix s), path
if [ -n "${DUO:-}" ] && want idle; then   # last, for at most a minute: it is the least urgent
  echo "@@IDLE"
  n=0; t0=$SECONDS
  while IFS=$'\t' read -r kb d; do
    [ "${kb:-0}" -ge 204800 ] || continue
    [[ "$d" =~ ^/(home/[^/]+|opt|srv|var/www)/[^/]+$ ]] || continue
    [ $n -lt 40 ] && [ $((SECONDS - t0)) -lt 60 ] || break; n=$((n + 1))
    # in use: something refers to it or to a file in it, or runs from a folder above it
    printf '%s\n' "$REFS" | awk -v d="$d" '$0 != "" && ($0 == d || index($0, d "/") == 1 || index(d, $0 "/") == 1) {f=1; exit} END{exit !f}' && continue
    hit=$(T 15 find "$d" -xdev -type f \( -mtime -90 -o -atime -90 \) -print -quit 2>/dev/null) || continue
    [ -z "$hit" ] || continue
    newest=$(T 15 find "$d" -xdev -type f -printf '%T@\n' 2>/dev/null | sort -rn | head -1)
    [ -n "$newest" ] && printf '%s\t%s\t%s\n' "$kb" "${newest%.*}" "$d"
  done <<< "$DUO"
fi
echo "@@END"
