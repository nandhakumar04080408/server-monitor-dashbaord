#!/usr/bin/env bash
# =============================================================================
#  OMN Server Monitor — Probe (v2)
#  Streams CPU / RAM / Disk / Network, PM2 (user + sudo), tmux (every socket,
#  every pane, every process on each pane's TTY) and systemd services.
#
#  It is launched over SSH by the Server Monitor API and prints one "frame"
#  every --interval seconds on stdout. The API copies it to
#  ~/.omn-monitor/omn-probe.sh; it installs nothing else, never runs the pm2
#  CLI (PM2 is read over its socket, read-only — see the PM2 section) and
#  writes nothing else to disk. Needs only bash + coreutils
#  (+ node when PM2 exists, which PM2 itself needs anyway).
#
#  Human-friendly mode (replacement for the old tmux-monitor.sh):
#     ./omn-probe.sh --pretty            # one snapshot, readable table
#     ./omn-probe.sh --pretty --watch 5  # refresh every 5s
#
#  Machine mode (used by the dashboard):
#     ./omn-probe.sh --interval 5 [--user <login-user>] [--no-pm2] [--no-tmux]
#                    [--no-systemd] [--units "nginx,apache2"]
#                    [--capture "sock|session:win.pane,..."] [--capture-every 6]
#                    [--once]
#
#  Frame format (tab separated, one record per line):
#     @@FRAME <epoch> <hostname>
#     @@SYS          key<TAB>value
#     @@DISK         mount fs total used avail
#     @@NET          iface rx_bytes tx_bytes
#     @@PM2 <space>  one JSON line: app array | {"down":true} | {"error":"…"}
#     @@TMUX         owner socket session win winname pane pid dead deadstatus cmd tty attached path
#     @@TTYPS <tty>  pid ppid stat cpu mem rss_kb etimes comm args [cpu_seconds]
#     @@CAPTURE <target>  base64 of last pane lines
#     @@SVC          unit load active sub description
#     @@SVCDETAIL    unit NRestarts MainPID ExecMainStatus MemoryCurrent ActiveEnterTimestampMonotonic
#     @@PM2D         user pid  (every running PM2 God Daemon, any user — read from ps, no sudo needed)
#     @@END
# =============================================================================

set -u
export LC_ALL=C

INTERVAL=5
ONCE=false
PRETTY=false
TARGET_USER=""
DO_PM2=true
DO_TMUX=true
DO_SYSTEMD=true
# does ps know `times` (CPU seconds used so far, procps-ng)? then current CPU of tmux processes comes from its growth
PS_TIMES=false; ps -o times= -p $$ >/dev/null 2>&1 && PS_TIMES=true
UNITS=""
CAPTURE=""
CAPTURE_EVERY=6

while [[ $# -gt 0 ]]; do
  case "$1" in
    --interval)      INTERVAL="${2:-5}"; shift 2 ;;
    --watch)         PRETTY=true; WATCH=true; if [[ "${2:-}" =~ ^[0-9]+$ ]]; then INTERVAL="$2"; shift; fi; shift ;;
    --pretty)        PRETTY=true; shift ;;
    --once)          ONCE=true; shift ;;
    --user)          TARGET_USER="${2:-}"; shift 2 ;;
    --no-pm2)        DO_PM2=false; shift ;;
    --no-tmux)       DO_TMUX=false; shift ;;
    --no-systemd)    DO_SYSTEMD=false; shift ;;
    --units)         UNITS="${2:-}"; shift 2 ;;
    --capture)       CAPTURE="${2:-}"; shift 2 ;;
    --capture-every) CAPTURE_EVERY="${2:-6}"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$PRETTY" == true ]]; then
  if [[ "${WATCH:-false}" == true ]]; then ONCE=false; else ONCE=true; fi
fi

IS_ROOT=false
[[ "$(id -u)" -eq 0 ]] && IS_ROOT=true
[[ -z "$TARGET_USER" ]] && TARGET_USER="$(id -un)"
HOST="$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo unknown)"
FRAME_NO=0
PREV_CPU=""

# ---------------------------------------------------------------------------
# System metrics
# ---------------------------------------------------------------------------
read_cpu() { head -n1 /proc/stat | awk '{t=0; for(i=2;i<=NF;i++) t+=$i; print t, $5+$6}'; }

emit_sys() {
  echo "@@SYS"
  local cur total idle ptotal pidle cpu="0"
  cur="$(read_cpu)"
  if [[ -z "$PREV_CPU" ]]; then PREV_CPU="$cur"; sleep 0.5; cur="$(read_cpu)"; fi
  read -r total idle <<<"$cur"
  read -r ptotal pidle <<<"$PREV_CPU"
  PREV_CPU="$cur"
  cpu="$(awk -v t="$total" -v i="$idle" -v pt="$ptotal" -v pi="$pidle" \
        'BEGIN{dt=t-pt; di=i-pi; if(dt>0) printf "%.1f", (dt-di)*100/dt; else print "0.0"}')"
  printf 'cpu\t%s\n' "$cpu"
  printf 'cores\t%s\n' "$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || nproc)"
  read -r l1 l5 l15 _ < /proc/loadavg
  printf 'load1\t%s\nload5\t%s\nload15\t%s\n' "$l1" "$l5" "$l15"
  awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^SwapTotal:/{st=$2} /^SwapFree:/{sf=$2}
       END{printf "mem_total_kb\t%d\nmem_avail_kb\t%d\nswap_total_kb\t%d\nswap_free_kb\t%d\n", t, a, st, sf}' /proc/meminfo
  printf 'uptime_s\t%s\n' "$(cut -d' ' -f1 /proc/uptime | cut -d. -f1)"
  printf 'kernel\t%s\n' "$(uname -r)"
  printf 'os\t%s\n' "$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-linux}") || echo linux)"
  printf 'probe_user\t%s\n' "$(id -un)"
  printf 'is_root\t%s\n' "$IS_ROOT"

  echo "@@DISK"
  df -P -B1 -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x iso9660 2>/dev/null \
    | awk 'NR>1 && $1 ~ /^\/dev\// && $1 !~ /^\/dev\/(loop|sr)/ && $6 !~ /^\/(snap|boot|run|sys|proc|dev)(\/|$)/ && $2 > 536870912 && !seen[$1]++ {
        printf "%s\t%s\t%s\t%s\t%s\n", $6, $1, $2, $3, $4 }'

  echo "@@NET"
  awk 'NR>2 { gsub(/:/, " "); if ($1 != "lo") printf "%s\t%s\t%s\n", $1, $2, $10 }' /proc/net/dev
}

# ---------------------------------------------------------------------------
# PM2 — READ-ONLY. The probe never runs the `pm2` CLI.
#
# Why: any `pm2 …` command (even `pm2 jlist`) starts a NEW daemon when it cannot
# ping the running one quickly, and may pick a different pm2/node install than
# the one the daemon runs. A second daemon rewrites ~/.pm2/pm2.pid, and the
# pm2-root systemd unit (PIDFile=/root/.pm2/pm2.pid) then restarts PM2 — the
# "root PM2 crashes every time the dashboard connects" problem.
#
# Instead we ask the already-running daemon over its RPC socket (rpc.sock) using
# PM2's own client library, exactly like `pm2 jlist` does internally, but with no
# code path that can spawn, update, kill or resurrect anything. No `su` either.
#
# Output after "@@PM2 <space>" is one JSON line:
#   [ …apps… ]            the daemon answered
#   {"down":true}         no PM2 daemon is running for that user
#   {"error":"…"}         could not read it this time (dashboard keeps last state)
# ---------------------------------------------------------------------------
PM2_READ='const [mod,sock]=process.argv.slice(1);
const done=o=>process.stdout.write(JSON.stringify(o),()=>process.exit(0));
setTimeout(()=>done({error:"PM2 daemon did not answer within 8 s"}),8000);
const load=n=>{try{return require(mod+"/modules/"+n)}catch(e){return require(require.resolve(n,{paths:[mod]}))}};
let axon,rpc;
try{axon=load("pm2-axon");rpc=load("pm2-axon-rpc")}
catch(e){done({error:"PM2 client library not found under "+mod})}
if(axon&&rpc){const s=axon.socket("req"),c=new rpc.Client(s);
s.once("connect",()=>c.call("getMonitorData",{},(e,a)=>{
 if(e)return done({error:"PM2: "+(e.message||e)});
 done((a||[]).map(p=>{const e=p.pm2_env||{},m=p.monit||{};return{name:p.name,pm_id:p.pm_id,pid:p.pid,status:e.status,restarts:e.restart_time||0,
 unstable_restarts:e.unstable_restarts||0,uptime:e.pm_uptime||0,created_at:e.created_at||0,exec_mode:e.exec_mode,instances:e.instances,
 cpu:m.cpu||0,memory:m.memory||0,out_log:e.pm_out_log_path,err_log:e.pm_err_log_path,exit_code:e.exit_code,script:e.pm_exec_path,
 cwd:e.pm_cwd,version:e.version,node_version:e.node_version,autorestart:e.autorestart,watch:!!e.watch,
 args:e.args,interpreter:e.exec_interpreter,node_args:e.node_args}}))}));
s.connect(sock)}'

find_pm2_bin() {  # $1 = home dir
  local h="$1" c
  for c in "$h"/.nvm/versions/node/*/bin/pm2 /usr/local/bin/pm2 /usr/bin/pm2 /opt/node*/bin/pm2 "$h"/.npm-global/bin/pm2 "$h"/.local/bin/pm2; do
    [[ -x "$c" ]] && { echo "$c"; return; }
  done
  command -v pm2 2>/dev/null
}

run_pm2_for() {  # $1 = space label, $2 = home dir
  local space="$1" ph="$2/.pm2" pid exe mod nodebin bin
  [[ -d "$ph" ]] || return 0                 # this user never used PM2 → no section
  echo "@@PM2 $space"
  pid="$(cat "$ph/pm2.pid" 2>/dev/null)"
  # Alive AND really a PM2 God Daemon (a stale pid file can point at a reused PID)
  if [[ ! "$pid" =~ ^[0-9]+$ ]] || ! kill -0 "$pid" 2>/dev/null \
     || ! tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'PM2' || [[ ! -S "$ph/rpc.sock" ]]; then
    echo '{"down":true}'; return 0
  fi
  # Use the node + pm2 install the daemon itself runs from (no version mismatch)
  exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null)"
  [[ -x "$exe" ]] && nodebin="$exe"
  [[ -n "$exe" && -f "$(dirname "$exe")/../lib/node_modules/pm2/package.json" ]] && mod="$(readlink -f "$(dirname "$exe")/../lib/node_modules/pm2")"
  if [[ -z "${mod:-}" ]]; then
    bin="$(find_pm2_bin "$2")"
    [[ -n "$bin" && -f "$(dirname "$(readlink -f "$bin")")/../package.json" ]] && mod="$(readlink -f "$(dirname "$(readlink -f "$bin")")/..")"
  fi
  [[ -n "${nodebin:-}" ]] || nodebin="$(command -v node 2>/dev/null)"
  if [[ -z "${mod:-}" || -z "${nodebin:-}" ]]; then
    echo '{"error":"could not locate the PM2 installation used by the running daemon"}'; return 0
  fi
  local out
  out="$(timeout 12 "$nodebin" -e "$PM2_READ" "$mod" "$ph/rpc.sock" 2>/dev/null)"
  [[ -n "$out" ]] && echo "$out" || echo '{"error":"PM2 query failed or timed out"}'
}

emit_pm2() {
  local uhome rhome
  uhome="$(getent passwd "$TARGET_USER" | cut -d: -f6)"; [[ -z "$uhome" ]] && uhome="$HOME"
  if [[ "$TARGET_USER" != "root" ]] && [[ "$IS_ROOT" == true || "$(id -un)" == "$TARGET_USER" ]]; then
    run_pm2_for user "$uhome"
  fi
  if [[ "$IS_ROOT" == true ]]; then
    rhome="$(getent passwd root | cut -d: -f6)"; [[ -z "$rhome" ]] && rhome=/root
    run_pm2_for sudo "$rhome"
  fi
}

# ---------------------------------------------------------------------------
# tmux — every socket we can reach (root reaches all users' sockets)
# ---------------------------------------------------------------------------
emit_tmux() {
  command -v tmux >/dev/null 2>&1 || return 0
  echo "@@TMUX"
  local sock owner ttys=() fmt
  # tmux escapes control characters in -F output, so use a printable delimiter and convert to TAB
  fmt='#{session_name}<|>#{window_index}<|>#{window_name}<|>#{pane_index}<|>#{pane_pid}<|>#{pane_dead}<|>#{pane_dead_status}<|>#{pane_current_command}<|>#{pane_tty}<|>#{session_attached}<|>#{pane_current_path}'
  local dirs=( /tmp/tmux-*/ )
  [[ -n "${TMUX_TMPDIR:-}" ]] && dirs+=( "$TMUX_TMPDIR"/tmux-*/ )
  for d in "${dirs[@]}"; do
    for sock in "$d"*; do
      [[ -S "$sock" ]] || continue
      [[ -r "$sock" && -w "$sock" ]] || continue
      owner="$(stat -c %U "$sock" 2>/dev/null || echo '?')"
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '%s\t%s\t%s\n' "$owner" "$sock" "$line"
        ttys+=( "$(cut -f9 <<<"$line")" )
      done < <(tmux -S "$sock" list-panes -a -F "$fmt" 2>/dev/null | sed 's/\t/ /g; s/<|>/\t/g')
    done
  done
  local t
  for t in $(printf '%s\n' "${ttys[@]:-}" | sort -u); do
    [[ -n "$t" && -e "$t" ]] || continue
    echo "@@TTYPS $t"
    # comm (the short name) can contain spaces when a program renames itself ("npm start"), so only the full
    # command line is read and the short name is the base name of its first word
    # `times` = CPU seconds used so far: the dashboard takes current CPU from its growth (%cpu is the lifetime average)
    if [[ "$PS_TIMES" == true ]]; then
      ps -t "${t#/dev/}" -o pid=,ppid=,stat=,%cpu=,%mem=,rss=,etimes=,times=,args= 2>/dev/null \
        | awk '{ a=""; for(i=9;i<=NF;i++) a=a (i>9?" ":"") $i; c=$9; sub(/.*\//, "", c); printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $1,$2,$3,$4,$5,$6,$7,c,a,$8 }'
    else
      ps -t "${t#/dev/}" -o pid=,ppid=,stat=,%cpu=,%mem=,rss=,etimes=,args= 2>/dev/null \
        | awk '{ a=""; for(i=8;i<=NF;i++) a=a (i>8?" ":"") $i; c=$8; sub(/.*\//, "", c); printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $1,$2,$3,$4,$5,$6,$7,c,a }'
    fi
  done
  # Pane captures (only for monitored panes, only every N frames)
  if [[ -n "$CAPTURE" && $(( FRAME_NO % CAPTURE_EVERY )) -eq 0 ]]; then
    local item s tg
    IFS=',' read -r -a items <<<"$CAPTURE"
    for item in "${items[@]}"; do
      s="${item%%|*}"; tg="${item#*|}"
      [[ -S "$s" ]] || continue
      echo "@@CAPTURE $item"
      tmux -S "$s" capture-pane -p -J -t "$tg" -S -60 2>/dev/null | tail -n 60 | base64 -w0 2>/dev/null || true
      echo
    done
  fi
}

# ---------------------------------------------------------------------------
# systemd
# ---------------------------------------------------------------------------
emit_systemd() {
  command -v systemctl >/dev/null 2>&1 || return 0
  echo "@@SVC"
  systemctl list-units --type=service --all --no-legend --no-pager --plain 2>/dev/null \
    | awk '{ d=""; for(i=5;i<=NF;i++) d=d (i>5?" ":"") $i; printf "%s\t%s\t%s\t%s\t%s\n", $1,$2,$3,$4,d }'
  if [[ -n "$UNITS" ]]; then
    echo "@@SVCDETAIL"
    local u
    IFS=',' read -r -a ulist <<<"$UNITS"
    for u in "${ulist[@]}"; do
      [[ -z "$u" ]] && continue
      # how the unit starts: the argv of its ExecStart and its WorkingDirectory
      es=$(systemctl show "$u" -p ExecStart --value 2>/dev/null | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p' | head -n 1 | tr '\t' ' ')
      wd=$(systemctl show "$u" -p WorkingDirectory --value 2>/dev/null | head -n 1 | tr '\t' ' ')
      systemctl show "$u" -p Id -p NRestarts -p MainPID -p ExecMainStatus -p MemoryCurrent -p ActiveEnterTimestampMonotonic -p CPUUsageNSec 2>/dev/null \
        | awk -F= -v es="$es" -v wd="$wd" '{v[$1]=$2} END{ printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v["Id"], v["NRestarts"], v["MainPID"], v["ExecMainStatus"], v["MemoryCurrent"], v["ActiveEnterTimestampMonotonic"], v["CPUUsageNSec"], es, wd }'
    done
  fi
}

# Every running PM2 daemon and the user it runs as ("PM2 v5.3.0: God Daemon (/home/<user>/.pm2)"). A pm2-<user>.service unit is
# often inactive although that user's PM2 runs fine (started by hand / resurrected outside systemd): this tells the two apart.
emit_pm2_daemons() {
  echo "@@PM2D"
  ps -eo user:64=,pid=,args= 2>/dev/null | awk '/PM2 v[0-9.]+: God Daemon/ { printf "%s\t%s\n", $1, $2 }'
}

frame() {
  echo "@@FRAME $(date +%s) $HOST"
  emit_sys
  [[ "$DO_PM2" == true ]] && emit_pm2
  [[ "$DO_TMUX" == true ]] && emit_tmux
  [[ "$DO_SYSTEMD" == true ]] && emit_systemd
  [[ "$DO_PM2" == true || "$DO_SYSTEMD" == true ]] && emit_pm2_daemons
  echo "@@END"
  FRAME_NO=$((FRAME_NO + 1))
}

# ---------------------------------------------------------------------------
# Human readable output (for SSH sessions / troubleshooting)
# ---------------------------------------------------------------------------
pretty() {
  local data; data="$(frame)"
  [[ -t 1 ]] && clear
  echo "=============================================================================="
  echo "  OMN SERVER PROBE  |  $HOST  |  $(date '+%Y-%m-%d %H:%M:%S')"
  echo "=============================================================================="
  awk -F'\t' '
    /^@@/ { sec=$1; next }
    sec=="@@SYS" { v[$1]=$2 }
    sec=="@@DISK" { disks = disks sprintf("    %-20s %5.1f%%  (%.1f / %.1f GB)\n", $1, ($3>0?$4*100/$3:0), $4/1073741824, $3/1073741824) }
    END {
      memused = v["mem_total_kb"] - v["mem_avail_kb"]
      printf "  CPU  : %s%%  (%s cores, load %s %s %s)\n", v["cpu"], v["cores"], v["load1"], v["load5"], v["load15"]
      printf "  RAM  : %.1f%%  (%.2f / %.2f GB)\n", (v["mem_total_kb"]>0?memused*100/v["mem_total_kb"]:0), memused/1048576, v["mem_total_kb"]/1048576
      printf "  DISK :\n%s", disks
    }' <<<"$data"
  echo
  echo "  PM2 PROCESSES"
  printf "    %-6s %-28s %-10s %8s %8s %9s\n" SPACE NAME STATUS CPU% MEM_MB RESTARTS
  awk '/^@@PM2 /{sp=$2; getline; print sp "\t" $0}' <<<"$data" | while IFS=$'\t' read -r sp json; do
    [[ -z "$json" || "$json" == "[]" ]] && continue
    echo "$json" | node -e 'let d="";process.stdin.on("data",c=>d+=c).on("end",()=>{const a=JSON.parse(d);if(!Array.isArray(a))return console.log(["("+(a.error||"daemon not running")+")","","","",""].join("\t"));for(const p of a)console.log([p.name,p.status,p.cpu,(p.memory/1048576).toFixed(1),p.restarts].join("\t"))})' 2>/dev/null \
      | while IFS=$'\t' read -r n s c m r; do printf "    %-6s %-28s %-10s %8s %8s %9s\n" "$sp" "$n" "$s" "$c" "$m" "$r"; done
  done
  echo
  echo "  TMUX PANES"
  printf "    %-8s %-18s %-6s %-8s %-14s %-12s\n" OWNER SESSION WIN.PN PID COMMAND STATUS
  awk -F'\t' '/^@@/{sec=$1; next} sec=="@@TMUX" {
      if ($8=="1") st="PANE_DEAD"; else if ($10 ~ /^(bash|sh|zsh|dash|fish)$/) st="SHELL_IDLE"; else st="RUNNING";
      printf "    %-8s %-18s %-6s %-8s %-14s %-12s\n", $1, $3, $4"."$6, $7, $10, st }' <<<"$data"
  echo
  echo "  FAILED SYSTEMD SERVICES"
  awk -F'\t' '/^@@/{sec=$1} sec=="@@SVC" && $3=="failed" { printf "    %-40s %s\n", $1, $4 }' <<<"$data"
  echo
}

if [[ "$PRETTY" == true ]]; then
  if [[ "$ONCE" == true ]]; then pretty; exit 0; fi
  while true; do pretty; sleep "$INTERVAL"; done
fi

if [[ "$ONCE" == true ]]; then frame; exit 0; fi
while true; do
  frame
  sleep "$INTERVAL"
done
