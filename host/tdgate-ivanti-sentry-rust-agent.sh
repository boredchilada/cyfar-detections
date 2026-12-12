#!/bin/sh
# CYFAR HUNTING TDGate and Zenbox-miner host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/self-deleting-after-c2-check-in-tdgate-delivery-commands-targeting-ivanti.md
# Also covers the November loaders and builds: https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md
# Exit codes: 0 clean, 1 findings, 2 incomplete with no finding.

[ "$(id -u)" -eq 0 ] || { echo "ERROR: run as root on the host" >&2; exit 2; }
for marker in /.dockerenv /run/.containerenv; do
  [ ! -e "$marker" ] || { echo "ERROR: host PID namespace required (found $marker)" >&2; exit 2; }
done
grep -Eiq '(docker|containerd|kubepods|libpod|lxc)' /proc/1/cgroup 2>/dev/null &&
  { echo "ERROR: host PID namespace required (container cgroup)" >&2; exit 2; }
[ "$(cat /proc/2/comm 2>/dev/null)" = kthreadd ] ||
  { echo "ERROR: host PID namespace required (PID 2 is not kthreadd)" >&2; exit 2; }
self_mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)
[ -n "$self_mnt" ] && [ "$self_mnt" = "$(readlink /proc/1/ns/mnt 2>/dev/null)" ] ||
  { echo "ERROR: host mount namespace required (differs from PID 1)" >&2; exit 2; }

found=0
incomplete=0
proc_seen=0
env_seen=0
read_errors=0
tmpdirs=$(printf '/tmp\n/var/tmp\n/dev/shm')

say() { printf '%s\n' "$*"; found=1; }
warn() { printf 'COVERAGE ERROR: %s\n' "$*" >&2; incomplete=1; }
# Report matches and errors separately so a scan error never hides a match.
report() {
  hits=$(printf '%s\n' "$2" | grep -Ev '^(find|ls): ' || true)
  errs=$(printf '%s\n' "$2" | grep -E '^(find|ls): ' || true)
  [ -z "$hits" ] || say "$hits"
  [ "$3" -eq 0 ] || warn "$1: ${errs:-exit $3}"
}
# Same for grep: exit 1 means no match, exit 2 or higher means a read error.
report_grep() {
  hits=$(printf '%s\n' "$2" | grep -Ev '^grep: ' || true)
  errs=$(printf '%s\n' "$2" | grep -E '^grep: ' || true)
  [ -z "$hits" ] || say "$1: $hits"
  [ "$3" -le 1 ] && [ -z "$errs" ] || warn "$1 scan failed: ${errs:-exit $3}"
}

# Inspect userspace processes for deleted executables, masquerade names, hidden agents, --bypass arguments, and TD_* state.
for d in /proc/[0-9]*; do
  [ -d "$d" ] || continue
  exe=$(readlink "$d/exe" 2>/dev/null) || continue
  proc_seen=$((proc_seen + 1))
  pid=${d#/proc/}
  comm=$(cat "$d/comm" 2>/dev/null) || { [ -d "$d" ] && read_errors=$((read_errors + 1)); continue; }
  argv0=$(tr '\0' '\n' 2>/dev/null < "$d/cmdline" | head -n1) || { [ -d "$d" ] && read_errors=$((read_errors + 1)); continue; }
  args=$(tr '\0' ' ' 2>/dev/null < "$d/cmdline") || { [ -d "$d" ] && read_errors=$((read_errors + 1)); continue; }
  ppid=$(awk '/^PPid:/{print $2}' "$d/status" 2>/dev/null || true)
  case "$exe" in *" (deleted)") say "DELETED-EXE pid=$pid ppid=$ppid comm=$comm exe=$exe" ;; esac
  case "$comm:$argv0" in *kworker/*|*:"["*) say "USERSPACE-KWORKER pid=$pid ppid=$ppid comm=$comm argv0=$argv0 exe=$exe" ;; esac
  case "$exe" in */.td-agent|*/.td-agent" (deleted)") say "TD-AGENT-PROC pid=$pid ppid=$ppid exe=$exe args=$args" ;; esac
  case " $args" in *" --bypass "*|*" --nosb "*) say "BYPASS-ARG pid=$pid ppid=$ppid comm=$comm exe=$exe args=$args" ;; esac

  if env_lines=$(tr '\0' '\n' 2>/dev/null < "$d/environ"); then
    env_seen=$((env_seen + 1))
    td=$(printf '%s\n' "$env_lines" | grep -E '^TD_[A-Z]+=' | tr '\n' ' ' || true)
    [ -n "$td" ] && say "TDGATE-ENV pid=$pid ppid=$ppid exe=$exe $td"
    td_tmp=$(printf '%s\n' "$env_lines" | grep -m1 '^TMPDIR=' | cut -d= -f2- || true)
    case "$td_tmp" in /) tmpdirs=$(printf '%s\n/' "$tmpdirs") ;; /*/) tmpdirs=$(printf '%s\n%s' "$tmpdirs" "${td_tmp%/}") ;; /*) tmpdirs=$(printf '%s\n%s' "$tmpdirs" "$td_tmp") ;; esac
  else
    [ -d "$d" ] && read_errors=$((read_errors + 1))
  fi
done

[ "$proc_seen" -gt 0 ] || warn "no userspace executables were readable in /proc"
[ "$env_seen" -gt 0 ] || warn "no process environments were readable in /proc"
[ "$read_errors" -eq 0 ] || warn "$read_errors process records became unreadable"

# Check standard and process-supplied temporary directories.
sorted_tmpdirs=$(printf '%s\n' "$tmpdirs" | sort -u)
while IFS= read -r d; do
  [ -d "$d" ] || continue
  out=$(find "$d" -xdev -maxdepth 2 \( -name '.ia' -o -name '.cache_*' -o -name '.dsync_rs*' -o -name '.td-www' -o -name 'ag_dbg.log' -o -name '.td-agent' -o -name '.tdins.sh' -o -name '.td.log' -o -name '.td-agent.lock' -o -name '.X[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-u' \) -exec ls -ld {} + 2>&1)
  report "find failed under $d" "$out" "$?"
done <<EOF
$sorted_tmpdirs
EOF

for d in /var/lib /etc/cron.d; do
  [ -d "$d" ] || continue
  out=$(find "$d" -maxdepth 2 \( -name '.systemd-private-*' -o -name '0hourly-sysstat' -o -name '.nm-inst.sh' -o -name '.nm.conf' -o -name 'systemd-resolved-helper' \) -exec ls -ld {} + 2>&1)
  report "persistence scan failed under $d" "$out" "$?"
done

# Check home directories for the November loader and agent files.
for d in /root /home; do
  [ -d "$d" ] || continue
  out=$(find "$d" -maxdepth 2 \( -name '.td-agent' -o -name '.tdins.sh' -o -name '.td.log' -o -name '.td-agent.lock' \) -exec ls -ld {} + 2>&1)
  report "home directory scan failed under $d" "$out" "$?"
done

# Check cron files and user crontabs for the loader and embedded watchdog entries.
cron_pattern='--bypass|\.td-agent|\.tdins\.sh|xargs -r grep -lFm1|0hourly-sysstat|\.nm-dog\.sh'
for p in /var/spool/cron /var/spool/cron/crontabs /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/crontab; do
  [ -e "$p" ] || continue
  out=$(grep -rnIE -e "$cron_pattern" "$p" 2>&1); rc=$?
  report_grep "CRON-ENTRY under $p" "$out" "$rc"
done

# Check /etc/hosts for the cdn.876553.xyz pin and the other TDGate domains.
if [ -e /etc/hosts ]; then
  out=$(grep -nE '(^|[[:space:]])([A-Za-z0-9-]+\.)*((876553|123872|888317)\.xyz|cloudfare\.agency)([[:space:]]|$)' /etc/hosts 2>&1); rc=$?
  report_grep "HOSTS-PIN in /etc/hosts" "$out" "$rc"
fi

# Inventory wildcard listeners for comparison with deleted-executable PIDs.
echo "Wildcard TCP listeners:"
if command -v ss >/dev/null 2>&1; then
  listeners=$(ss -tlnp 2>&1); rc=$?
elif command -v netstat >/dev/null 2>&1; then
  listeners=$(netstat -tlnp 2>&1); rc=$?
else
  listeners=""; rc=127
fi
[ "$rc" -eq 0 ] || warn "listener inventory unavailable: ${listeners:-ss and netstat missing}"
[ "$rc" -ne 0 ] || printf '%s\n' "$listeners" | awk 'NR==1 || $4 ~ /^(0\.0\.0\.0|\*|\[::\]):/'

[ "$found" -eq 0 ] || exit 1
[ "$incomplete" -eq 0 ] || exit 2
exit 0
