#!/bin/sh
# CYFAR HUNTING TDGate infected Linux server triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgate-part-3-infected-servers-mine-monero-and-attack-nextjs-sites.md
# Read-only. Run as root on the host. Exit codes: 0 nothing found, 1 findings, 2 a check could not run.

[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 2; }
found=0; failed=0
hit() { printf 'FOUND %s\n' "$*"; found=1; }
miss() { printf 'NOT CHECKED %s\n' "$*" >&2; failed=1; }

# 1. Running agent, in-memory miner and React2Shell attack tool.
for p in /proc/[0-9]*; do
  [ "$p" = "/proc/$$" ] && continue
  args=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
  case " $args" in
    *" --bypass "*) hit "agent process ${p#/proc/}: $args" ;;
    " /usr/lib/nm-helper "*) hit "miner process ${p#/proc/}: $args" ;;
    *"/r2s_pkg/runner.py "*) hit "attack tool process ${p#/proc/}: $args" ;;
  esac
done

# 2. Files the installers, miner and attack tool write, including service-private and container /tmp folders.
h='[0-9a-f]'; h4="$h$h$h$h"
list=$(find / \( -path /proc -o -path /sys \) -prune -o \( \
  -name .td-agent -o -name .td-agent.lock -o -path "*/tmp/.X$h4$h$h-u" \
  -o -path '*/tmp/.zmd1' -o -path "*/tmp/.zm$h4$h$h" -o -path '*/tmp/.ng1' -o -path '*/tmp/.dg1' -o -path "*/tmp/.ai$h4$h4" \
  -o -path "*/tmp/.ld_$h4$h4*" -o -path '*/tmp/.nm.conf' -o -path '*/tmp/.nm-state' -o -path '*/tmp/.nmv2-*.state' -o -path '*/tmp/.nmb_*' -o -path '*/tmp/.nmcfg_*' \
  -o -name .r2s_v -o -path '*/tmp/r2v_*' -prune -o -iname 'deluge_pwn*' -o -iname 'deluge-pwn*' \) -print 2>/dev/null)
[ -z "$list" ] || { hit "files:"; printf '%s\n' "$list"; }

# 3. Cron entries that restart the agent.
for d in /var/spool/cron /etc/cron.d /etc/crontab; do
  [ -e "$d" ] || continue
  out=$(grep -rnE -e '--bypass|\.td-agent' "$d" 2>/dev/null)
  [ -z "$out" ] || hit "cron: $out"
done

# 4. NZBGet scheduler tasks that start a shell.
for f in $(find / \( -path /proc -o -path /sys \) -prune -o -name nzbget.conf -type f -print 2>/dev/null); do
  out=$(grep -niE '^Task[0-9]+\.Param=.*(curl|wget|/bin/sh|--bypass)' "$f")
  [ -z "$out" ] || hit "NZBGet task in $f: $out"
done

# 5. Deluge plugin, under any file name.
for f in $(find / \( -path /proc -o -path /sys \) -prune -o -path '*/plugins/*.egg' -type f -print 2>/dev/null); do
  grep -qa 'deluge_pwn/' "$f" && hit "Deluge plugin $f"
done

# 6. ZoneMinder filters that download or start a program.
if [ -d /usr/share/zoneminder ] || [ -d /etc/zm ]; then
  if out=$(mysql -N -e "SELECT Id,Name,AutoExecuteCmd FROM zm.Filters WHERE AutoExecute=1" 2>/dev/null); then
    out=$(printf '%s\n' "$out" | grep -E 'curl|wget|--bypass|TD_PROJ')
    [ -z "$out" ] || hit "ZoneMinder filter: $out"
  else
    miss "ZoneMinder filters: open Filters in the web console and look for a command you did not add"
  fi
fi

[ "$found" -eq 0 ] || { echo "Keep a copy of these files and processes before you remove anything."; exit 1; }
[ "$failed" -eq 0 ] || exit 2
echo "Nothing found."
