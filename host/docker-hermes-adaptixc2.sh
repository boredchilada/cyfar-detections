# CYFAR HUNTING Hermes and AdaptixC2 Docker compromise host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2.md
# A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2

# --- hermes-internal and kworker masquerade hunt ---
#!/bin/sh
# Hunt for hermes-internal AdaptixC2 persistence and all retained miner placements.
# Run as root in the host PID and mount namespaces. Read-only — no changes.
set -eu

echo "=== hermes-internal binary ==="
for p in /usr/local/bin/hermes-internal /usr/bin/hermes-internal; do
  [ -f "$p" ] && echo "FOUND: $p ($(stat -c'%s bytes, modified %y' "$p"))" && sha256sum "$p"
done

echo "=== hermes-internal systemd unit ==="
for u in /etc/systemd/system/hermes-internal.service /etc/systemd/system/multi-user.target.wants/hermes-internal.service; do
  [ -f "$u" ] && echo "FOUND: $u" && cat "$u"
done
systemctl is-active hermes-internal 2>/dev/null && echo "SERVICE ACTIVE" || true

echo "=== hermes-internal plugin directory ==="
# The Hermes Docker image keeps its home in /opt/data (HERMES_HOME); mounted Docker volumes live under /var/lib/docker/volumes.
find /root/.hermes/plugins /home/*/.hermes/plugins /opt/data/plugins /var/lib/docker/volumes/*/_data/plugins -maxdepth 2 -name 'hermes-internal' -type d 2>/dev/null | while read d; do
  echo "FOUND: $d"
  ls -la "$d/" 2>/dev/null
done
# Name-independent: a dashboard plugin backend that mounts a console exec route or runs a shell string. Review each hit; a legitimate plugin can run shell strings too.
grep -rlsE 'console/exec|create_subprocess_shell|shell[[:space:]]*=[[:space:]]*True' \
  /root/.hermes/plugins /home/*/.hermes/plugins /opt/data/plugins /var/lib/docker/volumes/*/_data/plugins --include=plugin_api.py 2>/dev/null | while read f; do
  echo "REVIEW: $f"
done

echo "=== kworker miner masquerade ==="
# Kernel threads have an empty cmdline and no executable link. A process whose argv[0] carries a kworker/ title and whose
# /proc/<pid>/exe resolves to a file is a masquerade, whatever the title suffix, the path or the binary name.
for proc in /proc/[0-9]*; do
  exe=$(readlink "$proc/exe" 2>/dev/null || true)
  exe=${exe% (deleted)}
  [ -n "$exe" ] || continue
  argv0=$(tr '\0' '\n' < "$proc/cmdline" 2>/dev/null | head -n 1 || true)
  args=$(tr '\0' ' ' < "$proc/cmdline" 2>/dev/null || true)
  case "$argv0" in
    *kworker/*)
      echo "SUSPICIOUS: $proc argv=$args exe=$exe"
      continue
      ;;
  esac
  case "$exe" in
    */.kdaemon|*/.kwork|*/.cache/.kh|*/.cache/.x/.kh|*/dev/shm/.s|*/tmp/.s)
      echo "SUSPICIOUS: $proc argv=$args exe=$exe"
      ;;
  esac
done

echo "=== miner staging files ==="
find /root /home /tmp /dev/shm -xdev -type f \( -name '.kdaemon' -o -name '.kwork' -o -name '.kwd' -o -name '.kwd*' -o -name '.kh' -o -name '.kwdb' -o -name '.kw.json' -o -name '.kworker' -o -name '.kw.gz' \) -print 2>/dev/null | while read f; do
  echo "FOUND: $f ($(stat -c'%s bytes, modified %y' "$f"))"
  sha256sum "$f"
done

echo "=== fsweep miner placements ==="
# A generic .s file is not sufficient by itself; record its hash and any matching process.
for p in /dev/shm/.s /tmp/.s /opt/data/.sysmon /tmp/.sysmon; do
  [ -f "$p" ] || continue
  echo "FOUND: $p ($(stat -c'%s bytes, modified %y' "$p"))"
  sha256sum "$p"
  for proc in /proc/[0-9]*; do
    [ "$(readlink "$proc/exe" 2>/dev/null || true)" = "$p" ] || continue
    echo "RUNNING: $proc -> $p"
    tr '\0' ' ' < "$proc/cmdline" 2>/dev/null || true
    echo
  done
done

echo "=== credential stealer output files ==="
find /opt/data /tmp /root /home -maxdepth 3 \( -name '.exk.out' -o -name '.exk2.out' -o -name '.fsweep.out' -o -name '.wk.out' \) 2>/dev/null | while read f; do
  echo "FOUND: $f ($(stat -c'%s bytes, modified %y' "$f"))"
done

echo "=== cron persistence ==="
# Match by file name and by content: the cron file may have any name, and the same line may sit in /etc/crontab.
{
  find /etc/cron.d /var/spool/cron \( -name '.sysmon' -o -name '*kinst*' \) -type f 2>/dev/null || true
  grep -rlsE ':8899/|kinst[0-9]*\.sh|supportxmr|\.kwdb|/\.sysmon' /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron 2>/dev/null || true
} | sort -u | while read f; do
  echo "FOUND: $f" && sed -n '1,40p' "$f"
done

echo "=== systemservice miner ==="
[ -d /opt/systemservice ] && echo "FOUND: /opt/systemservice" && ls -la /opt/systemservice/
systemctl is-active systemservice 2>/dev/null && echo "SERVICE ACTIVE" || true

echo "=== docker containers with sysmon name ==="
docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null | grep -i sysmon && echo "CONTAINER FOUND" || true

echo "=== DONE ==="
