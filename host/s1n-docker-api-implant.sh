#!/bin/sh
# CYFAR HUNTING s1n Linux host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/four-ways-to-stage-one-implant-s1n-1-5-against-an-exposed-docker-api.md
# Four Ways to Stage One Implant: s1n-1.5 Against an Exposed Docker API
#
# Read-only. Run as root. Prints FOUND (s1n artifact) and REVIEW (needs a human look) lines.
# Exit 0: clean. Exit 1: at least one FOUND or REVIEW line. Exit 2: a check could not run
# (findings are still printed; a scan error never hides a match).
# ROOT=/path checks a mounted image instead of the live system (process checks are skipped).
# Run it from the host root filesystem and host PID namespace, never inside a container.

LC_ALL=C; export LC_ALL
R="${ROOT:-}"
hits=0
errs=0

# Control characters in file names are printed as '?', so a hostile name cannot fake a line or move the cursor.
say()    { printf '%s %s\n' "$1" "$(printf '%s' "$2" | tr '\000-\037\177-\237' '?')"; }
found()  { say "FOUND " "$*"; hits=1; }
review() { say "REVIEW" "$*"; hits=1; }
err()    { say "ERROR " "$*" >&2; errs=1; }
# Container CLIs can hang on a stuck daemon: every call is bounded by timeout(1), and the container
# checks are reported as not run when timeout(1) is missing.
cli_run() { timeout 30 "$@"; }

[ "$(id -u)" = 0 ] || err "not running as root; other users' files and processes may be unreadable"

# Read a file safely: regular, readable, at most 1 MiB.
small_file() { [ -f "$1" ] && [ ! -L "$1" ] || return 1; [ -r "$1" ] || { err "unreadable: $1"; return 1; }
  sz=$(wc -c < "$1" 2>/dev/null) || { err "cannot size: $1"; return 1; }; [ "$sz" -le 1048576 ]; }
has() { small_file "$2" && grep -qF -- "$1" "$2" 2>/dev/null; }

# Home folders: root plus every passwd home that exists.
homes="$R/root"
if [ -r "$R/etc/passwd" ]; then
  for h in $(cut -d: -f6 "$R/etc/passwd" 2>/dev/null | sort -u); do
    case "$h" in /|/root|/nonexistent|/bin|/sbin|/usr*|/var/lib|/proc*|/dev*) continue ;; esac
    [ -d "$R$h" ] && homes="$homes $R$h"
  done
else
  err "cannot read $R/etc/passwd"
fi

# 1. s1n agent config: agent.json holding the kit's keys.
seen_conf='
'
check_conf() {
  f="$1"; small_file "$f" || return 0
  case "$seen_conf" in *"
$f
"*) return 0 ;; esac
  seen_conf="$seen_conf$f
"
  # The kit's configs carry psk, pin and endpoint(s), plus a kit-only key or a 64-hex certificate pin.
  if grep -q '"psk"' "$f" 2>/dev/null && grep -q '"pin"' "$f" 2>/dev/null &&
     grep -Eq '"(endpoints|endpoint)"' "$f" 2>/dev/null &&
     grep -Eq '"(agent_id|pin_web|orphan_days|ttl_days|watch_clipboard)"|"pin": *"[0-9a-fA-F]{64}"' "$f" 2>/dev/null; then
    found "s1n agent config: $f"
    d=$(dirname "$f")
    [ -e "$d/e2e.key" ] && found "s1n task-sealing key: $d/e2e.key"
    has '"first_seen"' "$d/agent.state" && has '"last_ok"' "$d/agent.state" && found "s1n agent state (dead-man timers): $d/agent.state"
  fi
}
for d in "$R/usr/lib/systemd/systemd-resolved-helper" "$R/tmp/.rr" "$R/tmp/.s1n" "$R/.rr" "$R/root/.rr"; do
  [ -e "$d" ] && review "s1n staging or install folder: $d"
  check_conf "$d/agent.json"
done
for d in "$R/tmp/.r" "$R/tmp/.r2" "$R/tmp/.s"; do
  for b in z1 z2 zA z7; do [ -e "$d/$b" ] && review "s1n staging folder with a build: $d/$b"; done
  check_conf "$d/agent.json"
done
for h in $homes; do
  for d in "$h/.systemd-resolved-helper" "$h/.systemd-resolved-helper.d" "$h/.s1n"; do
    [ -e "$d" ] && review "s1n install folder: $d"
    check_conf "$d/agent.json"
  done
done
# Renamed installs (C2_DIR / C2_UNIT overrides): any agent.json with the kit keys in common drop areas.
for base in "$R/tmp" "$R/var/tmp" "$R/dev/shm" "$R/opt" "$R/srv" "$R/usr/lib/systemd" "$R/usr/local/lib" "$R/root" $homes; do
  [ -d "$base" ] || continue
  if ! files=$(find "$base" -xdev -maxdepth 6 -name agent.json -type f 2>/dev/null); then
    [ -n "$files" ] || err "find failed or partly failed under $base"
  fi
  set -f; old_ifs=$IFS; IFS='
'
  for f in $files; do check_conf "$f"; done
  IFS=$old_ifs; set +f
done

# 2. Service units: the default name, or any unit whose AGENT_CONF points at an agent.json.
for d in "$R/etc/systemd/system" "$R/usr/lib/systemd/system" "$R/lib/systemd/system" "$R/usr/local/lib/systemd/system" "$R/run/systemd/system"; do
  [ -d "$d" ] || continue
  [ -e "$d/systemd-resolved-helper.service" ] && found "s1n system unit: $d/systemd-resolved-helper.service"
  for u in "$d"/*.service "$d"/*.service.d/*.conf; do small_file "$u" && grep -Eq 'AGENT_CONF=[^ "]*agent\.json' "$u" 2>/dev/null && found "unit launches the s1n agent (AGENT_CONF ... agent.json): $u"; done
done
for h in $homes; do
  d="$h/.config/systemd/user"; [ -d "$d" ] || continue
  for u in "$d"/*.service; do
    case "$u" in */systemd-resolved-helper.service) [ -e "$u" ] && found "s1n user unit: $u"; continue ;; esac
    small_file "$u" && grep -Eq 'AGENT_CONF=[^ "]*agent\.json' "$u" 2>/dev/null && found "user unit launches the s1n agent (AGENT_CONF ... agent.json): $u"
  done
done
if [ -d "$R/var/lib/systemd/linger" ]; then
  for l in "$R/var/lib/systemd/linger"/*; do [ -e "$l" ] && review "lingering user (user units start at boot): ${l##*/}"; done
fi

# 3. Keeper scripts, cron, rc.local and autostart entries the agent writes.
for h in $homes "$R/usr/lib/systemd/systemd-resolved-helper" "$R/tmp" "$R/var/tmp" "$R/dev/shm" "$R/opt" "$R/srv" "$R/usr/local/lib" "$R/.rr"; do
  [ -d "$h" ] || continue
  files=$(find "$h" -xdev -maxdepth 6 -name '.*.keeper' -type f 2>/dev/null)
  set -f; old_ifs=$IFS; IFS='
'
  for k in $files; do has 'keeper - start the node' "$k" && found "s1n keeper script: $k"; done
  IFS=$old_ifs; set +f
done
for c in "$R"/var/spool/cron/crontabs/* "$R"/var/spool/cron/* "$R"/etc/cron.d/* "$R/etc/crontab"; do
  small_file "$c" || continue
  grep -Eq '\.systemd-resolved-helper\.keeper|# >>> systemd-resolved-helper|systemd-resolved-helper/agent\.(py|bin)|AGENT_CONF=[^ ]*agent\.json' "$c" 2>/dev/null && found "cron entry for the s1n agent: $c"
done
# On RHEL, AlmaLinux and Fedora /etc/rc.local is a link to rc.d/rc.local, and links are not followed: read both paths.
for rc in "$R/etc/rc.local" "$R/etc/rc.d/rc.local"; do
  has '# >>> systemd-resolved-helper' "$rc" && found "s1n block in $rc"
done
for h in $homes; do
  for a in "$h/.config/autostart"/*.desktop; do
    case "$a" in */systemd-resolved-helper.desktop) [ -e "$a" ] && found "s1n autostart entry: $a"; continue ;; esac
    has 'systemd-resolved-helper' "$a" && found "autostart entry starts the s1n agent: $a"
  done
done

# 4. Shell startup files: sudo/ssh interceptor and agent relaunch blocks, and the interceptor log.
for f in "$R"/etc/profile.d/*.sh "$R/etc/bash.bashrc" "$R/etc/profile"; do
  small_file "$f" || continue
  grep -qF '# c2-hijack-' "$f" 2>/dev/null && found "sudo/ssh interceptor block in $f"
  grep -qF '# c2-shadow-' "$f" 2>/dev/null && found "agent relaunch block in $f"
done
for h in $homes; do
  for rc in .bashrc .zshrc .profile .bash_profile .bash_login .zprofile; do
    f="$h/$rc"; small_file "$f" || continue
    grep -qF '# c2-hijack-' "$f" 2>/dev/null && found "sudo/ssh interceptor block in $f"
    grep -qF '# c2-shadow-' "$f" 2>/dev/null && found "agent relaunch block in $f"
  done
  [ -f "$h/.cache/.sess" ] && review "possible interceptor log (ssh command lines, sudo use): $h/.cache/.sess"
done

# 5. Collector bundles in temp folders.
for t in "$R/tmp" "$R/var/tmp" "$R/dev/shm"; do
  [ -d "$t/.cg" ] && found "s1n collector bundle folder: $t/.cg"
  for f in "$t"/.cg_*.db; do [ -e "$f" ] && review "s1n collector temp database: $f"; done
done

# 6. Running processes: AGENT_CONF in the environment, or the agent's process name systemd-resolvd
#    (the real resolver shows as systemd-resolve). Live system only.
if [ -z "$R" ]; then
  if [ -d /proc ]; then
    for p in /proc/[0-9]*; do
      [ -d "$p" ] || continue
      cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-200)
      comm=$(cat "$p/comm" 2>/dev/null)
      [ "$comm" = systemd-resolvd ] && found "s1n agent process name systemd-resolvd: pid ${p##*/} $cmd"
      [ -r "$p/environ" ] || continue
      if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -Eq '^AGENT_CONF=.*agent\.json'; then
        found "process launched with AGENT_CONF ... agent.json: pid ${p##*/} $cmd"
      fi
    done
  else
    err "/proc not available"
  fi
fi

# 7. Docker and Podman: containers and images that carry the agent, the s1n miner, or this case's probes.
#    One `inspect --format '{{json .}}'` call per object type keeps 5,000 containers fast.
# The container's own name is the first "Name" key in docker/podman inspect JSON (later ones belong to
# the restart policy and the storage driver).
first_name() { printf '%s' "$1" | grep -o '"Name": *"[^"]*"' | head -n 1 | sed 's/.*: *"//; s/"$//'; }
for cli in docker podman; do
  [ -z "$R" ] || break
  command -v "$cli" >/dev/null 2>&1 || continue
  command -v timeout >/dev/null 2>&1 || { err "timeout(1) missing; $cli checks not run"; continue; }
  if ! out=$(cli_run "$cli" ps -a -q 2>&1); then err "$cli ps failed: $(echo "$out" | head -1)"; continue; fi
  if [ -n "$out" ]; then
    infos=$(cli_run "$cli" inspect --format '{{json .}}' $out 2>/dev/null) || err "$cli inspect of containers failed"
    infos=$(printf '%s\n' "$infos" | grep -E 'AGENT_CONF=|rig-id|43ee7Nbn|"/?dbus-daemon"')
    set -f; old_ifs=$IFS; IFS='
'
    for info in $infos; do
      name=$(first_name "$info")
      printf '%s' "$info" | grep -Eq 'AGENT_CONF=[^" ]*agent\.json' && found "$cli container launches the s1n agent (AGENT_CONF ... agent.json): $name"
      printf '%s' "$info" | grep -Eq -- '"--rig-id", *"s1n"|43ee7Nbn45GDNKQ6QYV5fqhLZZPpxmLQgZuYXwAUP8khG7CV9U6CAVfH9N8G6C5e3JWBy5SNoHqSL2b2UX48mdMt6hjskcL' && found "$cli container with the s1n miner arguments: $name"
      case "$name" in
        /dbus-daemon|dbus-daemon) printf '%s' "$info" | grep -Eq 'wget|curl' && review "$cli container dbus-daemon runs a download check (name used in this case)" ;;
      esac
    done
    IFS=$old_ifs; set +f
  fi
  if ! iids=$(cli_run "$cli" images -q 2>&1); then err "$cli images failed: $(echo "$iids" | head -1)"; continue; fi
  [ -n "$iids" ] || continue
  imgs=$(cli_run "$cli" image inspect --format '{{json .}}' $(echo "$iids" | sort -u) 2>/dev/null) || err "$cli image inspect failed"
  set -f; old_ifs=$IFS; IFS='
'
  for img in $imgs; do
    tags=$(printf '%s' "$img" | sed -n 's/.*"RepoTags": *\[\([^]]*\)\].*/\1/p')
    printf '%s' "$img" | grep -Eq 'AGENT_CONF=[^" ]*agent\.json' && found "$cli image carries the s1n agent (AGENT_CONF ... agent.json): $tags"
    # Podman stores local tags as localhost/<name>.
    case "$tags" in *'"s1nprobe:'*|*'"s1n/'*|*'"localhost/s1nprobe:'*|*'"localhost/s1n/'*) review "$cli image tag used in this case: $tags" ;; esac
  done
  IFS=$old_ifs; set +f
done

# Findings take precedence: a check that could not run never turns a FOUND or REVIEW into exit 2.
[ "$hits" = 1 ] && exit 1
[ "$errs" = 1 ] && exit 2
exit 0
