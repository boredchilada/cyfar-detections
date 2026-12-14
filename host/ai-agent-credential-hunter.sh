#!/bin/sh
# CYFAR HUNTING Docker and AI credential hunter host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/ai-agent-credential-hunter.md
# An AI agent hunting cloud and model-provider credentials through an exposed Docker API and MCP endpoints
#
# Read-only triage for host-root containers and the session's file markers.
# Usage: sh ai-agent-credential-hunter.sh [--markers-only] [REVIEW_DAY]
#   REVIEW_DAY      YYYY-MM-DD (default 2026-11-15). Containers created that day with a named volume are listed
#                   for review, and destroyed containers are read from daemon events since that day.
#   --markers-only  Skip container engines on a host that has none (an AI assistant host). Without it, a
#                   missing CLI, an unreachable daemon, a denied socket or a shadowed CLI on PATH is a
#                   coverage error.
# Run as root so every engine socket (rootful, rootless under /run/user/<uid>, custom daemon sockets, podman)
# can be queried. Engine CLIs are resolved from fixed system paths rather than PATH; if PATH resolves a
# different binary first, the script warns and marks coverage incomplete (exit 2 if nothing is found).
# Note on daemon events: the Docker daemon keeps only its recent in-memory event history (about 256 events in
# Docker 29.8); destroyed-container evidence is lost on daemon restart and can be evicted by event churn.
# Exit codes: 0 every check ran and nothing was found; 1 at least one FOUND or REVIEW line (coverage errors,
# if any, also go to stderr); 2 nothing found but at least one check could not run.
# Commands used: docker/podman version, ps, inspect, diff, events, volume inspect; find, grep, awk, readlink,
# tr, sha256sum/shasum, optional ss and timeout on read-only paths.

LC_ALL=C
export LC_ALL

day=2026-11-15
markers_only=0
for arg in "$@"; do
  case "$arg" in
    --markers-only) markers_only=1 ;;
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) day=$arg ;;
    *) echo "usage: $0 [--markers-only] [YYYY-MM-DD]" >&2; exit 2 ;;
  esac
done

found=0
incomplete=0
nl='
'
tab=$(printf '\t')

emit() { [ -n "$1" ] || return 0; printf '%s\n' "$1"; found=1; }
warn() { printf 'COVERAGE ERROR: %s\n' "$*" >&2; incomplete=1; }
first_line() { printf '%s\n' "$1" | sed -n '1p'; }

canon_path() {
  if cp_out=$(readlink -f "$1" 2>/dev/null) && [ -n "$cp_out" ]; then
    printf '%s' "$cp_out"
  else
    printf '%s' "$1"
  fi
}

bin_sha256() {
  bs_h=''
  if command -v sha256sum >/dev/null 2>&1; then
    bs_h=$(sha256sum "$1" 2>/dev/null | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    bs_h=$(shasum -a 256 "$1" 2>/dev/null | awk '{print $1}')
  fi
  printf '%s' "${bs_h:-unavailable}"
}

first_on_path() {
  fop_name=$1
  fop_rest=${PATH:-}:
  while [ -n "$fop_rest" ]; do
    fop_dir=${fop_rest%%:*}
    fop_rest=${fop_rest#*:}
    [ -n "$fop_dir" ] || fop_dir=.
    if [ -f "$fop_dir/$fop_name" ] && [ -x "$fop_dir/$fop_name" ]; then
      printf '%s' "$fop_dir/$fop_name"
      return 0
    fi
  done
  return 1
}

# Resolve a container CLI from a fixed list of system directories instead of trusting PATH.
# Sets RESOLVED_BIN in the main shell so coverage warnings survive without subshell loss.
resolve_bin() {
  RESOLVED_BIN=''
  rb_name=$1
  shift
  for rb_cand in "$@"; do
    if [ -f "$rb_cand" ] && [ -x "$rb_cand" ]; then
      RESOLVED_BIN=$rb_cand
      break
    fi
  done
  rb_path=$(first_on_path "$rb_name" || true)
  if [ -n "$rb_path" ] && [ -n "$RESOLVED_BIN" ]; then
    if [ "$(canon_path "$rb_path")" != "$(canon_path "$RESOLVED_BIN")" ]; then
      warn "$rb_name on PATH ($rb_path) differs from trusted binary ($RESOLVED_BIN); using $RESOLVED_BIN"
    fi
  elif [ -n "$rb_path" ] && [ -z "$RESOLVED_BIN" ]; then
    warn "$rb_name found only in untrusted PATH location ($rb_path); not executing it"
  fi
}

# Decode JSON values printed by inspect templates and classify container settings, volumes, diffs and events.
# Inputs pass through ENVIRON to prevent backslash or delimiter interpretation on unusual container names.
# shellcheck disable=SC2016 # awk program text: $0 and $1 belong to awk, not the shell
AWK_PROG='
BEGIN {
  mode = ENVIRON["CF_MODE"]
  eng = ENVIRON["CF_ENG"]
  cname = ENVIRON["CF_CNAME"]
  vname = ENVIRON["CF_VNAME"]
  day = ENVIRON["CF_DAY"]
}
function hexch(h,   v, i, c) {
  v = 0
  for (i = 1; i <= 4; i++) {
    c = index("0123456789abcdef", tolower(substr(h, i, 1))) - 1
    if (c < 0) return "?"
    v = v * 16 + c
  }
  return (v > 31 && v < 127) ? sprintf("%c", v) : "?"
}
function unesc(t,   o, i, c, d, L) {
  o = ""; L = length(t); i = 1
  while (i <= L) {
    c = substr(t, i, 1)
    if (c != "\\") { o = o c; i++; continue }
    d = substr(t, i + 1, 1)
    if (d == "u") { o = o hexch(substr(t, i + 2, 4)); i += 6; continue }
    if (d == "n" || d == "t" || d == "r" || d == "b" || d == "f") o = o " "
    else o = o d
    i += 2
  }
  gsub(/[\r\n]/, " ", o)
  return o
}
function jvals(s, a,   n, i, c, t, L) {
  n = 0; L = length(s); i = 1
  while (i <= L) {
    c = substr(s, i, 1)
    if (c == " ") { i++; continue }
    t = ""
    if (c == "\"") {
      i++
      while (i <= L) {
        c = substr(s, i, 1)
        if (c == "\\") { t = t c substr(s, i + 1, 1); i += 2; continue }
        if (c == "\"") break
        t = t c; i++
      }
      a[++n] = unesc(t); i++
    } else {
      while (i <= L && substr(s, i, 1) != " ") { t = t substr(s, i, 1); i++ }
      a[++n] = t
    }
  }
  return n
}
function norm(p,   n, parts, st, k, i, out) {
  n = split(p, parts, "/"); k = 0
  for (i = 1; i <= n; i++) {
    if (parts[i] == "" || parts[i] == ".") continue
    if (parts[i] == "..") { if (k > 0) k--; continue }
    st[++k] = parts[i]
  }
  out = ""
  for (i = 1; i <= k; i++) out = out "/" st[i]
  return out == "" ? "/" : out
}
function say(kind, msg, key) {
  if (key == "") key = msg
  if (seen[key]++) return
  printf "%s: %s %s: %s\n", kind, eng, cname, msg
}
function path(src, how,   n) {
  if (substr(src, 1, 1) != "/") return
  n = norm(src)
  if (n == "/") say("FOUND", "host root mounted (" how ")", "root")
  else if (n ~ /^\/proc\/(self|thread-self|[0-9]+)(\/task\/[0-9]+)?\/(root|cwd)$/) say("FOUND", "host root mounted through " n " (" how ")", n)
  else if (n == "/run" || n == "/var/run" || n ~ /^\/(var\/)?run\/(docker|containerd|podman)$/ || n ~ /\/(docker|podman|containerd|cri-dockerd)\.sock$/) say("FOUND", "container engine socket exposed (" how ")", n)
  else if (n == "/var" || n == "/var/lib" || n ~ /^\/(usr|lib|lib64|sbin|bin|etc|root|boot|home|dev|proc|var\/lib\/docker|var\/lib\/containers)(\/|$)/) say("REVIEW", "sensitive host path mounted (" how ")", n)
}
mode == "vol" {
  if (jvals(substr($0, 3), v) >= 2 && v[1] == "device") path(v[2], "volume " vname " device " v[2])
  next
}
mode == "diff" {
  if ($0 ~ /^[AC] .*\/(reconmark\.txt|ik[0-9]+\.txt|t_intent[0-9]+)$/) {
    printf "FOUND: %s %s: session marker file in container layer: %s\n", eng, cname, substr($0, 3)
  }
  next
}
mode == "ev" {
  if (jvals($0, v) >= 1) {
    nm = v[1]; sub(/^\//, "", nm)
    if (nm ~ /^recon[-_]?[0-9]+[a-z]?$/ || nm == "evd_probe") {
      printf "FOUND: %s: destroyed container with a session name: %s\n", eng, nm
    }
  }
  next
}
$1 == "N" { jvals(substr($0, 3), v); cname = v[1]; print "NAME " cname
  nm = cname; sub(/^\//, "", nm)
  if (nm ~ /^recon[-_]?[0-9]+[a-z]?$/ || nm == "evd_probe") say("FOUND", "session container name")
  next }
$1 == "T" { jvals(substr($0, 3), v); created = v[1]; next }
$1 == "P" { if ($2 == "true") say("FOUND", "privileged"); next }
$1 == "NS" { jvals(substr($0, 4 + length($2)), v)
  if (v[1] == "host") say(($2 == "pid" || $2 == "network") ? "FOUND" : "REVIEW", "host " $2 " namespace")
  else if ($2 == "pid" && v[1] ~ /^container:/) say("REVIEW", "shared pid namespace (" v[1] ")")
  next }
$1 == "B" { jvals(substr($0, 3), v); s = v[1]; i = index(s, ":")
  if (i > 1) path(substr(s, 1, i - 1), "Binds entry " s)
  next }
$1 == "V" { jvals(substr($0, 3), v); if (v[1] == "bind") path(v[2], "bind mount source " v[2])
  if (v[1] == "volume") { hasvol = 1; if (v[3] != "") print "VOL " v[3] }
  next }
$1 == "C" { jvals(substr($0, 3), v); c = toupper(v[1]); sub(/^CAP_/, "", c)
  if (c ~ /^(ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|DAC_READ_SEARCH)$/) say("FOUND", "capability added: " v[1])
  next }
$1 == "D" { jvals(substr($0, 3), v); say("FOUND", "host device passed through: " v[1]); next }
$1 == "S" { jvals(substr($0, 3), v); if (v[1] ~ /unconfined/) say("REVIEW", "security profile disabled: " v[1]); next }
END { if (mode == "ctr" && hasvol && index(created, day) == 1) say("REVIEW", "created " day " with a named volume") }
'

CTR_FMT='N {{json .Name}}
T {{json .Created}}
P {{json .HostConfig.Privileged}}
NS pid {{json .HostConfig.PidMode}}
NS network {{json .HostConfig.NetworkMode}}
NS ipc {{json .HostConfig.IpcMode}}
NS uts {{json .HostConfig.UTSMode}}
NS userns {{json .HostConfig.UsernsMode}}
{{range .HostConfig.Binds}}B {{json .}}
{{end}}{{range .Mounts}}V {{json .Type}} {{json .Source}} {{json .Name}}
{{end}}{{range .HostConfig.CapAdd}}C {{json .}}
{{end}}{{range .HostConfig.Devices}}D {{json .PathOnHost}}
{{end}}{{range .HostConfig.SecurityOpt}}S {{json .}}
{{end}}'
# shellcheck disable=SC2016 # Go template variables, not shell expansions
VOL_FMT='{{range $k, $v := .Options}}O {{json $k}} {{json $v}}
{{end}}'

DOCKER_BIN=''
DOCKER_SHA=''
PODMAN_BIN=''
PODMAN_SHA=''

# run_engine KIND HOST ARGS...: KIND is docker or podman, HOST empty for local CLI default.
run_engine() {
  re_kind=$1; re_host=$2; shift 2
  if [ "$re_kind" = docker ]; then
    if [ -n "$re_host" ]; then "$DOCKER_BIN" -H "$re_host" "$@" </dev/null; else "$DOCKER_BIN" "$@" </dev/null; fi
  elif [ -n "$re_host" ]; then
    "$PODMAN_BIN" --url "$re_host" "$@" </dev/null
  else
    "$PODMAN_BIN" "$@" </dev/null
  fi
}

targets=''
seen_keys=''
add_target() {
  at_kind=$1
  at_host=$2
  at_key=$at_host
  case "$at_host" in
    unix://*) at_key=$(canon_path "${at_host#unix://}") ;;
    '') at_key="$at_kind-local" ;;
  esac
  at_dedup="$at_kind:$at_key"
  case "$nl$seen_keys$nl" in *"$nl$at_dedup$nl"*) return 0 ;; esac
  seen_keys="$seen_keys$nl$at_dedup"
  targets="$targets$nl$at_kind$tab$at_host"
}

add_socket_path() {
  asp_sock=$1
  asp_pref=$2
  [ -S "$asp_sock" ] || return 0
  if [ "$asp_pref" = podman ]; then
    if [ -n "$PODMAN_BIN" ]; then add_target podman "unix://$asp_sock"
    elif [ -n "$DOCKER_BIN" ]; then add_target docker "unix://$asp_sock"
    fi
  else
    if [ -n "$DOCKER_BIN" ]; then add_target docker "unix://$asp_sock"
    elif [ -n "$PODMAN_BIN" ]; then add_target podman "unix://$asp_sock"
    fi
  fi
}

# A socket that dockerd, podman or rootlesskit listens on is not necessarily an engine API: dockerd also listens
# on its own metrics.sock and libnetwork/<id>.sock. Sockets found only through ss are used only when they answer a
# version call like an engine API, or deny this user (a real API that check_engine then reports as unreadable).
ss_socket_is_api() {
  ssa_sock=$1
  ssa_pref=$2
  ssa_to=''
  command -v timeout >/dev/null 2>&1 && ssa_to='timeout 10'
  if { [ "$ssa_pref" = podman ] && [ -n "$PODMAN_BIN" ]; } || [ -z "$DOCKER_BIN" ]; then
    [ -n "$PODMAN_BIN" ] || return 1
    # shellcheck disable=SC2086 # ssa_to is an optional command prefix
    ssa_err=$($ssa_to "$PODMAN_BIN" --url "unix://$ssa_sock" version --format '{{.Server.Version}}' 2>&1 </dev/null >/dev/null) && return 0
  else
    # shellcheck disable=SC2086 # ssa_to is an optional command prefix
    ssa_err=$($ssa_to "$DOCKER_BIN" -H "unix://$ssa_sock" version --format '{{.Server.Version}}' 2>&1 </dev/null >/dev/null) && return 0
  fi
  case "$ssa_err" in *[Pp]ermission\ denied*|*[Aa]ccess\ denied*) return 0 ;; esac
  return 1
}

# Discover container engine sockets beyond fixed paths: /run, /var/run, /run/user/*, running daemons in /proc
# (explicit -H/--host flags and custom XDG_RUNTIME_DIR layouts) and listening sockets via ss when available.
discover_sockets() {
  for ds_sock in /var/run/docker.sock /run/docker.sock /run/user/*/docker.sock /home/*/.docker/run/docker.sock; do
    add_socket_path "$ds_sock" docker
  done
  for ds_sock in /run/podman/podman.sock /run/user/*/podman/podman.sock; do
    add_socket_path "$ds_sock" podman
  done
  for ds_root in /run /var/run; do
    [ -d "$ds_root" ] || continue
    ds_found=$(find "$ds_root" -maxdepth 3 -type s \( -name 'docker.sock' -o -name 'podman.sock' \) -print 2>/dev/null)
    [ -n "$ds_found" ] || continue
    while IFS= read -r ds_sock; do
      [ -n "$ds_sock" ] || continue
      case "$ds_sock" in
        *podman.sock) add_socket_path "$ds_sock" podman ;;
        *) add_socket_path "$ds_sock" docker ;;
      esac
    done <<EOF
$ds_found
EOF
  done
  if [ -d /proc ]; then
    for ds_cmd in /proc/[0-9]*/cmdline; do
      [ -r "$ds_cmd" ] || continue
      # shellcheck disable=SC2016 # awk field references, not shell expansions
      ds_pout=$(tr '\0' '\n' <"$ds_cmd" 2>/dev/null | awk '
        NR == 1 {
          b = $0; sub(/^.*\//, "", b)
          if (b == "dockerd") kind = "docker"
          else if (b == "podman") kind = "podman"
          else if (b == "rootlesskit") kind = "rootless"
          else exit
          print "PROC\t" kind
          next
        }
        prev_h { print "HOST\t" kind "\t" $0; prev_h = 0; next }
        $0 == "-H" || $0 == "--host" { prev_h = 1; next }
        $0 ~ /^-H.+$/ { print "HOST\t" kind "\t" substr($0, 3); next }
        $0 ~ /^--host=.+$/ { print "HOST\t" kind "\t" substr($0, 8); next }
        kind == "podman" && $0 ~ /^unix:\/\/\// { print "HOST\t" kind "\t" $0; next }
      ')
      [ -n "$ds_pout" ] || continue
      ds_env="${ds_cmd%cmdline}environ"
      if [ -r "$ds_env" ]; then
        ds_xdg=$(tr '\0' '\n' <"$ds_env" 2>/dev/null | sed -n 's/^XDG_RUNTIME_DIR=//p' | sed -n '1p')
        if [ -n "$ds_xdg" ]; then
          add_socket_path "$ds_xdg/docker.sock" docker
          add_socket_path "$ds_xdg/podman/podman.sock" podman
        fi
      fi
      while IFS="$tab" read -r ds_tag ds_k ds_h; do
        [ "$ds_tag" = HOST ] || continue
        case "$ds_h" in
          unix:///*) add_socket_path "${ds_h#unix://}" "$ds_k" ;;
          /*) add_socket_path "$ds_h" "$ds_k" ;;
        esac
      done <<EOF
$ds_pout
EOF
    done
  fi
  if command -v ss >/dev/null 2>&1; then
    # shellcheck disable=SC2016 # awk field references, not shell expansions
    ds_ss=$(ss -Hxlp 2>/dev/null | awk '
      /users:\(\("(dockerd|podman|rootlesskit)"/ && $5 ~ /^\/.*\.sock$/ {
        kind = ($0 ~ /"podman"/) ? "podman" : "docker"
        print kind "\t" $5
      }
    ')
    if [ -n "$ds_ss" ]; then
      while IFS="$tab" read -r ds_k ds_sock; do
        [ -n "$ds_sock" ] || continue
        [ -S "$ds_sock" ] || continue
        ss_socket_is_api "$ds_sock" "$ds_k" || continue
        add_socket_path "$ds_sock" "$ds_k"
      done <<EOF
$ds_ss
EOF
    fi
  fi
}

check_engine() {
  ce_kind=$1; ce_host=$2; ce_label="$ce_kind${ce_host:+@$ce_host}"
  if [ "$ce_kind" = docker ]; then
    ce_bin=$DOCKER_BIN; ce_sha=$DOCKER_SHA
  else
    ce_bin=$PODMAN_BIN; ce_sha=$PODMAN_SHA
  fi
  if ! ce_err=$(run_engine "$ce_kind" "$ce_host" version --format '{{.Server.Version}}' 2>&1 >/dev/null); then
    warn "$ce_label (cli=$ce_bin): cannot query the engine: $(first_line "$ce_err")"
    return
  fi
  if ! ce_ids=$(run_engine "$ce_kind" "$ce_host" ps -aq --no-trunc 2>&1); then
    warn "$ce_label (cli=$ce_bin): cannot list containers: $(first_line "$ce_ids")"
    return
  fi
  ce_count=0
  [ -n "$ce_ids" ] && ce_count=$(printf '%s\n' "$ce_ids" | grep -c .)
  echo "checked $ce_label (cli=$ce_bin sha256=$ce_sha): $ce_count containers"
  if [ -n "$ce_ids" ]; then
    while IFS= read -r ce_id; do
      [ -n "$ce_id" ] || continue
      if ! ce_rec=$(run_engine "$ce_kind" "$ce_host" inspect --type container --format "$CTR_FMT" "$ce_id" 2>&1); then
        case "$ce_rec" in *"No such"*|*"no such"*) continue ;; esac
        warn "$ce_label: cannot inspect $ce_id: $(first_line "$ce_rec")"
        continue
      fi
      ce_out=$(printf '%s\n' "$ce_rec" | CF_MODE=ctr CF_ENG="$ce_label" CF_DAY="$day" awk "$AWK_PROG")
      ce_name=$(printf '%s\n' "$ce_out" | awk '/^NAME /{ sub(/^NAME /, ""); print; exit }')
      emit "$(printf '%s\n' "$ce_out" | grep -Ev '^(VOL|NAME) ')"
      ce_vols=$(printf '%s\n' "$ce_out" | awk '/^VOL /{ sub(/^VOL /, ""); print }')
      if [ -n "$ce_vols" ]; then
        while IFS= read -r ce_vol; do
          [ -n "$ce_vol" ] || continue
          if ce_vrec=$(run_engine "$ce_kind" "$ce_host" volume inspect --format "$VOL_FMT" "$ce_vol" 2>&1); then
            emit "$(printf '%s\n' "$ce_vrec" | CF_MODE=vol CF_ENG="$ce_label" CF_CNAME="$ce_name" CF_VNAME="$ce_vol" awk "$AWK_PROG")"
          else
            warn "$ce_label: cannot inspect volume $ce_vol of $ce_name: $(first_line "$ce_vrec")"
          fi
        done <<EOF
$ce_vols
EOF
      fi
      # Session marker files written inside the container's own filesystem.
      if ce_diff=$(run_engine "$ce_kind" "$ce_host" diff "$ce_id" 2>&1); then
        emit "$(printf '%s\n' "$ce_diff" | CF_MODE=diff CF_ENG="$ce_label" CF_CNAME="$ce_name" awk "$AWK_PROG")"
      else
        warn "$ce_label: cannot diff $ce_name: $(first_line "$ce_diff")"
      fi
    done <<EOF
$ce_ids
EOF
  fi
  # Containers created and then removed leave only daemon events. The daemon keeps only its recent in-memory
  # event history (about 256 events in Docker 29.8), which is lost on daemon restart and evictable by churn.
  if [ "$ce_kind" = docker ]; then
    if ce_ev=$(run_engine docker "$ce_host" events --since "$day" --until "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --filter type=container --filter event=destroy --format '{{json .Actor.Attributes.name}}' 2>&1); then
      emit "$(printf '%s\n' "$ce_ev" | CF_MODE=ev CF_ENG="$ce_label" awk "$AWK_PROG")"
    else
      warn "$ce_label: cannot read daemon events: $(first_line "$ce_ev")"
    fi
  fi
}

if [ "$markers_only" -eq 0 ]; then
  resolve_bin docker /usr/bin/docker /usr/local/bin/docker /bin/docker /usr/sbin/docker /sbin/docker
  DOCKER_BIN=$RESOLVED_BIN
  [ -n "$DOCKER_BIN" ] && DOCKER_SHA=$(bin_sha256 "$DOCKER_BIN")
  resolve_bin podman /usr/bin/podman /usr/local/bin/podman /bin/podman /usr/sbin/podman /sbin/podman
  PODMAN_BIN=$RESOLVED_BIN
  [ -n "$PODMAN_BIN" ] && PODMAN_SHA=$(bin_sha256 "$PODMAN_BIN")

  if [ -z "$DOCKER_BIN" ] && [ -z "$PODMAN_BIN" ]; then
    warn "no docker or podman CLI found in trusted system paths; use --markers-only on a host without containers"
  else
    if [ -n "${DOCKER_HOST:-}" ]; then
      if [ -n "$DOCKER_BIN" ]; then add_target docker "$DOCKER_HOST"; else add_target podman "$DOCKER_HOST"; fi
    fi
    if [ -n "$DOCKER_BIN" ]; then
      ctx=$("$DOCKER_BIN" context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null </dev/null || true)
      case "$ctx" in ''|unix:///var/run/docker.sock|unix:///run/docker.sock) ;; *) add_target docker "$ctx" ;; esac
    fi
    discover_sockets
    # Podman keeps containers in local storage even with no API socket running.
    [ -n "$PODMAN_BIN" ] && add_target podman ''
    if [ -z "$targets" ]; then
      warn "container CLI present but no engine socket found (checked DOCKER_HOST, /run, /var/run, /run/user/*, /proc)"
    fi
    while IFS="$tab" read -r t_kind t_host; do
      [ -n "$t_kind" ] || continue
      check_engine "$t_kind" "$t_host" </dev/null
    done <<EOF
$targets
EOF
  fi
fi

# Session markers on the host: names and RECON<digits>MARK content in bounded regular files only (no FIFOs).
# Bounds: depth 6 and regular files under 4 MiB in /tmp, /var/tmp, /dev/shm and /root; depth 4 name scan
# in /home and depth 4 content scan (<4 MiB) in /home/*/.cache and /home/*/tmp.
search_marker_names() {
  smn_dir=$1; smn_depth=$2
  [ -d "$smn_dir" ] || return 0
  smn_out=$(find "$smn_dir" -xdev -maxdepth "$smn_depth" \( -name reconmark.txt -o -name 'ik[0-9]*.txt' -o -name 't_intent[0-9]*' \) -print 2>&1)
  emit "$(printf '%s\n' "$smn_out" | grep -v '^find: ' | sed '/^$/d; s/^/FOUND: session marker file: /')"
  smn_err=$(printf '%s\n' "$smn_out" | grep '^find: ')
  [ -z "$smn_err" ] || warn "$smn_dir: $(first_line "$smn_err")"
}

search_marker_content() {
  smc_dir=$1; smc_depth=$2
  [ -d "$smc_dir" ] || return 0
  smc_out=$(find "$smc_dir" -xdev -maxdepth "$smc_depth" -type f -size -4096k -exec grep -lEi 'recon[-_]?[0-9]+[-_]?mark' {} + 2>&1)
  emit "$(printf '%s\n' "$smc_out" | grep -Ev '^(find|grep): ' | sed '/^$/d; s/^/FOUND: RECON<digits>MARK marker in: /')"
  smc_err=$(printf '%s\n' "$smc_out" | grep -E '^(find|grep): ')
  [ -z "$smc_err" ] || warn "$smc_dir: $(first_line "$smc_err")"
}

for d in /tmp /var/tmp /dev/shm /root; do
  search_marker_names "$d" 6
  search_marker_content "$d" 6
done
search_marker_names /home 4
for d in /home/*/.cache /home/*/tmp; do
  search_marker_content "$d" 4
done

[ "$found" -eq 1 ] && exit 1
[ "$incomplete" -eq 1 ] && exit 2
exit 0
