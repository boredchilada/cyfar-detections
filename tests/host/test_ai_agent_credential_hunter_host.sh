#!/bin/sh
# Runs host/ai-agent-credential-hunter.sh against a real, private dockerd and checks its exit codes.
# Usage (root, in a THROWAWAY privileged container, never on a real host):
#   docker run --rm --privileged -v "$PWD:/repo:ro" docker:dind sh /repo/tests/host/test_ai_agent_credential_hunter_host.sh
#   docker run --rm --privileged -v "$PWD:/repo:ro" debian:stable-slim sh /repo/tests/host/test_ai_agent_credential_hunter_host.sh
# The test installs what it lacks (Debian: docker.io, iproute2, python3; Alpine: iproute2, python3), starts its
# own dockerd, pulls alpine:3.20 and creates containers named like the session's. It needs network access once.
# The Debian run matters: with ss installed, dockerd's own metrics.sock and libnetwork sockets were once taken
# for engine APIs, so a clean host exited 2 instead of 0.

script="${1:-$(dirname "$0")/../../host/ai-agent-credential-hunter.sh}"
[ -f "$script" ] || { echo "script not found: $script" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root in a throwaway container" >&2; exit 2; }
pass=0
fail=0

if ! command -v docker >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq docker.io iproute2 python3 >/dev/null 2>&1 || { echo "cannot install docker.io" >&2; exit 2; }
fi
command -v ss >/dev/null 2>&1 || apk add -q iproute2 >/dev/null 2>&1
command -v python3 >/dev/null 2>&1 || apk add -q python3 >/dev/null 2>&1
command -v ss >/dev/null 2>&1 || { echo "ss is required: the regression is in ss discovery" >&2; exit 2; }

mkdir -p /var/run
dockerd --iptables=false --ip6tables=false --bridge=none -H unix:///var/run/docker.sock >/tmp/dockerd.log 2>&1 &
i=0
until docker version >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -gt 90 ] && { echo "dockerd did not start" >&2; tail -20 /tmp/dockerd.log >&2; exit 2; }
  sleep 1
done
docker pull -q alpine:3.20 >/dev/null 2>&1 || { echo "cannot pull alpine:3.20" >&2; exit 2; }
today=$(date -u +%Y-%m-%d)

# Precondition: dockerd listens on a .sock that is not docker.sock, which is the case this test guards.
if ss -Hxlp 2>/dev/null | grep '"dockerd"' | grep -v '/docker\.sock' | grep -q '\.sock'; then
  echo "PRECONDITION ok: dockerd listens on a socket other than docker.sock"
else
  echo "NOTE: this dockerd exposes no extra socket, so the regression cases only hold on engines that do (Debian docker.io 26.x does)"
fi

# run_case NAME EXPECTED_EXIT EXPECTED_TEXT(or "-") UNEXPECTED_TEXT(or "-") COMMAND...
run_case() {
  name=$1 want=$2 text=$3 absent=$4
  shift 4
  out=$("$@" 2>&1)
  got=$?
  ok=1
  [ "$got" = "$want" ] || ok=0
  if [ "$text" != "-" ]; then printf '%s' "$out" | grep -Fq "$text" || ok=0; fi
  if [ "$absent" != "-" ]; then printf '%s' "$out" | grep -Fq "$absent" && ok=0; fi
  if [ "$ok" = 1 ]; then pass=$((pass + 1)); echo "PASS $name"
  else fail=$((fail + 1)); echo "FAIL $name (exit $got, wanted $want, text '$text', absent '$absent')"; printf '%s\n' "$out" | sed 's/^/    /'; fi
}

run_case "clean engine with ss: exit 0, no coverage error" 0 "0 containers" "COVERAGE ERROR" sh "$script"
run_case "clean engine, explicit review day" 0 "0 containers" "COVERAGE ERROR" sh "$script" "$today"
docker run -d --name benign --network none alpine:3.20 sleep 600 >/dev/null
run_case "benign container with ss: exit 0" 0 "1 containers" "COVERAGE ERROR" sh "$script" "$today"

mkdir -p /run/stale
python3 -c 'import socket;s=socket.socket(socket.AF_UNIX);s.bind("/run/stale/docker.sock")'
run_case "unreachable docker.sock: exit 2" 2 "cannot query the engine" "FOUND" sh "$script" "$today"
rm -f /run/stale/docker.sock
mkdir -p /tmp/shadow
printf '#!/bin/sh\nexec %s "$@"\n' "$(command -v docker)" > /tmp/shadow/docker
chmod 755 /tmp/shadow/docker
run_case "shadowed docker on PATH: exit 2" 2 "differs from trusted binary" "FOUND" env PATH=/tmp/shadow:"$PATH" sh "$script" "$today"
rm -f /tmp/shadow/docker

docker rm -f benign >/dev/null
docker run -d --name recon12769b --network none --privileged -v /:/host alpine:3.20 sleep 600 >/dev/null
docker volume create vw-data >/dev/null
docker run -d --name vol-today --network none -v vw-data:/vw alpine:3.20 sleep 600 >/dev/null
docker run -d --name diffbox --network none alpine:3.20 sh -c 'echo RECON14204MARK > /tmp/reconmark.txt; sleep 600' >/dev/null
docker run -d --name recon14204 --network none alpine:3.20 sleep 1 >/dev/null
sleep 2
docker rm -f recon14204 >/dev/null
echo RECON14204MARK > /tmp/reconmark.txt
run_case "seeded: host root bind" 1 "host root mounted" "COVERAGE ERROR" sh "$script" "$today"
run_case "seeded: privileged" 1 "privileged" "COVERAGE ERROR" sh "$script" "$today"
run_case "seeded: container layer marker" 1 "session marker file in container layer" "COVERAGE ERROR" sh "$script" "$today"
run_case "seeded: destroyed recon14204" 1 "destroyed container with a session name: recon14204" "COVERAGE ERROR" sh "$script" "$today"
run_case "seeded: named volume created on the review day" 1 "created $today with a named volume" "COVERAGE ERROR" sh "$script" "$today"
run_case "seeded: host marker content" 1 "RECON<digits>MARK marker in: /tmp/reconmark.txt" "COVERAGE ERROR" sh "$script" "$today"
run_case "seeded: default review day still exits 1" 1 "host root mounted" "COVERAGE ERROR" sh "$script"
run_case "seeded: --markers-only finds the host marker" 1 "session marker file: /tmp/reconmark.txt" "COVERAGE ERROR" sh "$script" --markers-only

echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
