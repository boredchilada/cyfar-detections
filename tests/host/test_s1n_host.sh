#!/bin/sh
# Plants s1n artifacts in a throwaway ROOT and checks host/s1n-docker-api-implant.sh against it.
# Usage: sh tests/host/test_s1n_host.sh [path/to/s1n-docker-api-implant.sh]
# Needs only POSIX sh, mktemp, find and grep. The script under test exits 2 unless uid is 0, so run this as root.
# To run it in a container as root with all capabilities dropped, no network and a read-only repository:
#   docker run --rm --cap-drop ALL --security-opt no-new-privileges --network none --read-only --tmpfs /tmp \
#     -v "$PWD:/repo:ro" debian:stable-slim sh /repo/tests/host/test_s1n_host.sh

script="${1:-$(dirname "$0")/../../host/s1n-docker-api-implant.sh}"
pass=0
fail=0
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

keeper_body='#!/bin/sh
# systemd-resolved-helper keeper - start the node only if it is not already up.
exec /usr/bin/python3 /opt/custom/agent.py
'

# run_case NAME EXPECTED_EXIT EXPECTED_TEXT(or "-") SETUP_COMMAND
run_case() {
  name=$1 want=$2 text=$3 setup=$4
  root="$tmp/root-$pass-$fail"
  mkdir -p "$root/etc" "$root/tmp" "$root/home"
  printf 'root:x:0:0:root:/root:/bin/sh\n' > "$root/etc/passwd"
  ( cd "$root" && eval "$setup" )
  out=$(ROOT="$root" sh "$script" 2>&1)
  got=$?
  ok=1
  [ "$got" = "$want" ] || ok=0
  if [ "$text" != "-" ]; then printf '%s' "$out" | grep -Fq "$text" || ok=0; fi
  if [ "$ok" = 1 ]; then pass=$((pass + 1)); echo "PASS $name"
  else fail=$((fail + 1)); echo "FAIL $name (exit $got, wanted $want, text '$text')"; printf '%s\n' "$out" | sed 's/^/    /'; fi
}

run_case "clean root exits 0" 0 - ':'
run_case "keeper under the staging folder /tmp/.rr" 1 "s1n keeper script" \
  "mkdir -p tmp/.rr && printf '%s' '$keeper_body' > tmp/.rr/.systemd-resolved-helper.keeper"
run_case "keeper under /tmp/.s" 1 "s1n keeper script" \
  "mkdir -p tmp/.s && printf '%s' '$keeper_body' > tmp/.s/.systemd-resolved-helper.keeper"
run_case "keeper under a custom C2_DIR below /opt" 1 "s1n keeper script" \
  "mkdir -p opt/custom/agent && printf '%s' '$keeper_body' > opt/custom/agent/.renamed-unit.keeper"
run_case "keeper under the install folder" 1 "s1n keeper script" \
  "mkdir -p usr/lib/systemd/systemd-resolved-helper && printf '%s' '$keeper_body' > usr/lib/systemd/systemd-resolved-helper/.systemd-resolved-helper.keeper"
run_case "keeper at the container root /.rr" 1 "s1n keeper script" \
  "mkdir -p .rr && printf '%s' '$keeper_body' > .rr/.systemd-resolved-helper.keeper"
run_case "hidden file named like a keeper without the marker text" 0 - \
  "mkdir -p opt/custom && printf 'hello\n' > opt/custom/.backup.keeper"
run_case "unreadable account list with a finding: finding wins, exit 1" 1 "s1n keeper script" \
  "mkdir -p tmp/.rr && printf '%s' '$keeper_body' > tmp/.rr/.systemd-resolved-helper.keeper && rm etc/passwd"
run_case "unreadable account list and no finding: exit 2" 2 "cannot read" "rm etc/passwd"
run_case "keeper-named file outside the searched folders" 0 - \
  "mkdir -p mnt/data && printf '%s' '$keeper_body' > mnt/data/.systemd-resolved-helper.keeper"

rc_block='# >>> systemd-resolved-helper
/bin/sh /tmp/.rr/.systemd-resolved-helper.keeper
# <<< systemd-resolved-helper
'
run_case "rc.local block in a plain /etc/rc.local" 1 "s1n block in" "printf '%s' '$rc_block' > etc/rc.local"
run_case "rc.local block behind the RHEL link to rc.d/rc.local" 1 "etc/rc.d/rc.local" \
  "mkdir -p etc/rc.d && printf '%s' '$rc_block' > etc/rc.d/rc.local && ln -s rc.d/rc.local etc/rc.local"
run_case "ordinary rc.d/rc.local" 0 - "mkdir -p etc/rc.d && printf '#!/bin/sh\ntouch /var/lock/subsys/local\n' > etc/rc.d/rc.local"
run_case "@reboot cron line that starts the agent from a staging folder" 1 "cron entry for the s1n agent" \
  "mkdir -p var/spool/cron && printf '@reboot AGENT_CONF=/tmp/.rr/agent.json /tmp/.rr/z1\n' > var/spool/cron/root"
run_case "ordinary @reboot cron line" 0 - \
  "mkdir -p var/spool/cron && printf '@reboot /usr/local/bin/backup.sh\n' > var/spool/cron/root"
run_case "build left in /tmp/.s without a config" 1 "s1n staging folder with a build" "mkdir -p tmp/.s && : > tmp/.s/z1"
run_case "empty /tmp/.s folder" 0 - "mkdir -p tmp/.s"

# Image tags as Docker and Podman print them, through a stand-in CLI: the live checks need ROOT unset.
tag_case() {
  name=$1 tag=$2 want=$3
  bin="$tmp/bin-$pass-$fail"; mkdir -p "$bin"
  cat > "$bin/podman" <<EOF
#!/bin/sh
case "\$1" in
  ps) ;;
  images) echo sha256:1 ;;
  image) echo '{"Id":"1","RepoTags":["$tag"]}' ;;
esac
EOF
  cp "$bin/podman" "$bin/docker"; chmod +x "$bin/podman" "$bin/docker"
  if PATH="$bin:$PATH" sh "$script" 2>/dev/null | grep -q "podman image tag used in this case"; then got=yes; else got=no; fi
  if [ "$got" = "$want" ]; then pass=$((pass + 1)); echo "PASS $name"
  else fail=$((fail + 1)); echo "FAIL $name (got $got, wanted $want)"; fi
}
tag_case "Podman tag localhost/s1nprobe:1" "localhost/s1nprobe:1" yes
tag_case "Docker tag s1nprobe:1" "s1nprobe:1" yes
tag_case "unrelated tag" "localhost/nginx:1" no

echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
