#!/bin/sh
# Plants signs of the WP Rocket file manager attack in a throwaway ROOT and checks
# host/wp-rocket-dirty-wrap-copy-fail.sh against it.
# Usage: sh tests/host/test_wp_rocket_dirty_wrap_copy_fail_host.sh [path/to/script.sh]
# Needs POSIX sh, mktemp, find, grep and sha256sum. Runs without root because ROOT points at a temp tree.
# The memory check runs only on a live system and is not covered here.

script="${1:-$(dirname "$0")/../../host/wp-rocket-dirty-wrap-copy-fail.sh}"
pass=0
fail=0
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Example file contents, kept in files so the cases below need no quoting tricks.
cat > "$tmp/wrapped.php" <<'EOF'
<?php $a='base'.'64_decode';$b='gzin'.'flate';$c='=cR/e8Mc';@eval($b($a(strrev($c))));
EOF
cat > "$tmp/plain.php" <<'EOF'
<?php $RLFM_MARK='RLFM_00000000'; if(isset($_GET['ping'])){echo $RLFM_MARK;exit;}
EOF

# run_case NAME EXPECTED_EXIT EXPECTED_TEXT(or "-") SETUP_COMMAND
run_case() {
  name=$1 want=$2 text=$3 setup=$4
  root="$tmp/root-$pass-$fail"
  mkdir -p "$root/var/www/html/wp-content/uploads" "$root/tmp" "$root/var/tmp" "$root/usr/bin"
  printf 'shell-binary-stand-in\n' > "$root/usr/bin/bash"
  printf 'su-stand-in\n' > "$root/usr/bin/su" && chmod 4755 "$root/usr/bin/su"
  printf '<?php echo gzinflate(base64_decode($packed)); // ordinary use\n' > "$root/var/www/html/wp-content/cache.php"
  ( cd "$root" && eval "$setup" )
  out=$(ROOT="$root" sh "$script" 2>&1)
  got=$?
  ok=1
  [ "$got" = "$want" ] || ok=0
  if [ "$text" != "-" ]; then printf '%s' "$out" | grep -Fq -- "$text" || ok=0; fi
  if [ "$ok" = 1 ]; then pass=$((pass + 1)); echo "PASS $name"
  else fail=$((fail + 1)); echo "FAIL $name (exit $got, wanted $want, text '$text')"; printf '%s\n' "$out" | sed 's/^/    /'; fi
}

up=var/www/html/wp-content/uploads

run_case "clean root with ordinary PHP and a system setuid program exits 0" 0 - ':'
run_case "wrapped file manager under any name" 1 "wrapped PHP file" "cp '$tmp/wrapped.php' $up/menu.php"
run_case "plain file manager with the marker" 1 "file manager code" "cp '$tmp/plain.php' $up/tools.php"
run_case "planted file name with harmless content is a REVIEW" 1 "REVIEW PHP file named like" \
  "printf '<?php // empty\n' > $up/filemanagerab12cd.php"
run_case "copy in the web root with r_ in front is a REVIEW" 1 "REVIEW PHP file named like" \
  "printf '<?php // empty\n' > var/www/html/r_filemanagerab12cd.php"
run_case "hidden administrator plugin" 1 "hides a WordPress administrator" \
  "mkdir -p var/www/html/wp-content/mu-plugins && printf '%s' \"<?php // meta_key='_sl_hidden_admin'\" > var/www/html/wp-content/mu-plugins/sl-hidden-admin.php"
run_case "upload page name from a later user is a REVIEW" 1 "REVIEW PHP file named like" \
  "printf '<?php // empty\n' > $up/up_ab12c.php"
run_case "clean run lists the web folder it searched" 0 "INFO   web folder searched" ':'
run_case "web root that is a symbolic link is still searched" 1 "file manager code" \
  "mkdir -p data/site && cp '$tmp/plain.php' data/site/tools.php && rm -rf var/www && ln -s ../data/site var/www"
run_case "web folder with no PHP file is an ERROR and exit 2, not a clean result" 2 "no PHP file in the web folders searched" \
  "rm -f var/www/html/wp-content/cache.php"
run_case "longer file manager name is not flagged" 0 - \
  "printf '<?php // plugin file\n' > $up/filemanager-settings.php"
run_case "domain check file in the web root" 1 "NOX-DOMAIN-VERIFY-OK" \
  "printf 'NOX-DOMAIN-VERIFY-OK\nexample.com\n' > var/www/html/verify.txt"
run_case "ordinary verify.txt is not flagged" 0 - \
  "printf 'google-site-verification: abc\n' > var/www/html/verify.txt"
run_case ".lpe folder in uploads" 1 "exploit staging folder" "mkdir -p $up/.lpe"
run_case ".lpe folder in /var/tmp" 1 "exploit staging folder" "mkdir -p var/tmp/.lpe"
run_case "setuid file in uploads" 1 "setuid file in a web or temporary folder" \
  "mkdir -p $up/.lpe && printf 'x' > $up/.lpe/.rb && chmod 4755 $up/.lpe/.rb"
run_case "exploit output file name in /tmp" 1 "file name used in this attack" "printf 'x' > tmp/.cfo"
run_case "setuid copy of bash in a system folder" 1 "setuid copy of a shell" \
  "cp usr/bin/bash usr/bin/helper && chmod 4755 usr/bin/helper"
# WEBROOTS adds a folder outside the default list.
root="$tmp/webroots"; mkdir -p "$root/data/site" "$root/tmp"
cp "$tmp/plain.php" "$root/data/site/x.php"
out=$(ROOT="$root" sh "$script" 2>&1); got=$?
if [ "$got" = 2 ] && printf '%s' "$out" | grep -Fq "no web folder found"; then pass=$((pass + 1)); echo "PASS no web folder in the default list is an ERROR and exit 2, not a clean result"
else fail=$((fail + 1)); echo "FAIL no web folder in the default list is an ERROR and exit 2 (exit $got)"; printf '%s\n' "$out" | sed 's/^/    /'; fi
out=$(ROOT="$root" WEBROOTS="/data/site" sh "$script" 2>&1); got=$?
if [ "$got" = 1 ] && printf '%s' "$out" | grep -Fq "file manager code"; then pass=$((pass + 1)); echo "PASS WEBROOTS folder is searched"
else fail=$((fail + 1)); echo "FAIL WEBROOTS folder is searched (exit $got)"; printf '%s\n' "$out" | sed 's/^/    /'; fi
out=$(ROOT="$root" WEBROOTS="/no/such" sh "$script" 2>&1); got=$?
if [ "$got" = 2 ]; then pass=$((pass + 1)); echo "PASS missing WEBROOTS folder exits 2"
else fail=$((fail + 1)); echo "FAIL missing WEBROOTS folder exits 2 (exit $got)"; fi

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
