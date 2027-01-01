#!/bin/sh
# CYFAR HUNTING WP Rocket file manager and Linux root exploit host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/wp-rocket-dirty-wrap-copy-fail.md
# WP Rocket Attack Delivers Dirty Wrap and Copy Fail Root Exploits
#
# Read-only. Run as root, and run it BEFORE a reboot: Dirty Wrap changes a program only in memory,
# and a reboot erases that change.
# Prints FOUND (sign of this attack), REVIEW (needs a human look), INFO (context) and ERROR (a check
# could not run) lines.
# Exit 0: nothing matched in the folders it lists. Exit 1: at least one FOUND or REVIEW line. Exit 2:
# a check could not run and nothing was found (findings are still printed; an error never hides a match).
# A clean result does not clear a server: a reboot or memory pressure erases the memory change, and an
# attacker with root can delete the files this script looks for.
# When a program differs in memory from disk, the script stops there, because the file searches read many
# files and can push the changed copy out of memory. Save evidence, then run it again with FULL=1.
# The memory check covers setuid programs in the system folders only.
# ROOT=/path checks a mounted image instead of the live system (the memory and module checks are skipped).
# WEBROOTS="/data/sites /opt/app/public" adds web folders to the default list.

LC_ALL=C; export LC_ALL
R="${ROOT:-}"
hits=0
errs=0
nl='
'

# Control characters in file names are printed as '?', so a hostile name cannot fake a line or move the cursor.
say()    { printf '%s %s\n' "$1" "$(printf '%s' "$2" | tr '\000-\037\177-\237' '?')"; }
found()  { say "FOUND " "$*"; hits=1; }
review() { say "REVIEW" "$*"; hits=1; }
info()   { say "INFO  " "$*"; }
err()    { say "ERROR " "$*" >&2; errs=1; }

if [ -z "$R" ] && [ "$(id -u)" != 0 ]; then
  err "not running as root; other users' files and some setuid programs may be unreadable"
fi

# each LABEL KIND LIST: print one line per path in a newline-separated list.
each() {
  label=$1 kind=$2 list=$3
  oldifs=$IFS; IFS=$nl; set -f
  for p in $list; do [ -n "$p" ] && $kind "$label: $p"; done
  set +f; IFS=$oldifs
}

# search FOLDERS find-arguments...: run find over a newline-separated folder list; report a failed walk.
# -H follows a start folder that is a symbolic link, such as a web root that points to another disk.
search() {
  folders=$1; shift
  [ -n "$folders" ] || return 0
  oldifs=$IFS; IFS=$nl; set -f
  # shellcheck disable=SC2086
  find -H $folders "$@" 2>/dev/null
  rc=$?
  set +f; IFS=$oldifs
  return $rc
}
# grepfiles FOLDERS -E|-F PATTERN find-arguments...: list matching files. grep exits 1 when a batch
# has no match, which must not look like a failed walk, so only a grep error (2 or more) counts.
grepfiles() {
  folders=$1 GREP_MODE=$2 GREP_PAT=$3; shift 3
  export GREP_MODE GREP_PAT
  search "$folders" "$@" -exec sh -c 'grep -l "$GREP_MODE" -- "$GREP_PAT" "$@"; [ $? -le 1 ]' sh {} +
}
# A find that hits an unreadable folder exits non-zero; that is a coverage gap, so say so.
walked() { [ "$1" = 0 ] || err "could not read every folder while checking: $2"; }
sum() { { sha256sum < "$1"; } 2>/dev/null | cut -d' ' -f1; }

# The setuid programs in the system folders. Steps 1 and 5 use this list.
sysdirs=""
for d in "$R"/usr/bin "$R"/usr/sbin "$R"/usr/local/bin "$R"/usr/local/sbin "$R"/usr/lib "$R"/usr/libexec "$R"/opt; do
  [ -d "$d" ] && sysdirs="$sysdirs$nl$d"
done
[ -L "$R/bin" ] || { [ -d "$R/bin" ] && sysdirs="$sysdirs$nl$R/bin"; }
[ -L "$R/sbin" ] || { [ -d "$R/sbin" ] && sysdirs="$sysdirs$nl$R/sbin"; }
setuid=$(search "$sysdirs" -xdev -type f -perm -4000)
walked $? "setuid programs"

# 1. Live system only, and first: compare each setuid program in memory with its copy on disk.
# A normal read returns the kernel's cached copy. A direct read (O_DIRECT) goes to the disk.
# Dirty Wrap changes only the cached copy. A reboot, a cache flush or memory pressure can erase the change,
# and the file searches below read many files, so this check runs before them.
# Tested on ext4. On ZFS and btrfs a direct read can still come from memory, so the script does not
# trust it there: compare against the package's hash or another known-good hash.
if [ -z "$R" ]; then
  probe=""
  oldifs=$IFS; IFS=$nl; set -f
  for f in $setuid; do [ -n "$f" ] && { probe=$f; break; }; done
  set +f; IFS=$oldifs
  if [ -z "$probe" ]; then
    err "no setuid program found to compare"
  elif ! dd if="$probe" of=/dev/null iflag=direct bs=1M count=1 2>/dev/null; then
    err "direct reads do not work on this filesystem or dd; the memory check did not run"
  else
    n=0
    memdiff=0
    oldifs=$IFS; IFS=$nl; set -f
    for f in $setuid; do
      [ -n "$f" ] || continue
      case "$(stat -f -c %T "$f" 2>/dev/null)" in
        zfs|btrfs) err "ZFS or btrfs: a direct read can come from memory; compare with the package hash: $f"; continue ;;
      esac
      a=$(sum "$f")
      # One direct read gives both the hash and dd's exit status, so a read that fails, even part way,
      # is an error and never counts as a difference.
      r=$( { { dd if="$f" iflag=direct bs=1M 2>/dev/null; echo "rc=$?" >&3; } | sha256sum | cut -d' ' -f1; } 3>&1 )
      b=""
      case "$r" in *"rc=0"*) b=$(printf '%s\n' "$r" | grep -v '^rc=') ;; esac
      if [ -z "$a" ] || [ -z "$b" ]; then err "could not compare: $f"; continue; fi
      n=$((n + 1))
      if [ "$a" != "$b" ]; then
        memdiff=1
        found "in memory this program differs from its copy on disk (save evidence before a reboot): $f"
      fi
    done
    set +f; IFS=$oldifs
    info "compared $n setuid programs in memory and on disk"
  fi
  # The exploits make the kernel load these modules. Servers that use kernel TLS, bonded network
  # interfaces or kernel crypto sockets load them too, so this is context, not a finding.
  for m in tls bonding af_alg algif_aead authencesn; do
    [ -d "/sys/module/$m" ] && info "kernel module loaded: $m"
  done
  if [ "${memdiff:-0}" = 1 ] && [ -z "${FULL:-}" ]; then
    info "stopped before the file searches, which read many files and can push the changed copy out of memory; save evidence, then run again with FULL=1"
    exit 1
  fi
fi

# Web folders and world-writable folders that exist.
roots=""
for d in "$R"/var/www "$R"/srv "$R"/usr/share/nginx "$R"/www/wwwroot "$R"/opt/lampp/htdocs \
         "$R"/home/*/public_html "$R"/home/*/www "$R"/home/*/htdocs "$R"/home/*/domains; do
  [ -d "$d" ] && roots="$roots$nl$d"
done
for d in ${WEBROOTS:-}; do
  if [ -d "$R$d" ]; then roots="$roots$nl$R$d"; else err "WEBROOTS folder not found: $d"; fi
done
tmps=""
for d in "$R"/tmp "$R"/var/tmp "$R"/dev/shm; do [ -d "$d" ] && tmps="$tmps$nl$d"; done
if [ -n "$roots" ]; then
  each "web folder searched" info "$roots"
  # A default folder that exists but holds no site must not look like a clean result.
  out=$(search "$roots" -type f -name '*.php' -print -quit)
  [ -n "$out" ] || err "no PHP file in the web folders searched; if your sites are elsewhere, set WEBROOTS and run again"
else err "no web folder found in the default list; the web file checks did not run. Set WEBROOTS and run again"; fi

# 2. The file manager: plain code, wrapped code, and the planted file name.
out=$(grepfiles "$roots" -E 'RLFM_(MARK|ISO|ROOT_FORCED)|silas@fm:' -type f -name '*.php' -size -4096k)
walked $? "file manager code"
each "file manager code (RLFM_ marker or silas@fm prompt)" found "$out"

out=$(grepfiles "$roots" -F "\$a='base'.'64_decode';\$b='gzin'.'flate';" -type f -name '*.php' -size -4096k)
walked $? "wrapped file manager"
each "wrapped PHP file (reversed Base64 and gzinflate behind split function names)" found "$out"

out=$(search "$roots" -type f \( -name 'filemanager??????.php' -o -name 'r_filemanager??????.php' -o -name 'up_?????.php' \))
walked $? "file manager name"
each "PHP file named like the delivered file manager or the later upload page" review "$out"

# The file manager can create a WordPress administrator and hide it from the Users page with this plugin.
out=$(grepfiles "$roots" -F '_sl_hidden_admin' -type f -name '*.php' -size -4096k)
walked $? "hidden administrator plugin"
each "plugin that hides a WordPress administrator (check wp_usermeta for the key _sl_hidden_admin)" found "$out"

# 3. The domain check file the operator sent for the web root.
out=$(grepfiles "$roots" -F 'NOX-DOMAIN-VERIFY-OK' -maxdepth 6 -type f \( -name '*.php' -o -name '*.txt' \) -size -16k)
walked $? "domain check file"
each "domain check file (NOX-DOMAIN-VERIFY-OK)" found "$out"

# 4. Exploit staging: .lpe folders and the file names used in the commands.
out=$(search "$roots$tmps" -type d -name '.lpe')
walked $? ".lpe folders"
each "exploit staging folder" found "$out"

out=$(search "$roots$tmps" -type f \( -name '.slrb' -o -name '.cfo' -o -name '.sl_dw.py' -o -name 'zz_cdw.txt' \
  -o -name 'cdw.out' -o -name 'zzdw.sh' -o -name 'zzdw2.sh' -o -name 'zzunp.php' -o -name 'zzcp.php' \
  -o -name 'cdws.b64' -o -name 'cdw.b64' -o -name 'cdwsraw.b64' \
  -o -name 'chrisdw' -o -name 'chrisdw2' -o -name 'chrisdws' \))
walked $? "exploit file names"
each "file name used in this attack" review "$out"

# 5. Setuid files where none belong, and setuid copies of a shell anywhere in the system folders.
out=$(search "$roots$tmps" -type f -perm -4000)
walked $? "setuid files in web and temporary folders"
each "setuid file in a web or temporary folder" found "$out"

shells=""
for s in bash dash sh; do
  for d in "$R"/bin "$R"/usr/bin; do
    [ -f "$d/$s" ] && h=$(sum "$d/$s") && [ -n "$h" ] && shells="$shells $h"
  done
done
oldifs=$IFS; IFS=$nl; set -f
for f in $setuid; do
  [ -n "$f" ] || continue
  h=$(sum "$f")
  [ -n "$h" ] || { err "unreadable setuid program: $f"; continue; }
  case " $shells " in *" $h "*) found "setuid copy of a shell: $f" ;; esac
done
set +f; IFS=$oldifs

[ "$hits" = 1 ] && exit 1
[ "$errs" = 1 ] && exit 2
exit 0
