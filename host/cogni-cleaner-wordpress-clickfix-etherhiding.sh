#!/bin/sh
# CYFAR HUNTING cogni-cleaner WordPress host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md
# Read-only host triage for cogni-cleaner WordPress persistence and Linux/macOS endpoint staging markers.
#
# Usage: sh cogni-cleaner-wordpress-clickfix-etherhiding.sh [<WP_ROOT>] [--sql-dump <FILE>] [--access-log <FILE>] [--endpoint-home <DIR>]
#
# Does not execute PHP, WP-CLI, Node.js, or database queries against live tables.
# Inspects WordPress plugin folders (including lite-speed-cache-cogni-disabled-*), MU-plugins, wp-config.php,
# wp-content/uploads/cogni-cleaner-report.txt, optional SQL-dump or web-log files, and optional Linux/macOS
# user home directories (unixkernalloader.desktop, com.AppleAccountSync.plist, .vs_cache, .cache/rt, .clipwatcher).
# Exit codes:
#   0  all inspected stores readable and no markers found
#   1  at least one marker found (coverage warnings, if any, stay on stderr)
#   2  invalid arguments, invalid WP_ROOT, or unreadable required/requested store or file when clean

LC_ALL=C
export LC_ALL

usage() {
  echo "usage: $0 [<WP_ROOT>] [--sql-dump <FILE>] [--access-log <FILE>] [--endpoint-home <DIR>]" >&2
}

if [ "$#" -lt 1 ]; then
  usage
  exit 2
fi

WP_ROOT=''
SQL_DUMP=''
ACCESS_LOG=''
ENDPOINT_HOMES=''

case "$1" in
  --*) ;;
  *)
    WP_ROOT=$1
    shift
    ;;
esac

while [ "$#" -gt 0 ]; do
  case "$1" in
    --sql-dump)
      shift
      [ "$#" -gt 0 ] || { usage; exit 2; }
      SQL_DUMP=$1
      shift
      ;;
    --access-log)
      shift
      [ "$#" -gt 0 ] || { usage; exit 2; }
      ACCESS_LOG=$1
      shift
      ;;
    --endpoint-home)
      shift
      [ "$#" -gt 0 ] || { usage; exit 2; }
      if [ -z "$ENDPOINT_HOMES" ]; then
        ENDPOINT_HOMES=$1
      else
        ENDPOINT_HOMES="$ENDPOINT_HOMES
$1"
      fi
      shift
      ;;
    *)
      usage
      exit 2
      ;;
  esac
done

if [ -z "$WP_ROOT" ] && [ -z "$ENDPOINT_HOMES" ]; then
  usage
  exit 2
fi

found=0
incomplete=0

say_found() {
  printf 'FOUND: %s\n' "$1"
  found=1
}

warn_cov() {
  printf 'COVERAGE ERROR: %s\n' "$1" >&2
  incomplete=1
}

scan_tree_files() {
  tree_dir=$1
  max_d=$2
  cogni_re=$3
  lenai_re=$4
  label_kind=$5

  list_tmp=$(find "$tree_dir" -maxdepth "$max_d" -type f -size -4096k 2>/dev/null)
  find_rc=$?
  if [ "$find_rc" -ne 0 ]; then
    warn_cov "Unreadable subdirectory under $tree_dir"
  fi
  if [ -n "$list_tmp" ]; then
    OLD_IFS=$IFS
    IFS='
'
    set -f
    for fpath in $list_tmp; do
      [ -n "$fpath" ] || continue
      if [ "$label_kind" = "plugin" ]; then
        case "$fpath" in
          *.php|*.js) ;;
          *) continue ;;
        esac
      fi
      if [ ! -r "$fpath" ]; then
        warn_cov "Unreadable $label_kind file: $fpath"
        continue
      fi
      if grep -qE "$cogni_re" "$fpath" 2>/dev/null; then
        say_found "cogni-cleaner kit marker in $label_kind file: $fpath"
      elif [ -n "$lenai_re" ] && grep -qE "$lenai_re" "$fpath" 2>/dev/null; then
        say_found "ErrTraffic/LenAI overlay marker in $label_kind file: $fpath"
      fi
    done
    set +f
    IFS=$OLD_IFS
  fi
}

if [ -n "$WP_ROOT" ]; then
if [ ! -d "$WP_ROOT" ] || [ ! -r "$WP_ROOT" ]; then
  warn_cov "WordPress root missing or unreadable: $WP_ROOT"
  if [ -z "$ENDPOINT_HOMES" ]; then
    exit 2
  fi
elif [ ! -r "$WP_ROOT/wp-includes/version.php" ] && [ ! -r "$WP_ROOT/wp-settings.php" ]; then
  warn_cov "Path does not appear to be a readable WordPress root: $WP_ROOT"
  if [ -z "$ENDPOINT_HOMES" ]; then
    exit 2
  fi
else

# 1. Active or disabled plugin folders and known MU-plugins
wp_content="$WP_ROOT/wp-content"
if [ ! -d "$wp_content" ] || [ ! -r "$wp_content" ]; then
  warn_cov "wp-content missing or unreadable under $WP_ROOT"
else
  plugins_dir="$wp_content/plugins"
  if [ -d "$plugins_dir" ] && [ ! -r "$plugins_dir" ]; then
    warn_cov "Unreadable plugins directory: $plugins_dir"
  elif [ -d "$plugins_dir" ]; then
    for d in "$plugins_dir"/cogni-mu-cleaner "$plugins_dir"/lite-speed-cache-cogni "$plugins_dir"/lite-speed-cache-cogni-disabled-*; do
      if [ -e "$d" ]; then
        say_found "plugin artifact present: $d"
      fi
    done
    scan_tree_files "$plugins_dir" 3 \
      'COGNI_CAPTCHA_JS_B64|lsc_cogni_self_update_push|lsc_cogni_lock_uploads|lsc-cogni-rival-kill-9\.3\.9|__cogniRivalKill|0xf70730A4E5b89B6C6E02EdaeD582badf6465e9D9|0x289FD372FC932A5C68846b97E249A4e4299f4f48' \
      '#bw-cf-root|0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2' \
      "plugin"
  fi

  mu_dir="$wp_content/mu-plugins"
  if [ -d "$mu_dir" ] && [ ! -r "$mu_dir" ]; then
    warn_cov "Unreadable mu-plugins directory: $mu_dir"
  elif [ -d "$mu_dir" ]; then
    for mu_name in 0cogni-ping.php 0cogni-rival.php 0cogni-guard.php 0cogni-self-update.php 0cogni-upload-lock.php; do
      if [ -e "$mu_dir/$mu_name" ]; then
        say_found "MU-plugin present: $mu_dir/$mu_name"
      fi
    done
    scan_tree_files "$mu_dir" 2 \
      '<!--COGNI_PING-->|lsc_cogni_self_update_push|lsc_cogni_lock_uploads|cogni_captcha_js|cogni_rival_kill_js' \
      '#bw-cf-root|0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2' \
      "MU"
  fi

  report_file="$wp_content/uploads/cogni-cleaner-report.txt"
  if [ -e "$report_file" ]; then
    say_found "cleanup report file present: $report_file"
  fi
fi

# 2. wp-config.php lock comment and WP_CACHE tampering (supports standard parent-directory placement)
wp_cfg="$WP_ROOT/wp-config.php"
if [ ! -e "$wp_cfg" ] && [ -e "$WP_ROOT/../wp-config.php" ] && [ ! -e "$WP_ROOT/../wp-settings.php" ]; then
  wp_cfg="$WP_ROOT/../wp-config.php"
fi
if [ -e "$wp_cfg" ]; then
  if [ ! -r "$wp_cfg" ]; then
    warn_cov "wp-config.php exists but is unreadable: $wp_cfg"
  else
    if grep -q 'lsc-cogni-upload-lock' "$wp_cfg" 2>/dev/null; then
      say_found "upload lock comment (lsc-cogni-upload-lock) in $wp_cfg"
    fi
    if grep -qE "define\([[:space:]]*['\"]WP_CACHE['\"][[:space:]]*,[[:space:]]*false[[:space:]]*\)" "$wp_cfg" 2>/dev/null; then
      printf 'REVIEW: WP_CACHE set to false in %s\n' "$wp_cfg"
    fi
  fi
else
  warn_cov "wp-config.php not found at root or parent path: $WP_ROOT/wp-config.php"
fi

fi
fi

# 3. Optional read-only SQL dump inspection for wp_options
if [ -n "$SQL_DUMP" ]; then
  if [ ! -f "$SQL_DUMP" ] || [ ! -r "$SQL_DUMP" ]; then
    warn_cov "SQL dump missing or unreadable: $SQL_DUMP"
  else
    if grep -qE 'cogni_captcha_js|cogni_rival_kill_js|lsc_cogni_uploads_locked|litespeed_cache_rival_cleanup_v5' "$SQL_DUMP" 2>/dev/null; then
      say_found "kit wp_options marker found in SQL dump: $SQL_DUMP"
    fi
  fi
fi

# 4. Optional read-only HTTP access log inspection for kit endpoints and AJAX actions
if [ -n "$ACCESS_LOG" ]; then
  if [ ! -f "$ACCESS_LOG" ] || [ ! -r "$ACCESS_LOG" ]; then
    warn_cov "Access log missing or unreadable: $ACCESS_LOG"
  else
    if grep -qE 'cogni-cleaner-report\.txt|lsc_cogni_self_update_ping|lsc_cogni_self_update_push|lsc_cogni_lock_uploads' "$ACCESS_LOG" 2>/dev/null; then
      say_found "kit HTTP endpoint or AJAX marker found in access log: $ACCESS_LOG"
    fi
  fi
fi

# 5. Optional read-only Linux/macOS endpoint home inspection (--endpoint-home)
if [ -n "$ENDPOINT_HOMES" ]; then
  OLD_IFS=$IFS
  IFS='
'
  for ehome in $ENDPOINT_HOMES; do
    [ -n "$ehome" ] || continue
    if [ ! -d "$ehome" ] || [ ! -r "$ehome" ]; then
      warn_cov "Endpoint home missing or unreadable: $ehome"
      continue
    fi
    for ep in \
      "$ehome/.config/autostart/unixkernalloader.desktop" \
      "$ehome/.local/share/unixkernalloader" \
      "$ehome/.local/share/unixkernalloader/agent" \
      "$ehome/Library/LaunchAgents/com.AppleAccountSync.plist" \
      "$ehome/.vs_cache/main.js" \
      "$ehome/.vs_cache/key-agent.js" \
      "$ehome/.vs_cache/source" \
      "$ehome/.vs_cache/client.pid" \
      "$ehome/.cache/rt/w.sh" \
      "$ehome/.cache/rt/d.js" \
      "$ehome/.cache/rt/n/bin/node" \
      "$ehome/.clipwatcher/current.json" \
      "$ehome/.clipwatcher/mods.jsonl"
    do
      if [ -e "$ep" ]; then
        say_found "endpoint staging or persistence artifact present: $ep"
      fi
    done
    for fz in "$ehome"/.vs_cache/fz-resume-*.json; do
      if [ -e "$fz" ]; then
        say_found "endpoint port 3011 upload resume file present: $fz"
      fi
    done
  done
  IFS=$OLD_IFS
fi

if [ "$found" -eq 1 ]; then
  exit 1
fi
if [ "$incomplete" -eq 1 ]; then
  exit 2
fi
exit 0
