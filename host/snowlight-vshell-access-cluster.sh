# CYFAR HUNTING SNOWLIGHT, VShell, and cPanel intrusion host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/highway-to-vshell-cpanel-cron-jobs-a-docker-upload-and-snowlight.md
# Highway to VShell: cPanel Cron Jobs, a Docker Upload, and SNOWLIGHT

# --- SNOWLIGHT, VShell 4.9.3, and cPanel CVE-2026-41940 Host Hunt ---
CR=$(printf '\r')

# 1. Check host PID namespace for user-space processes backed by a memfd executable (SNOWLIGHT runs VShell as /memfd:a (deleted))
#    and for user-space processes posing as kernel threads. runc's own re-exec clone is not reported as a memfd process when its
#    command line is "runc init"; the kernel-thread name check still runs on it.
#    A real kernel thread has an unreadable /proc/<pid>/exe, so a readable exe with a "[name]" argv[0] is a masquerade.
for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    [ -n "$exe" ] || continue
    cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null || true)
    hit=
    case "$exe" in
        /memfd:runc_cloned:*) case "$cmd" in "runc init"*) ;; *) hit=1 ;; esac ;;
        /memfd:*) hit=1 ;;
    esac
    case "${cmd%% *}" in
        "["?*"]") hit=1 ;;
    esac
    if [ -n "$hit" ]; then
        cwd=$(tr '\0' '\n' < "$p/environ" 2>/dev/null | grep '^CWD=' || true)
        printf "PID=%s EXE=%s CMD=%s %s\n" "${p#/proc/}" "$exe" "$cmd" "$cwd"
    fi
done

# 2. Check disk for the SNOWLIGHT stage binary, the Docker upload, a dropped slw, cron output, and any <8-hex>ws or <8-hex>tcp loader name.
#    /tmp/log_de.log is not listed: the loader only tests for it, and responders create it as an exit guard.
ls -la /tmp/.sysd /tmp/a19b30acws /usr/local/bin/a19b30acws /usr/libexec/a19b30acws /usr/bin/a19b30acws /home/*/slw /home/*/public_html/.s.txt 2>/dev/null
H='[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
for d in /tmp /var/tmp /dev/shm /usr/bin /usr/libexec /usr/local/bin /home/*; do
    for f in "$d"/${H}ws "$d"/${H}tcp; do [ -f "$f" ] && ls -la "$f"; done
done 2>/dev/null

# 3. Inspect cPanel raw session files for this cluster's CVE-2026-41940 canary keys or any CR-terminated session line
grep -rnaE "(nxesec_canary_|^nx=[A-Za-z0-9]{6}=1|${CR})" /var/cpanel/sessions/raw/ 2>/dev/null

# 4. Check cPanel access_log for post-bypass svc<6> account creation (the domain repeats the account name) and for Cron add_line calls
#    that carry the stager, then inspect user crontabs for the /slw or /slt fetch, including s''lw quote splitting
grep -aE '(/cpsess[0-9]+/json-api/createacct\?api\.version=1&username=(svc[a-z0-9]{6})&domain=\2\.example\.com&|cpanel_jsonapi_module=Cron&cpanel_jsonapi_func=add_line&.*command=[^ &]*(RCEOK|(%2[Ff]|/)sl[wt]|s\.txt|http(%3[Aa]|:)(%2[Ff]|/)(%2[Ff]|/)[^ ]*(%7[Cc]|\|)sh))' /usr/local/cpanel/logs/access_log 2>/dev/null
grep -rnE "(/s['\"]{0,2}l[wt]([^A-Za-z0-9._/-]|\$)|public_html/\.s\.txt|RCEOK)" /var/spool/cron/ 2>/dev/null
