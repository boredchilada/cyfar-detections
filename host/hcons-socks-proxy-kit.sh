#!/bin/sh
# CYFAR HUNTING hcons Linux host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/hcons-a-socks-proxy-kit-for-windows-linux-and-netscaler.md
# Read-only. Prints FOUND and NOT CHECKED lines. Run it as root: sh hcons-socks-proxy-kit.sh
# To check a mounted disk image, give its path: sh hcons-socks-proxy-kit.sh /mnt/image
# Exit codes: 0 nothing found, 1 findings, 2 nothing found but something could not be checked.
R=${1:-}
found=0; missed=0
hit() { found=$((found + 1)); printf 'FOUND %s\n' "$*"; }
miss() { missed=$((missed + 1)); printf 'NOT CHECKED %s\n' "$*"; }
[ "$(id -u)" = 0 ] || miss 'files and processes of other accounts: run as root'
[ -z "$R" ] || [ -d "$R" ] || { miss "$R is not a folder"; exit 2; }

# 1. Files the installer writes.
for f in /usr/local/lib/hcons/hagent /usr/share/.hcons/hagent /usr/share/.hcons/d.conf /usr/share/.hcons/hagent.sha256 /usr/lib/hcons/wd; do
	[ -e "$R$f" ] && hit "file $R$f"
done

# 2. Service units and cron entries. The installer can use any service name, so the content is searched.
for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /etc/cron.d /etc/crontab /var/spool/cron; do
	[ -e "$R$d" ] || continue
	out=$(grep -rlE '/lib/hcons/|/\.hcons/|hcons agent' "$R$d" 2>/dev/null)
	[ $? -le 1 ] || miss "part of $R$d could not be read"
	[ -z "$out" ] || hit "autostart entry in $(printf '%s' "$out" | tr '\n' ' ')"
done

# 3. Running agent and live connections, on the running system only.
if [ -z "$R" ]; then
	for p in /proc/[0-9]*; do
		[ "${p#/proc/}" = "$$" ] && continue
		cmd=$({ tr '\0' ' ' < "$p/cmdline"; } 2>/dev/null)
		case $cmd in
			*/lib/hcons/*|*/.hcons/*|*hagent\ -conf*|*Linux_httpag*|*telemetrys.app*|*telemetrie.live*|*windowsping.com*|*twtelemetrys.com*) hit "process ${p#/proc/}: $cmd" ;;
		esac
	done
	if command -v ss >/dev/null 2>&1; then
		if all=$(ss -tnp 2>/dev/null); then
			out=$(printf '%s\n' "$all" | grep -E '(^|[[:space:]:[])(143\.246\.211\.95|51\.146\.240\.30|132\.243\.166\.7|64\.204\.80\.111|130\.94\.36\.117|37\.1\.223\.155)\]?:[0-9]')
			[ -z "$out" ] || hit "connection $out"
		else
			miss 'network connections: ss failed'
		fi
	else
		miss 'network connections: ss is not installed'
	fi
fi

printf 'RESULT findings=%s not_checked=%s\n' "$found" "$missed"
[ "$found" = 0 ] || exit 1
[ "$missed" = 0 ] || exit 2
exit 0
