#!/bin/sh
# CYFAR HUNTING n4d MCP worm host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/n4dnadmesh-c2-coordinated-propagation-system-weaponizes-mcp.md
# n4d/NadMesh: C2-Coordinated Propagation System Weaponizes MCP
#
# These are hunt commands, not a script to run blindly. Read each one, understand
# what it checks, and run the relevant ones on hosts you suspect are compromised.
# Paths and the SSH key were confirmed during controlled detonation and live capture.

# --- Node-ID files and binary self-copies (high confidence) ---
# The worm writes a 16-char hex node ID triplicated across /tmp, /var/tmp, /dev/shm,
# plus PID/lock files and binary self-copies.
find /dev/shm /tmp /var/tmp -name '.n4d_nid' -o -name '.agent.pid' -o -name '.agent.lock' -o -name '.wd' 2>/dev/null
ls -la /var/tmp/.a /usr/local/lib/.a /tmp/.sys-health-monitor 2>/dev/null

# --- Login-hook persistence ---
# Respawns the worm on user login via profile.d or a shell startup file. The report shows /root/.bashrc; the startup
# files of every other account are checked too, in case the MCP server does not run as root.
(getent passwd | cut -d: -f6; echo /root) | sort -u | while IFS= read -r h; do
  grep -l 'pgrep.*var/tmp/\.a\|/var/tmp/\.wd' "$h/.bashrc" "$h/.profile" 2>/dev/null
done
grep -l 'pgrep.*var/tmp/\.a\|/var/tmp/\.wd' /etc/profile.d/.sys_alias.sh /etc/profile.d/*.sh 2>/dev/null

# --- SSH persistence key (definitive) ---
# The attacker's ed25519 key appended to authorized_keys. Checked in the home directory of every account, in both
# authorized_keys and authorized_keys2 (OpenSSH reads both by default on some distributions).
(getent passwd | cut -d: -f6; echo /root) | sort -u | while IFS= read -r h; do
  grep -HF 'AAAAC3NzaC1lZDI1NTE5AAAAIJKH4g/SD6c00i5PzlWWkwXJwIHEac+nlAjg6WeOHUq3' "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2" 2>/dev/null
done

# --- Cron-based updater ---
# Fetches updates from cdnorigin.net, falls back to the C2 IP on port 9090.
crontab -l 2>/dev/null | grep -E 'sys-health-monitor|cdnorigin'
find /var/spool/cron /etc/cron.d /etc/crontabs -type f -exec grep -l 'sys-health-monitor\|cdnorigin' {} \; 2>/dev/null
