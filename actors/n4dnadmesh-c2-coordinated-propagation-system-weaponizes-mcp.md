# n4d/NadMesh: C2-Coordinated Propagation System Weaponizes MCP

Report: [n4d/NadMesh: C2-Coordinated Propagation System Weaponizes MCP](https://cyfar.ca/engagements/n4dnadmesh-c2-coordinated-propagation-system-weaponizes-mcp)

The n4d/NadMesh C2-coordinated worm spread through external MCP `initialize` requests and downloaded a Go agent from C2 and `cdnorigin`. On compromised hosts, it wrote node-ID files and binary self-copies, and installed a watchdog, a cron updater, a login hook, and an SSH key.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637001` | External MCP JSON-RPC `initialize` request |
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637002` | n4d agent download from Mesh Control C2 (`209.99.186[.]235`) |
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637003` | n4d agent download from `cdnorigin[.]net` |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Persistence_Watchdog` | Watchdog script respawning the agent and re-downloading from C2 |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Persistence_Updater` | Cron updater script fetching agent updates from `cdnorigin[.]net` |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Persistence_Login_Hook` | Shell login hook respawning the agent through `profile.d` or `bashrc` |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_SSH_Key` | Attacker SSH persistence key in `authorized_keys` |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Agent_Unpacked` | Unpacked UPX and garble-obfuscated n4d Go agent ELF |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `Node-ID files and binary self-copies (high confidence)` | Node-ID, PID, lock, watchdog, and self-copied agent files |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `Login-hook persistence` | Shell login hook in `/etc/profile.d/.sys_alias.sh` or `/root/.bashrc` |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `SSH persistence key (definitive)` | Attacker ed25519 key in `authorized_keys` |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `Cron-based updater` | Crontab and cron file entries referencing `sys-health-monitor` or `cdnorigin[.]net` |

Note: The packed agent (UPX and garble) has no dedicated YARA rule. Detect UPX packing generically, unpack with `upx -d`, and scan with `CYFAR_MALWARE_n4d_Agent_Unpacked`.

## Tests

- `sid:1000637001`: `tests/fixtures/n4d-1000637001-mcp-init.yaml`
- `sid:1000637002`: `tests/fixtures/n4d-1000637002-c2-download.yaml`
- `sid:1000637003`: `tests/fixtures/n4d-1000637003-cdnorigin.yaml`
