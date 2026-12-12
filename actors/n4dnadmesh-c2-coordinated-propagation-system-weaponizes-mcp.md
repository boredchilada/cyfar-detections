# n4d/NadMesh: C2-Coordinated Propagation System Weaponizes MCP

Report: [n4d/NadMesh: C2-Coordinated Propagation System Weaponizes MCP](https://cyfar.ca/engagements/n4dnadmesh-c2-coordinated-propagation-system-weaponizes-mcp)

The n4d/NadMesh C2-coordinated worm spread through external MCP `initialize` requests and downloaded a Go agent from C2 and `cdnorigin`. On compromised hosts, it wrote node-ID files and binary self-copies, and installed a watchdog, a cron updater, a login hook, and an SSH key.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637001` | External MCP `initialize` request from the n4d client (`clientInfo.name` `n`, protocol version `2024-11-05`), in any JSON member order |
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637002` | n4d agent download from Mesh Control C2 (`209.99.186[.]235`) |
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637003` | n4d agent download from `cdnorigin[.]net` or a subdomain of it |
| [`suricata/n4d-mcp-worm.rules`](../suricata/n4d-mcp-worm.rules) | Suricata | `sid:1000637005` | External JSON-RPC request whose method name is written with `\u00XX` ASCII escapes, such as `\u0069nitialize` |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Persistence_Watchdog` | Watchdog script respawning the agent and re-downloading from C2 |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Persistence_Updater` | Cron updater script fetching agent updates from `cdnorigin[.]net` or the C2 address, including when the address is written in decimal or hex, provided the script still names the agent path and the `/tmp/.n4d_lock` lock file |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Persistence_Login_Hook` | Shell login hook respawning the agent through `profile.d` or `bashrc`, including a `.bashrc` that already holds other content |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_SSH_Key` | Attacker SSH persistence key as a key entry in `authorized_keys`; a script or note that only quotes the key does not match |
| [`yara/n4d-mcp-worm.yar`](../yara/n4d-mcp-worm.yar) | YARA | `CYFAR_MALWARE_n4d_Agent_Unpacked` | Unpacked UPX and garble-obfuscated n4d Go agent ELF |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `Node-ID files and binary self-copies (high confidence)` | Node-ID, PID, lock, watchdog, and self-copied agent files |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `Login-hook persistence` | Shell login hook in `/etc/profile.d/.sys_alias.sh`, or in `.bashrc` or `.profile` in the home directory of any account |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `SSH persistence key (definitive)` | Attacker ed25519 key in `authorized_keys` or `authorized_keys2` in the home directory of any account |
| [`host/n4d-mcp-worm.sh`](../host/n4d-mcp-worm.sh) | Host | `Cron-based updater` | Crontab and cron file entries referencing `sys-health-monitor` or `cdnorigin[.]net` |

Note: Any external MCP `initialize` request, whatever the client name, is covered by `sid:1000583004` in [`suricata/ai-agent-credential-hunter.rules`](../suricata/ai-agent-credential-hunter.rules). It also fires on legitimate remote MCP clients, so use it where MCP is not meant to be reachable from outside.

Note: The packed agent (UPX and garble) has no dedicated YARA rule. Detect UPX packing generically, unpack with `upx -d`, and scan with `CYFAR_MALWARE_n4d_Agent_Unpacked`.

## Known limits

- The packed agent is detectable only after unpacking. A rule on the UPX header bytes of the observed packed builds (the four `PackHeader` bytes after `UPX!` are `4c 0c 0e 16`) would match them, but those bytes follow the packer build and its settings, so a repacked agent would escape it and none is published. Scanners that do not unpack miss the on-disk agent; unpack first.
- The YARA script rules match literal strings. A script rewritten with shell quoting or split variables for its paths, URLs, or addresses is not matched.
- A watchdog script that is Base64-encoded and piped to `sh` is not matched by `CYFAR_MALWARE_n4d_Persistence_Watchdog`. Decode it before scanning.
- `CYFAR_MALWARE_n4d_SSH_Key` also matches a file that lists the key as a key entry for another purpose, such as an sshd `RevokedKeys` file. Point scans at `authorized_keys*` files.
- The host hunts for node-ID, watchdog, hook, and cron files look at fixed paths. Renamed files are not found. The SSH key check does not depend on file names.
- `sid:1000637001` needs `clientInfo.name` `n`. A client that renames itself is not matched by it; `sid:1000583004` still alerts on the `initialize` request.
- `sid:1000637005` reads the method name only. A JSON-RPC key written with escapes is not matched.

## Tests

- `sid:1000637001`: `tests/fixtures/n4d-1000637001-mcp-init.yaml`
- `sid:1000637002`: `tests/fixtures/n4d-1000637002-c2-download.yaml`
- `sid:1000637003`: `tests/fixtures/n4d-1000637003-cdnorigin.yaml`
- `sid:1000637005`: `tests/fixtures/n4d-1000637005-jsonrpc-unicode-escapes.yaml`
- YARA: `tests/yara/fixtures/n4d-mcp-worm.yml`
- Benign look-alikes for the Suricata rules: `tests/benign-corpus/benign-n4d-lookalikes.yaml`
