# A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2

Report: [A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2](https://cyfar.ca/engagements/a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2)

Docker API abuse delivered a Hermes plugin and AdaptixC2 alongside miners and a credential stealer. On the host, the intrusion left a `hermes-internal` binary, a unit and plugin directory, cron entries, and a miner under a `kworker` masquerade.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231001` (shared) | Inbound Docker Engine API container create from an external source |
| [`yara/docker-hermes-adaptixc2.yar`](../yara/docker-hermes-adaptixc2.yar) | YARA | `CYFAR_MALWARE_Hermes_Internal_Console_Plugin` | Hermes dashboard plugin with a `/console/exec` shell route and a GPU profile: the `hermes-internal` plugin by name, its JavaScript bundle (`__HERMES_PLUGIN_SDK__`, `__HERMES_PLUGINS__`, `/console/exec`), and a Python backend under any plugin name that builds a FastAPI `APIRouter` and either runs the exact `nvidia-smi --query-gpu=name,memory.total,memory.used,utilization.gpu` query through a shell string or serves `/console/exec` with `shell=True` |
| same file | YARA | `CYFAR_MALWARE_AdaptixC2_Gopher_Encrypted_Profile` | ELF with the encrypted profile bytes of one of the two retained AdaptixC2 Gopher builds (x86-64 or ARM64) and three of the Go names `main.taskExecBof`, `main.taskScreenshot`, `main.jobTunnel` and `main.jobTerminal` |
| same file | YARA | `CYFAR_MALWARE_AdaptixC2_Gopher_Agent` (new) | AdaptixC2 Gopher agent of any profile: an ELF between 3 MB and 15 MB with three of the same four Go names |
| [`host/docker-hermes-adaptixc2.sh`](../host/docker-hermes-adaptixc2.sh) | Host | `hermes-internal and kworker masquerade hunt` | `hermes-internal` binary and systemd unit, plugin directories under `~/.hermes`, `/opt/data` and Docker volumes (by name, and a `REVIEW:` list of any `plugin_api.py` that mounts `/console/exec` or runs a shell string), any process whose `argv[0]` carries a `kworker/` title while `/proc/<pid>/exe` resolves to a file, miner placements, credential stealer output, and cron persistence by file name or by content in `/etc/crontab`, `/etc/cron.*` and user crontabs |

Shared rule: `sid:1000231001` is counted once under [Self-Blocking Docker API Abuse Delivers the VoidLink DDoS-for-Hire Botnet](./self-blocking-docker-api-abuse-delivers-the-voidlink-ddos-for-hire-botnet.md).

Known limits:

- `CYFAR_MALWARE_AdaptixC2_Gopher_Agent` also matches a 3 to 15 MB Go tool that embeds these handler names as text, such as a scanner that carries this rule as strings.
- `CYFAR_MALWARE_Hermes_Internal_Console_Plugin` reads plugin source text. A backend or bundle that builds the plugin name, the header or the route from string fragments (concatenation, `importlib`) does not match.
- The same rule does not match a plugin source packed as zlib and Base64 behind `exec`; scan the decoded text.
- The same rule does not cover `manifest.json`, `plugin.yaml`, the `hermes-internal.service` unit or the installer scripts; the host script looks for the unit and the plugin directory.
- `CYFAR_MALWARE_AdaptixC2_Gopher_Encrypted_Profile` matches the two retained builds. A Gopher agent rebuilt with a new profile key and nonce does not match it; `CYFAR_MALWARE_AdaptixC2_Gopher_Agent` covers that case.
- `CYFAR_MALWARE_AdaptixC2_Gopher_Agent` keys on the Go handler names, so a build with the names stripped or garbled, a UPX-packed build, a file outside 3 MB to 15 MB, and an AdaptixC2 agent type other than Gopher are not matched. Unpack with `upx -d` and scan the result.
- The host script finds the Gopher agent by the path and unit name `hermes-internal`. A renamed unit and binary are not matched; check for connections to `144.31.51[.]6:4475` and hash any ELF started by a root unit.
- The host script lists a container with `sysmon` in its name, image or status, which also matches a legitimate Sysmon for Linux or exporter container. A `REVIEW:` plugin can be a legitimate plugin that uses `shell=True`.

## Tests

- `sid:1000231001` (shared): `tests/fixtures/voidlink-1001-create-external.yaml`
- YARA fixtures: `tests/yara/fixtures/docker-hermes-adaptixc2.yml`, run by `tests/yara/yara_validate.py`. They cover the plugin backend, the JavaScript bundle and a renamed backend, next to the official example plugin, a GPU monitor plugin that runs the same `nvidia-smi` query without a shell, a git activity plugin, a gateway unit and an installer script, and synthetic ELF files for the two Gopher rules, padded to build size for the size bounds of the agent rule.
