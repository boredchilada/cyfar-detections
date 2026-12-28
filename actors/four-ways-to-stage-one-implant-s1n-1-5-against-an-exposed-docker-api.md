# Four Ways to Stage One Implant: s1n-1.5 Against an Exposed Docker API

Report: [Four Ways to Stage One Implant: s1n-1.5 Against an Exposed Docker API](https://cyfar.ca/engagements/four-ways-to-stage-one-implant-s1n-15-against-an-exposed-docker-api)

On November 7th, 2026, one source used an unauthenticated Docker Engine API to stage the s1n Linux implant four ways: a fetch script, container archive uploads, exec commands that wrote an agent config and downloaded the builds, and an image build. It also tested how much base64 one exec request could carry and requested an XMRig miner container that was never created. The same address served the kit's Python source and its PyInstaller builds. Agents staged through the Docker API connect over TLS without a server name to the address on port 80. Agents set up by the kit's installer run as the `systemd-resolved-helper` service, rename themselves `systemd-resolvd`, and connect over TLS 1.3 to an IP-embedded sslip.io name and to port 41443.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/s1n-docker-api-implant.rules`](../suricata/s1n-docker-api-implant.rules) | Suricata | `sid:1000129001` | Docker API exec, create, archive or build request that sets `AGENT_CONF` (or the malformed `AGENT_{...}` form) to an `agent.json` next to a detached start, the `.rr` staging folder, a build name or the unit name |
| same file | Suricata | `sid:1000129006` | Docker API request that writes `agent.json` from a heredoc with the `psk`, `pin`, `endpoint` and `sleep` keys |
| same file | Suricata | `sid:1000129002` | Docker API request that stages `agent.json`, `run.sh` or a `z1`, `z2`, `zA` or `z7` build under `.r`, `.rr` or `.r2` |
| same file | Suricata | `sid:1000129007` | Docker API request that sets the installer's `C2_UNIT`, `C2_DIR`, `C2_AGENT_ID`, `C2_TTL_DAYS`, `C2_ORPHAN_DAYS` or `C2_NO_DEADMAN` variable |
| same file | Suricata | `sid:1000129008` | Docker API request that fetches `/drop/stager.sh` |
| same file | Suricata | `sid:1000129005` | Docker exec or container create body that carries base64 ELF text (`f0VMRg`) together with a base64 decode, the form of this source's exec size tests |
| same file | Suricata | `sid:1000129003` | Docker exec body with the operator's egress check (`NOEGRESS` marker) |
| same file | Suricata | `sid:1000129004` | Hunting: TLS from your network to a public IP spelled inside an sslip.io or nip.io name (dotted, dashed, hex and IPv6 forms; dotted and dashed IPv4 loopback and RFC 1918 names excluded; one alert per pair per hour) |
| [`yara/s1n-docker-api-implant.yar`](../yara/s1n-docker-api-implant.yar) | YARA | `CYFAR_MALWARE_s1n_Agent_Kit_Source` | Source of the agent (`agent.py` and its compiled `.pyc`), the collector (`steal.py`), the exploit module (`exploits.py`) and the installer (`stager.sh`) |
| same file | YARA | `CYFAR_MALWARE_s1n_PyInstaller_Build` | PyInstaller builds of the agent (x86-64 glibc and musl, AArch64, ARMv7) by their archive layout |
| [`sigma/s1n-docker-api-implant-linux-persistence.yml`](../sigma/s1n-docker-api-implant-linux-persistence.yml) | Sigma | `CYFAR MALWARE s1n installer unit, keeper and autostart files` (`b6fa86b4-344d-4002-8379-03773039afc9`) | Linux `file_event` for the system or user `systemd-resolved-helper` unit, install folders, keeper script and autostart entry |
| [`sigma/s1n-docker-api-implant-linux-process.yml`](../sigma/s1n-docker-api-implant-linux-process.yml) | Sigma | `CYFAR MALWARE s1n installer and agent launch commands` (`c78886f9-b5b3-4dfe-95f9-600adbca6290`) | Linux `process_creation` for command lines that name the `systemd-resolved-helper` unit, set the installer's `C2_*` overrides, or launch the agent with `AGENT_CONF` (or the malformed `AGENT_{...}` form) and `agent.json` |
| [`host/s1n-docker-api-implant.sh`](../host/s1n-docker-api-implant.sh) | Host | `s1n-docker-api-implant.sh` | Read-only POSIX shell triage: units, install folders, `agent.json` and `agent.state`, keeper, autostart and `rc.local` entries, shell startup interceptor blocks, `systemd-resolvd` processes, and Docker or Podman containers that carry the agent config |

Scope notes:

- The Docker API rules read plaintext HTTP on TCP 2375, or traffic behind a TLS-terminating proxy for 2376. A sender can pad a request body past the sensor's inspection limit (100 KiB by default) to push the text out of view; raise `request-body-limit` for the Docker API ports you watch.
- The Docker API rules do not decode gzip request bodies, base64-wrapped scripts, JSON unicode escapes (`\u0041`) or a fully renamed kit.
- The C2 uses TLS 1.3, so its certificate is encrypted on the wire. `sid:1000129004` keys on the SNI instead, covers only installer-configured agents, and also fires on benign services that use sslip.io or nip.io names; treat it as a hunting lead. Agents staged through the Docker API send no server name to port 80; block and hunt the address itself.
- `CYFAR_MALWARE_s1n_Agent_Kit_Source` does not match the source after base64 encoding or compression.
- The host script exits 0 when clean, 1 on findings and 2 when a check could not run, such as `find` failing or `timeout` missing for container checks. Findings win over errors. Pass `ROOT=<path>` to check a mounted image.

## Tests

- Suricata fixtures: `tests/fixtures/s1n-1000129001-agent-launch.yaml` through `tests/fixtures/s1n-1000129008-installer-drop-path.yaml` (one file per SID).
- Sigma fixtures: `tests/sigma/fixtures/s1n-docker-api-implant-linux-persistence.yml` and `tests/sigma/fixtures/s1n-docker-api-implant-linux-process.yml`.
