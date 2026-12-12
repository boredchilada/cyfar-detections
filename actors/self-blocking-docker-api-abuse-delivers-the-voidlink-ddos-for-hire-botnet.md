# Self-Blocking Docker API Abuse Delivers the VoidLink DDoS-for-Hire Botnet

Report: [Self-Blocking Docker API Abuse Delivers the VoidLink DDoS-for-Hire Botnet](https://cyfar.ca/engagements/self-blocking-docker-api-abuse-delivers-the-voidlink-ddos-for-hire-botnet)

Self-blocking Docker Engine API abuse led to host escape and delivered the VoidLink DDoS-for-hire botnet agent through a bootstrap dropper and binary download. Follow-on activity enrolled the agent with C2 and left a DockerPwn persistence script, SSH markers, systemd overrides, and the `libhide` rootkit.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231001` | Inbound Docker Engine API container create from an external source, on TCP 2375, 2376 or 4243 |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231002` | Inbound Docker Engine API exec/start from an external source |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231003` | Docker container create body binding the host root filesystem through `HostConfig.Binds` (any key case, root bind in any position in the list) |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231004` | Docker container create body using `chroot` on `/host` or `/mnt` for host-namespace escape |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231005` | `dockerpwn` persistence script delivery in an HTTP POST body |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231006` | `by Polly for` Docker pwn tooling marker in an HTTP POST body |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231007` | VoidLink agent enrollment on `POST /api/agents/enroll` |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231008` | VoidLink agent WebSocket channel on `GET /ws/agent` |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231009` | VoidLink `fleet-agent-linux` binary download |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231010` | VoidLink bootstrap install script fetch with a `key` query parameter in any position |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231011` | Inbound Docker Engine API container create from an internal source |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231012` | Inbound Docker Engine API exec/start from an internal source |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231013` | VoidLink bootstrap fetch with a 54-character key token in any query position (experimental) |
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231014` | Docker container create body binding the host root filesystem through `HostConfig.Mounts` |
| [`yara/voidlink-ddos-botnet-docker-abuse.yar`](../yara/voidlink-ddos-botnet-docker-abuse.yar) | YARA | `CYFAR_MALWARE_DockerPwn_v2_Universal_Persistence_Script` | Universal Docker Pwn Script v2 SSH-key implant and Docker port closure script |
| [`yara/voidlink-ddos-botnet-docker-abuse.yar`](../yara/voidlink-ddos-botnet-docker-abuse.yar) | YARA | `CYFAR_MALWARE_VoidLink_FleetAgent` | VoidLink Go DDoS-for-hire botnet agent ELF |
| [`yara/voidlink-ddos-botnet-docker-abuse.yar`](../yara/voidlink-ddos-botnet-docker-abuse.yar) | YARA | `CYFAR_MALWARE_VoidLink_FleetAgent_Bootstrap` | VoidLink bootstrap dropper script installing the agent and `libhide`, including copies that rename the service, agent path, state directory and library |
| [`yara/voidlink-ddos-botnet-docker-abuse.yar`](../yara/voidlink-ddos-botnet-docker-abuse.yar) | YARA | `CYFAR_MALWARE_VoidLink_LibHide_Rootkit` | VoidLink `libhide.so` `LD_PRELOAD` userland rootkit: an ELF under 100 KB with the PID state file name (`.hidepids`, or `.hidepid` in the legacy build), the `/var/cache/systemd-network` state directory and the `readdir` and `dlsym` hooks |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `daemon.json.disabled-by-dockerpwn fallback artifact` | `daemon.json.disabled-by-dockerpwn` backup files left under `/etc/docker` |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `docker logs audit for PWN COMPLETE / dockerpwn` | `PWN COMPLETE`, `PWN INCOMPLETE`, or `dockerpwn` strings in journal logs |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `dockerpwn managed ssh marker in sshd_config` | `dockerpwn managed ssh` marker in SSH daemon configuration files |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `Docker systemd override audit` | Override files under `/etc/systemd/system/docker.service.d` |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `ed25519 marker key in authorized_keys` | Attacker ed25519 SSH key in `authorized_keys` files |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `LD_PRELOAD rootkit hook in the agent systemd unit` | `LD_PRELOAD` environment hook under `/etc/systemd/system/` |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `/tmp/pwn.sh content signature` | `pwn.sh` files containing `Universal Docker Pwn Script` |
| [`host/voidlink-ddos-botnet-docker-abuse.sh`](../host/voidlink-ddos-botnet-docker-abuse.sh) | Host | `VoidLink on-disk footprint` | Masqueraded agent binaries, systemd unit, cron entry, and state directory |

Shared rule: `sid:1000231001` is counted once under this report. [A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2](./a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2.md) and ["give me the mcp token": An ARTEX-Linked Operator Hunts Cloud and AI Keys](./ai-agent-credential-hunter.md) also use it.

## Tests

- `sid:1000231001`: `tests/fixtures/voidlink-1001-create-external.yaml`
- `sid:1000231002`: `tests/fixtures/voidlink-1002-exec-start-external.yaml`
- `sid:1000231003`: `tests/fixtures/voidlink-1003-host-bind.yaml`
- `sid:1000231004`: `tests/fixtures/voidlink-1004-chroot-escape.yaml`
- `sid:1000231005`: `tests/fixtures/voidlink-1005-script-delivery.yaml`
- `sid:1000231006`: `tests/fixtures/voidlink-1006-polly-marker.yaml`
- `sid:1000231007`: `tests/fixtures/voidlink-1007-agent-enrol.yaml`
- `sid:1000231008`: `tests/fixtures/voidlink-1008-ws-channel.yaml`
- `sid:1000231009`: `tests/fixtures/voidlink-1009-agent-download.yaml`
- `sid:1000231010`: `tests/fixtures/voidlink-1010-bootstrap.yaml`
- `sid:1000231011`: `tests/fixtures/voidlink-1011-create-internal.yaml`
- `sid:1000231012`: `tests/fixtures/voidlink-1012-exec-start-internal.yaml`
- URL-encoded API paths (`sid:1000231001` to `-004`, `-011`, `-012`): `tests/fixtures/docker-api-encoded-paths.yaml`
- `sid:1000231013`: `tests/fixtures/voidlink-1013-bootstrap-token-shape.yaml`
- `sid:1000231014`: `tests/fixtures/voidlink-1014-host-mounts.yaml` and `tests/fixtures/docker-api-encoded-paths.yaml`
- `CYFAR_MALWARE_VoidLink_FleetAgent_Bootstrap`: `tests/yara/fixtures/voidlink-bootstrap-script.yml`, run with `tests/yara/yara_validate.py`
- `CYFAR_MALWARE_VoidLink_LibHide_Rootkit`: `tests/yara/fixtures/voidlink-libhide-rootkit.yml`

## Known limits

- `sid:1000231014` reads the `Mounts` list up to its first closing bracket. A mount entry with a nested list (for example tmpfs `Options`) placed before the root bind hides that bind from it.
- The host script lists only `daemon.json.disabled-by-dockerpwn`. A `daemon.json` edited in place is no longer listed; review it by hand.
- The body rules (`sid:1000231003`, `-004`, `-005`, `-006`, `-014`) read the request body, so Suricata must inspect it. Set `request-body-limit` to at least 100 KiB. A create request padded beyond the inspected window can hide the bind or chroot arguments.
- `sid:1000231003` and `sid:1000231014` fire on any root bind mount, including legitimate host monitoring containers. JSON-escaped key names (for example `\u0042inds`) are not matched.
- Only `sid:1000231001` covers TCP 2376 and 4243. The other Docker API rules match TCP 2375 only, so a daemon behind another port or a reverse proxy is not covered by them.
- `sid:1000231007` to `-010` and `-013` match the destination port 3100 seen in the observed C2 and delivery requests. A listener on another port is not covered.
- `sid:1000231005` and `-006` match the plaintext script. The base64-delivered build hides both markers, and `sid:1000231001` and `-003` still alert on that create request.
- `CYFAR_MALWARE_DockerPwn_v2_Universal_Persistence_Script` is an exact-hash and literal-marker rule. A script rewritten to split both the byline and the key across variables no longer matches.
- The Docker systemd override check lists every `override.conf` under `/etc/systemd/system/docker.service.d`. Compare the output with the host baseline, because Docker's own remote-access setup creates the same file.
- `CYFAR_MALWARE_VoidLink_LibHide_Rootkit` needs the state directory path and the PID state file name. A library that moves its state elsewhere or renames the file is not matched. The rule was built from the library source that the bootstrap script compiles with `gcc`, so a library compiled from different source is not covered.
