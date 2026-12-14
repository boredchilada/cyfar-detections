# "give me the mcp token": An ARTEX-Linked Operator Hunts Cloud and AI Keys

Report: ["give me the mcp token": An ARTEX-Linked Operator Hunts Cloud and AI Keys](https://cyfar.ca/engagements/give-me-the-mcp-token-an-artex-linked-operator-hunts-cloud-and-ai-keys)

An ARTEX-linked operator hunted cloud and model-provider credentials through the Docker Engine API and MCP. The operator created containers with host-root mounts and ran `grep`-family credential searches inside them.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231001` (shared) | Inbound Docker Engine API container create from an external source |
| [`suricata/ai-agent-credential-hunter.rules`](../suricata/ai-agent-credential-hunter.rules) | Suricata | `sid:1000583001` | Docker container create binding the host root or a disguised host path |
| [`suricata/ai-agent-credential-hunter.rules`](../suricata/ai-agent-credential-hunter.rules) | Suricata | `sid:1000583002` | Docker container, volume, or service create sourcing the host root or a disguised host path |
| [`suricata/ai-agent-credential-hunter.rules`](../suricata/ai-agent-credential-hunter.rules) | Suricata | `sid:1000583003` | External Docker container create with host-escape settings (`Privileged`, `PidMode` `host`, `CapAdd` `ALL`/`SYS_ADMIN`, or unconfined `SecurityOpt`) |
| [`suricata/ai-agent-credential-hunter.rules`](../suricata/ai-agent-credential-hunter.rules) | Suricata | `sid:1000583004` | External MCP JSON-RPC `initialize` request |
| [`suricata/ai-agent-credential-hunter.rules`](../suricata/ai-agent-credential-hunter.rules) | Suricata | `sid:1000583005` | External Docker container create using `VolumesFrom` to borrow another container's mounts |
| [`sigma/ai-agent-credential-hunter-grep.yml`](../sigma/ai-agent-credential-hunter-grep.yml) | Sigma | `CYFAR ATTACK Cloud and model-provider credential grep inside a container` (`1dae8819-e7d3-463f-8a59-64a5b5c29195`) | `grep`-family processes searching for cloud and model-provider credentials inside a container |
| [`sigma/ai-agent-credential-hunter-useragents.yml`](../sigma/ai-agent-credential-hunter-useragents.yml) | Sigma | `CYFAR HUNTING recon and ARTEX tool User-Agents` (`9c67952e-dafe-4d3d-8b36-92d45b5f9267`) | Web requests using `recon`, `artex-*`, or `norma/` User-Agent strings |
| [`sigma/ai-agent-credential-hunter-artex-files.yml`](../sigma/ai-agent-credential-hunter-artex-files.yml) | Sigma | `CYFAR HUNTING ARTEX task folders and probe files` (`365488e5-61dc-489d-a6d4-5dcbff94abe4`) | File creation under `/opt/artex/`, ARTEX `data/tasks/` worker folders, or `artex-probe-*` paths |
| [`host/ai-agent-credential-hunter.sh`](../host/ai-agent-credential-hunter.sh) | Host | `ai-agent-credential-hunter.sh` | Read-only triage for Docker and Podman host-root mounts, host-escape settings, container diffs, daemon events, and session marker files |

Shared rule: `sid:1000231001` is counted once under [Self-Blocking Docker API Abuse Delivers the VoidLink DDoS-for-Hire Botnet](./self-blocking-docker-api-abuse-delivers-the-voidlink-ddos-for-hire-botnet.md).

## Tests

- `sid:1000583001`: `tests/fixtures/ai-agent-1000583001-docker-create-hostroot-binds.yaml`
- `sid:1000583002`: `tests/fixtures/ai-agent-1000583002-docker-mounts-volume-hostroot.yaml`
- `sid:1000583003`: `tests/fixtures/ai-agent-1000583003-docker-create-privileged-pidhost.yaml`
- `sid:1000583004`: `tests/fixtures/ai-agent-1000583004-mcp-initialize-external.yaml`
- `sid:1000583005`: `tests/fixtures/ai-agent-1000583005-docker-create-volumesfrom-external.yaml`
- URL-encoded API paths (`sid:1000583001`, `-002`, `-003`, `-005`): `tests/fixtures/ai-agent-encoded-api-paths.yaml`
- `sid:1000231001` (shared): `tests/fixtures/voidlink-1001-create-external.yaml` and `tests/fixtures/docker-api-encoded-paths.yaml`
- `CYFAR HUNTING recon and ARTEX tool User-Agents`: `tests/sigma/fixtures/ai-agent-credential-hunter-useragents.yml`
- `CYFAR HUNTING ARTEX task folders and probe files`: `tests/sigma/fixtures/ai-agent-credential-hunter-artex-files.yml`
- `CYFAR ATTACK Cloud and model-provider credential grep inside a container`: `tests/sigma/fixtures/ai-agent-credential-hunter-grep.yml`
- `CYFAR HUNTING Docker and AI credential hunter host triage`: `tests/host/test_ai_agent_credential_hunter_host.sh` (run as root in a throwaway Debian or Alpine container; it starts its own dockerd)
