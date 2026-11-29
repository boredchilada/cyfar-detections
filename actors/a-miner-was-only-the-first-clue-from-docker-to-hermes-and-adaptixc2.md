# A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2

Report: [A Miner Was Only the First Clue: From Docker to Hermes and AdaptixC2](https://cyfar.ca/engagements/a-miner-was-only-the-first-clue-from-docker-to-hermes-and-adaptixc2)

Docker API abuse delivered a Hermes plugin and AdaptixC2 alongside miners and a credential stealer. On the host, the intrusion left a `hermes-internal` binary, a unit and plugin directory, cron entries, and a miner under a `kworker` masquerade.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/voidlink-ddos-botnet-docker-abuse.rules`](../suricata/voidlink-ddos-botnet-docker-abuse.rules) | Suricata | `sid:1000231001` (shared) | Inbound Docker Engine API container create from an external source |
| [`host/docker-hermes-adaptixc2.sh`](../host/docker-hermes-adaptixc2.sh) | Host | `hermes-internal and kworker masquerade hunt` | `hermes-internal` binary, systemd unit and plugin directory, `kworker` miner masquerade, miner placements, credential stealer output, and cron persistence |

Shared rule: `sid:1000231001` is counted once under [Self-Blocking Docker API Abuse Delivers the VoidLink DDoS-for-Hire Botnet](./self-blocking-docker-api-abuse-delivers-the-voidlink-ddos-for-hire-botnet.md).

## Tests

- `sid:1000231001` (shared): `tests/fixtures/voidlink-1001-create-external.yaml`
