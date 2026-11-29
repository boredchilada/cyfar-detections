# Self-Deleting After C2 Check-In: TDGate Delivery Commands Targeting Ivanti Sentry CVE-2026-10520

Report: [Self-Deleting After C2 Check-In: TDGate Delivery Commands Targeting Ivanti Sentry CVE-2026-10520](https://cyfar.ca/engagements/self-deleting-after-c2-check-in-tdgate-delivery-commands-targeting-ivanti)

TDGate delivery commands targeted Ivanti Sentry CVE-2026-10520 through the MICS command-execution endpoint to launch a Rust agent from temporary paths and self-delete after C2 check-in. Network and host activity involved WebSocket gates and tunnels, fake local SNI, cleartext handshakes, and miner launch, installer, and masquerade commands.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/ivanti-sentry-cve-2026-10520.rules`](../suricata/ivanti-sentry-cve-2026-10520.rules) | Suricata | `sid:1000844001` (shared) | Pre-auth Ivanti Sentry MICS `handleMessage` `commandexec` POST (CVE-2026-10520) |
| [`suricata/tdgate-ivanti-sentry-rust-agent.rules`](../suricata/tdgate-ivanti-sentry-rust-agent.rules) | Suricata | `sid:1000876001` | TDGate default WebSocket gate or tunnel upgrade |
| [`suricata/tdgate-ivanti-sentry-rust-agent.rules`](../suricata/tdgate-ivanti-sentry-rust-agent.rules) | Suricata | `sid:1000876002` | TDGate direct-mode fake local TLS SNI |
| [`suricata/tdgate-ivanti-sentry-rust-agent.rules`](../suricata/tdgate-ivanti-sentry-rust-agent.rules) | Suricata | `sid:1000876003` | TDGate cleartext `HELLO` or `TUNHELLO` handshake |
| [`suricata/tdgate-ivanti-sentry-rust-agent.rules`](../suricata/tdgate-ivanti-sentry-rust-agent.rules) | Suricata | `sid:1000876004` | TDGate C2 and delivery domain `876553[.]xyz` TLS SNI |
| [`suricata/tdgate-ivanti-sentry-rust-agent.rules`](../suricata/tdgate-ivanti-sentry-rust-agent.rules) | Suricata | `sid:1000876005` | TDGate delivery domain `876553[.]xyz` plain-HTTP Host header |
| [`yara/tdgate-ivanti-sentry-rust-agent.yar`](../yara/tdgate-ivanti-sentry-rust-agent.yar) | YARA | `CYFAR_MALWARE_TDGate_High_Confidence` | Configured TDGate Rust C2, reverse proxy, and relay ELF build |
| [`yara/tdgate-ivanti-sentry-rust-agent.yar`](../yara/tdgate-ivanti-sentry-rust-agent.yar) | YARA | `CYFAR_MALWARE_TDGate_Family_Behavior` | TDGate protocol, runtime, file, and operator strings |
| [`yara/tdgate-ivanti-sentry-rust-agent.yar`](../yara/tdgate-ivanti-sentry-rust-agent.yar) | YARA | `CYFAR_HUNTING_TDGate_Build_Environment` | TDGate compiler path and Rust crate fingerprint |
| [`sigma/tdgate-ivanti-sentry-rust-agent-delivery.yml`](../sigma/tdgate-ivanti-sentry-rust-agent-delivery.yml) | Sigma | `CYFAR MALWARE TDGate delivery or temporary-path launch` (`9b4e2f1a-7c8d-4e3b-9a1f-6d5c4b3a2e10`) | TDGate delivery commands or temporary-path execution with sandbox-skip flags |
| [`sigma/tdgate-ivanti-sentry-rust-agent-miner.yml`](../sigma/tdgate-ivanti-sentry-rust-agent-miner.yml) | Sigma | `CYFAR MALWARE TDGate miner launch, installer and masquerade commands` (`5286bce1-ea20-4cf9-908b-e42d46ebc2d7`) | Miner launch, installer, cron persistence, and `kworker` masquerade commands |
| [`host/tdgate-ivanti-sentry-rust-agent.sh`](../host/tdgate-ivanti-sentry-rust-agent.sh) | Host | `tdgate-ivanti-sentry-rust-agent.sh` | Fail-loud Linux triage for deleted executables, `kworker` masquerades, `TD_*` environment variables, temporary and persistence files, and wildcard TCP listeners |

Shared rule: `sid:1000844001` is counted once under [Ten Operators, One Ivanti Sentry Command-Injection Endpoint](./ten-operators-one-ivanti-sentry-command-injection-endpoint.md).

## Tests

- `sid:1000876001`: `tests/fixtures/tdgate-1000876001-ws-gate-tunnel.yaml`
- `sid:1000876002`: `tests/fixtures/tdgate-1000876002-fake-tls-sni.yaml`
- `sid:1000876003`: `tests/fixtures/tdgate-1000876003-cleartext-hello.yaml`
- `sid:1000876004`: `tests/fixtures/tdgate-1000876004-c2-tls-sni.yaml`
- `sid:1000876005`: `tests/fixtures/tdgate-1000876005-http-host.yaml`
- `sid:1000844001` (shared): `tests/fixtures/ivanti-sentry-844001-commandexec.yaml`
