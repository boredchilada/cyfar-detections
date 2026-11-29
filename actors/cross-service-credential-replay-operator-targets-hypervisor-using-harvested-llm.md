# Cross-Service Credential Replay: Operator Targets Hypervisor Using Harvested LLM Endpoint Secrets

Report: [Cross-Service Credential Replay: Operator Targets Hypervisor Using Harvested LLM Endpoint Secrets](https://cyfar.ca/engagements/cross-service-credential-replay-operator-targets-hypervisor-using-harvested-llm)

An operator used prompt injection against an LLM endpoint to exfiltrate environment-variable secrets, then replayed them to target a hypervisor.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/cross-service-credential-replay.rules`](../suricata/cross-service-credential-replay.rules) | Suricata | `sid:1000508001` | Prompt injection requesting environment-variable token exfiltration on `/v1/chat/completions` |

## Tests

- `sid:1000508001`: `tests/fixtures/engagement-token-reuse.yaml`
