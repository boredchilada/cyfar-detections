# The Pitboss Pipeline: NetScaler Log Poisoning and a FreeBSD Sliver Implant

Report: [The Pitboss Pipeline: NetScaler Log Poisoning and a FreeBSD Sliver Implant](https://cyfar.ca/engagements/the-pitboss-pipeline-netscaler-log-poisoning-and-a-freebsd-sliver-implant)

Exploitation of Citrix NetScaler CVE-2026-88771 used Pitboss log poisoning in request bodies and User-Agent headers, along with an `INDEX` log smuggling header. Follow-on activity deployed a shell loader and a FreeBSD Sliver implant talking to `pylrk[.]cc`, changed web server handlers, and added a boot entry.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871001` | Pre-auth NetScaler Pitboss log poisoning in HTTP POST body (CVE-2026-88771) |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871002` | Two-stage `INDEX:` log smuggling in User-Agent header |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871003` | Pre-auth NetScaler Pitboss log poisoning in User-Agent header (CVE-2026-88771) |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871004` | DNS lookup for delivery and C2 domain `pylrk[.]cc` |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871005` | TLS SNI for delivery and C2 domain `pylrk[.]cc` |
| [`yara/netscaler-cve-2026-88771.yar`](../yara/netscaler-cve-2026-88771.yar) | YARA | `CYFAR_MALWARE_Sliver_FreeBSD_Implant_pylrk` | FreeBSD Go Sliver implant with `pylrk[.]cc` keys or C2 markers |
| [`yara/netscaler-cve-2026-88771.yar`](../yara/netscaler-cve-2026-88771.yar) | YARA | `CYFAR_MALWARE_NetScaler_pylrk_Shell_Loader` | Shell loaders fetching the `pylrk[.]cc` payload URL and writing boot persistence |
| [`host/netscaler-cve-2026-88771.sh`](../host/netscaler-cve-2026-88771.sh) | Host | `Artifact host hunt` | Dropped files, web server handler changes, `INDEX:` access log markers, loader files, and boot entry |

## Tests

- `sid:1000871001`: `tests/fixtures/netscaler-871001-pitboss-log-poison.yaml`
- `sid:1000871002`: `tests/fixtures/netscaler-871002-index-log-smuggle.yaml`
- `sid:1000871003`: `tests/fixtures/netscaler-871003-pitboss-useragent.yaml`
- `sid:1000871004`: `tests/fixtures/netscaler-871004-pylrk-dns.yaml`
- `sid:1000871005`: `tests/fixtures/netscaler-871005-pylrk-tls-sni.yaml`
