# The Pitboss Pipeline: NetScaler Log Poisoning and a FreeBSD Sliver Implant

Report: [The Pitboss Pipeline: NetScaler Log Poisoning and a FreeBSD Sliver Implant](https://cyfar.ca/engagements/the-pitboss-pipeline-netscaler-log-poisoning-and-a-freebsd-sliver-implant)

Exploitation of Citrix NetScaler CVE-2026-88771 used Pitboss log poisoning in request bodies and User-Agent headers, along with an `INDEX` log smuggling header. Follow-on activity deployed a shell loader and a FreeBSD Sliver implant talking to `pylrk[.]cc`, changed web server handlers, and added a boot entry.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871001` (rev 5) | Pre-auth NetScaler Pitboss log poisoning in HTTP POST body (CVE-2026-88771). The body is URL-decoded before matching, so percent-encoded letters in `pitboss`, `PPE`, `NSPPE` and the failure text no longer hide the trigger |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871002` | Two-stage `INDEX:` log smuggling in User-Agent header |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871003` (rev 4) | Pre-auth NetScaler Pitboss log poisoning in the User-Agent and every other request header except Cookie (CVE-2026-88771) |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871004` | DNS lookup for delivery and C2 domain `pylrk[.]cc` |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871005` | TLS SNI for delivery and C2 domain `pylrk[.]cc` |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871006` (new) | `INDEX:` log smuggling with a Base64 run of 60 or more characters in a request header other than User-Agent, such as Referer |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871007` (new) | Pitboss log poisoning in the request line (URI and query string) |
| [`suricata/netscaler-cve-2026-88771.rules`](../suricata/netscaler-cve-2026-88771.rules) | Suricata | `sid:1000871008` (new) | Pitboss log poisoning in the Cookie header |
| [`yara/netscaler-cve-2026-88771.yar`](../yara/netscaler-cve-2026-88771.yar) | YARA | `CYFAR_MALWARE_Sliver_FreeBSD_Implant_pylrk` | FreeBSD Go Sliver implant with `pylrk[.]cc` keys or C2 markers |
| [`yara/netscaler-cve-2026-88771.yar`](../yara/netscaler-cve-2026-88771.yar) | YARA | `CYFAR_MALWARE_NetScaler_pylrk_Shell_Loader` | Shell loaders and script buffers under 4 KB that name `f.pylrk[.]cc` and download with `fetch`, `curl` or `wget`. It no longer depends on the payload URL path or the drop path, and it ignores case in the host name |
| [`host/netscaler-cve-2026-88771.sh`](../host/netscaler-cve-2026-88771.sh) | Host | `Artifact host hunt` | Dropped files, web server handler changes, `INDEX:` access log markers, loader files, and `rc.netscaler` boot entries that start a hidden file |

## Scope notes and known limits

- `sid:1000871001` reads the POST body after one round of URL decoding. An `&` right after `NSPPE` matches only when it is not followed by a `name=` pair, because a form body starts its next field that way (`NSPPE&status=normal` does not match, `NSPPE%26fetch...` does). Double-encoded bodies are not decoded twice.
- The captured requests carried the Pitboss trigger in the POST body and the User-Agent header. `sid:1000871003` (all headers except Cookie), `sid:1000871007` (request line) and `sid:1000871008` (Cookie) cover the same trigger text in the other fields the gateway can log. Those fields were not seen in captured traffic.
- `sid:1000871003`, `sid:1000871007` and `sid:1000871008` need the full failure sentence (`unexpectedly died` or `missed too many heartbeats`) followed by `NSPPE` and a shell metacharacter. Letters percent-encoded inside the header, request line or Cookie value are not decoded.
- `sid:1000871002` keys on the literal `INDEX:` marker and `sid:1000871006` does too. The marker is an arbitrary string the operator chose, so a renamed marker (for example `IDX:`) is not matched; the Pitboss trigger request that reads the staged data still matches the Pitboss rules above.
- `sid:1000871006` does not inspect the URI or the Cookie header, and it needs a Base64 run of at least 60 characters, which is shorter than the smallest staged script seen (444 characters).
- No Suricata rule covers plain HTTP requests from the appliance to `pylrk[.]cc` or to Serveo hosts. The DNS rule `sid:1000871004` covers the lookup that comes first, and `sid:1000871005` covers TLS.
- `CYFAR_MALWARE_NetScaler_pylrk_Shell_Loader` fires on any file under 4 KB that contains `f.pylrk[.]cc` and one of `fetch`, `curl` or `wget`, including an analyst's note or script that quotes them. A file that lists only the indicators (an IOC export or a resolver block list) does not match. A host name split across adjacent quoted fragments, or a URL kept in Base64 and decoded at run time, is not matched.
- The second-wave style loader in the YARA fixtures is written from the report's description, not copied from a sample.
- The host hunt prints every `rc.netscaler` line that names a hidden file, whatever launcher starts it. A boot entry for a file with an ordinary name is not matched, so compare the whole file with a known-good node or backup.

## Tests

- `sid:1000871001`: `tests/fixtures/netscaler-871001-pitboss-log-poison.yaml`
- `sid:1000871002`: `tests/fixtures/netscaler-871002-index-log-smuggle.yaml`
- `sid:1000871003`: `tests/fixtures/netscaler-871003-pitboss-useragent.yaml`
- `sid:1000871004`: `tests/fixtures/netscaler-871004-pylrk-dns.yaml`
- `sid:1000871005`: `tests/fixtures/netscaler-871005-pylrk-tls-sni.yaml`
- `sid:1000871006`: `tests/fixtures/netscaler-871006-index-header.yaml`
- `sid:1000871007`: `tests/fixtures/netscaler-871007-pitboss-request-line.yaml`
- `sid:1000871008`: `tests/fixtures/netscaler-871008-pitboss-cookie.yaml`
- `CYFAR_MALWARE_NetScaler_pylrk_Shell_Loader`: `tests/yara/fixtures/netscaler-loader-scripts.yml`, run by `tests/yara/yara_validate.py`
