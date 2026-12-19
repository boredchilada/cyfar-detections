# NemesIIS Part 1 of 4: Paladin Loader, a Go RAT That Takes Its C2 From a Base Contract

Report: [NemesIIS Part 1 of 4: Paladin Loader, a Go RAT That Takes Its C2 From a Base Contract](https://cyfar.ca/engagements/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base)

On December 14th, 2026, NemesIIS (CVE-2026-142748) requests from one source carried commands that download two builds of Paladin Loader, a Go RAT for Windows: an EXE that installs as VaultConnect VPN Client and a DLL that installs as SecureLink, started by a PowerShell stager. Both builds read their C2 address from `panelAddress()` on a Base contract through the public Base RPC and carry the same `wdcore` watchdog DLL.

Rules are grouped by tier: exact (one build or this operator), family (code shared by Paladin Loader builds) and behavior (the technique, whoever uses it).

| File | Type | Tier | Rule names or IDs | What it detects |
|------|------|------|-------------------|-----------------|
| [`suricata/paladin-loader-nemesiis.rules`](../suricata/paladin-loader-nemesiis.rules) | Suricata | Exact (operator) | `sid:1000954002` | NemesIIS request whose cookieless path builds a download command with `Shell(String.Concat(` and `Chr(47)` |
| [`suricata/paladin-loader-nemesiis.rules`](../suricata/paladin-loader-nemesiis.rules) | Suricata | Exact (CDN-redirect setup) | `sid:1000954001` | Go WebSocket upgrade to `/ws/tunnel` carrying a `/ws/tunnel` Referer after a CDN redirect (plaintext path only) |
| [`suricata/paladin-loader-nemesiis.rules`](../suricata/paladin-loader-nemesiis.rules) | Suricata | Family | `sid:1000954003` | ip-api country lookup with the exact field list and the two-part `curl/8.0` User-Agent |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Exact | `CYFAR_MALWARE_Paladin_Loader_VaultConnect_Build` | The VaultConnect EXE build (build ID `e00127860c1142e420388eb8`) |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Exact | `CYFAR_MALWARE_Paladin_Loader_SecureLink_DLL_Build` | The SecureLink DLL build (build ID `16626886bdcc83e2d2b60833`) |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Exact | `CYFAR_MALWARE_Paladin_Loader_Watchdog_fa432b5a` | Watchdog build `fa432b5a`, standalone, embedded or in memory |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Family | `CYFAR_MALWARE_Paladin_Loader_Go_Agent` | Paladin Loader Go agent, EXE or DLL build, including a renamed Go module |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Family | `CYFAR_MALWARE_Paladin_Loader_Contract_Lookup` | Go PE that builds `panelAddress()` from two 8-byte immediates and sends it with `eth_call` |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Family | `CYFAR_MALWARE_Paladin_Loader_Watchdog_DLL` | The `wdcore` watchdog DLL under any one-byte XOR key for its host list |
| [`yara/paladin-loader-nemesiis.yar`](../yara/paladin-loader-nemesiis.yar) | YARA | Behavior | `CYFAR_MALWARE_Paladin_Loader_Stager_Script` | PowerShell stager that downloads a DLL and starts its `Start` export through WMI |
| [`sigma/paladin-loader-nemesiis-rundll32-start.yml`](../sigma/paladin-loader-nemesiis-rundll32-start.yml) | Sigma | Family | `CYFAR MALWARE Paladin Loader watchdog or DLL build started by rundll32` | rundll32 calling `Start` on a `\wd\wdcore-` DLL or `%ProgramData%\wdcore.dll` |
| [`sigma/paladin-loader-nemesiis-run-key.yml`](../sigma/paladin-loader-nemesiis-run-key.yml) | Sigma | Behavior | `CYFAR MALWARE Paladin Loader rundll32 Start command in a Run or Environment value` | A rundll32 `,Start` command written to a Run value or under `HKCU\Environment` |
| [`sigma/paladin-loader-nemesiis-base-rpc-dns.yml`](../sigma/paladin-loader-nemesiis-base-rpc-dns.yml) | Sigma | Behavior | `CYFAR HUNTING Public Base RPC lookup by non-browser process` | A non-browser process resolving `base-rpc.publicnode.com` |
| [`host/paladin-loader-nemesiis.ps1`](../host/paladin-loader-nemesiis.ps1) | Host | Family | `CYFAR HUNTING Paladin Loader Windows host triage` | Watchdog and build processes and modules in every host process the watchdog uses, files, install folders (VaultConnectVPNClient, SecureLink), services, `<install name>UpdateCore[M]` tasks, Run values, Environment values by content, uninstall entry, credential config files, dropped builds, C2 names and connections |

The IIS worker starting PowerShell for both delivery commands is covered by `sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-iis-delivery.yml`; `tests/sigma/fixtures/paladin-loader-nemesiis-tdgate-iis-rule-coverage.yml` pins that coverage.

## Tests

- `sid:1000954001`: `tests/fixtures/paladin-1000954001-ws-tunnel-redirect.yaml`
- `sid:1000954002`: `tests/fixtures/paladin-1000954002-string-concat-cradle.yaml`
- `sid:1000954003`: `tests/fixtures/paladin-1000954003-ip-api-lookup.yaml`
- Suricata look-alikes: `tests/benign-corpus/benign-paladin-lookalikes.yaml`
- YARA synthetic fixtures: `tests/yara/fixtures/paladin-loader-nemesiis.yml`
- Sigma: `tests/sigma/fixtures/paladin-loader-nemesiis-rundll32-start.yml`, `tests/sigma/fixtures/paladin-loader-nemesiis-run-key.yml`, `tests/sigma/fixtures/paladin-loader-nemesiis-base-rpc-dns.yml`; DNS look-alikes in `tests/sigma/benign-corpus/windows-dns-query-paladin.jsonl`
- Host: `tests/host/paladin-loader-nemesiis.Tests.ps1`
