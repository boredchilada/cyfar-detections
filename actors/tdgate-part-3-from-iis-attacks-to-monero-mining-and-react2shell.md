# TDGate Part 3: From IIS Attacks to Monero Mining and React2Shell

Report: [TDGate Part 3: From IIS Attacks to Monero Mining and React2Shell](https://cyfar.ca/engagements/tdgate-part-3-from-iis-attacks-to-monero-mining-and-react2shell)

Earlier TDGate coverage: [Part 1](./self-deleting-after-c2-check-in-tdgate-delivery-commands-targeting-ivanti.md) and [Part 2](./tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md).

In December the TDGate operator worked from `128.14.230[.]99`. TDGate control servers send infected Linux servers a Monero miner that runs from memory, and some of them also receive a React2Shell (CVE-2025-55182) attack tool with a target list. The same server delivers TDGate to IIS through CVE-2026-142748 and holds attack scripts for ZoneMinder, NZBGet, Deluge and XWiki.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/tdgate-part3-infected-servers.rules`](../suricata/tdgate-part3-infected-servers.rules) | Suricata | `sid:1000876026` | TLS SNI for any host under the operator's Workers accounts `f1push-eino.workers[.]dev` and `eey2wyoa7i.workers[.]dev` |
| same file | Suricata | `sid:1000876027` | DNS lookup for any host under the same two accounts |
| same file | Suricata | `sid:1000876028` | `POST /hit?t=ps` status report from the Windows installer |
| [`yara/tdgate-part3-infected-servers.yar`](../yara/tdgate-part3-infected-servers.yar) | YARA | `CYFAR_MALWARE_TDGate_Linux_Miner_Loader` | Linux loader that runs the encrypted miner from memory |
| same file | YARA | `CYFAR_MALWARE_TDGate_PowerShell_Service_Installer` | PowerShell installer for `tdsvc.exe` |
| [`sigma/tdgate-part3-infected-servers-windows-persistence.yml`](../sigma/tdgate-part3-infected-servers-windows-persistence.yml) | Sigma | `CYFAR MALWARE TDGate Windows agent persistence and miner launch` | Installer and agent tasks and Run value (`TdSvcM`, `WnPcjtwoe`), `tdsvc.exe --bypass`, and the Windows miners' folders and named pipe |
| [`host/tdgate-part3-infected-servers.sh`](../host/tdgate-part3-infected-servers.sh) | Host | `tdgate-part3-infected-servers.sh` | Read-only Linux triage: agent, miner and attack tool processes and files, cron entries, NZBGet tasks, Deluge plugin and ZoneMinder filters |

The Part 1 and Part 2 YARA rules match the December agents.
