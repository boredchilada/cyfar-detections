# Hacked IIS Servers Send InternalTool2M Ransomware Through NemesIIS

Report: not yet published

The operator of the InternalTool2M ransomware (its note says "LOCKBIT 3.0") sends it to IIS servers through NemesIIS (CVE-2026-142748) and passes many of the requests through servers that were already taken over. A loader file or an in-memory runner starts a modified EfsPotato, PrintNotifyPotato or GodPotato that carries the ransomware. OALABS describes the [ransomware, loaders and modified potatoes](https://research.openanalysis.net/internaltool2m/ransomware/lockbit/potato/2026/12/29/internaltool2m.html). These rules cover the ransom note check, the control requests, the program start, the files and the programs in memory. A script checks a server.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/internaltool2m-nemesiis.rules`](../suricata/internaltool2m-nemesiis.rules) | Suricata | `sid:1000974001` | NemesIIS request with `LOCKBIT-README` in a header: the sender checks whether the server is already encrypted. Needs TLS inspection on inbound web traffic, or plain HTTP |
| same file | Suricata | `sid:1000974003` | The same check with the name of the note in the URL. Same requirement |
| same file | Suricata | `sid:1000974002` | NemesIIS request with a control header of the scanner, the in-memory runner, two relay programs or the multi-purpose program. Same requirement |
| [`sigma/internaltool2m-nemesiis-loader-start.yml`](../sigma/internaltool2m-nemesiis-loader-start.yml) | Sigma | `CYFAR MALWARE InternalTool2M loader started from the IIS worker process or a shell` | `w3wp.exe` or a shell starting a program with a loader or potato name of this toolkit from a public or temp folder. The in-memory delivery starts no process |
| [`yara/internaltool2m-nemesiis.yar`](../yara/internaltool2m-nemesiis.yar) | YARA | `CYFAR_MALWARE_InternalTool2M_Loader` | The .NET loader by its resource name and status messages, whatever its key and hash |
| same file | YARA | `CYFAR_MALWARE_InternalTool2M_Modified_Potato` | The modified potato tools, on disk or in a memory dump |
| same file | YARA | `CYFAR_MALWARE_InternalTool2M_Memory_Tools` | The scanner, the in-memory runner and two relay programs in a memory dump of `w3wp.exe` |
| [`host/internaltool2m-nemesiis.ps1`](../host/internaltool2m-nemesiis.ps1) | Host | `CYFAR HUNTING InternalTool2M NemesIIS host triage` | Read-only check for the ransom note, `it_dbg.txt`, the toolkit's logs, dropped programs, scanner test files, the saved key file, `lnt<6 hex>.aspx` web shells and connections to the three attacker servers. It does not read memory or the IIS logs |

## Tests

- `sid:1000974001`: `tests/fixtures/internaltool2m-1000974001-ransom-note-check.yaml`
- `sid:1000974003`: `tests/fixtures/internaltool2m-1000974003-ransom-note-path.yaml`
- `sid:1000974002`: `tests/fixtures/internaltool2m-1000974002-toolkit-commands.yaml`
- Sigma: `tests/sigma/fixtures/internaltool2m-nemesiis-loader-start.yml`
- YARA synthetic fixtures: `tests/yara/fixtures/internaltool2m-nemesiis.yml`
