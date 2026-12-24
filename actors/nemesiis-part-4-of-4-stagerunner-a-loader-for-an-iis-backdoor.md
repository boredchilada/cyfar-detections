# NemesIIS Part 4 of 4: StageRunner, a Loader for an IIS Backdoor

Report: [NemesIIS Part 4 of 4: StageRunner, a Loader for an IIS Backdoor](https://cyfar.ca/engagements/nemesiis-part-4-of-4-stagerunner-a-loader-for-an-iis-backdoor)

Part 4 of 4 in the NemesIIS series.

On December 14th, 2026, one source sent a NemesIIS (CVE-2026-142748) request to an internet-facing IIS server that loads StageRunner, a .NET program, into the IIS worker process's memory. In a sandbox run StageRunner downloaded a modified PrintSpoofer, saved it as `PSf.exe` in `Temporary ASP.NET Files\stage`, and fetched `PersistMod.dll`. The PrintSpoofer build holds code that takes a SYSTEM token, copies `PersistMod.dll` into `C:\inetpub\wwwroot\bin` and overwrites the site's `web.config` to register it as an IIS module. PersistMod runs the command in the `X-Persist-Cmd` request header when `X-Persist-Key` holds its key. These rules cover the three files, both domains, the loader call in IIS logs, the command headers, programs started from `Temporary ASP.NET Files`, and an IIS server's modules, web roots and tool folder.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/stagerunner-nemesiis.rules`](../suricata/stagerunner-nemesiis.rules) | Suricata | `sid:1000956001` | HTTP request that carries both the `X-Persist-Key` and `X-Persist-Cmd` headers, whatever the key value; needs TLS inspection on inbound web traffic, or plain HTTP |
| same file | Suricata | `sid:1000956002`, `sid:1000956003` | DNS query and TLS server name for `onetimes.cyou`, which serves StageRunner and its tools. From an IIS server it means that the injected code ran. From any other machine, find out who asked for the domain. Works without decryption |
| same file | Suricata | `sid:1000956004`, `sid:1000956005` | DNS query and TLS server name for `666111syturs.shop`, the upload domain. From an IIS server it means that StageRunner reached its upload step, not that the upload succeeded. From any other machine, find out who asked for the domain. Works without decryption |
| [`yara/stagerunner-nemesiis.yar`](../yara/stagerunner-nemesiis.yar) | YARA | `CYFAR_MALWARE_StageRunner_Loader` | StageRunner on disk, or its status messages in a memory dump of `w3wp.exe` |
| same file | YARA | `CYFAR_MALWARE_PersistMod_IIS_Module` | PersistMod by its header names, or a .NET IIS module under 16 KB that reads a header, starts `cmd.exe` and reads its output through `StandardOutput`; a rebuild with other header names that uses `BeginOutputReadLine` does not match |
| same file | YARA | `CYFAR_MALWARE_PrintSpoofer_IIS_Module_Installer` | The modified PrintSpoofer that installs an IIS module; stock PrintSpoofer strings do not match |
| [`sigma/stagerunner-nemesiis-temp-aspnet-process.yml`](../sigma/stagerunner-nemesiis-temp-aspnet-process.yml) | Sigma | `CYFAR MALWARE Executable started from Temporary ASP.NET Files` | Process start with an image path under `Temporary ASP.NET Files` |
| [`sigma/stagerunner-nemesiis-windows-files.yml`](../sigma/stagerunner-nemesiis-windows-files.yml) | Sigma | `CYFAR MALWARE StageRunner tool folder and PersistMod files` | `PSf.exe` or `loot` under `Temporary ASP.NET Files`, `PersistMod.dll` in any folder, or a `web.config` written by a program in that compile folder |
| [`sigma/stagerunner-nemesiis-domain-lookup.yml`](../sigma/stagerunner-nemesiis-domain-lookup.yml) | Sigma | `CYFAR C2 StageRunner domain lookup on a Windows host` | Lookup of either domain, with the process that made it (Sysmon event 22) |
| [`sigma/stagerunner-nemesiis-iis-log.yml`](../sigma/stagerunner-nemesiis-iis-log.yml) | Sigma | `CYFAR EXPLOIT NemesIIS request path that loads a .NET assembly` | `Reflection.Assembly.Load` with a bracket in `cs-uri-stem`. Shows an attempt, not success. Requests that HTTP.sys rejects are only in the HTTPERR log, which the rule does not read |
| [`host/stagerunner-nemesiis.ps1`](../host/stagerunner-nemesiis.ps1) | Host | `CYFAR HUNTING StageRunner and PersistMod Windows host triage` | Read-only check of module entries and `bin` DLLs in every IIS web root, module lists kept in a `configSource` file, IIS shared configuration, the `stage` tool folder (also when it is empty), the installer running (other programs in `Temporary ASP.NET Files` give a REVIEW line), the copy of `PersistMod.dll` that ASP.NET makes when a site loads the module (it can stay after the module was removed; the DLL list of `w3wp.exe` does not show the module), and cleared PowerShell or Task Scheduler logs |

## Tests

- `sid:1000956001`: `tests/fixtures/stagerunner-1000956001-persistmod-headers.yaml`
- `sid:1000956002` to `sid:1000956005`: `tests/fixtures/stagerunner-1000956002-download-domain-dns.yaml`, `tests/fixtures/stagerunner-1000956003-download-domain-tls-sni.yaml`, `tests/fixtures/stagerunner-1000956004-upload-domain-dns.yaml`, `tests/fixtures/stagerunner-1000956005-upload-domain-tls-sni.yaml`
- YARA synthetic fixtures: `tests/yara/fixtures/stagerunner-nemesiis.yml`
- Sigma: `tests/sigma/fixtures/stagerunner-nemesiis-temp-aspnet-process.yml`, `tests/sigma/fixtures/stagerunner-nemesiis-windows-files.yml`, `tests/sigma/fixtures/stagerunner-nemesiis-domain-lookup.yml`, `tests/sigma/fixtures/stagerunner-nemesiis-iis-log.yml`
- Host: `tests/host/stagerunner-nemesiis.Tests.ps1`
