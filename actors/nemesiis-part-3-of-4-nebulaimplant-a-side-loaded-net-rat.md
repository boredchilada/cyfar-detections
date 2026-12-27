# NemesIIS Part 3 of 4: Nebula.Implant, a Side-Loaded .NET RAT

Report: [NemesIIS Part 3 of 4: Nebula.Implant, a Side-Loaded .NET RAT](https://cyfar.ca/engagements/nemesiis-part-3-of-4-nebulaimplant-a-side-loaded-net-rat)

Part 3 of 4 in the NemesIIS series.

On December 14th and 15th, 2026, 17 addresses sent NemesIIS (CVE-2026-142748) requests to an internet-facing IIS server. Some of these were built to write the same PowerShell script from an `X-D` header to a path in an `X-F` header. The script downloads `rollback.zip` and starts a Microsoft-signed `rollback.exe`, which loads a patched `unbcl.dll` from its own folder. The DLL decrypts `config.dat` and runs Nebula.Implant, a .NET remote access trojan, in memory. These rules cover the write request on the wire and in the IIS log, the script, the fallback download, the C2 certificate, the start of `rollback.exe`, the patched DLL, the implant in memory, the DLL load and the two files the implant writes.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/nebula-implant-nemesiis.rules`](../suricata/nebula-implant-nemesiis.rules) | Suricata | `sid:1000957001` | NemesIIS request that writes a file from the `X-F` and `X-D` headers. Needs TLS inspection on inbound web traffic, or plain HTTP |
| same file | Suricata | `sid:1000957002` | Plain HTTP download of the archive from the fallback path `/NewRollback/rollback.zip` |
| same file | Suricata | `sid:1000957003` | The C2 certificate name `nebula-server (dev)` in a TLS 1.2 handshake, without decryption |
| [`yara/nebula-implant-nemesiis.yar`](../yara/nebula-implant-nemesiis.yar) | YARA | `CYFAR_MALWARE_NebulaImplant_Unbcl_Loader` | The patched `unbcl.dll`, by any two of four markers |
| same file | YARA | `CYFAR_MALWARE_NebulaImplant_Memory` | Nebula.Implant or its plugin contract in memory or as a carved file |
| [`sigma/nebula-implant-nemesiis-windows-iis-log.yml`](../sigma/nebula-implant-nemesiis-windows-iis-log.yml) | Sigma | `CYFAR EXPLOIT NemesIIS file write or size check in the IIS log` | `WriteAllText` or `System.IO.FileInfo` with injected Visual Basic code in `cs-uri-stem` |
| [`sigma/nebula-implant-nemesiis-windows-iis-worker-script.yml`](../sigma/nebula-implant-nemesiis-windows-iis-worker-script.yml) | Sigma | `CYFAR MALWARE Nebula.Implant PowerShell script written by the IIS worker` | `w3wp.exe` that creates a `.ps1` file |
| [`sigma/nebula-implant-nemesiis-windows-dropper-script.yml`](../sigma/nebula-implant-nemesiis-windows-dropper-script.yml) | Sigma | `CYFAR MALWARE Nebula.Implant dropper script block` | PowerShell event 4104 with the script that downloads the archive and starts `rollback.exe` |
| [`sigma/nebula-implant-nemesiis-windows-rollback-start.yml`](../sigma/nebula-implant-nemesiis-windows-rollback-start.yml) | Sigma | `CYFAR MALWARE Nebula.Implant rollback.exe started outside Windows Setup` | Start of a program with the original file name `rollback.exe`, Microsoft's rollback program, outside the Windows Setup folders |
| [`sigma/nebula-implant-nemesiis-windows-unbcl-sideload.yml`](../sigma/nebula-implant-nemesiis-windows-unbcl-sideload.yml) | Sigma | `CYFAR MALWARE Nebula.Implant unsigned unbcl.dll side-load` | A process that loads `unbcl.dll` without a valid signature |
| [`sigma/nebula-implant-nemesiis-windows-identity-files.yml`](../sigma/nebula-implant-nemesiis-windows-identity-files.yml) | Sigma | `CYFAR MALWARE Nebula.Implant identity files` | Creation of `ServerId` in Public Documents or `settings.dat` in the ProgramData Intel folder |
| [`host/nebula-implant-nemesiis.ps1`](../host/nebula-implant-nemesiis.ps1) | Host | `CYFAR HUNTING Nebula.Implant Windows host triage` | Read-only check of dropper scripts, the staging folder, both identity files, processes, Startup shortcuts and connections. Its last lines list what it does not check |

## Limits

- `sid:1000957001` reads the request path and header names, so for HTTPS sites the sensor must sit behind the TLS proxy. Every other rule works without decryption.
- `sid:1000957002` sees only the fallback server. The script asks an HTTPS server first and uses the fallback when that download fails.
- `sid:1000957003` matches the certificate's subject and issuer. TLS 1.3 hides the certificate, and a sensor sees none in a resumed session. The analyzed build allows only TLS 1.2. The fixture uses synthetic handshakes, three of them with the C2 server's real certificate.
- A match of `sid:1000957002` or `sid:1000957003` points to this delivery only on an IIS server. On any other machine, first find out who made the connection.
- The IIS log rule shows an attempt, not a written file. IIS replaces a field above 4,096 bytes with three dots, and requests that HTTP.sys rejects are only in the HTTPERR log. Where ASP.NET handles the request, the logged path has no cookieless token; other sites log it. The rule does not use the token. Sentinel's web session table keeps path and query in one field, so the rule can also match a query there. Splunk's data model and Defender XDR have no IIS log table.
- The IIS worker rule matches every `.ps1` file that `w3wp.exe` creates, so a package feed or a content system can trigger it. The injected code calls `WriteAllText` inside the IIS worker process, so that process should create the file. It leaves out PowerShell's own test file, so a script named `__PSScriptPolicyTest_<text>.ps1` avoids it. `sigma-convert` skips Splunk, whose data model has no field for the writing program.
- The script block rule needs PowerShell event 4104. It misses a script that builds the file names at run time. PowerShell splits a long script over several events, so a padded copy can avoid the rule; join events by `ScriptBlockId` when you search by hand.
- The `rollback.exe` rule skips Program Files and does not check the maker, so another product with that name can match. A valid Microsoft signature does not clear an alert: check whether the `unbcl.dll` beside the program is signed. Security event 4688 has no original file name, so there it matches only the path `\Temp\rb\rollback.exe`.
- The side-load rule needs signature fields, as in Sysmon event 7. Microsoft Defender XDR image-load events have none, so `sigma-convert` skips that target. The Elastic queries keep the Sysmon field names `ImageLoaded`, `Signed` and `SignatureStatus`; map them to your index first.
- Exit 0 from the host script means that it found none of its markers. It does not check Run keys, scheduled tasks, services, WMI event subscriptions, memory, logs, subfolders of the target folders or Startup files other than shortcuts. It only counts files over 1 MB without the `.ps1` extension, and protected processes whose program is Microsoft-signed and in a Windows or Defender folder. Any other process that it cannot read, such as one from another security product, gives exit 2 and is listed. A restricted PowerShell language mode also gives exit 2, and nothing is checked then.
- Windows PowerShell 5.1 cannot list the DLLs of 32-bit processes. The host script starts the 32-bit Windows PowerShell once to read them, and gives a coverage error when that fails. PowerShell 7 reads them directly.
- The host script treats `rollback.exe` and `unbcl.dll` as normal only when they are Microsoft-signed and in one of two places: the Windows folder, except for parts that other accounts can write to, such as `Tasks` and `Temp`, or the Windows Setup folders `$WINDOWS.~BT\Sources`, `$WINDOWS.~WS\Sources` and `\Sources` at the root of a drive. It reports signed copies in other folders and marks them as Microsoft-signed.

## Tests

- `sid:1000957001`: `tests/fixtures/nebula-1000957001-header-file-write.yaml`
- `sid:1000957002`: `tests/fixtures/nebula-1000957002-fallback-archive.yaml`
- `sid:1000957003`: `tests/fixtures/nebula-1000957003-server-certificate.yaml`
- Look-alike traffic for all three: `tests/benign-corpus/benign-nebula-lookalikes.yaml`
- YARA synthetic fixtures: `tests/yara/fixtures/nebula-implant-nemesiis.yml`
- Sigma: `tests/sigma/fixtures/nebula-implant-nemesiis-windows-*.yml`, one file for each rule
- Host: `tests/host/nebula-implant-nemesiis.Tests.ps1`
- Defender XDR exemption for signature fields: `tests/sigma/test_convert_exemption.py`
