# NemesIIS Part 2 of 4: protokol-client, a P2P Bot That Runs XMRig

Report: [NemesIIS Part 2 of 4: protokol-client, a P2P Bot That Runs XMRig](https://cyfar.ca/engagements/nemesiis-part-2-of-4-protokol-client-a-p2p-bot-that-runs-xmrig)

Part 2 of 4 in the NemesIIS series.

On December 16th, 2026, one source sent NemesIIS (CVE-2026-142748) requests to an internet-facing IIS server carrying PowerShell, `curl.exe` and `certutil` commands that download `w32` from `/<20-character token>/w32` on its own address. `w32` is a 32-bit Windows build of `protokol-client`. It stores the ChaCha20 constant XORed with `0xA5`, finds peers through DNS TXT lookups under four discovery domains and BitTorrent DHT, and downloads and runs XMRig as `pk-r.exe` with `pk-c.json`. The bot rewrites its own file at runtime, so the running copy has a different hash from the download. These rules cover the delivered build and its rewritten copy, the stagers, the stager fetch, the discovery lookups, the IIS worker commands, the bot's file, registry and miner-launch names, the decrypted string table in memory, and the masked constant shared with the October MIPS build and the November x86-64, i686 and AArch64 Linux builds.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/protokol-client-nemesiis.rules`](../suricata/protokol-client-nemesiis.rules) | Suricata | `sid:1000952001` | Outbound `GET /<20 alphanumerics>/w32` or `/w64` to an IP-literal host |
| same file | Suricata | `sid:1000952002` to `sid:1000952005` | DNS lookup of any name under `imaweirdo[.]my`, `paranoidjuice[.]info`, `smithsonn-s[.]top` or `howtodisappearcompletely[.]zip` (one rule per domain) |
| [`sigma/protokol-client-nemesiis-windows-iis-delivery.yml`](../sigma/protokol-client-nemesiis-windows-iis-delivery.yml) | Sigma | `CYFAR MALWARE protokol-client NemesIIS download commands from the IIS worker` | `w3wp.exe` children that run hidden non-interactive PowerShell, fetch `/<20-character token>/` from an IP literal, or read Windows Defender detections |
| [`sigma/protokol-client-nemesiis-windows-restart-loop.yml`](../sigma/protokol-client-nemesiis-windows-restart-loop.yml) | Sigma | `CYFAR MALWARE protokol-client hidden PowerShell restart loop` | The encoded loop that restarts the bot every 20 seconds, started through WMI (`WmiPrvSE.exe` as parent) |
| [`sigma/protokol-client-nemesiis-windows-files.yml`](../sigma/protokol-client-nemesiis-windows-files.yml) | Sigma | `CYFAR MALWARE protokol-client install, lock and miner files` | File creation of `protokol-client.exe`, `.old`, `.update.tmp`, `protokol.lock`, `pk-r.exe`, `pk-c.exe`, `pk-c.json`, `pk-c.log` |
| [`sigma/protokol-client-nemesiis-windows-registry.yml`](../sigma/protokol-client-nemesiis-windows-registry.yml) | Sigma | `CYFAR MALWARE protokol-client Run value and service registration` | `Run` value `protokol` (including the WOW6432Node view), a service key starting `protokol`, or a registry value that points at `protokol-client.exe` |
| [`sigma/protokol-client-nemesiis-windows-miner-launch.yml`](../sigma/protokol-client-nemesiis-windows-miner-launch.yml) | Sigma | `CYFAR MALWARE protokol-client XMRig launch as pk-r.exe with pk-c.json` | Process start of `pk-r.exe`, or a command line loading `pk-c.json` with `--config` and `--threads=` |
| [`yara/protokol-client-nemesiis.yar`](../yara/protokol-client-nemesiis.yar) | YARA | `CYFAR_MALWARE_ProtokolClient_W32_December_2026_Build` | The December PE32 build as delivered (data blocks) and after its runtime rewrite (unmasking routines); file scans and process dumps |
| same file | YARA | `CYFAR_MALWARE_ProtokolClient_Masked_ChaCha20` | PE or ELF files holding `expand 32-byte k` XORed with `0xA5` |
| same file | YARA | `CYFAR_MALWARE_ProtokolClient_Decrypted_Strings` | Six or more decrypted `protokol` strings in a memory dump or unpacked copy |
| same file | YARA | `CYFAR_HUNTING_ProtokolClient_XOR_Masked_Crypto_Constants` | Hunting: ChaCha20 constant or Ed25519 signature string XORed with any single byte; review each hit |
| same file | YARA | `CYFAR_MALWARE_ProtokolClient_PowerShell_Stager` | The December PowerShell stager template (IP-literal token URL plus five of eight markers) |
| [`host/protokol-client-nemesiis.ps1`](../host/protokol-client-nemesiis.ps1) | Host | `CYFAR HUNTING protokol-client Windows host triage` | Read-only check of the bot's files, state files, stager-style and `.exe.old` files, `Run` values in HKLM and every user hive, services, the WinRing0 driver service, miner process and the `dd1.txt` Defender read-back file |

## Tests

- `sid:1000952001`: `tests/fixtures/protokol-1000952001-stager-fetch.yaml`
- `sid:1000952002` to `sid:1000952005`: `tests/fixtures/protokol-1000952002-discovery-dns.yaml`
- YARA synthetic fixtures: `tests/yara/fixtures/protokol-client-nemesiis.yml`
- Sigma: `tests/sigma/fixtures/protokol-client-nemesiis-windows-iis-delivery.yml`, `tests/sigma/fixtures/protokol-client-nemesiis-windows-restart-loop.yml`, `tests/sigma/fixtures/protokol-client-nemesiis-windows-files.yml`, `tests/sigma/fixtures/protokol-client-nemesiis-windows-registry.yml`, `tests/sigma/fixtures/protokol-client-nemesiis-windows-miner-launch.yml`
- Host: `tests/host/protokol-client-nemesiis.Tests.ps1`
