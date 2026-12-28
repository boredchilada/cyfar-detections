# NemesIIS Worm Ransomware: Intact Files Until December 25th

Report: [NemesIIS Worm Ransomware: Intact Files Until December 25th](https://cyfar.ca/engagements/nemesiis-worm-ransomware-intact-files-until-december-25th)

From December 22nd, 2026, the GUNLIB worm, which spreads through NemesIIS (CVE-2026-142748) and mines Monero on IIS servers, also downloads a PowerShell ransomware script, first as `ransom.ps1` and later as `wmvault.ps1`. Versions 1 to 6 fail to encrypt: each non-empty original stays intact beside a 16-byte `<name>.xmr` stub. Version 7, served since December 25th, does encrypt. Every version keeps its AES key in `C:\Windows\Temp\payload\ransom.key`: copy that file before any cleanup, and never run the script's own unlock, because it can empty intact files.

These rules cover the script file, its status requests to the worm's download servers, the commands that start it and keep it running, and a read-only host check that sorts `.xmr` files into stubs and files to keep. "R5" is the name the operator's notes give the ransomware.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/nemesiis-worm-r5-ransomware.rules`](../suricata/nemesiis-worm-r5-ransomware.rules) | Suricata | `sid:1000967001`, `sid:1000967002` | Outbound `GET /<RANSOM, RKEY, I2B, NOTES, ENCFAIL, UNLOCK, SCOUT or BROWSER>-...?n=<computer>`, and the `RANSOM-` status requests of an early build that leaves out `?n=`; plain HTTP, no TLS inspection needed |
| [`sigma/nemesiis-worm-r5-ransomware-windows-launch.yml`](../sigma/nemesiis-worm-r5-ransomware-windows-launch.yml) | Sigma | `CYFAR MALWARE NemesIIS worm R5 ransomware launch, persistence and Defender exclusion commands` | PowerShell running `wmvault.ps1` or `ransom.ps1` from the Windows temp folder; `schtasks /create` for `WinDefendUpdate`, `WindowsModuleHost`, `MicrosoftEdgeUpdate` or a task running `wmmaint.bat` or `heal.bat` from that folder; the `WinDefendUpdate` `Run` value; `Add-MpPreference` exclusions for `C:\Windows\Temp\payload`, `xm.exe` or `conhost.exe` |
| [`yara/nemesiis-worm-r5-ransomware.yar`](../yara/nemesiis-worm-r5-ransomware.yar) | YARA | `CYFAR_MALWARE_NemesIIS_Worm_R5_Ransomware_Script` | The script: mutex `Global\RansomV1`, `.xmr`, and `RKEY-` or `!RANSOM!.txt` |
| [`host/nemesiis-worm-r5-ransomware.ps1`](../host/nemesiis-worm-r5-ransomware.ps1) | Host | `CYFAR HUNTING NemesIIS worm R5 ransomware host triage` | Read-only check of running script copies, the three tasks, `Run` values, Startup files, Defender exclusions, the key file (never printed), script copies, a TCP 8090 listener, and every `.xmr` file under the web root and user folders, sorted into 16-byte stubs and files to keep |

## Tests

- `sid:1000967001`: `tests/fixtures/r5-1000967001-ransomware-beacon.yaml`
- `sid:1000967002`: `tests/fixtures/r5-1000967002-ransomware-beacon-early-build.yaml`
- YARA synthetic fixtures: `tests/yara/fixtures/nemesiis-worm-r5-ransomware.yml`
- Sigma: `tests/sigma/fixtures/nemesiis-worm-r5-ransomware-windows-launch.yml`

## Samples

| File | Version | MalwareBazaar |
|------|---------|---------------|
| `ransom.ps1` | 1 | [2881eb73e8f8](https://bazaar.abuse.ch/sample/2881eb73e8f8e065a828b58a68f571b99fbf052e359db2ef14cea387f18a474e/) |
| `ransom.ps1` | 2 | [e0b230eb7ec5](https://bazaar.abuse.ch/sample/e0b230eb7ec52164bf1ecb3c8773e741fc8fdc3bfd58b57a6a01d6760f36b969/) |
| `ransom.ps1` | 3 | [24c2ff30b5a8](https://bazaar.abuse.ch/sample/24c2ff30b5a8e147211a3525a5f05d7ded16f96734917cc1ef6a2cd3e63fef17/) |
| `wmvault.ps1` | 4 | [c5811f21bb6a](https://bazaar.abuse.ch/sample/c5811f21bb6a57b98c0262bc05ef7174cafcb8af768f99f9c19711ac352d77e2/) |
| `ransom.ps1` | 5 | [9543b3fd2abd](https://bazaar.abuse.ch/sample/9543b3fd2abd27f2526e52580b34fbc4d1023068c57dacb5e0cdfdc1c43429e7/) |
| `wmvault.ps1` | 5b | [f648c0652662](https://bazaar.abuse.ch/sample/f648c06526623775da5d6364f461fe1ee8b1785daff2a9a3a027181c1f7a5eca/) |
| `wmvault.ps1` | 6 | [aa5995febd57](https://bazaar.abuse.ch/sample/aa5995febd57076e6bbda3c48cafb037691bf082135aacef6039f525b3bbca24/) |
| `wmserve.ps1` | not versioned | [8b21d436059d](https://bazaar.abuse.ch/sample/8b21d436059d3a4e7785ee489df97dd8f878517676a3315767bae6539b5772d1/) |
