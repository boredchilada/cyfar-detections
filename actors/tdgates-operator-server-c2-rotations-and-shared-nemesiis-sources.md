# TDGate's Operator Server, C2 Rotations, and Shared NemesIIS Sources

Report: [TDGate's Operator Server, C2 Rotations, and Shared NemesIIS Sources](https://cyfar.ca/engagements/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources)

Part 1 of the TDGate coverage: [Self-Deleting After C2 Check-In: TDGate Delivery Commands Targeting Ivanti Sentry CVE-2026-10520](./self-deleting-after-c2-check-in-tdgate-delivery-commands-targeting-ivanti.md).

An open operator server at `130.94.37[.]220` served TDGate Linux, Windows and PHP builds and shell and PowerShell loaders in November, rotated the C2 from `cdn.876553[.]xyz` to `123872[.]xyz`, a public Cloudflare R2 bucket and direct IPs, and later shared source addresses with December's IIS NemesIIS exploitation. On December 11th a second public R2 bucket, `pub-9156483da38d45109355f96a7ae12cc1.r2[.]dev`, served the `sh-v1.txt` loader and five Linux agent builds. Exposed Docker APIs received container-create commands that fetched the loader with `curl` and piped it into `TD_PROJ=dk812 sh`; the agents are configured for the C2 `888317[.]xyz:443` and the bootstrap URL on `td-pool-01.f1push-eino.workers[.]dev`. These rules cover the new C2 routes and domains, the loaders, the Windows, PHP and newer Linux builds, and the host artifacts on Linux, Windows and IIS. Rules that Part 1 already shipped were extended in place and keep their IDs.

## New and extended rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.rules`](../suricata/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.rules) | Suricata | `sid:1000876006` | TLS SNI for the exact Cloudflare hostnames TDGate used: Workers bootstrap host, quick tunnel host and the two public R2 buckets |
| same file | Suricata | `sid:1000876007` | Plain-HTTP Host header for the same four Cloudflare hostnames |
| same file | Suricata | `sid:1000876008` | `/Q1fc8a9OCb7AsC6f/httpsGate?op=open\|poll\|stream\|data` and `/Q1fc8a9OCb7AsC6f/poolGate` requests |
| same file | Suricata | `sid:1000876009` | Diagnostic loader stage beacons `/r/s1_...` to `/r/s5_done` |
| same file | Suricata | `sid:1000876010` | Loader post-install callback `/r/ok_<hostname>` to an IP-literal host, from a client whose User-Agent is missing or does not start with `Mozilla/` |
| same file | Suricata | `sid:1000876011` | Windows loader beacon `/hit?h=<computer>&u=<user>` to an IP-literal host |
| same file | Suricata | `sid:1000876012` | Agent or loader fetch `/Q1fc8a9OCb7AsC6f/(dl\|assets)/<uuid>` on any host |
| same file | Suricata | `sid:1000876013`, `sid:1000876014`, `sid:1000876015`, `sid:1000876019` | Inbound command that pipes a `Q1fc8a9OCb7AsC6f/(dl\|assets)/<uuid>` download into `sh`, `bash`, `dash`, `zsh` or `ash` (optionally behind `sudo`, `env`, `nohup`, `setsid`, `exec` or a full path), in the request body, URI, headers other than Cookie, or Cookie (URL-encoded, JSON-escaped, `\u002f` or literal, with or without `TD_PROJ=`) |
| same file | Suricata | `sid:1000876016` | DNS lookup for `876553[.]xyz`, `123872[.]xyz`, `888317[.]xyz` and `cloudfare[.]agency` |
| same file | Suricata | `sid:1000876017` | DNS lookup for the four Cloudflare hostnames |
| same file | Suricata | `sid:1000876018` | Loader and agent file requests, including `agent.php`, to `130.94.37[.]220` and `149.104.111[.]71` |
| same file | Suricata | `sid:1000876020`, `sid:1000876021`, `sid:1000876022`, `sid:1000876023` | Inbound command that pipes a download into `TD_PROJ=<label> sh` with no path token in the command (the December 11th Docker container-create commands), in the request body, URI, headers other than Cookie, or Cookie |
| same file | Suricata | `sid:1000876024` | Inbound request body that carries a `130.94.37[.]220` loader or agent URL (`stg.sh`, `agent.bin`, `win.ps1`, `nw.exe`, `bin/agent-linux-<arch>` and the other operator-server files) |
| same file | Suricata | `sid:1000876025` | Inbound request body that decodes the `Q1fc8a9OCb7AsC6f` path token from a Base64 blob with `base64 -d`, `-D` or `--decode` (the `echo <blob>\|base64 -d\|sh` form) |
| [`suricata/tdgate-ivanti-sentry-rust-agent.rules`](../suricata/tdgate-ivanti-sentry-rust-agent.rules) | Suricata | `sid:1000876004` (rev 4), `sid:1000876005` (rev 3) | Part 1 SNI and Host rules, extended from `876553[.]xyz` to `123872[.]xyz`, `888317[.]xyz` and `cloudfare[.]agency` |
| same file | Suricata | `sid:1000876001` (rev 5) | Part 1 WebSocket gate or tunnel upgrade, extended so the `token` and `id` query parameters match in either order |
| [`yara/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.yar`](../yara/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.yar) | YARA | `CYFAR_MALWARE_TDGate_HTTPS_Gate_Fallback` | Linux ELF and Windows PE builds with the `/httpsGate?op=` fallback and `/poolGate` routes |
| same file | YARA | `CYFAR_MALWARE_TDGate_Pool_Bootstrap_Slots` | Builds with the `/poolGate` route or the configured `@@TDBOOT@@` bootstrap slot |
| same file | YARA | `CYFAR_MALWARE_TDGate_Windows_PE` | Windows x86-64 agent builds (`win_stager.exe`, `agent-windows.exe`) |
| same file | YARA | `CYFAR_MALWARE_TDGate_PHP_Edition_Stub` | PHP edition stub: Base64 blob XORed with a constant byte and passed to `eval` |
| same file | YARA | `CYFAR_MALWARE_TDGate_PHP_Edition_Decoded` | PHP edition after decoding (`AG_HOST`, `AG_PORT`, `AG_TUNPORT`, `AG_TOKEN`) |
| same file | YARA | `CYFAR_MALWARE_TDGate_Linux_Loader_Script` | `stg.sh`, `stg2.sh`, `diag.sh`, `.tdins.sh`, the November 26th Docker loader, the October direct dropper and the December 11th loader wrapped as `echo '<base64>' \| base64 -d \| sh` |
| same file | YARA | `CYFAR_MALWARE_TDGate_PowerShell_Loader` | `win.ps1` family: temp `svchost.exe` saved and started hidden with `--bypass`, as ASCII or UTF-16 script text |
| [`yara/tdgate-ivanti-sentry-rust-agent.yar`](../yara/tdgate-ivanti-sentry-rust-agent.yar) | YARA | `CYFAR_MALWARE_TDGate_High_Confidence`, `CYFAR_MALWARE_TDGate_Family_Behavior`, `CYFAR_HUNTING_TDGate_Build_Environment` | Part 1 rules, extended to match Windows PE builds as well as Linux ELF builds |
| [`sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-linux-persistence.yml`](../sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-linux-persistence.yml) | Sigma | `CYFAR MALWARE TDGate cron watchdog, installer chain and hidden agent commands` (`8c0d44d8-5d69-46de-984f-27414952b937`) | The `*/2` and `*/10` cron watchdog commands, crontab installers, `.tdins.sh` and `.td-agent --bypass` |
| [`sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-linux-files.yml`](../sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-linux-files.yml) | Sigma | `CYFAR MALWARE TDGate hidden agent, installer, log and lock files` (`d567bcd0-b3d8-42aa-b888-b2e1b7c972d6`) | File creation of `.td-agent`, `.tdins.sh`, `.td.log`, `.td-agent.lock`, `.dsync_rs` host-ID caches, `/etc/cron.d/0hourly-sysstat` and `/tmp/.X<6 hex>-u` |
| [`sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-agent-launch.yml`](../sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-agent-launch.yml) | Sigma | `CYFAR MALWARE TDGate Windows agent launched from a temporary path and ProgramData miner helper` (`57622c77-d79e-4edd-b025-101c59648bd6`) | Executables in `%TEMP%` or `C:\Windows\Temp` started with `--bypass` or `--nosb`, and `C:\ProgramData\wmca-<8 hex>\nm-helper.exe` |
| [`sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-iis-delivery.yml`](../sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-iis-delivery.yml) | Sigma | `CYFAR MALWARE TDGate IIS worker shell, PowerShell loader and certutil staging commands` (`29212dd9-06be-41e0-a5fc-9d8730207a84`) | `w3wp.exe` starting a shell, the `'-f[char]47` loader, `certutil -urlcache -split -f` and `certutil -decode` staging |
| [`sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-powershell.yml`](../sigma/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-windows-powershell.yml) | Sigma | `CYFAR MALWARE TDGate PowerShell script blocks that fetch and start the Windows agent` (`2e235705-23aa-4364-b35b-2a71e7909016`) | Script block (4104) text for R2 downloads, the `'-f[char]47` loader, `DownloadFile` to `tdx.exe`, and `Start-Process` of `svchost.exe` or `tdx.exe` with `--bypass` or `--nosb` |
| [`sigma/tdgate-ivanti-sentry-rust-agent-delivery.yml`](../sigma/tdgate-ivanti-sentry-rust-agent-delivery.yml) | Sigma | `CYFAR MALWARE TDGate delivery or temporary-path launch` (`9b4e2f1a-7c8d-4e3b-9a1f-6d5c4b3a2e10`) | Part 1 rule, extended to untagged `/dl/` and `/assets/` fetches, the new domains, the December 11th R2 bucket and operator addresses, pipes into `TD_PROJ=<label> sh`, `chmod` of `/tmp/.ia` or `.td-agent`, and `.td-agent` launches |
| [`host/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.ps1`](../host/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.ps1) | Host | `tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.ps1` | Read-only Windows and IIS triage: temp-path agent processes and files, `--bypass` arguments, `w3wp.exe` children, miner folders, web-root PHP and `.aspx` files, autostarts, indicator connections and DNS cache entries |
| [`host/tdgate-ivanti-sentry-rust-agent.sh`](../host/tdgate-ivanti-sentry-rust-agent.sh) | Host | `tdgate-ivanti-sentry-rust-agent.sh` | Part 1 Linux triage, extended to `.td-agent`, `.tdins.sh`, `.td.log`, `/tmp/.td-agent.lock`, `/tmp/.X<6 hex>-u`, `--bypass` processes, cron and user crontab watchdog entries and the `/etc/hosts` pin |

Scope notes:

- `sid:1000876010` and `sid:1000876011` require an IP-literal Host header, because the observed callbacks went to bare addresses. A beacon sent to a domain name will not match.
- The inbound delivery rules read the request after URL decoding. `sid:1000876025` also covers the `echo <blob>|base64 -d|sh` form by matching the Base64 encoding of the path token next to a decode command. It recognises `base64 -d`, `base64 -D` and `base64 --decode` only when the switch follows `base64` directly, and other encodings (hex, gzip, a token split across variables) are not decoded.
- `sid:1000876013` to `sid:1000876015` and `sid:1000876019` to `sid:1000876023` look for a pipe into a shell. A command that saves the script to a file and runs it later is not matched.
- `sid:1000876020` to `sid:1000876023` fire on any pipe into `TD_PROJ=<label> sh`, whatever the host and whatever the label. `sid:1000876024` covers loader URLs on `130.94.37[.]220` only.
- The five December 11th Linux agent builds from the second R2 bucket match `CYFAR_MALWARE_TDGate_HTTPS_Gate_Fallback`, `CYFAR_MALWARE_TDGate_Pool_Bootstrap_Slots` and the three Part 1 YARA rules. The `sh-v1.txt` loader matches `CYFAR_MALWARE_TDGate_Linux_Loader_Script`.
- `CYFAR_MALWARE_TDGate_Windows_PE` and the HTTPS and pool gate rules also describe the strings that public reporting attributes to `nw.exe`; that file was not scanned.
- The gzip mirror copies of the Linux builds cannot be matched by content; use the hashes in the report.

## Tests

- Suricata fixtures: `tests/fixtures/tdgate-1000876004-c2-tls-sni.yaml` through `tests/fixtures/tdgate-1000876025-base64-wrapped-delivery-body.yaml` (one file per SID).
- YARA fixtures: `tests/yara/fixtures/tdgate-loader-scripts.yml`, run by `tests/yara/yara_validate.py`.
- Suricata benign traffic: `tests/benign-corpus/benign-tdgate-lookalikes.yaml`.
- Sigma fixtures: `tests/sigma/fixtures/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources-*.yml` and `tests/sigma/fixtures/tdgate-ivanti-sentry-rust-agent-delivery.yml`.
- Sigma benign events: `tests/sigma/benign-corpus/windows-process-creation.jsonl`, `windows-ps-script.jsonl` and `linux-file-events.jsonl`.
- Windows triage script: `tests/host/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.Tests.ps1` replaces the live-state cmdlets with synthetic records and checks every exit path.
