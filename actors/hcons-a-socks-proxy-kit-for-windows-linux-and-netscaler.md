# hcons: A SOCKS Proxy Kit for Windows, Linux and NetScaler

Report: not yet published.

hcons is a remote-access and SOCKS proxy kit with agents for Windows, Linux, FreeBSD with Citrix NetScaler, and an ARMv5 NAS. In December 2026 a NemesIIS (CVE-2026-142748) request told an internet-facing IIS server to download its Windows loader. These rules cover the loader, the agents, the installers and the traffic between an agent and its panel.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`yara/hcons-socks-proxy-kit.yar`](../yara/hcons-socks-proxy-kit.yar) | YARA | `CYFAR_MALWARE_Hcons_Wincomp_Loader` | The Windows loader, by the size and `HX01` marker in its last 12 bytes and one loader string |
| same file | YARA | `CYFAR_MALWARE_Hcons_Agent` | The agent for Windows, Linux, FreeBSD or ARM, on disk or in a memory dump, by its `X-Hcons` header names. Packed copies match only in memory |
| same file | YARA | `CYFAR_MALWARE_Hcons_Unix_Installer` | The Linux and FreeBSD installers, and the watchdog, cron and `rc.netscaler` entries they write |
| [`sigma/hcons-socks-proxy-kit-windows-process.yml`](../sigma/hcons-socks-proxy-kit-windows-process.yml) | Sigma | `CYFAR MALWARE hcons agent or loader start on Windows` | The fake `WdiDiagHost` service, `FrameworkHost.exe` under ProgramData, `hx_a.exe --install`, the agent saved as `hx_<hex>.exe` in a temp folder, `--hx-init`, or the loader's false `wincomp.exe` version details |
| [`sigma/hcons-socks-proxy-kit-linux-process.yml`](../sigma/hcons-socks-proxy-kit-linux-process.yml) | Sigma | `CYFAR MALWARE hcons agent start on Linux` | The agent started from its install folder or with its hidden configuration file, and its watchdog |
| [`suricata/hcons-socks-proxy-kit.rules`](../suricata/hcons-socks-proxy-kit.rules) | Suricata | `sid:1000973001` | HTTP request with the `X-Hcons-Name` and `X-Hcons-OS` headers. Needs TLS inspection |
| same file | Suricata | `sid:1000973002` | Progress request the PowerShell stager sends over plain HTTP. Needs no decryption |
| [`host/hcons-socks-proxy-kit.ps1`](../host/hcons-socks-proxy-kit.ps1) | Host | `CYFAR HUNTING hcons Windows host triage` | Read-only check of temp folders, services, tasks, processes, the web shell path and live connections |
| [`host/hcons-socks-proxy-kit.sh`](../host/hcons-socks-proxy-kit.sh) | Host | `CYFAR HUNTING hcons Linux host triage` | Read-only check of the installer's files, service units, cron entries, processes and live connections |

## Tests

- Suricata: `tests/fixtures/hcons-1000973001-handshake.yaml`, `tests/fixtures/hcons-1000973002-stager-beacon.yaml`
- YARA: `tests/yara/fixtures/hcons-socks-proxy-kit.yml`
- Sigma: `tests/sigma/fixtures/hcons-socks-proxy-kit-windows-process.yml`, `tests/sigma/fixtures/hcons-socks-proxy-kit-linux-process.yml`
