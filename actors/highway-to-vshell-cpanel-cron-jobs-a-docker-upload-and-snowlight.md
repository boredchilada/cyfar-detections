# Highway to VShell: cPanel Cron Jobs, a Docker Upload, and SNOWLIGHT

Report: [Highway to VShell: cPanel Cron Jobs, a Docker Upload, and SNOWLIGHT](https://cyfar.ca/engagements/highway-to-vshell-cpanel-cron-jobs-a-docker-upload-and-snowlight)

This intrusion exploited cPanel CVE-2026-41940 through Basic Auth CR/LF session injection and added persistence with cPanel JSON-API Cron `add_line` stagers. It also used a Docker API upload and `/slw` architecture-selector requests to deliver SNOWLIGHT ELF loaders and VShell 4.9.3 builds sharing a 20,480-byte AES-128-CBC configuration blob.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898001` | cPanel Basic Auth CR/LF session injection (CVE-2026-41940) |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898002` | SNOWLIGHT `/slw` architecture-selector stage request |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898003` | SNOWLIGHT downloader encoded payload request |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898004` | Docker API container command requesting VShell stageless payload |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898005` | cPanel JSON-API Cron `add_line` shell stager persistence |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader` | VShell-generated `/slw` or `/slt` multi-architecture SNOWLIGHT shell loader |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_SNOWLIGHT_Loader_ELF` | SNOWLIGHT in-memory ELF loader across x86-64, x86, ARM64, and ARMv7 |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_VShell_4_9_3_Served_ELF` | Decoded VShell 4.9.3 ELF builds sharing the AES-128-CBC configuration blob |
| [`host/snowlight-vshell-access-cluster.sh`](../host/snowlight-vshell-access-cluster.sh) | Host | `SNOWLIGHT, VShell 4.9.3, and cPanel CVE-2026-41940 Host Hunt` | `/memfd:a (deleted)` `[kworker/0:2]` processes, `/tmp/log_de.log` and `a19b30acws` files, and cPanel raw session and crontab checks |

## Tests

- `sid:1000898001`: `tests/fixtures/snowlight-1000898001-cpanel-crlf-auth.yaml`
- `sid:1000898002`: `tests/fixtures/snowlight-1000898002-slw-selector.yaml`
- `sid:1000898003`: `tests/fixtures/snowlight-1000898003-stage-request.yaml`
- `sid:1000898004`: `tests/fixtures/snowlight-1000898004-docker-stageless.yaml` and `tests/fixtures/docker-api-encoded-paths.yaml`
- `sid:1000898005`: `tests/fixtures/snowlight-1000898005-cpanel-cron-addline.yaml`
