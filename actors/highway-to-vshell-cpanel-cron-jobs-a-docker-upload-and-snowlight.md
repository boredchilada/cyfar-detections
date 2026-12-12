# Highway to VShell: cPanel Cron Jobs, a Docker Upload, and SNOWLIGHT

Report: [Highway to VShell: cPanel Cron Jobs, a Docker Upload, and SNOWLIGHT](https://cyfar.ca/engagements/highway-to-vshell-cpanel-cron-jobs-a-docker-upload-and-snowlight)

This intrusion exploited cPanel CVE-2026-41940 through Basic Auth CR/LF session injection and added persistence with cPanel JSON-API Cron `add_line` stagers. It also used a Docker API upload and `/slw` architecture-selector requests to deliver SNOWLIGHT ELF loaders and VShell 4.9.3 builds sharing a 20,480-byte AES-128-CBC configuration blob.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898001` (rev 3) | cPanel Basic Auth CR/LF session injection (CVE-2026-41940), including a long throwaway password before the injected lines |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898002` (rev 3) | SNOWLIGHT `/slw` or `/slt` architecture-selector stage request (`stage=true`, `t=ws` or `t=tcp`, and the architecture code, in any order) |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898003` | SNOWLIGHT downloader encoded payload request |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898004` (rev 4) | Docker API container command requesting the VShell stageless payload, on any destination port |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898005` (rev 3) | cPanel JSON-API Cron `add_line` shell stager persistence in the query string |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898006` (new) | The same Cron `add_line` persistence in a form-encoded POST body |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898007` (new) | Docker API container create or exec body whose command text is JSON unicode-escaped |
| [`suricata/snowlight-vshell-access-cluster.rules`](../suricata/snowlight-vshell-access-cluster.rules) | Suricata | `sid:1000898008` (new) | Docker API container create or exec body carrying the stageless API query parameters |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader` | VShell-generated `/slw` or `/slt` multi-architecture SNOWLIGHT shell loader |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader_Base64` (new) | The same shell loader Base64-encoded, for example `echo <blob> | base64 -d | sh` |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_SNOWLIGHT_Loader_ELF` | SNOWLIGHT in-memory ELF loader, WebSocket and TCP transport builds, across x86-64, x86, ARM64, and ARMv7 |
| [`yara/snowlight-vshell-access-cluster.yar`](../yara/snowlight-vshell-access-cluster.yar) | YARA | `CYFAR_MALWARE_VShell_4_9_3_Served_ELF` | Decoded VShell 4.9.3 ELF builds sharing the AES-128-CBC configuration blob |
| [`sigma/snowlight-vshell-access-cluster-cron.yml`](../sigma/snowlight-vshell-access-cluster-cron.yml) | Sigma | `CYFAR MALWARE SNOWLIGHT /slw or /slt loader retrieval from cron or loader launch` (`9a7b3c2e-4f1d-48a2-9e81-7f6d2b4a5c89`) | `curl` or `wget` fetches of `/slw` or `/slt`, the `RCEOK` cron probe, SNOWLIGHT stage URLs, and launches or downloads of an `<8-hex>ws` or `<8-hex>tcp` loader file |
| [`host/snowlight-vshell-access-cluster.sh`](../host/snowlight-vshell-access-cluster.sh) | Host | `SNOWLIGHT, VShell 4.9.3, and cPanel CVE-2026-41940 Host Hunt` | `/memfd:` executables and user-space processes named like kernel threads (`[kworker/0:2]`), `a19b30acws` and other `<8-hex>ws` or `<8-hex>tcp` loader files, CR-terminated cPanel session lines, and cPanel access_log and crontab traces of the Cron `add_line` stager |

## Rule changes on December 12th

Retesting the rules against variants of the published commands changed the following.

- `sid:1000898005` matched only the `RCEOK` marker in a GET query string. Suricata percent-decodes the query part of `http.uri`, so the `%2Fslw`, `%2Fslt` and `public_html%2F.s.txt` alternatives could never match. Rev 3 matches the decoded command: the marker, a `/slw` or `/slt` path, `public_html/.s.txt`, or a plain-`http://` `curl` or `wget` fetch piped into a shell. `sid:1000898006` applies the same logic to a form-encoded POST body, with the body percent-decoded first.
- `sid:1000898002` required `t=ws` and one parameter order. Rev 3 accepts `t=ws` or `t=tcp` (the `/slt` stager) and the `stage`, `t` and `a` parameters in any order.
- `sid:1000898004` matched only destination port 2375. Rev 4 matches any destination port.
- `sid:1000898007` and `sid:1000898008` cover two ways to hide the stageless download from `sid:1000898004`. `sid:1000898007` matches a run of eight or more JSON-escaped ASCII characters in a container create or exec body. `sid:1000898008` matches the stageless API's own `upx=` and `arch=linux_` parameters, which stay visible when `Token` and `stageless` are split with empty quotes.
- `sid:1000898001` decoded only the first 256 Base64 characters of the Basic authorization value. Rev 3 decodes up to 4096, so a long throwaway password before the first line break no longer hides the injected keys.
- The Sigma rule matched only the `RCEOK` cron line, the literal loader name `a19b30acws`, and loader names preceded by a slash. It now also matches `curl` or `wget` of `/slw` or `/slt` without the marker, the SNOWLIGHT stage URL, and `<8-hex>ws` or `<8-hex>tcp` names after a space, quote or slash (for example `-o 9c1e47b2ws`).
- `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader_Base64` matches the shell loader when it is wrapped in Base64.
- `CYFAR_MALWARE_SNOWLIGHT_Loader_ELF` required the HTTP GET format and the Firefox 48 User-Agent. Only the WebSocket builds (`linux_<arch>_ws.c`) carry them. The TCP builds (`linux_<arch>_tcp.c`), the loaders for the `/slt` stager, carry neither and were missed. The rule now needs the `/tmp/log_de.log` guard file, the `[kworker/0:2]` thread name and either `fexecve` or the GET format with the User-Agent. The size cap rose from 25 KB to 256 KB, so a loader with padding appended is still matched.
- Host script:
  - Step 3 searched for a carriage return with `\r`, which `grep -E` reads as the letter `r`. It now reports any carriage-return-terminated session line.
  - Step 1 does not report the `runc` re-exec clone (`/memfd:runc_cloned:`) as a memfd process when its command line is `runc init`, and reports user-space processes whose argv[0] is a bracketed kernel-thread name.
  - Step 2 looks for any `<8-hex>ws` or `<8-hex>tcp` loader file in the common drop directories, and no longer lists `/tmp/log_de.log`: the loader only tests for that file, and responders create it as an exit guard.
  - Step 4 reports `createacct` calls only when the domain is `<account>.example.com` for the same `svc<6>` account name, and reports Cron `add_line` calls only when the command carries a marker, a `/slw` or `/slt` path, or a plain-HTTP fetch piped into a shell. The crontab search also matches the `s''lw` quote-split form.

## Known limits

- A loader that names its memfd `runc_cloned:` and sets its command line to `runc init` is not reported by host step 1.
- `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader` matches the VShell-generated template. A script that is rewritten by hand to build the URLs, loader name and architecture branches from variables and fragments is not matched.
- The Sigma rule reads the process command line. A cron shell whose command line holds only fragments (for example `f=s"l"w;curl${IFS}...$f|sh`) does not match; the `curl` or `wget` child process, which carries the expanded URL, does.
- Suricata cannot decode JSON strings, so a Docker API body that escapes only a few characters of `Token:`, `/api/download/stageless`, `upx=` or `arch=linux_` is not matched by `sid:1000898004` or `sid:1000898008`, and `sid:1000898007` needs a run of eight escaped characters.
- `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader_Base64` can miss a blob wrapped at a column width that splits one of its strings across a line break.
- `CYFAR_MALWARE_SNOWLIGHT_Loader_ELF` does not match a file over 256 KB or a loader whose guard file path or thread name was changed. The TCP-build match was checked on x86-64 and x86 builds; ARM64 and ARMv7 TCP builds were not available, and the rule assumes they carry the same strings.
- `CYFAR_MALWARE_VShell_4_9_3_Served_ELF` is bound to the one AES-128-CBC configuration blob. A VShell 4.9.3 build generated with another configuration does not match, even though it carries the same version string. The builds are garble-obfuscated and no other stable string was found, so no family-wide rule is published.

## Tests

- `sid:1000898001`: `tests/fixtures/snowlight-1000898001-cpanel-crlf-auth.yaml`
- `sid:1000898002`: `tests/fixtures/snowlight-1000898002-slw-selector.yaml`
- `sid:1000898003`: `tests/fixtures/snowlight-1000898003-stage-request.yaml`
- `sid:1000898004`: `tests/fixtures/snowlight-1000898004-docker-stageless.yaml` and `tests/fixtures/docker-api-encoded-paths.yaml`
- `sid:1000898005`: `tests/fixtures/snowlight-1000898005-cpanel-cron-addline.yaml`
- `sid:1000898006`: `tests/fixtures/snowlight-1000898006-cpanel-cron-addline-post.yaml`
- `sid:1000898007`: `tests/fixtures/snowlight-1000898007-docker-unicode-escaped-cmd.yaml`
- `sid:1000898008`: `tests/fixtures/snowlight-1000898008-docker-stageless-query-params.yaml`
- `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader` and `CYFAR_MALWARE_SNOWLIGHT_Shell_Loader_Base64`: `tests/yara/fixtures/snowlight-shell-loader.yml`
- `CYFAR_MALWARE_SNOWLIGHT_Loader_ELF`: `tests/yara/fixtures/snowlight-elf-loader.yml` (synthetic ELF files for the WebSocket and TCP builds, with the missing-string, overlay-size and non-ELF negatives)
- Sigma rule: `tests/sigma/fixtures/snowlight-vshell-access-cluster-cron.yml`
