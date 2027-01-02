# WP Rocket Attack Delivers Dirty Wrap and Copy Fail Root Exploits

Report: WP Rocket Attack Delivers Dirty Wrap and Copy Fail Root Exploits (report not yet published)

On December 29th, 2026, requests that abuse WP Rocket (CVE-2026-125812) directed an internet-facing WordPress site to fetch a PHP file manager from `45-153-34-52[.]sslip[.]io`. Within a day, two addresses sent that file manager two Linux root exploits, Copy Fail (CVE-2026-31431) and Dirty Wrap (CVE-2026-145930), and one of them sent a domain check file that the server of `noxbot[.]pro` later fetched. These rules cover the entry request, the file manager in files and in traffic, the exploit builds, the staging commands, and the signs both exploits leave on a host.

## Rules

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/wp-rocket-dirty-wrap-copy-fail.rules`](../suricata/wp-rocket-dirty-wrap-copy-fail.rules) | Suricata | `sid:1000312001` | WP Rocket beacon request whose font URL puts another host in front of `//fonts.googleapis.com`; needs decrypted traffic |
| same file | Suricata | `sid:1000312002` | A command sent to SILASLOIT FM in a `POST` body, under any file name (misses the first, plain file manager, a body with only a `cmd` field, multipart forms and reordered parameters); needs decrypted traffic |
| same file | Suricata | `sid:1000312003` | Either file manager's answer to `?ping=1`: `RLFM_` and eight hexadecimal characters; needs decrypted traffic |
| [`sigma/wp-rocket-dirty-wrap-copy-fail-file-manager-requests.yml`](../sigma/wp-rocket-dirty-wrap-copy-fail-file-manager-requests.yml) | Sigma | `CYFAR ATTACK SILASLOIT file manager requests in the web server log` | The file manager's file name with a `POST`, or with a ping, version, check, action, command or numeric `cb` parameter; or a SILASLOIT command sent with `GET` to any file |
| [`sigma/wp-rocket-dirty-wrap-copy-fail-linux-process.yml`](../sigma/wp-rocket-dirty-wrap-copy-fail-linux-process.yml) | Sigma | `CYFAR EXPLOIT Root exploit staged and run from a .lpe folder` | `.lpe` staging folders, a program rebuilt from Base64 and gzip pieces, the kernel TLS module test, and the setuid `bash` copies `.rb`, `.slrb` and `uploads/rb` |
| [`yara/wp-rocket-dirty-wrap-copy-fail.yar`](../yara/wp-rocket-dirty-wrap-copy-fail.yar) | YARA | `CYFAR_MALWARE_Silasloit_File_Manager` | The two file managers (the wrapped SILASLOIT FM and the smaller plain one that shares its `RLFM_` marker), and the plugin that hides an administrator |
| same file | YARA | `CYFAR_MALWARE_ANTID00T_PHP_Web_Shell` | The ANTID00T web shell, its file manager, and the loader that writes the domain check file and copies the file manager into the site; sent by later users of the planted file manager |
| same file | YARA | `CYFAR_EXPLOIT_CopyFail_Setuid_Patcher` | The Copy Fail ELF build |
| same file | YARA | `CYFAR_EXPLOIT_DirtyWrap_Su_Page_Cache` | The Dirty Wrap ELF builds and the Python version |
| [`host/wp-rocket-dirty-wrap-copy-fail.sh`](../host/wp-rocket-dirty-wrap-copy-fail.sh) | Host script | `CYFAR HUNTING WP Rocket file manager and Linux root exploit host triage` | The file manager, its hidden administrator plugin, the domain check file, `.lpe` folders, setuid files in web and temporary folders, setuid copies of a shell, and setuid programs that differ in memory from their copy on disk |

## Before you reboot

Dirty Wrap changes `su` only in the kernel's cached copy. The file on disk stays the same, and a reboot erases the change. Run the host script as root before a reboot. It reads each setuid program twice, once from the cache and once straight from the disk, and reports a difference.

The Copy Fail build's code asks the kernel to drop its cached change after it runs, and in the lab the patched program matched the disk afterwards, so that comparison does not show it. Its sign is a setuid copy of `bash` named `.rb`.

## Limits

- The three Suricata rules see nothing inside HTTPS unless the sensor sits behind the TLS endpoint (reverse proxy, load balancer or WAF). The access log rule reads the web server's own log and works on any HTTPS server.
- A command sent to the file manager with `POST` is not in an access log; the log shows only the request for the file. `sid:1000312002` reads the command on the network when the body is a URL-encoded form that starts with `a=cmd&d=`. It misses multipart forms, a body with only a `cmd` field, reordered parameters and commands to the first, plain file manager.
- The process rule keys on the folder name `.lpe`, the file name `.rb` and the operator's command text. A different operator can change all three.
- The memory comparison needs a filesystem that supports direct reads. Where it cannot run, the script says so and exits 2 if it found nothing else.

## Tests

- `sid:1000312001`: `tests/fixtures/wp-rocket-1000312001-beacon-font-url.yaml`
- `sid:1000312002`: `tests/fixtures/wp-rocket-1000312002-file-manager-command.yaml`
- `sid:1000312003`: `tests/fixtures/wp-rocket-1000312003-ping-marker.yaml`
- Benign requests: `tests/benign-corpus/benign-wp-rocket-file-manager.yaml`
- Sigma: `tests/sigma/fixtures/wp-rocket-dirty-wrap-copy-fail-file-manager-requests.yml`, `tests/sigma/fixtures/wp-rocket-dirty-wrap-copy-fail-linux-process.yml`
- YARA: `tests/yara/fixtures/wp-rocket-dirty-wrap-copy-fail.yml`
- Host script: `tests/host/test_wp_rocket_dirty_wrap_copy_fail_host.sh`
