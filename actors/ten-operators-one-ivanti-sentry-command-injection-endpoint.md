# Ten Operators, One Ivanti Sentry Command-Injection Endpoint

Report: [Ten Operators, One Ivanti Sentry Command-Injection Endpoint](https://cyfar.ca/engagements/ten-operators-one-ivanti-sentry-command-injection-endpoint)

Ten operators targeted the Ivanti Sentry MICS `handleMessage` endpoint through pre-authentication command injection (CVE-2026-10520). Follow-on activity left JSP and PHP webshells, a UID-0 backdoor, an implanted SSH key, a cryptominer, and cleared history.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/ivanti-sentry-cve-2026-10520.rules`](../suricata/ivanti-sentry-cve-2026-10520.rules) | Suricata | `sid:1000844001` | Pre-auth Ivanti Sentry MICS `handleMessage` POST whose body carries the `commandexec` XML block (CVE-2026-10520) |
| [`suricata/ivanti-sentry-cve-2026-10520.rules`](../suricata/ivanti-sentry-cve-2026-10520.rules) | Suricata | `sid:1000844002` | Any POST from outside `$HOME_NET` to the MICS `handleMessage` path on TCP/8443, whatever the body: covers `execute miql ...` and other verbs, the `message` value in the query string, and a `commandexec` block pushed past the sensor's request-body inspection limit |
| [`yara/ivanti-sentry-cve-2026-10520.yar`](../yara/ivanti-sentry-cve-2026-10520.yar) | YARA | `CYFAR_MALWARE_Ivanti_Sentry_JSP_RuntimeExec_Webshell` | JSP or JSPX command webshell: `Runtime.getRuntime().exec` or `new ProcessBuilder` in a file under 64 KB that also reads `request.getParameter`, `getHeader`, `getCookies`, `getQueryString` or an EL `param` value; matches ASCII and UTF-16 files and a call chain split across lines |
| [`yara/ivanti-sentry-cve-2026-10520.yar`](../yara/ivanti-sentry-cve-2026-10520.yar) | YARA | `CYFAR_MALWARE_Ivanti_Sentry_PHP_System_Webshell` | PHP command webshell calling `system()` on a `$_GET` or `$_REQUEST` value in a file under 64 KB: `<?php`, `<?` and `<?=` tags, any letter case, spaces inside the call |
| [`host/ivanti-sentry-cve-2026-10520.sh`](../host/ivanti-sentry-cve-2026-10520.sh) | Host | `IvantiSentry post-exploitation host hunts (CVE-2026-10520)` | UID-0 backdoor accounts; JSP, JSPX and PHP files in `/opt/mi`, `/opt/ivanti` and `/var/www` that changed after the cutoff or that run commands from request values; empty or symlinked `.bash_history` files including root's; changed `authorized_keys*` files, `AuthorizedKeysFile` overrides and the implanted key; the cryptominer's cron and systemd entries |

Shared rule: `sid:1000844001` is counted once under this report. [Self-Deleting After C2 Check-In: TDGate Delivery Commands Targeting Ivanti Sentry CVE-2026-10520](./self-deleting-after-c2-check-in-tdgate-delivery-commands-targeting-ivanti.md) also uses it. `sid:1000844002` belongs to this report only.

## Scope notes

- Both Suricata rules read decrypted HTTP to TCP/8443 from `$EXTERNAL_NET` to `$HOME_NET`. They see nothing on encrypted traffic, on another port, or from an internal source.
- `sid:1000844001` needs the `commandexec` block in the request body after URL decoding and only inspects as much body as the sensor's `request-body-limit` allows. `sid:1000844002` has no body condition and covers the cases that miss `sid:1000844001`; expect both to fire on the usual `commandexec` request. `sid:1000844002` also alerts on probes that send other verbs to the endpoint, which is intended because the endpoint needs no authentication.
- The host script's changed-file lists use the inode change time, so `touch` cannot hide a file from them, but a patch, redeploy, key rotation or new account after 2026-06-09 lists entries as well. Treat those sections as review lists. The content checks and the implanted-key check do not depend on file times.
- The host script needs GNU `find` and a GNU `grep` with `-P`.

Known limits:

- Webshells that build the command class or method name at run time (`Class.forName("java.la" + "ng.Run" + "time")` with `getMethod("ex" + "ec")`), write `Runtime` or `exec` as Java `\uXXXX` escapes, or call `system` through a variable function (`$f = 'sys' . 'tem'; $f($_POST['c'])`) are not matched by either YARA rule. A rule broad enough to match them also matches ordinary JDBC and internationalised pages.
- A JSP that starts a process with a fixed command and also reads any request value matches the JSP rule.
- The base64 bash dropper that writes the JSP is not matched; the decoded JSP is.
- `sid:1000844002` also alerts on a legitimate administrator who manages MICS from an address outside `$HOME_NET`. Include management networks in `$HOME_NET`, or suppress the rule for those sources.
- The cryptominer hunt in the host script looks for the names in this report (`runnv`, `sys-kernel-debug`, `.fontconfig`). A miner kit installed under other names is not found by it.

## Tests

- `sid:1000844001`: `tests/fixtures/ivanti-sentry-844001-commandexec.yaml`
- `sid:1000844002`: `tests/fixtures/ivanti-sentry-844002-handlemessage-post.yaml`
- YARA: `tests/yara/fixtures/ivanti-sentry-cve-2026-10520.yml`, run by `tests/yara/yara_validate.py`
- Suricata benign traffic: `tests/benign-corpus/benign-ivanti-lookalikes.yaml`
