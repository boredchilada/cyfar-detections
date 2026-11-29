# Ten Operators, One Ivanti Sentry Command-Injection Endpoint

Report: [Ten Operators, One Ivanti Sentry Command-Injection Endpoint](https://cyfar.ca/engagements/ten-operators-one-ivanti-sentry-command-injection-endpoint)

Ten operators targeted the Ivanti Sentry MICS `handleMessage` endpoint through pre-authentication command injection (CVE-2026-10520). Follow-on activity left JSP and PHP webshells, a UID-0 backdoor, and cleared history.

| File | Type | Rule names or IDs | What it detects |
|------|------|-------------------|-----------------|
| [`suricata/ivanti-sentry-cve-2026-10520.rules`](../suricata/ivanti-sentry-cve-2026-10520.rules) | Suricata | `sid:1000844001` | Pre-auth Ivanti Sentry MICS `handleMessage` `commandexec` POST (CVE-2026-10520) |
| [`yara/ivanti-sentry-cve-2026-10520.yar`](../yara/ivanti-sentry-cve-2026-10520.yar) | YARA | `CYFAR_MALWARE_Ivanti_Sentry_JSP_RuntimeExec_Webshell` | Compact JSP command webshell using `Runtime.exec` |
| [`yara/ivanti-sentry-cve-2026-10520.yar`](../yara/ivanti-sentry-cve-2026-10520.yar) | YARA | `CYFAR_MALWARE_Ivanti_Sentry_PHP_System_Webshell` | One-line PHP webshell executing a GET parameter |
| [`host/ivanti-sentry-cve-2026-10520.sh`](../host/ivanti-sentry-cve-2026-10520.sh) | Host | `IvantiSentry post-exploitation host hunts (CVE-2026-10520)` | UID-0 backdoor accounts, dropped JSP or PHP webshells, and zero-byte `.bash_history` files |

Shared rule: `sid:1000844001` is counted once under this report. [Self-Deleting After C2 Check-In: TDGate Delivery Commands Targeting Ivanti Sentry CVE-2026-10520](./self-deleting-after-c2-check-in-tdgate-delivery-commands-targeting-ivanti.md) also uses it.

## Tests

- `sid:1000844001`: `tests/fixtures/ivanti-sentry-844001-commandexec.yaml`
