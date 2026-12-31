"""Suricata rule validator: syntax check + pcap-based fire testing.

Reads YAML fixture files from ./fixtures/, runs each rule through:
  Level 1 — suricata -T (syntax check)
  Level 2 — craft a pcap per test case, replay with suricata -r,
            check eve.json for expected alert/no-alert.

Designed to run inside the Docker container (Suricata 8.0.x base, pinned by digest in the Dockerfile).
"""

import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

import yaml

from craft_pcap import craft_pcap
from eve import CANARY_RULE, check_anomalies, check_parsed, expected_protocols, read_eve
from suricata_config import render


def sha256_file(path):
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def suricata_version():
    """Return the native engine version for the validation receipt."""
    result = subprocess.run(
        ["suricata", "--build-info"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    text = (result.stdout or result.stderr).strip()
    return text.splitlines()[0] if text else f"exit={result.returncode}"

# HTTP sticky-buffer rules need the HTTP parser; FTP fixtures also enable the
# native parser even when a rule deliberately inspects the reassembled TCP stream.
# DNS (over TCP) and TLS fixtures feed hex payloads through the same TCP crafter.
SURICATA_YAML = render(
    http_ports=[80, 2375, 2376, 3100, 8000, 8080, 8443, 8888],
    ftp_ports=[21, 2121],
)


def write_suricata_yaml(directory):
    """Write a minimal suricata.yaml into `directory` and return its path."""
    path = os.path.join(directory, "suricata.yaml")
    with open(path, "w") as f:
        f.write(SURICATA_YAML)
    return path


def write_rule_file(directory, rule_text):
    """Write the rule to a .rules file and return its path."""
    path = os.path.join(directory, "test.rules")
    with open(path, "w") as f:
        f.write(rule_text.strip() + "\n" + CANARY_RULE + "\n")
    return path


def syntax_check(rule_path, yaml_path):
    """Level 1: run suricata -T to validate rule syntax.

    Returns (ok: bool, stderr: str).
    """
    result = subprocess.run(
        [
            "suricata", "-T",
            "-S", rule_path,
            "-c", yaml_path,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.returncode == 0, result.stderr


def eve_events(eve_path):
    """Return every event in eve.json as a list of dicts."""
    events = []
    if os.path.exists(eve_path):
        with open(eve_path) as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return events


def fire_test(
    rule_path, yaml_path, pcap_path, log_dir, expected_sids, expected_protos=frozenset(),
    allowed_anomalies=(), anomalies_reason=None, parsed=None,
):
    """Level 2: replay a pcap and check eve.json for expected SIDs.

    `expected_sids` is a list of ints. If empty, the test expects NO
    alerts (negative test case). `expected_protos` names the app-layer
    protocols that must appear in eve.json; if none do, the case is INVALID
    because the engine never parsed the traffic and a quiet result proves nothing.

    `parsed` maps an EVE event type ("http" or "tls") to the field values that
    one event of that type must show. It proves that a silent case reached the
    parser.

    Returns (status, detail) with status PASS, FAIL or INVALID.
    """
    eve_path = os.path.join(log_dir, "eve.json")
    # Clean any stale eve.json from a prior run in this dir.
    if os.path.exists(eve_path):
        os.remove(eve_path)

    result = subprocess.run(
        [
            "suricata",
            "-r", pcap_path,
            "-S", rule_path,
            "-c", yaml_path,
            "-l", log_dir,
            "--set", "outputs.0.eve-log.filename=eve.json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    if result.returncode != 0:
        return "FAIL", f"suricata -r exited {result.returncode}: {result.stderr}"

    alerts, seen, anomalies = read_eve(eve_path)
    fired_sids = set(alerts)

    try:
        invalid = check_parsed(set(expected_protos), seen) or check_anomalies(
            anomalies, allowed_anomalies, anomalies_reason
        )
    except ValueError as exc:
        return "FAIL", str(exc)
    if invalid:
        return "INVALID", invalid

    events = eve_events(eve_path) if parsed else []
    for kind, fields in (parsed or {}).items():
        entries = [event.get(kind, {}) for event in events if event.get("event_type") == kind]
        if not any(all(entry.get(key) == value for key, value in (fields or {}).items()) for entry in entries):
            return "FAIL", f"no parsed {kind} event with {fields}; got {entries}"

    if expected_sids:
        missing = set(expected_sids) - fired_sids
        extra = fired_sids - set(expected_sids)
        if missing:
            return "FAIL", f"expected SIDs {sorted(missing)} did not fire; got {sorted(fired_sids)}"
        if extra:
            return "FAIL", f"unexpected SIDs {sorted(extra)} fired"
        return "PASS", f"SIDs {sorted(fired_sids)} fired as expected"
    # Negative test: no alerts expected.
    if fired_sids:
        return "FAIL", f"expected no alerts but got SIDs {sorted(fired_sids)}"
    return "PASS", "no alerts (correct for negative test)"


def engagement_run(engagement_rules, yaml_path, pcap_path, log_dir):
    """Replay the pcap against a whole published rule file; return the SIDs that fired, or None on error.

    The fixture's own rule decides PASS or FAIL. This run only records which other published rules also
    fire on the input, so a case label can be checked against the rules the engine really evaluated.
    """
    os.makedirs(log_dir, exist_ok=True)
    result = subprocess.run(
        [
            "suricata", "-r", pcap_path, "-S", engagement_rules, "-c", yaml_path, "-l", log_dir,
            "--set", "outputs.0.eve-log.filename=eve.json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        return None
    return sorted(read_eve(os.path.join(log_dir, "eve.json"))[0])


def run_fixture(fixture_path, engagement_rules=None):
    """Run one fixture and return pass/fail totals plus a durable receipt."""
    with open(fixture_path) as f:
        fixture = yaml.safe_load(f)

    name = fixture.get("name", os.path.basename(fixture_path))
    rule = fixture["rule"]
    tests = fixture.get("tests", [])
    receipt = {
        "fixture": os.path.basename(fixture_path),
        "fixture_sha256": sha256_file(fixture_path),
        "name": name,
        "rule_sha256": hashlib.sha256((rule.strip() + "\n").encode()).hexdigest(),
        "syntax": None,
        "tests": [],
    }

    print(f"\n{'='*60}")
    print(f"Fixture: {name}")
    print(f"{'='*60}")

    passes = 0
    fails = 0
    invalid = 0

    # --- Level 1: syntax check ---
    work_dir = tempfile.mkdtemp(prefix="sv_")
    try:
        yaml_path = write_suricata_yaml(work_dir)
        rule_path = write_rule_file(work_dir, rule)
        if engagement_rules:
            with open(engagement_rules) as handle:
                combined = os.path.join(work_dir, "engagement.rules")
                with open(combined, "w") as out:
                    out.write(handle.read().rstrip() + "\n" + CANARY_RULE + "\n")
            engagement_rules = combined

        ok, stderr = syntax_check(rule_path, yaml_path)
        receipt["syntax"] = {"passed": ok, "detail": stderr.strip()}
        if ok:
            print("  [PASS] Level 1: syntax check")
            passes += 1
        else:
            print("  [FAIL] Level 1: syntax check")
            for line in stderr.strip().splitlines():
                print(f"         {line}")
            fails += 1
            return passes, fails, invalid, receipt

        # --- Level 2: fire tests ---
        if not tests:
            if fixture.get("syntax_only") is True and fixture.get("syntax_only_reason"):
                reason = str(fixture["syntax_only_reason"])
                print(f"  [SKIP] Level 2: explicit syntax-only fixture -- {reason}")
                receipt["behavioral_validation"] = {"status": "syntax-only", "reason": reason}
                return passes, fails, invalid, receipt
            print("  [FAIL] Level 2: no test cases defined")
            fails += 1
            receipt["tests"].append(
                {"name": "fixture_has_tests", "passed": False, "detail": "no behavioral tests"}
            )
            return passes, fails, invalid, receipt

        for i, tc in enumerate(tests):
            tc_name = tc.get("name", f"test_{i}")
            request_spec = tc["request"]
            expected_sids = tc.get("expected_sids", [])

            tc_dir = os.path.join(work_dir, f"tc_{i}")
            os.makedirs(tc_dir, exist_ok=True)

            pcap_path = os.path.join(tc_dir, "traffic.pcap")
            craft_pcap(request_spec, pcap_path, client_port=49152 + i)

            try:
                protos = expected_protocols(
                    request_spec, rule, tc.get("app_proto"), tc.get("app_proto_reason")
                )
            except ValueError as exc:
                protos = None
                status, detail = "FAIL", str(exc)
            if protos is not None:
                status, detail = fire_test(
                    rule_path, yaml_path, pcap_path, tc_dir, expected_sids, protos,
                    tc.get("tls_anomalies", ()), tc.get("tls_anomalies_reason"), tc.get("parsed"),
                )
            ok = status == "PASS"
            engaged = (
                engagement_run(engagement_rules, yaml_path, pcap_path, os.path.join(tc_dir, "engagement"))
                if engagement_rules and protos is not None
                else None
            )
            print(f"  [{status}] Level 2: {tc_name} -- {detail}")
            receipt["tests"].append(
                {
                    "index": i,
                    "name": tc_name,
                    "passed": ok,
                    "status": status,
                    "expected_sids": expected_sids,
                    "pcap_sha256": sha256_file(pcap_path),
                    "engagement_fired": engaged,
                    "detail": detail,
                }
            )
            if ok:
                passes += 1
            elif status == "INVALID":
                invalid += 1
            else:
                fails += 1

    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    return passes, fails, invalid, receipt


def main():
    fixture_dir = os.environ.get("FIXTURE_DIR", "/validator/fixtures")
    output_dir = os.environ.get("OUTPUT_DIR", "/validator/output")
    os.makedirs(output_dir, exist_ok=True)

    patterns = sys.argv[1:] if len(sys.argv) > 1 else ["*.yaml", "*.yml"]
    fixture_files = []
    for pat in patterns:
        fixture_files.extend(glob.glob(os.path.join(fixture_dir, pat)))

    if not fixture_files:
        print(f"No fixtures found in {fixture_dir}")
        sys.exit(1)

    fixture_files.sort()
    total_pass = 0
    total_fail = 0
    total_invalid = 0
    fixture_receipts = []

    for fp in fixture_files:
        passed, failed, invalid, receipt = run_fixture(fp, os.environ.get("ENGAGEMENT_RULES") or None)
        total_pass += passed
        total_fail += failed
        total_invalid += invalid
        fixture_receipts.append(receipt)

    validation_receipt = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "suricata": suricata_version(),
        "suricata_config_sha256": hashlib.sha256(SURICATA_YAML.encode()).hexdigest(),
        "total_pass": total_pass,
        "total_fail": total_fail,
        "total_invalid": total_invalid,
        "fixtures": fixture_receipts,
    }
    receipt_path = os.path.join(output_dir, "validation-receipt.json")
    with open(receipt_path, "w") as handle:
        json.dump(validation_receipt, handle, indent=2)
        handle.write("\n")

    print(f"\n{'='*60}")
    print(f"Total: {total_pass} passed, {total_fail} failed, {total_invalid} invalid")
    print(f"Receipt: {receipt_path}")
    print(f"{'='*60}")
    sys.exit(1 if total_fail > 0 or total_invalid > 0 else 0)


if __name__ == "__main__":
    main()
