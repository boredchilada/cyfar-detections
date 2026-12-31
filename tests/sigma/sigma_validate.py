"""Sigma rule validator, benign check, replay and conversion check.

Rules are converted to SQL with the pySigma SQLite backend and evaluated
against events loaded into an in-memory SQLite table named ``logs``:

- ``LIKE`` is case-insensitive for ASCII, which matches Sigma's default
  string matching (``contains``, ``startswith``, ``endswith``).
- Columns use ``COLLATE NOCASE`` so plain equality is case-insensitive too.
- ``REGEXP`` is registered with Python ``re.search``: unanchored and
  case-sensitive, which matches Sigma's default ``|re`` semantics. A missing
  field never matches.

Modes:
  validate   run tests/sigma/fixtures/*.yml (default); fails on any mismatch
  benign     run every rule over benign-corpus/*.jsonl; fails on any hit
  replay     run every rule over /replay/*.jsonl; prints counts, never fails
  convert    convert every rule to each target in TARGETS; fails on errors and on
             queries that cannot match what the rule describes (query_faults)
"""

import glob
import json
import os
import re
import sqlite3
import subprocess
import sys

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

RULES_DIR = os.environ.get("SIGMA_RULES_DIR", "/rules")
FIXTURES_DIR = os.environ.get("SIGMA_FIXTURES_DIR", "/sigma/fixtures")
BENIGN_DIR = os.environ.get("SIGMA_BENIGN_DIR", "/sigma/benign-corpus")
REPLAY_DIR = os.environ.get("SIGMA_REPLAY_DIR", "/replay")
PIPELINES_DIR = os.environ.get("SIGMA_PIPELINES_DIR", "/sigma/pipelines")
OUTPUT_DIR = os.environ.get("SIGMA_OUTPUT_DIR", "/sigma/output")

# (name, sigma-cli target, pipelines). A pipeline ending in .yml is a file in PIPELINES_DIR.
TARGETS = [
    ("splunk-cim", "splunk", ["splunk_cim"]),
    ("elastic-lucene", "lucene", ["ecs_linux.yml"]),
    ("elastic-eql", "eql", ["ecs_linux.yml"]),
    ("elastic-esql", "esql", ["ecs_linux.yml"]),
    ("microsoft-xdr-kql", "kusto", ["microsoft_xdr"]),
    ("sentinel-asim-kql", "kusto", ["asim_fields.yml", "sentinel_asim"]),
]

_REGEX_CACHE = {}


def _regexp(pattern, value):
    if value is None:
        return False
    rx = _REGEX_CACHE.get(pattern)
    if rx is None:
        rx = _REGEX_CACHE[pattern] = re.compile(pattern)
    return rx.search(str(value)) is not None


def rule_files():
    return sorted(glob.glob(os.path.join(RULES_DIR, "*.yml")))


def rule_sql(path):
    collection = SigmaCollection.load_ruleset([path])
    queries = sqliteBackend().convert(collection)
    if len(queries) != 1:
        raise ValueError(f"{path}: expected one query, got {len(queries)}")
    return queries[0]


def load_events(events):
    """Load event dicts into a fresh in-memory table; returns the connection."""
    columns = sorted({key for event in events for key in event})
    if not columns:
        columns = ["CommandLine"]
    conn = sqlite3.connect(":memory:")
    conn.create_function("REGEXP", 2, _regexp, deterministic=True)
    cols_sql = ", ".join(f'"{c}" TEXT COLLATE NOCASE' for c in columns)
    conn.execute(f"CREATE TABLE logs (row_id INTEGER, {cols_sql})")
    placeholders = ", ".join("?" for _ in range(len(columns) + 1))
    conn.executemany(
        f"INSERT INTO logs VALUES ({placeholders})",
        [[i] + [None if e.get(c) is None else str(e.get(c)) for c in columns] for i, e in enumerate(events)],
    )
    return conn


def matching_rows(conn, sql):
    """Row ids matched by a converted rule; a column the events lack matches nothing."""
    existing = {r[1] for r in conn.execute("PRAGMA table_info(logs)")}
    for field in set(re.findall(r'(?:`([^`]+)`|\b([A-Za-z_][A-Za-z0-9_.]*))(?:\s+(?:LIKE|REGEXP|IN)\b|\s*=)', sql)):
        field = field[0] or field[1]
        if field not in existing and field.upper() not in {"AND", "OR", "NOT"}:
            conn.execute(f'ALTER TABLE logs ADD COLUMN "{field}" TEXT COLLATE NOCASE')
            existing.add(field)
    query = sql.replace("SELECT * FROM logs", "SELECT row_id FROM logs", 1)
    return {row[0] for row in conn.execute(query)}


def read_jsonl(paths):
    events = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
    return events


STRING = r'"(?:[^"\\]|\\.)*"'


# A field, an operator that compares strings, and what it is compared with. rlike is left out: Sigma compares case there too.
ESQL_MATCH = re.compile(
    rf"\b(?P<func>starts_with|ends_with)\((?P<ffield>`[^`]+`|[\w.@]+), (?P<fvalue>{STRING})\)"
    rf"|(?P<field>`[^`]+`|[\w.@]+)(?P<op> like |==| in \()(?P<value>{STRING}(?:, {STRING})*)"
    rf"|rlike {STRING}"
)


def repair_esql(query):
    """Correct two faults in the converter's ES|QL.

    Sigma ignores case and ES|QL does not, so both sides become lower case. In a LIKE pattern a backslash is the escape
    character, so a backslash in a path needs four in the query text; with two, Elasticsearch rejects the pattern.
    """

    def literal(text, like):
        def escape(match):
            char = match.group(1)
            if char in "*?":
                return "\\\\" + char if like else char
            return "\\" * 4 if like and char == "\\" else match.group(0)

        return re.sub(r"\\(.)", escape, text).lower()

    def repair(match):
        if match["func"]:
            return f"{match['func']}(TO_LOWER({match['ffield']}), {literal(match['fvalue'], False)})"
        if match["field"]:
            return f"TO_LOWER({match['field']}){match['op']}{literal(match['value'], match['op'] == ' like ')}"
        return match.group(0)

    return ESQL_MATCH.sub(repair, query)


def query_faults(label, query):
    """Known ways in which a converted query runs and still cannot match. Returns one text per fault."""
    faults = []
    if label == "sentinel-asim-kql":
        for value in re.findall(rf"\bTargetFileName\b[^\"|]*({STRING})", query):
            if "\\" in value or "/" in value:
                faults.append(f"TargetFileName holds a bare file name, but is compared with the path {value}")
        if query.startswith("imFileEvent") and "TargetFilePath" not in query:
            faults.append("a file event query without TargetFilePath")
    if label == "elastic-esql":
        body = re.sub(rf"rlike {STRING}", "rlike", query)
        for field in re.findall(r"\b(?:starts_with|ends_with)\((?!TO_LOWER\()([^,]+),", body):
            faults.append(f"the match on {field} compares case")
        for field in re.findall(r'([\w.@`)-]+)(?: like | in |==)(?="|\(")', body):
            if not field.endswith(")"):
                faults.append(f"the match on {field} compares case")
        if re.search(r' like "(?:[^"\\]|\\"|\\{4}|\\\\[*?])*(?<!\\)\\\\(?![\\*?])', body) or re.search(r' like "[^"]*(?<!\\)\\\\[*?]"', body):
            faults.append("a LIKE pattern uses a single backslash, which is the escape character")
        if any(value != value.lower() for value in re.findall(STRING, body)):
            faults.append("an upper-case value is compared with a lower-case field")
    if label == "splunk-cim" and "Filesystem.process_path" in query:
        faults.append("Splunk's Filesystem dataset has no process_path field")
    if label.startswith("elastic") and re.search(r"\burl\.path\b", query):
        faults.append("Elastic's IIS pipeline leaves url.path empty for a path that is not a valid URI; use url.original")
    if label == "elastic-eql":
        for field in re.findall(r"[\w.]+-[\w.-]+", re.sub(rf"{STRING}|`[^`]*`", "", query)):
            faults.append(f"the field name {field} has a hyphen and no backticks")
    return faults


CONVERSION_ERRORS = {}


def write_json(records):
    """Write per-case results when SIGMA_JSON names a file, with engine versions."""
    out = os.environ.get("SIGMA_JSON")
    if not out:
        return
    from importlib.metadata import version

    engine = {
        "pysigma": version("pysigma"),
        "backend": "pysigma-backend-sqlite " + version("pysigma-backend-sqlite"),
        "semantics": "sqlite",
    }
    with open(out, "w", encoding="utf-8") as handle:
        json.dump({"engine": engine, "cases": records,
                   "conversion_errors": [{"rule": name[:-4], "error": err} for name, err in sorted(CONVERSION_ERRORS.items())]},
                  handle, indent=1)


def mode_validate():
    fixtures = sorted(glob.glob(os.path.join(FIXTURES_DIR, "*.yml")))
    if not fixtures:
        print(f"no fixtures in {FIXTURES_DIR}")
        return 1
    rules = {os.path.basename(p): p for p in rule_files()}
    covered, passed, failed = set(), 0, 0
    records = []
    sql_cache = {}
    for fixture_path in fixtures:
        with open(fixture_path, encoding="utf-8") as handle:
            fixture = yaml.safe_load(handle)
        rule_name = fixture["rule"]
        if rule_name not in rules:
            print(f"FAIL {os.path.basename(fixture_path)}: rule {rule_name} not found in {RULES_DIR}")
            failed += 1
            continue
        covered.add(rule_name)
        sql = rule_sql(rules[rule_name])
        cases = fixture["cases"]
        conn = load_events([case["event"] for case in cases])
        hits = matching_rows(conn, sql)
        # Evaluate every other rule on the same events so a case label can be checked against all rules.
        others = {}
        for other_name, other_path in rules.items():
            if other_name == rule_name:
                continue
            if other_name not in sql_cache:
                try:
                    sql_cache[other_name] = rule_sql(other_path)
                except Exception as exc:  # left out of the replay; the matrix reports it as a finding
                    sql_cache[other_name] = None
                    CONVERSION_ERRORS[other_name] = f"{type(exc).__name__}: {exc}"[:300]
            if sql_cache[other_name]:
                others[other_name[:-4]] = matching_rows(conn, sql_cache[other_name])
        print(f"== {rule_name} ({os.path.basename(fixture_path)})")
        for i, case in enumerate(cases):
            fired = i in hits
            ok = fired == bool(case["expect"])
            label = "PASS" if ok else "FAIL"
            note = f" [{case['note']}]" if case.get("note") else ""
            print(f"  {label} {'fires' if fired else 'silent'}: {case['name']}{note}")
            passed += ok
            failed += not ok
            records.append(
                {
                    "fixture": os.path.basename(fixture_path),
                    "rule": rule_name,
                    "index": i,
                    "name": case["name"],
                    "expect": bool(case["expect"]),
                    "fired": fired,
                    "fired_rules": sorted(
                        ([rule_name[:-4]] if fired else []) + [name for name, rows in others.items() if i in rows]
                    ),
                    "status": "PASS" if ok else "FAIL",
                }
            )
    write_json(records)
    uncovered = sorted(set(rules) - covered)
    for name in uncovered:
        print(f"FAIL no fixture for rule {name}")
    failed += len(uncovered)
    print(f"\nRESULT: {passed} passed, {failed} failed")
    return 1 if failed else 0


def mode_benign():
    paths = sorted(glob.glob(os.path.join(BENIGN_DIR, "*.jsonl")))
    events = read_jsonl(paths)
    print(f"benign corpus: {len(events)} events from {len(paths)} files")
    failures = 0
    for path in rule_files():
        conn = load_events(events)
        hits = sorted(matching_rows(conn, rule_sql(path)))
        print(f"  {os.path.basename(path)}: {len(hits)} hits")
        for i in hits:
            print(f"    FP: {json.dumps(events[i])[:300]}")
        failures += len(hits)
    print(f"\nRESULT: {failures} false positives")
    return 1 if failures else 0


def mode_replay():
    paths = sorted(glob.glob(os.path.join(REPLAY_DIR, "*.jsonl")))
    events = read_jsonl(paths)
    print(f"replay corpus: {len(events)} events from {len(paths)} files")
    summary = {"events": len(events), "rules": {}}
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    hits_file = open(os.path.join(OUTPUT_DIR, "replay-hits.jsonl"), "w", encoding="utf-8")
    for path in rule_files():
        conn = load_events(events)
        hits = sorted(matching_rows(conn, rule_sql(path)))
        sources = sorted({events[i].get("source") for i in hits if events[i].get("source")})
        apps = {}
        for i in hits:
            app = events[i].get("app", "unknown")
            apps[app] = apps.get(app, 0) + 1
        name = os.path.basename(path)
        summary["rules"][name] = {"hits": len(hits), "sources": len(sources), "apps": apps}
        print(f"  {name}: {len(hits)} hits from {len(sources)} sources {apps}")
        for i in hits:
            hits_file.write(json.dumps({"rule": name, **events[i]}) + "\n")
    hits_file.close()
    # The summary and hits stay in the git-ignored output folder; they hold replayed attacker data.
    with open(os.path.join(OUTPUT_DIR, "replay-summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    return 0


# A target that has no table or data model for a rule's log source is reported, not failed:
# the rule cannot run there at all (for example Defender XDR has no proxy logs).
UNSUPPORTED_LOGSOURCE = re.compile(
    r"Rule type not yet supported by the Splunk data model CIM pipeline"
    r"|Unable to determine table name"
    r"|category_to_table_mappings"
)
# Defender XDR has an image-load table, but without signature fields. A rule that needs them cannot run there.
MISSING_SIGNATURE_FIELD = re.compile(
    r"field name encountered: (?:Signed|SignatureStatus)\. Please use valid fields for the DeviceImageLoadEvents table"
)
SIGNATURE_FIELDS = {"Signed", "SignatureStatus"}


def rule_fields(node):
    """Field names in a rule's detection section, without modifiers."""
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(value, dict):
                yield key.split("|")[0]
            yield from rule_fields(value)
    elif isinstance(node, list):
        for item in node:
            yield from rule_fields(item)


def needs_missing_program_field(label, path):
    """True for a file rule that names the writing program, in Splunk. Its Filesystem dataset has no field for that path."""
    with open(path, encoding="utf-8") as handle:
        rule = yaml.safe_load(handle)
    return (
        label == "splunk-cim"
        and rule["logsource"].get("category") == "file_event"
        and any("Image" in rule_fields(value) for value in rule["detection"].values())
    )


def is_unsupported(output, path):
    """True when the target cannot run the rule at all. A misspelled field is never excused."""
    if UNSUPPORTED_LOGSOURCE.search(output):
        return True
    if not MISSING_SIGNATURE_FIELD.search(output):
        return False
    # The converter stops at the first unknown field, so check the rule's other fields against the list it prints.
    with open(path, encoding="utf-8") as handle:
        detection = yaml.safe_load(handle)["detection"]
    selections = {name: value for name, value in detection.items() if name not in ("condition", "timeframe")}
    known = set(re.findall(r"\w+", output.split("keymappings in this pipeline:", 1)[-1]))
    return {field for value in selections.values() for field in rule_fields(value)} <= known | SIGNATURE_FIELDS


def mode_convert():
    failures = skipped = 0
    for path in rule_files():
        name = os.path.splitext(os.path.basename(path))[0]
        out_dir = os.path.join(OUTPUT_DIR, "converted", name)
        os.makedirs(out_dir, exist_ok=True)
        for label, target, pipelines in TARGETS:
            cmd = ["sigma", "convert", "-t", target]
            for pipeline in pipelines:
                cmd += ["-p", os.path.join(PIPELINES_DIR, pipeline) if pipeline.endswith(".yml") else pipeline]
            cmd.append(path)
            result = subprocess.run(cmd, capture_output=True, text=True)
            if label == "elastic-esql":
                result.stdout = repair_esql(result.stdout)
            faults = query_faults(label, result.stdout)
            result.stderr += "".join(f"\nwrong query: {fault}" for fault in faults)
            ok = result.returncode == 0 and result.stdout.strip() and not faults
            output = result.stdout if ok else result.stdout + result.stderr
            unsupported = not ok and (needs_missing_program_field(label, path) or is_unsupported(output, path))
            with open(os.path.join(out_dir, f"{label}.txt"), "w", encoding="utf-8") as handle:
                handle.write(output)
            status = "PASS" if ok else ("SKIP" if unsupported else "FAIL")
            print(f"  {status} {name} -> {label}{' (target has no table or field that this rule needs)' if unsupported else ''}")
            if status == "FAIL":
                print("    " + (result.stderr.strip().splitlines() or ["no output"])[-1])
                failures += 1
            skipped += status == "SKIP"
    print(f"\nRESULT: {failures} conversion failures, {skipped} unsupported targets")
    return 1 if failures else 0


MODES = {"validate": mode_validate, "benign": mode_benign, "replay": mode_replay, "convert": mode_convert}

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "validate"
    if mode not in MODES:
        print(f"usage: sigma_validate.py [{'|'.join(MODES)}]")
        sys.exit(2)
    sys.exit(MODES[mode]())
