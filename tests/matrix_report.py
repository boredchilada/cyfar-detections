"""Test matrix: load the case labels of one engagement, judge every rule against four input classes, print the
tables and write a receipt.

An engagement is the set of rule files that share one slug: suricata/<slug>.rules, yara/<slug>.yar,
sigma/<slug>*.yml and host/<slug>.sh. Each rule is judged against four classes of input:

  malicious   input the rule exists to catch
  suspicious  look-alike input the rule can fire on; the manifest says whether it does
  benign      near-miss input that must stay quiet
  edge        evasion and boundary variants of malicious input; an in-scope edge case must fire

Labels live on the cases in the existing fixture files (see tests/matrix/README.md). A case with no label gets
the derived default: a targeted case that fires is malicious (provenance unrecorded), a targeted case that stays
quiet is benign. Runners produce results; this module only judges them. It imports no engine.

Statuses: PASS, FAIL, INVALID, MISSING, UNVERIFIED. (UNTESTED is reserved for published cards that match no
repository rule; no code produces it yet.) Precedence in one cell:
FAIL > INVALID > MISSING > UNVERIFIED > PASS.
"""

import fnmatch
import functools
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

import yaml

CLASSES = ("malicious", "suspicious", "benign", "edge")
PROVENANCE = ("captured", "derived", "synthetic", "unrecorded")
CATEGORIES = ("EXPLOIT", "MALWARE", "C2", "ATTACK", "POLICY", "HUNTING")
STRICT = ("EXPLOIT", "MALWARE", "C2", "ATTACK")
RANK = {"PASS": 1, "UNVERIFIED-ACCEPTED": 2, "UNVERIFIED": 3, "MISSING": 4, "INVALID": 5, "FAIL": 6}
SCOPES = ("fire", "quiet", "none-known")
FORMATS = ("suricata", "yara", "sigma", "host")
NO_FP = re.compile(r"^\s*none expected", re.I)


def counts_as_false_positive(entry):
    """A falsepositives entry counts unless every clause of it only says "None expected ..."."""
    clauses = [c for c in re.split(r"[;\n]", str(entry)) if c.strip()]
    return not clauses or not all(NO_FP.match(c) for c in clauses)


def worst(statuses):
    return max(statuses, key=lambda s: RANK[s]) if statuses else "PASS"


def sha256_file(path):
    """SHA-256 of the file as committed: text files are hashed with LF line endings, so a Windows checkout
    (core.autocrlf) gives the same value as `git show <commit>:<path>`. Binary files are hashed as they are."""
    with open(path, "rb") as handle:
        data = handle.read()
    if b"\0" not in data:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def norm(text):
    return " ".join(str(text).split())


@functools.lru_cache(maxsize=None)
def read_yaml(path):
    """Parse a YAML file once per run. Callers never modify the result."""
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle)


# ---------------------------------------------------------------------------------------------------------
# Engagement discovery
# ---------------------------------------------------------------------------------------------------------

def all_slugs(repo):
    slugs = set()
    for sub, ext in (("suricata", ".rules"), ("yara", ".yar"), ("host", ".sh")):
        for path in glob.glob(os.path.join(repo, sub, "*" + ext)):
            slugs.add(os.path.basename(path)[: -len(ext)])
    for path in glob.glob(os.path.join(repo, "tests", "matrix", "*.yml")):
        stem = os.path.basename(path)[:-4]
        if stem not in ("TEMPLATE", "internal.local"):
            slugs.add(stem)
    for path in glob.glob(os.path.join(repo, "sigma", "*.yml")):
        if not slug_of_sigma(os.path.basename(path)[:-4], slugs):
            slugs.add(os.path.basename(path)[:-4])
    return sorted(slugs)


def slug_of_sigma(stem, slugs):
    """The longest known slug that is the stem or a prefix of it followed by a dash."""
    best = None
    for slug in slugs:
        if stem == slug or stem.startswith(slug + "-"):
            if best is None or len(slug) > len(best):
                best = slug
    return best


def category_of(text):
    match = re.search(r"CYFAR[ _](" + "|".join(CATEGORIES) + r")(?![A-Za-z0-9])", text or "")
    return match.group(1) if match else None


def load_rules(repo, slug, slugs):
    """Return (rules, files, errors). rules maps rule id to its facts."""
    rules, files, errors = {}, {}, []

    path = os.path.join(repo, "suricata", slug + ".rules")
    if os.path.exists(path):
        files[f"suricata/{slug}.rules"] = sha256_file(path)
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                sid = re.search(r"sid:(\d+)", line)
                if not sid:
                    continue
                msg = re.search(r'msg:"([^"]*)"', line)
                cat = category_of(msg.group(1) if msg else "")
                rid = f"suricata:{sid.group(1)}"
                rules[rid] = {"id": rid, "format": "suricata", "category": cat, "title": msg.group(1) if msg else "",
                              "text": norm(line), "file": f"suricata/{slug}.rules"}
                if not cat:
                    errors.append(f"{rid}: msg has no CYFAR <CATEGORY> prefix")

    path = os.path.join(repo, "yara", slug + ".yar")
    if os.path.exists(path):
        files[f"yara/{slug}.yar"] = sha256_file(path)
        with open(path, encoding="utf-8") as handle:
            for name in re.findall(r"(?m)^(?:private\s+|global\s+)*rule\s+(\w+)", handle.read()):
                cat = category_of(name)
                rid = f"yara:{name}"
                rules[rid] = {"id": rid, "format": "yara", "category": cat, "title": name, "file": f"yara/{slug}.yar"}
                if not cat:
                    errors.append(f"{rid}: rule name has no CYFAR_<CATEGORY>_ prefix")

    for path in sorted(glob.glob(os.path.join(repo, "sigma", "*.yml"))):
        stem = os.path.basename(path)[:-4]
        if slug_of_sigma(stem, slugs) != slug:
            continue
        rel = f"sigma/{stem}.yml"
        files[rel] = sha256_file(path)
        doc = read_yaml(path)
        cat = category_of(doc.get("title", ""))
        fps = [f for f in (doc.get("falsepositives") or []) if counts_as_false_positive(f)]
        rid = f"sigma:{stem}"
        rules[rid] = {"id": rid, "format": "sigma", "category": cat, "title": doc.get("title", ""), "file": rel,
                      "falsepositives": fps}
        if not cat:
            errors.append(f"{rid}: title has no CYFAR <CATEGORY> prefix")

    path = os.path.join(repo, "host", slug + ".sh")
    if os.path.exists(path):
        files[f"host/{slug}.sh"] = sha256_file(path)
        with open(path, encoding="utf-8") as handle:
            head = "".join(handle.readline() for _ in range(6))
        cat = category_of(head)
        rid = f"host:{slug}.sh"
        rules[rid] = {"id": rid, "format": "host", "category": cat, "title": slug, "file": f"host/{slug}.sh"}
        if not cat:
            errors.append(f"{rid}: script header has no CYFAR <CATEGORY> line")
    return rules, files, errors


# ---------------------------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------------------------

LABEL_KEYS = ("class", "provenance", "targets", "evidence", "near_miss", "out_of_scope", "covered_by")


def labels_of(case):
    return {key: case[key] for key in LABEL_KEYS if key in case}


def suricata_cases(repo, rules):
    """One case per test in every fixture that holds a rule of this engagement."""
    sids = {rid.split(":", 1)[1]: rid for rid, r in rules.items() if r["format"] == "suricata"}
    cases, errors = [], []
    if not sids:
        return cases, errors
    for path in sorted(glob.glob(os.path.join(repo, "tests", "fixtures", "*.y*ml"))):
        doc = read_yaml(path)
        fixture_sids = re.findall(r"sid:(\d+)", doc.get("rule", ""))
        mine = [s for s in fixture_sids if s in sids]
        if not mine:
            continue
        base = os.path.basename(path)
        if doc.get("unpublished"):
            errors.append(f"tests/fixtures/{base}: marked unpublished but holds published SIDs {mine}")
            continue
        statements = re.split(r"(?m)^(?=\s*(?:alert|drop|reject|pass)\s)", doc["rule"])
        seen = {}
        for statement in statements:
            text = norm("\n".join(l for l in statement.splitlines() if not l.lstrip().startswith("#")))
            found = re.search(r"sid:(\d+)", text)
            if found:
                seen[found.group(1)] = text
        for sid in mine:
            if seen.get(sid) != rules[sids[sid]]["text"]:
                errors.append(f"tests/fixtures/{base}: rule text differs from suricata/*.rules for SID {sid}")
        for index, test in enumerate(doc.get("tests") or []):
            expected = [str(s) for s in (test.get("expected_sids") or [])]
            fires = {sids[s]: s in expected for s in mine}
            default_targets = [sids[s] for s in expected if s in sids] or [sids[s] for s in mine]
            cases.append({"format": "suricata", "file": f"tests/fixtures/{base}", "runner_key": (base, index),
                          "name": test.get("name", f"test_{index}"), "fires": fires,
                          "evaluated": {sids[s] for s in mine},
                          "default_targets": default_targets, "labels": labels_of(test)})
    return cases, errors


def yara_cases(repo, slug, rules):
    names = {rid.split(":", 1)[1]: rid for rid, r in rules.items() if r["format"] == "yara"}
    cases, errors = [], []
    if not names:
        return cases, errors
    yar = f"{slug}.yar"
    for path in sorted(glob.glob(os.path.join(repo, "tests", "yara", "fixtures", "*.yml"))):
        doc = read_yaml(path)
        if not fnmatch.fnmatch(yar, doc.get("rules", "tdgate*.yar")):
            continue
        base = os.path.basename(path)
        for index, case in enumerate(doc.get("cases") or []):
            expect = list(case.get("expect") or [])
            fires = {names[n]: True for n in expect if n in names}
            default = [names[n] for n in expect if n in names]
            for rid in case.get("targets") or []:
                fires.setdefault(rid, False)
            cases.append({"format": "yara", "file": f"tests/yara/fixtures/{base}", "runner_key": (base, index),
                          "name": case["name"], "fires": fires, "default_targets": default,
                          "evaluated": set(names.values()), "labels": labels_of(case),
                          "has_sample": "sample" in case or "sample_path" in case})
    return cases, errors


def sigma_cases(repo, rules):
    by_file = {r["file"].split("/")[-1]: rid for rid, r in rules.items() if r["format"] == "sigma"}
    cases, errors = [], []
    if not by_file:
        return cases, errors
    for path in sorted(glob.glob(os.path.join(repo, "tests", "sigma", "fixtures", "*.yml"))):
        doc = read_yaml(path)
        rule_file = doc.get("rule", "")
        base = os.path.basename(path)
        if rule_file not in by_file:
            continue
        rid = by_file[rule_file]
        for index, case in enumerate(doc.get("cases") or []):
            cases.append({"format": "sigma", "file": f"tests/sigma/fixtures/{base}", "runner_key": (base, index),
                          "name": case["name"], "fires": {rid: bool(case["expect"])}, "default_targets": [rid],
                          "evaluated": {rid}, "labels": labels_of(case)})
    return cases, errors


def host_cases(repo, slug, rules, unreached):
    path = os.path.join(repo, "tests", "host", "cases", slug + ".yml")
    cases, errors = [], []
    rid = f"host:{slug}.sh"
    if rid not in rules or not os.path.exists(path):
        return cases, errors
    doc = read_yaml(path)
    for reason in doc.get("unverified") or []:
        unreached.append({"rule": rid, "reason": reason})
    if doc.get("script") != slug + ".sh":
        errors.append(f"tests/host/cases/{slug}.yml: script is {doc.get('script')!r}, expected {slug}.sh")
    for index, case in enumerate(doc.get("cases") or []):
        exit_code = (case.get("expect") or {}).get("exit")
        cases.append({"format": "host", "file": f"tests/host/cases/{slug}.yml", "runner_key": (slug + ".yml", index),
                      "name": case["name"], "fires": {rid: exit_code == 1}, "default_targets": [rid],
                      "evaluated": {rid}, "labels": labels_of(case)})
    return cases, errors


def load_manifest(repo, slug):
    path = os.path.join(repo, "tests", "matrix", slug + ".yml")
    if not os.path.exists(path):
        return None, []
    doc = read_yaml(path) or {}
    errors = []
    if doc.get("engagement") not in (None, slug):
        errors.append(f"tests/matrix/{slug}.yml: engagement is {doc.get('engagement')!r}")
    rules = doc.get("rules") or {}
    for rid, entry in rules.items():
        scope = ((entry or {}).get("suspicious") or {}).get("scope")
        if scope not in SCOPES:
            errors.append(f"tests/matrix/{slug}.yml: {rid}: suspicious.scope must be one of {SCOPES}")
    return rules, errors


def load_engagement(repo, slug, slugs=None):
    slugs = slugs or all_slugs(repo)
    rules, files, errors = load_rules(repo, slug, slugs)
    cases, unreached = [], []
    for loader in (lambda: suricata_cases(repo, rules), lambda: yara_cases(repo, slug, rules),
                   lambda: sigma_cases(repo, rules), lambda: host_cases(repo, slug, rules, unreached)):
        c, e = loader()
        cases += c
        errors += e
    manifest, merrors = load_manifest(repo, slug)
    errors += merrors
    if manifest:
        for rid in manifest:
            if rid not in rules:
                errors.append(f"tests/matrix/{slug}.yml: manifest entry {rid} names no rule of this engagement")
    return {"slug": slug, "rules": rules, "files": files, "cases": cases, "manifest": manifest, "errors": errors,
            "accepted_raw": [i for i in (load_internal(repo).get("unverified_accepted") or [])
                             if isinstance(i, dict) and str(i.get("rule", "")).startswith(("yara:", "suricata:", "sigma:", "host:"))],
            "unreached": unreached}


# ---------------------------------------------------------------------------------------------------------
# Pairs: one (case, rule) record per targeted rule
# ---------------------------------------------------------------------------------------------------------

def build_pairs(eng, results):
    """Return (pairs, errors). Applies the derived defaults and checks each label against the expectation."""
    pairs, errors = [], []
    for case in eng["cases"]:
        label = case["labels"]
        where = f"{case['file']} [{case['name']}]"
        targets = label.get("targets")
        derived = False
        if targets is None:
            targets = case["default_targets"]
            derived = True
        if not targets:
            errors.append(f"{where}: no class and no derivable target; add targets: [rule ids]")
            continue
        if not isinstance(targets, list):
            errors.append(f"{where}: targets must be a list of rule ids")
            continue
        unknown = [t for t in targets if t not in eng["rules"]]
        if unknown:
            errors.append(f"{where}: targets name rules outside this engagement: {unknown}")
            continue
        unrun = [t for t in targets if t not in case["evaluated"]]
        if unrun:
            errors.append(f"{where}: targets name {unrun}, which the runner did not evaluate on this case "
                          f"(it evaluated {sorted(case['evaluated'])})")
            continue
        run = lookup_result(results, case)
        fired = lookup_fired(results, case, eng["slug"])
        if run is not None and run[0] == "PASS":
            if fired is None and case["format"] in ("suricata", "yara", "sigma"):
                errors.append(f"{where}: the engagement-wide run produced no result for this case")
            elif fired is not None:
                for rid, expected in case["fires"].items():
                    if (rid in fired) != expected:
                        errors.append(f"{where}: engagement-wide run disagrees on {rid}: expected "
                                      f"{'fire' if expected else 'quiet'}")
        others = sorted((fired or set()) & set(eng["rules"]) - case["evaluated"])
        for rid in targets:
            fire = case["fires"].get(rid, False)
            cls = label.get("class")
            prov = label.get("provenance")
            if cls is None:
                if label.get("near_miss") and fire:
                    errors.append(f"{where}: near_miss on a case that fires")
                cls = "malicious" if fire else "benign"
                prov = prov or "unrecorded"
            elif cls not in CLASSES:
                errors.append(f"{where}: class must be one of {CLASSES}, got {cls!r}")
                continue
            if prov is not None and prov not in PROVENANCE:
                errors.append(f"{where}: provenance must be one of {PROVENANCE}, got {prov!r}")
            pair = {"rule": rid, "class": cls, "provenance": prov or "unrecorded", "expect_fire": fire,
                    "near_miss": bool(label.get("near_miss")), "out_of_scope": label.get("out_of_scope"),
                    "covered_by": label.get("covered_by"), "case": case["name"], "file": case["file"],
                    "format": case["format"], "derived": derived and "class" not in label,
                    "status": "PASS", "detail": ""}
            if run is None:
                pair["status"], pair["detail"] = "FAIL", "no runner result for this case"
            else:
                pair["status"], pair["detail"] = run
            if cls == "benign" and others:
                errors.append(f"{where}: benign case, but {others} fire on it; label it (class malicious with "
                              f"covered_by, or suspicious) or fix the sibling rule's false positive")
            check_label(pair, case, where, errors, fired)
            pairs.append(pair)
    return pairs, errors


def check_label(pair, case, where, errors, fired):
    cls, fire = pair["class"], pair["expect_fire"]
    if cls == "benign" and fire:
        errors.append(f"{where}: benign case fires {pair['rule']}; relabel it suspicious with a reason")
    if cls == "malicious" and not fire:
        cover = pair["covered_by"]
        if not cover or fired is None or cover not in fired:
            errors.append(f"{where}: malicious case stays quiet for {pair['rule']}; set covered_by to a rule of this "
                          f"engagement that fires on it in the engagement-wide run")
    if cls == "edge" and not fire and not pair["out_of_scope"]:
        errors.append(f"{where}: quiet edge case needs out_of_scope: <reason>")
    if pair["format"] == "yara" and cls == "malicious":
        errors.append(f"{where}: a YARA malicious case needs a real sample (sample lane); label synthetic cases edge")
    if pair["format"] == "yara" and case.get("has_sample"):
        errors.append(f"{where}: sample fields are not used; the sample lane reads meta sha256 from the rule")


def lookup_fired(results, case, slug):
    """Rule ids of this case's engagement that fired in the engagement-wide run, or None when not known."""
    entry = results.get(case["format"], {}).get("cases", {}).get(case["runner_key"])
    if not entry or entry.get("fired_by") is None:
        return None
    by = entry["fired_by"]
    got = by.get(slug, by.get("*"))
    return None if got is None else set(got)


def lookup_result(results, case):
    fmt = case["format"]
    table = results.get(fmt, {}).get("cases", {})
    entry = table.get(case["runner_key"])
    if entry is None:
        return None
    return entry["status"], entry.get("detail", "")


# ---------------------------------------------------------------------------------------------------------
# Cells
# ---------------------------------------------------------------------------------------------------------

def sample_cell(rule, sample, file_sha, accepted, manifest_entry, compile_error=None):
    """Cell for a YARA malicious class from the sample lane result of this rule."""
    if sample is None:
        if compile_error:
            return "UNVERIFIED", f"the rule file did not compile in the sample lane: {compile_error}"
        status, note = "UNVERIFIED", "sample lane not run (synthetic cases are edge cases)"
    elif sample.get("rule_file_sha256") != file_sha:
        status, note = "UNVERIFIED", "the sample result is for a different revision of the rule file"
    elif sample["status"] == "PASS":
        return "PASS", "sample verified by hash; the rule fires"
    elif sample["status"] == "FAIL":
        return "FAIL", "the verified sample does not fire the rule"
    else:
        status, note = "UNVERIFIED", sample.get("detail", "sample not verified")
        if sample.get("reason") == "hash-mismatch":
            return status, note  # an operator approval never covers a corpus integrity problem
    if accepted:
        if not (manifest_entry or {}).get("validation_note"):
            return status, note + "; accepted in the internal file, but the manifest has no validation_note"
        return "UNVERIFIED-ACCEPTED", note
    return status, note


def goodware_cell(rule, manifest_entry, goodware, file_sha, mode):
    """Return (status or None, note or None) for the goodware corpus result of a YARA rule's benign class.

    The goodware check only counts files that were scanned, by the format they were detected as. Anything the lane
    did not verify or could not scan makes the cell UNVERIFIED; a hit is a FAIL.
    """
    if rule["format"] != "yara":
        return None, None
    if goodware is None:
        return ("UNVERIFIED", "goodware lane not run") if mode == "release" else (None, None)
    fname = rule["file"].split("/")[-1]
    if fname in goodware.get("compile_errors", {}):
        return "UNVERIFIED", f"the rule file did not compile in the goodware lane: {goodware['compile_errors'][fname]}"
    if goodware.get("rule_files", {}).get(fname) != file_sha:
        return "UNVERIFIED", "the goodware result is for a different revision of the rule file"
    hits = goodware["hits"].get(rule["title"], [])
    if hits:
        return "FAIL", f"{len(hits)} goodware file(s) fire the rule"
    formats = (manifest_entry or {}).get("goodware_formats") or []
    if not formats:
        return ("UNVERIFIED", "goodware: the manifest declares no goodware_formats for this rule") if mode == "release" \
            else (None, "goodware: no format declared in the manifest")
    scanned_by = goodware.get("files_scanned_by_format", {})
    errors_by = goodware.get("scan_errors_by_format", {})
    status, counted, problems, nothing = None, [], [], []
    for fmt in formats:
        sources = [s for s in goodware["sources"].values() if s["format"] == fmt]
        if not sources:
            nothing.append(fmt)
            continue
        not_built = [s for s in sources if s["status"] != "PASS"]
        if not_built:
            problems.append(f"{len(not_built)} of {len(sources)} {fmt} goodware source(s) not verified")
        if errors_by.get(fmt):
            problems.append(f"{errors_by[fmt]} {fmt} file(s) could not be scanned")
        if scanned_by.get(fmt, 0) == 0:
            problems.append(f"no {fmt} file was scanned")
        else:
            counted.append(f"{scanned_by[fmt]} {fmt} files")
    if problems or (nothing and mode == "release"):
        status = "UNVERIFIED"  # release needs a measured goodware result for every declared format
    notes = []
    if counted:
        notes.append("goodware: " + ", ".join(counted) + (", 0 hits" if not problems else ""))
    notes += [f"no goodware for format {f}" for f in nothing] + problems
    return status, "; ".join(notes)


def cell_status(rule, cls, pairs, manifest_entry, mode="check", sample=None, file_sha=None, accepted=False,
                goodware=None, compile_error=None):
    """Return (status, note) for one rule and class."""
    mine = [p for p in pairs if p["rule"] == rule["id"] and p["class"] == cls]
    soft = rule["category"] not in STRICT
    runner = worst([p["status"] for p in mine])

    if cls == "malicious":
        if not mine:
            if rule["format"] == "yara":
                return sample_cell(rule, sample, file_sha, accepted, manifest_entry, compile_error)
            return "MISSING", "no targeted malicious case"
        own = [p for p in mine if not p["covered_by"]]
        if not own:
            return worst(["MISSING", runner]), "only covered_by cases; a case another rule catches does not count"
        if any(not p["expect_fire"] for p in own):
            return "FAIL", "a malicious case does not fire"
        if mode == "release" and not any(p["provenance"] in ("captured", "derived") for p in own):
            return worst(["MISSING", runner]), "release needs one captured or derived malicious case"
        return runner, f"{len(own)} case(s)"

    if cls == "edge":
        if not mine:
            return "MISSING", "no targeted edge case"
        firing = [p for p in mine if p["expect_fire"]]
        if not firing:
            return worst(["MISSING", runner]), "no edge case fires; a quiet edge case does not count"
        out_of_scope = [p for p in mine if not p["expect_fire"] and p["out_of_scope"]]
        return runner, f"{len(firing)} firing, {len(out_of_scope)} out of scope"

    if cls == "benign":
        if not mine:
            return "MISSING", "no targeted benign case"
        if any(p["expect_fire"] for p in mine):
            return "FAIL", "a benign case fires"
        if soft and not any(p["near_miss"] for p in mine):
            return worst(["MISSING", runner]), "a hunting or policy rule needs one near_miss benign case"
        gw_status, gw_note = goodware_cell(rule, manifest_entry, goodware, file_sha, mode)
        note = f"{len(mine)} case(s)" + (f"; {gw_note}" if gw_note else "")
        return worst([runner, gw_status] if gw_status else [runner]), note

    # suspicious
    scope = ((manifest_entry or {}).get("suspicious") or {})
    kind = scope.get("scope")
    reason = scope.get("reason")
    if not kind:
        return "MISSING", "no manifest entry for suspicious scope"
    if not reason:
        return "MISSING", "manifest scope needs a reason"
    if kind == "none-known":
        if mine:
            return "FAIL", "manifest says none-known but suspicious cases exist"
        return "PASS", "none-known"
    if kind == "fire":
        if not mine:
            return "MISSING", "manifest says the rule fires on look-alikes but no suspicious case is recorded"
        if any(not p["expect_fire"] and not p["out_of_scope"] for p in mine):
            return "FAIL", "scope fire but a suspicious case is quiet; add out_of_scope: <reason> or relabel it"
        mine = [p for p in mine if p["expect_fire"]]
        if not mine:
            return "MISSING", "no suspicious case fires; a quiet out_of_scope case does not count"
        need = len(rule.get("falsepositives", [])) if rule["format"] == "sigma" else 1
        if len(mine) < need:
            return worst(["MISSING", runner]), f"{len(mine)} suspicious case(s) for {need} documented false positives"
        return runner, f"{len(mine)} case(s)"
    if not mine:
        return "MISSING", "manifest says the rule stays quiet on look-alikes but no suspicious case is recorded"
    if any(p["expect_fire"] for p in mine):
        return "FAIL", "scope quiet but a suspicious case fires"
    return runner, f"{len(mine)} case(s)"


def judge(eng, results, mode="check"):
    pairs, errors = build_pairs(eng, results)
    label_errors, errors = errors, list(eng["errors"])
    for item in (results.get("sigma") or {}).get("conversion_errors") or []:
        rid = f"sigma:{item['rule']}"
        if rid in eng["rules"]:
            errors.append(f"{rid}: the rule did not convert, so the replay left it out: {item['error']}")
    cells = {}
    manifest = eng["manifest"] or {}
    samples = (results.get("yara_samples") or {}).get("rules") or {}
    goodware = (results.get("yara_goodware") or {}).get("doc")
    sample_compile_errors = (results.get("yara_samples") or {}).get("compile_errors") or {}
    accepted = accepted_rules(eng)
    for rid, rule in eng["rules"].items():
        entry = manifest.get(rid)
        file_sha = eng["files"].get(rule["file"])
        cells[rid] = {cls: cell_status(rule, cls, pairs, entry, mode, samples.get(rule["title"]), file_sha, rid in accepted,
                                       goodware, sample_compile_errors.get(rule["file"].split("/")[-1])) for cls in CLASSES}
    return {"pairs": pairs, "cells": cells, "errors": errors, "label_errors": label_errors}


def load_internal(repo):
    """The git-ignored operator file, or {}."""
    path = os.path.join(repo, "tests", "matrix", "internal.local.yml")
    if not os.path.exists(path):
        return {}
    try:
        return read_yaml(path) or {}
    except Exception:
        return {}


def accepted_rules(eng):
    """Rule ids with an operator approval for the current revision (rule file SHA-256) of their file."""
    out = {}
    for item in eng.get("accepted_raw") or []:
        rid = item.get("rule")
        rule = eng["rules"].get(rid)
        if rule and item.get("rule_sha256") == eng["files"].get(rule["file"]):
            out[rid] = item
    return out


def accepted_unreached(eng):
    """Unreached host branches the operator accepted for the current revision of the script.

    Needs the same two things as an accepted YARA sample: an entry in the internal file with the script's hash,
    and a public validation_note for the script in the manifest."""
    accepted = accepted_rules(eng)
    manifest = eng["manifest"] or {}
    return [item for item in eng["unreached"]
            if item["rule"] in accepted and (manifest.get(item["rule"]) or {}).get("validation_note")]


def open_unreached(eng):
    done = accepted_unreached(eng)
    return [item for item in eng["unreached"] if item not in done]


def label_errors_fail(eng, mode):
    """Label errors fail --check and --release always. Under --ci they fail only once the engagement has a manifest."""
    return mode != "ci" or eng["manifest"] is not None


# ---------------------------------------------------------------------------------------------------------
# Report, receipt and exit code
# ---------------------------------------------------------------------------------------------------------

def failing_statuses(mode):
    if mode == "release":
        return ("FAIL", "INVALID", "MISSING", "UNTESTED", "UNVERIFIED")
    if mode == "check":
        return ("FAIL", "INVALID", "MISSING", "UNTESTED")
    return ("FAIL", "INVALID")


def engine_versions(results):
    out = {}
    for fmt in FORMATS:
        engine = results.get(fmt, {}).get("engine")
        if engine:
            out[fmt] = engine
    return out


def render(slug, eng, judged, results, extra_findings, mode):
    lines = [f"Engagement {slug}  (mode: {mode})", ""]
    unverified = []
    for fmt in FORMATS:
        rules = [r for r in eng["rules"].values() if r["format"] == fmt]
        if not rules:
            continue
        lines.append(f"[{fmt}]  {results.get(fmt, {}).get('engine', {}).get('label', '')}".rstrip())
        width = max(len(r["id"]) for r in rules) + 2
        lines.append(f"  {'rule':<{width}}{'category':<9}" + "".join(f"{c:<26}" for c in CLASSES))
        for rule in sorted(rules, key=lambda r: r["id"]):
            row = f"  {rule['id']:<{width}}{(rule['category'] or '?'):<9}"
            for cls in CLASSES:
                status, note = judged["cells"][rule["id"]][cls]
                shown = status + (f"({note})" if status == "PASS" and note == "none-known" else "")
                row += f"{shown:<26}"
                if status != "PASS":
                    unverified.append((status, rule["id"], cls, note))
            lines.append(row)
        lines.append("")
    signed = accepted_unreached(eng)
    for item in eng["unreached"]:
        unverified.append(("UNVERIFIED-ACCEPTED" if item in signed else "UNVERIFIED", item["rule"], "branch", item["reason"]))
    if unverified:
        lines.append("Not PASS:")
        for status, rid, cls, note in unverified:
            lines.append(f"  {status:<22}{rid}  {cls}: {note}")
        lines.append("")
    failing_labels = label_errors_fail(eng, mode)
    findings = judged["errors"] + (judged["label_errors"] if failing_labels else []) + extra_findings
    if findings:
        lines.append("Findings (always fail):")
        lines += [f"  FAIL  {f}" for f in findings]
        lines.append("")
    if judged["label_errors"] and not failing_labels:
        lines.append("Label findings (listed only: this engagement has no manifest, so --ci does not fail on them):")
        lines += [f"  label {f}" for f in judged["label_errors"]]
        lines.append("")
    return "\n".join(lines)


def exit_code(eng, judged, extra_findings, mode):
    if judged["errors"] or extra_findings or (judged["label_errors"] and label_errors_fail(eng, mode)):
        return 1
    bad = failing_statuses(mode)
    if mode == "ci" and eng["manifest"] is not None:
        bad = bad + ("MISSING", "UNTESTED")
    if open_unreached(eng) and "UNVERIFIED" in bad:
        return 1
    for cells in judged["cells"].values():
        for status, _ in cells.values():
            if status in bad:
                return 1
    return 0


def is_export(repo):
    """True for a tree without .git whose commit id was supplied through MATRIX_COMMIT (the pre-push hook's export)."""
    return bool(os.environ.get("MATRIX_COMMIT")) and not os.path.exists(os.path.join(repo, ".git"))


def git_info(repo):
    """Return (commit, dirty). Untracked files count as dirty and so does any git failure."""
    def run(*args):
        return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)

    claimed = os.environ.get("MATRIX_COMMIT")
    if claimed and not os.path.exists(os.path.join(repo, ".git")):
        return claimed, False  # a hook export: the commit was unpacked from this id
    head, status = run("rev-parse", "HEAD"), run("status", "--porcelain")
    commit = head.stdout.strip() if head.returncode == 0 else ""
    dirty = head.returncode != 0 or status.returncode != 0 or bool(status.stdout.strip())
    if claimed and commit != claimed:
        dirty = True  # MATRIX_COMMIT names a commit this checkout is not at
    return commit, dirty


def build_receipt(repo, run_id, mode, engagements, results, lint_summary, lane_seconds=None, yara_lane=None,
                  formats=None, lint_ran=True):
    commit, dirty = git_info(repo)
    out = {
        "schema": 1,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "commit": commit,
        "dirty": dirty,
        "engines": engine_versions(results),
        "lint": lint_summary,
        "export": is_export(repo),
        "formats": sorted(formats) if formats else None,
        "lint_ran": lint_ran,
        "lane_seconds": lane_seconds or {},
        "yara_lane": yara_lane,
        "engagements": {},
    }
    for slug, (eng, judged, extra) in engagements.items():
        classes = {}
        for rid in eng["rules"]:
            classes[rid] = {
                cls: {"status": status, "note": note, "cases": len([p for p in judged["pairs"]
                                                                       if p["rule"] == rid and p["class"] == cls])}
                for cls, (status, note) in judged["cells"][rid].items()
            }
        manifest = eng["manifest"] or {}
        out["engagements"][slug] = {
            "rule_files_sha256": eng["files"],
            "rules": classes,
            "validation_notes": {rid: m.get("validation_note") for rid, m in manifest.items() if m.get("validation_note")},
            "unverified_accepted": [
                {"rule": rid, "rule_sha256": item["rule_sha256"],
                 "validation_note": (manifest.get(rid) or {}).get("validation_note")}
                for rid, item in sorted(accepted_rules(eng).items())
                if judged["cells"][rid]["malicious"][0] == "UNVERIFIED-ACCEPTED"] + [
                {"rule": rid, "rule_sha256": accepted_rules(eng)[rid]["rule_sha256"],
                 "validation_note": (manifest.get(rid) or {}).get("validation_note"),
                 "branches": [i["reason"] for i in accepted_unreached(eng) if i["rule"] == rid]}
                for rid in sorted({i["rule"] for i in accepted_unreached(eng)})],
            "unreached_branches": open_unreached(eng),
            "findings": judged["errors"] + judged["label_errors"] + extra,
            "benign_corpus": results.get("benign", {}).get(slug),
        }
    return out


def write_receipt(repo, receipt):
    folder = os.path.join(repo, "tests", "output", receipt["run_id"])
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "matrix-receipt.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True)
        handle.write("\n")
    # Keep the newest 20 local run folders.
    base = os.path.join(repo, "tests", "output")
    runs = sorted((d for d in os.listdir(base) if os.path.exists(os.path.join(base, d, "matrix-receipt.json"))),
                  key=lambda d: os.path.getmtime(os.path.join(base, d)))
    for old in runs[:-20]:
        for name in os.listdir(os.path.join(base, old)):
            os.remove(os.path.join(base, old, name))
        os.rmdir(os.path.join(base, old))
    return path


if __name__ == "__main__":
    sys.exit("matrix_report.py is a library; run tests/run_matrix.sh")
