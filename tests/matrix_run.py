"""Run the test matrix: build the engines, run every lane for the chosen engagements, judge the results.

Called by tests/run_matrix.sh. Needs python3 with PyYAML and a working docker. Every engine runs in a container
built from a pinned base image; nothing is installed on the host.

  --post <slug>          one engagement (publish gate); default mode check
  --changed <a>..<b>     engagements touched by a git range (needs a .git directory)
  --changed-list <file>  same, from a file of changed paths, one per line
  --ci | --check | --release
      ci       fail on FAIL and INVALID, and on MISSING when the engagement has a manifest; list the rest
               (default without --post)
      check    fail on MISSING for every engagement (default with --post)
      release  also fail on UNVERIFIED and on a rule with no captured or derived malicious case; refuse any
               untracked or modified file (skipped when MATRIX_COMMIT names the commit of a clean export)
  --formats a,b          limit lanes: suricata,yara,sigma,host
  --no-lint              skip the repository lint (the lint is part of every other run)
"""

import argparse
import fnmatch
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import matrix_lint  # noqa: E402
import matrix_report as mr  # noqa: E402
from host_lane_a import LANE_A_IMAGE, run_lane_a  # noqa: E402
from host_lane_b import run_lane_b  # noqa: E402

HARNESS = re.compile(
    r"^tests/(?:[^/]+\.py|Dockerfile|run_matrix\.sh|yara/(?:[^/]+\.py|Dockerfile)|sigma/(?:[^/]+\.py|Dockerfile)|matrix/hooks/.*)$"
)


def mount(path):
    return os.path.abspath(path).replace("\\", "/")


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def digest_in(dockerfile):
    with open(dockerfile, encoding="utf-8") as handle:
        found = re.findall(r"sha256:[0-9a-f]{64}", handle.read())
    return found[0] if found else None


def build(repo, tag, context):
    result = sh(["docker", "build", "-q", "-t", tag, context])
    if result.returncode:
        raise SystemExit(f"docker build {tag} failed:\n{result.stderr[-800:]}")
    image_id = sh(["docker", "image", "inspect", "--format", "{{.Id}}", tag]).stdout.strip()
    return image_id


# ---------------------------------------------------------------------------------------------------------
# Choosing engagements
# ---------------------------------------------------------------------------------------------------------

def engagements_for_paths(repo, paths, slugs):
    """Map changed repository paths to engagement slugs. A harness change or a deleted fixture selects all."""
    chosen = set()
    sid_slug = {}
    for path in glob.glob(os.path.join(repo, "suricata", "*.rules")):
        slug = os.path.basename(path)[:-6]
        with open(path, encoding="utf-8") as handle:
            for sid in re.findall(r"sid:(\d+)", handle.read()):
                sid_slug[sid] = slug
    for rel in paths:
        rel = rel.replace("\\", "/")
        full = os.path.join(repo, rel)
        m = re.match(r"^(suricata)/([^/]+)\.rules$|^(yara)/([^/]+)\.yar$|^(host)/([^/]+)\.sh$", rel)
        if m:
            chosen.add([g for g in m.groups() if g][1])
        elif re.match(r"^sigma/[^/]+\.yml$", rel):
            slug = mr.slug_of_sigma(os.path.basename(rel)[:-4], slugs)
            chosen.add(slug or os.path.basename(rel)[:-4])
        elif re.match(r"^tests/host/cases/[^/]+\.yml$", rel) or re.match(r"^tests/matrix/[^/]+\.yml$", rel):
            stem = os.path.basename(rel)[:-4]
            if stem != "TEMPLATE":
                chosen.add(stem)
        elif HARNESS.match(rel):
            return list(slugs)
        elif rel.startswith("tests/benign-corpus/"):
            chosen |= {s for s in slugs if os.path.exists(os.path.join(repo, "suricata", s + ".rules"))}
        elif re.match(r"^tests/(fixtures|yara/fixtures|sigma/fixtures)/", rel):
            if not os.path.exists(full):
                return list(slugs)
            doc = mr.read_yaml(full)
            if rel.startswith("tests/fixtures/"):
                chosen |= {sid_slug[s] for s in re.findall(r"sid:(\d+)", doc.get("rule", "")) if s in sid_slug}
            elif rel.startswith("tests/yara/fixtures/"):
                pattern = doc.get("rules", "tdgate*.yar")
                chosen |= {s for s in slugs if fnmatch.fnmatch(s + ".yar", pattern)
                           and os.path.exists(os.path.join(repo, "yara", s + ".yar"))}
            else:
                rule_file = doc.get("rule", "")
                slug = mr.slug_of_sigma(rule_file[:-4], slugs)
                if slug:
                    chosen.add(slug)
    return sorted(s for s in chosen if s in slugs)


def changed_paths(repo, args):
    if args.changed_list:
        with open(args.changed_list, encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]
    out = sh(["git", "-C", repo, "diff", "--name-only", args.changed])
    if out.returncode:
        raise SystemExit(f"git diff {args.changed} failed: {out.stderr.strip()}")
    return [line for line in out.stdout.splitlines() if line]


# ---------------------------------------------------------------------------------------------------------
# Lanes
# ---------------------------------------------------------------------------------------------------------

def run_suricata(repo, engagements, work):
    """Run each engagement's fixtures once, with the engagement's whole rules file mounted for the wide replay."""
    image_id = None
    cases, receipt = {}, None
    for eng in engagements:
        fixtures = sorted({os.path.basename(c["file"]) for c in eng["cases"] if c["format"] == "suricata"})
        rules_file = os.path.join(repo, "suricata", eng["slug"] + ".rules")
        if not fixtures or not os.path.exists(rules_file):
            continue
        image_id = image_id or build(repo, "cyfar-matrix-suricata", os.path.join(repo, "tests"))
        out = os.path.join(work, "suricata-" + eng["slug"])
        os.makedirs(out)
        cmd = ["docker", "run", "--rm", "-v", f"{mount(os.path.join(repo, 'tests', 'fixtures'))}:/validator/fixtures:ro",
               "-v", f"{mount(rules_file)}:/engagement.rules:ro", "-e", "ENGAGEMENT_RULES=/engagement.rules",
               "-v", f"{mount(out)}:/validator/output", "cyfar-matrix-suricata"] + fixtures
        proc = sh(cmd)
        receipt_path = os.path.join(out, "validation-receipt.json")
        if not os.path.exists(receipt_path):
            raise SystemExit("Suricata lane produced no receipt:\n" + (proc.stdout + proc.stderr)[-800:])
        with open(receipt_path, encoding="utf-8") as handle:
            receipt = json.load(handle)
        for fx in receipt["fixtures"]:
            name = fx["fixture"]
            path = os.path.join(repo, "tests", "fixtures", name)
            doc = mr.read_yaml(path)
            expected_rule_sha = mr.hashlib.sha256((doc["rule"].strip() + "\n").encode()).hexdigest()
            if fx["fixture_sha256"] != mr.sha256_file(path) or fx["rule_sha256"] != expected_rule_sha:
                for i in range(len(doc.get("tests") or [])):
                    cases[(name, i)] = {"status": "FAIL", "detail": "runner output is for a different fixture or rule"}
                continue
            if not (fx.get("syntax") or {}).get("passed"):
                for i in range(len(doc.get("tests") or [])):
                    cases[(name, i)] = {"status": "FAIL", "detail": "rule syntax check failed"}
                continue
            for t in fx["tests"]:
                if "index" in t:
                    entry = cases.setdefault((name, t["index"]), {"fired_by": {}})
                    entry.update({"status": t.get("status", "PASS" if t["passed"] else "FAIL"),
                                  "detail": t.get("detail", "")})
                    if t.get("engagement_fired") is not None:
                        entry["fired_by"][eng["slug"]] = [f"suricata:{sid}" for sid in t["engagement_fired"]]
    if receipt is None:
        return None
    version = receipt.get("suricata", "unknown")
    version = version if isinstance(version, str) else json.dumps(version)
    engine = {"name": "suricata", "version": version, "config_sha256": receipt.get("suricata_config_sha256"),
              "base_image_digest": digest_in(os.path.join(repo, "tests", "Dockerfile")), "image_id": image_id,
              "label": f"{version}, config sha256 {str(receipt.get('suricata_config_sha256'))[:12]}"}
    return {"engine": engine, "cases": cases}


def run_benign(repo, slug, work):
    rules = os.path.join(repo, "suricata", slug + ".rules")
    if not os.path.exists(rules):
        return None
    folder = os.path.join(work, "rules-" + slug)
    os.makedirs(folder)
    shutil.copy(rules, folder)
    cmd = ["docker", "run", "--rm", "--entrypoint", "python3",
           "-v", f"{mount(os.path.join(repo, 'tests', 'benign-corpus'))}:/validator/benign-corpus:ro",
           "-v", f"{mount(folder)}:/rules:ro", "-e", "RULES_DIR=/rules", "-e", "CORPUS_DIR=/validator/benign-corpus",
           "cyfar-matrix-suricata", "benign_check.py"]
    proc = sh(cmd)
    m = re.search(r"Total: (\d+) benign cases, (\d+) false positive\(s\), (\d+) invalid, (\d+) configuration error",
                  proc.stdout)
    if not m:
        return {"error": (proc.stdout + proc.stderr)[-400:]}
    cases, fp, invalid, config = (int(x) for x in m.groups())
    # the count must be the number of requests in the corpus specs on disk, and never zero
    expected = 0
    for spec in glob.glob(os.path.join(repo, "tests", "benign-corpus", "*.y*ml")):
        expected += len((mr.read_yaml(spec) or {}).get("requests") or [])
    if cases == 0 or cases != expected:
        return {"error": f"the benign run counted {cases} case(s) but the corpus holds {expected}"}
    return {"cases": cases, "false_positives": fp, "invalid": invalid, "configuration_errors": config}


def run_yara(repo, work):
    out = os.path.join(work, "yara")
    os.makedirs(out)
    image_id = build(repo, "cyfar-matrix-yara", os.path.join(repo, "tests", "yara"))
    cmd = ["docker", "run", "--rm", "-v", f"{mount(repo)}:/repo:ro", "-v", f"{mount(out)}:/out",
           "-e", "YARA_JSON=/out/yara.json", "cyfar-matrix-yara"]
    sh(cmd)
    path = os.path.join(out, "yara.json")
    if not os.path.exists(path):
        raise SystemExit("YARA lane produced no JSON output")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    cases = {(c["fixture"], c["index"]): {"status": c["status"], "detail": f"got {c['got']}",
                                          "fired_by": {"*": [f"yara:{n}" for n in c["got"]]}} for c in doc["cases"]}
    eng = doc["engine"]
    engine = {"name": "yara", "yara_python": eng["yara_python"], "yara": eng["yara"],
              "base_image_digest": digest_in(os.path.join(repo, "tests", "yara", "Dockerfile")), "image_id": image_id,
              "label": f"yara-python {eng['yara_python']}, libyara {eng['yara']}"}
    return {"engine": engine, "cases": cases}


SAMPLE_STATUSES = {"PASS", "FAIL", "UNVERIFIED"}
SAMPLE_ENTRY_KEYS = {"rule", "rule_file", "sha256", "status", "rule_file_sha256", "detail", "reason", "size_bytes", "fired"}
LANE_FILE_LIMIT = 5 * 1024 * 1024


def load_json_limited(path):
    if os.path.getsize(path) > LANE_FILE_LIMIT:
        raise SystemExit(f"{path} is larger than {LANE_FILE_LIMIT} bytes; the lane returns JSON summaries only")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_sample_dir(folder, commit, lock_sha):
    """Read the JSON the REMnux wrapper returned. Returns (results entries, receipt of the lane or None, notes)."""
    out, notes = {}, []
    receipt_path = os.path.join(folder, "yara-lane-receipt.json")
    receipt = load_json_limited(receipt_path) if os.path.exists(receipt_path) else None
    if receipt is None:
        raise SystemExit(f"{folder} has no yara-lane-receipt.json; run tests/remnux_sample_lane.sh first")
    if receipt.get("commit") != commit:
        notes.append(f"sample lane receipt is for commit {str(receipt.get('commit'))[:10]}, this run is "
                     f"{str(commit)[:10]}; its results are ignored")
        return out, receipt, notes
    path = os.path.join(folder, "yara-samples.json")
    if os.path.exists(path):
        doc = load_json_limited(path)
        if doc.get("commit") != commit:
            notes.append(f"yara-samples.json is for commit {str(doc.get('commit'))[:10]}, this run is {str(commit)[:10]}; ignored")
            doc = None
    else:
        doc = None
    if doc is not None:
        for rid, entry in doc.get("rules", {}).items():
            extra = set(entry) - SAMPLE_ENTRY_KEYS
            if extra or entry.get("status") not in SAMPLE_STATUSES:
                raise SystemExit(f"{path}: entry {rid} has fields or a status the lane does not produce: {sorted(extra)}")
        out["yara_samples"] = {"engine": {"name": "yara-sample-lane", "label": "sample lane, yara-python "
                               f"{doc['engine']['yara_python']}, libyara {doc['engine']['yara']}, image {str(receipt.get('image_id'))[:19]}"},
                               "rules": doc["rules"], "counts": doc.get("counts"),
                               "compile_errors": doc.get("compile_errors") or {}}
    path = os.path.join(folder, "yara-goodware.json")
    doc = load_json_limited(path) if os.path.exists(path) else None
    if doc is not None and doc.get("commit") != commit:
        notes.append(f"yara-goodware.json is for commit {str(doc.get('commit'))[:10]}, this run is {str(commit)[:10]}; ignored")
        doc = None
    if doc is not None and doc.get("lock_sha256") != lock_sha:
        notes.append("yara-goodware.json was built from a different goodware.lock than this commit's; ignored")
        doc = None
    if doc is not None:
        out["yara_goodware"] = {"engine": {"name": "yara-goodware-lane", "label": "goodware lane, lock sha256 "
                                f"{doc['lock_sha256'][:12]}"}, "doc": doc}
    return out, receipt, notes


def run_sigma(repo, work):
    out = os.path.join(work, "sigma")
    os.makedirs(out)
    image_id = build(repo, "cyfar-matrix-sigma", os.path.join(repo, "tests", "sigma"))
    cmd = ["docker", "run", "--rm", "-v", f"{mount(os.path.join(repo, 'sigma'))}:/rules:ro",
           "-v", f"{mount(os.path.join(repo, 'tests', 'sigma', 'fixtures'))}:/sigma/fixtures:ro",
           "-v", f"{mount(os.path.join(repo, 'tests', 'sigma', 'benign-corpus'))}:/sigma/benign-corpus:ro",
           "-v", f"{mount(out)}:/out", "-e", "SIGMA_JSON=/out/sigma.json", "cyfar-matrix-sigma", "validate"]
    sh(cmd)
    path = os.path.join(out, "sigma.json")
    if not os.path.exists(path):
        raise SystemExit("Sigma lane produced no JSON output")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    cases = {(c["fixture"], c["index"]): {"status": c["status"], "detail": f"fired={c['fired']}",
                                          "fired_by": {"*": [f"sigma:{n}" for n in c["fired_rules"]]}}
             for c in doc["cases"]}
    eng = doc["engine"]
    engine = {"name": "sigma", **eng, "base_image_digest": digest_in(os.path.join(repo, "tests", "sigma", "Dockerfile")),
              "image_id": image_id, "label": f"pySigma {eng['pysigma']}, {eng['backend']}, SQLite semantics"}
    return {"engine": engine, "cases": cases, "conversion_errors": doc.get("conversion_errors", [])}


def run_host(repo, engagements):
    cases, engine = {}, None
    lane_b_seen = None  # (guest kernel, not-run note) of the Lane B runs, across every engagement
    for eng in engagements:
        if not any(c["format"] == "host" for c in eng["cases"]):
            continue
        path = os.path.join(repo, "tests", "host", "cases", eng["slug"] + ".yml")
        engine, records = run_lane_a(repo, path)
        if engine["docker_exit"]:
            raise SystemExit("host Lane A failed to run:\n" + engine["harness_stderr"])
        engine_b, records_b = run_lane_b(repo, path)
        if engine_b["docker_exit"]:
            raise SystemExit("host Lane B failed to run:\n" + engine_b["harness_stderr"])
        if records_b:
            lane_b_seen = {"kernel": engine_b.get("guest_kernel") or (lane_b_seen or {}).get("kernel"),
                           "not_run": engine_b.get("not_run") if not (lane_b_seen and not lane_b_seen["not_run"]) else None}
        for r in records + records_b:
            cases[(eng["slug"] + ".yml", r["index"])] = {
                "status": r["status"], "detail": r["detail"],
                "fired_by": {"*": [f"host:{eng['slug']}.sh"] if r.get("fired") else []}}
    if engine is None:
        return None
    label = "Lane A, " + LANE_A_IMAGE.split("@")[0] + ", root, --cap-drop ALL, --network none, read-only repo"
    if lane_b_seen:
        label += "; Lane B, " + ("not run" if lane_b_seen["not_run"] else f"Kata guest kernel {lane_b_seen['kernel']}")
    engine = {"name": "host-lane-a", "image": LANE_A_IMAGE, "flags": engine["flags"], "label": label}
    return {"engine": engine, "cases": cases}


# ---------------------------------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--post")
    ap.add_argument("--changed")
    ap.add_argument("--changed-list")
    group = ap.add_mutually_exclusive_group()
    for mode in ("ci", "check", "release"):
        group.add_argument("--" + mode, dest="mode", action="store_const", const=mode)
    ap.add_argument("--formats")
    ap.add_argument("--no-lint", action="store_true")
    ap.add_argument("--samples", help="folder with the JSON from tests/remnux_sample_lane.sh (YARA sample and goodware lanes)")
    ap.add_argument("--repo", default=os.path.abspath(os.path.join(HERE, "..")))
    args = ap.parse_args()

    repo = os.path.abspath(args.repo)
    mode = args.mode or ("check" if args.post else "ci")
    formats = set(args.formats.split(",")) if args.formats else set(mr.FORMATS)
    slugs = mr.all_slugs(repo)

    if args.post:
        if args.post not in slugs:
            raise SystemExit(f"unknown engagement {args.post!r}; known: {', '.join(slugs)}")
        chosen = [args.post]
    elif args.changed or args.changed_list:
        chosen = engagements_for_paths(repo, changed_paths(repo, args), slugs)
        if not chosen:
            print("No engagement touched by this change; running the repository lint only.")
    else:
        chosen = slugs

    if mode == "release" and mr.is_export(repo):
        raise SystemExit("--release does not run on an exported tree with MATRIX_COMMIT; run it in the repository checkout at the commit to push")
    if mode == "release" and (args.formats or args.no_lint):
        raise SystemExit("--release runs every lane and the lint; it does not accept --formats or --no-lint")
    commit, dirty = mr.git_info(repo)
    if mode == "release" and dirty:
        raise SystemExit("--release needs a clean checkout at the commit under test; commit or stash first")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + (commit or "nocommit")[:10]
    work = tempfile.mkdtemp(prefix="matrix-")
    try:
        engagements = {s: mr.load_engagement(repo, s, slugs) for s in chosen}
        for eng in engagements.values():
            eng["rules"] = {k: v for k, v in eng["rules"].items() if v["format"] in formats}
            eng["cases"] = [c for c in eng["cases"] if c["format"] in formats]
            if "host" not in formats:
                eng["unreached"] = []  # host branches are not part of this run
        results, lane_seconds = {}, {}

        def timed(name, fn, *fn_args):
            started = time.monotonic()
            value = fn(*fn_args)
            lane_seconds[name] = round(time.monotonic() - started, 1)
            return value

        if "suricata" in formats:
            results["suricata"] = timed("suricata", run_suricata, repo, list(engagements.values()), work)
        if "yara" in formats and any(c["format"] == "yara" for e in engagements.values() for c in e["cases"]):
            results["yara"] = timed("yara", run_yara, repo, work)
        if "sigma" in formats and any(c["format"] == "sigma" for e in engagements.values() for c in e["cases"]):
            results["sigma"] = timed("sigma", run_sigma, repo, work)
        if "host" in formats:
            results["host"] = timed("host", run_host, repo, list(engagements.values()))
        results = {k: v for k, v in results.items() if v}
        yara_lane = None
        if args.samples:
            lock_sha = mr.sha256_file(os.path.join(repo, "tests", "yara", "goodware.lock"))
            extra_results, yara_lane, lane_notes = load_sample_dir(args.samples, commit, lock_sha)
            results.update(extra_results)
            for note in lane_notes:
                print("note: " + note)
        results["benign"] = {}
        if "suricata" in formats:
            started = time.monotonic()
            for slug, eng in engagements.items():
                bc = run_benign(repo, slug, work)
                if bc:
                    results["benign"][slug] = bc
            lane_seconds["benign"] = round(time.monotonic() - started, 1)

        lint = {} if args.no_lint else matrix_lint.run(repo)
        lint_findings = lint.get("errors", [])
        lint.setdefault("warnings", [])

        code = 0
        judged_all = {}
        for slug, eng in engagements.items():
            judged = mr.judge(eng, results, mode)
            extra = []
            bc = results["benign"].get(slug)
            if bc:
                if "error" in bc:
                    extra.append(f"benign corpus run failed: {bc['error']}")
                elif bc["false_positives"] or bc["invalid"] or bc["configuration_errors"]:
                    extra.append(f"benign corpus: {bc['false_positives']} false positive(s), {bc['invalid']} invalid, "
                                 f"{bc['configuration_errors']} configuration error(s)")
            judged_all[slug] = (eng, judged, extra)
            edge_counts = {}
            for p in judged["pairs"]:
                if p["class"] == "edge":
                    edge_counts[p["rule"]] = edge_counts.get(p["rule"], 0) + 1
            for rid, n in sorted(edge_counts.items()):
                if n > 12:
                    lint["warnings"].append(f"{rid}: {n} edge cases; more than 12 is probably more than the rule needs")
            print(mr.render(slug, eng, judged, results, extra, mode))
            if bc and "error" not in bc:
                print(f"Benign corpus: {bc['cases']} cases, {bc['false_positives']} false positive(s)\n")
            code |= mr.exit_code(eng, judged, extra, mode)
        print("Wall-clock per lane: " + (", ".join(f"{k} {v} s" for k, v in lane_seconds.items()) or "no lane ran")
              + f"; total {round(sum(lane_seconds.values()), 1)} s")
        print("Engines:")
        for fmt, res in results.items():
            if fmt != "benign":
                print(f"  {fmt}: {res['engine']['label']}")
        if lint_findings:
            print("\nLint findings (always fail):")
            for f in lint_findings:
                print("  FAIL  " + f)
            code = 1
        if lint.get("warnings"):
            print(f"\nLint warnings: {len(lint['warnings'])} (first 5)")
            for w in lint["warnings"][:5]:
                print("  warn  " + w)
        lint_summary = {"errors": len(lint_findings), "warnings": lint["warnings"][:50], **lint.get("summary", {})}
        receipt = mr.build_receipt(repo, run_id, mode, judged_all,
                                   {k: ({"engine": v["engine"]} if k != "benign" else v) for k, v in results.items()},
                                   lint_summary, lane_seconds, yara_lane,
                                   formats=formats if args.formats else None, lint_ran=not args.no_lint)
        path = mr.write_receipt(repo, receipt)
        print(f"\nReceipt: {os.path.relpath(path, repo).replace(os.sep, '/')}")
        print("Result: " + ("PASS" if code == 0 else "FAIL") + f" ({mode})")
        return code
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
