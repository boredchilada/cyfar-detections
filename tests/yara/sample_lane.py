"""YARA sample lane: scan the samples named by each rule's meta.sha256, and scan a pinned goodware corpus.

Runs only where the sample corpus lives (the analysis host), inside the pinned YARA image, with no network and
read-only mounts. It never executes a sample. Output is JSON only: rule names, hashes, statuses and counts. No sample
bytes, no sample paths and no matched strings are written.

  python3 sample_lane.py samples    # one result per rule that has meta.sha256
  python3 sample_lane.py goodware   # scan the verified goodware corpus with the rules

Environment:
  RULES_ROOT        repository root (default /repo); rules are yara/*.yar
  SAMPLE_ROOT_HOST  the same folder as seen on the host; manifest paths under it are mapped to SAMPLE_ROOT
  SAMPLE_ROOT       sample corpus root (default /corpus); a sample is <root>/by-sha256/<hash>, or the path that
                    <root>/CORPUS-MANIFEST.txt lists for that hash
  GOODWARE_ROOT     goodware corpus root (default /goodware): <root>/<source id>/...
  YARA_ONLY         comma list of rule file names (without .yar) to include; default every file
  SAMPLE_JSON       output file (default /out/yara-samples.json or /out/yara-goodware.json)
  SAMPLE_COMMIT     commit id of the checkout under test, copied into the output
Limits (spec): at most 200 samples and 2 GB per run; the run stops before scanning when the plan is over a limit.
"""
import glob
import hashlib
import json
import os
import re
import sys
import time

import yara

ROOT = os.environ.get("RULES_ROOT", "/repo")
SAMPLE_ROOT = os.environ.get("SAMPLE_ROOT", "/corpus")
GOODWARE_ROOT = os.environ.get("GOODWARE_ROOT", "/goodware")
MAX_SAMPLES = 200
MAX_SAMPLE_BYTES = 2 * 1024 ** 3
MAX_GOODWARE_BYTES = int(1.5 * 1024 ** 3)
MAX_GOODWARE_FILES = 40000
SCAN_TIMEOUT = 60
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_text_file(path):
    """Same value as tests/matrix_report.sha256_file: text files with LF line endings."""
    with open(path, "rb") as handle:
        data = handle.read()
    if b"\0" not in data:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def sha256_stream(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def engine():
    return {"yara_python": getattr(yara, "__version__", "unknown"), "yara": getattr(yara, "YARA_VERSION", "unknown")}


def rule_files():
    only = {n for n in os.environ.get("YARA_ONLY", "").split(",") if n}
    paths = sorted(glob.glob(os.path.join(ROOT, "yara", "*.yar")))
    return [p for p in paths if not only or os.path.basename(p)[:-4] in only]


def compile_each(paths):
    """Return {file name: compiled rules}, {file name: compile error}."""
    ok, bad = {}, {}
    for path in paths:
        name = os.path.basename(path)
        try:
            ok[name] = yara.compile(filepath=path)
        except yara.Error as exc:
            bad[name] = str(exc)[:200]
    return ok, bad


def rule_names(compiled):
    return sorted(r.identifier for r in compiled)


def rule_meta(compiled):
    return {r.identifier: dict(r.meta) for r in compiled}


def corpus_index():
    """hash -> path inside the container, from CORPUS-MANIFEST.txt ('<sha256>  <path>' lines)."""
    index = {}
    host_root = os.environ.get("SAMPLE_ROOT_HOST", "").rstrip("/")
    manifest = os.path.join(SAMPLE_ROOT, "CORPUS-MANIFEST.txt")
    if not os.path.isfile(manifest):
        return index, None
    with open(manifest, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.split(None, 1)
            if len(parts) == 2 and HEX64.match(parts[0]):
                path = parts[1].strip()
                if host_root and path.startswith(host_root + "/"):
                    path = SAMPLE_ROOT + path[len(host_root):]
                index.setdefault(parts[0], path)
    return index, sha256_stream(manifest)


def find_sample(digest, index):
    direct = os.path.join(SAMPLE_ROOT, "by-sha256", digest)
    if os.path.isfile(direct):
        return direct
    path = index.get(digest)
    if path and os.path.isfile(path):
        return path
    return None


def scan(compiled, path):
    return sorted(m.rule for m in compiled.match(filepath=path, timeout=SCAN_TIMEOUT))


MACHO_MAGIC = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")


def detect_format(path):
    """Format of a file by magic bytes or extension: pe, macho, elf, php, js, or other. None when unreadable."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(4096)
    except OSError:
        return None
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in MACHO_MAGIC:
        return "macho"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8 and int.from_bytes(head[4:8], "big") <= 30:
        return "macho"  # fat binary; a Java class has a version number above 30 here
    name = path.lower()
    if name.endswith((".php", ".phtml", ".inc")) or b"<?php" in head:
        return "php"
    if name.endswith((".js", ".mjs", ".cjs")):
        return "js"
    return "other"


def write_out(doc, default_name):
    out = os.environ.get("SAMPLE_JSON", "/out/" + default_name)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=1, sort_keys=True)
    return out


def mode_samples():
    started = time.time()
    compiled, errors = compile_each(rule_files())
    index, manifest_sha = corpus_index()
    plan = []  # (rule, file, wanted hash or None)
    for fname, rules in compiled.items():
        for rid, meta in rule_meta(rules).items():
            digest = meta.get("sha256")
            plan.append((rid, fname, digest.lower() if isinstance(digest, str) else None))
    wanted = {d for _, _, d in plan if d and HEX64.match(d)}
    located = {d: find_sample(d, index) for d in sorted(wanted)}
    present = {d: p for d, p in located.items() if p}
    total = sum(os.path.getsize(p) for p in present.values())
    if len(present) > MAX_SAMPLES or total > MAX_SAMPLE_BYTES:
        print(f"sample lane stopped before scanning: {len(present)} samples and {total} bytes is over the limit "
              f"({MAX_SAMPLES} samples, {MAX_SAMPLE_BYTES} bytes)", file=sys.stderr)
        return 3
    results = {}
    cache = {}
    for rid, fname, digest in plan:
        entry = {"rule": rid, "rule_file": "yara/" + fname, "sha256": digest, "status": "UNVERIFIED"}
        entry["rule_file_sha256"] = sha256_text_file(os.path.join(ROOT, "yara", fname))
        if not digest or not HEX64.match(digest):
            entry["detail"] = "the rule has no meta sha256"
            entry["reason"] = "no-meta-hash"
        elif not located.get(digest):
            entry["detail"] = "sample not in the corpus"
            entry["reason"] = "missing"
        else:
            if digest not in cache:
                actual = sha256_stream(located[digest])
                cache[digest] = {"actual": actual, "size": os.path.getsize(located[digest])}
            actual = cache[digest]["actual"]
            entry["size_bytes"] = cache[digest]["size"]
            if actual != digest:
                entry["detail"] = "hash mismatch: the stored file does not match meta sha256"
                entry["reason"] = "hash-mismatch"
            else:
                fired = scan(compiled[fname], located[digest])
                entry["fired"] = fired
                entry["status"] = "PASS" if rid in fired else "FAIL"
                entry["detail"] = "sample verified and rule fires" if rid in fired else "sample verified and rule does not fire"
        results[rid] = entry
    doc = {
        "kind": "yara-samples",
        "engine": engine(),
        "commit": os.environ.get("SAMPLE_COMMIT", ""),
        "corpus": {"manifest_sha256": manifest_sha, "manifest_entries": len(index)},
        "compile_errors": errors,
        "counts": {"rules": len(plan), "samples_found": len(present), "samples_wanted": len(wanted),
                   "bytes_scanned": total, "pass": sum(e["status"] == "PASS" for e in results.values()),
                   "fail": sum(e["status"] == "FAIL" for e in results.values()),
                   "unverified": sum(e["status"] == "UNVERIFIED" for e in results.values())},
        "seconds": round(time.time() - started, 1),
        "rules": results,
    }
    print(f"samples: {doc['counts']}")
    write_out(doc, "yara-samples.json")
    return 0


def tree_digest(root):
    """sha256 over sorted '<relative path>\\0<sha256>\\n' lines of every regular file; also the file list."""
    lines, count, size = [], 0, 0
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for name in sorted(fn):
            path = os.path.join(dp, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            lines.append(f"{rel}\0{sha256_stream(path)}\n")
            count += 1
            size += os.path.getsize(path)
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest(), count, size


def mode_goodware():
    import yaml

    started = time.time()
    lock_path = os.path.join(ROOT, "tests", "yara", "goodware.lock")
    with open(lock_path, encoding="utf-8") as handle:
        lock = yaml.safe_load(handle)
    compiled, errors = compile_each(rule_files())
    sources = {}
    total_files = total_bytes = 0
    for src in lock["sources"]:
        root = os.path.join(GOODWARE_ROOT, src["id"])
        entry = {"format": src["format"], "status": "UNVERIFIED"}
        if not os.path.isdir(root):
            entry["detail"] = "source not built in the corpus"
        else:
            digest, count, size = tree_digest(root)
            entry.update({"files": count, "bytes": size})
            if digest != src["tree_sha256"] or count != src["files"]:
                entry["detail"] = "the stored files do not match the lock"
            else:
                entry["status"] = "PASS"
                total_files += count
                total_bytes += size
        sources[src["id"]] = entry
    if total_files > MAX_GOODWARE_FILES or total_bytes > MAX_GOODWARE_BYTES:
        print("goodware corpus is over its limit; run stopped", file=sys.stderr)
        return 3
    hits = {}
    scanned = {}
    errors_by_format = {}
    error_files = []
    other_files = 0
    for src in lock["sources"]:
        entry = sources[src["id"]]
        if entry["status"] != "PASS":
            continue
        root = os.path.join(GOODWARE_ROOT, src["id"])
        for dp, dn, fn in os.walk(root):
            for name in sorted(fn):
                path = os.path.join(dp, name)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                fmt = detect_format(path)
                failed = fmt is None or not compiled
                fmt = fmt or "other"
                for fname, rules in compiled.items():
                    try:
                        fired = scan(rules, path)
                    except yara.Error:
                        failed = True
                        continue
                    for rid in fired:
                        hits.setdefault(rid, []).append({"source": src["id"], "file": rel})
                if failed:
                    errors_by_format[fmt] = errors_by_format.get(fmt, 0) + 1
                    if len(error_files) < 20:
                        error_files.append({"source": src["id"], "file": rel})
                elif fmt == "other":
                    other_files += 1
                else:
                    scanned[fmt] = scanned.get(fmt, 0) + 1
    doc = {
        "kind": "yara-goodware",
        "engine": engine(),
        "commit": os.environ.get("SAMPLE_COMMIT", ""),
        "lock_sha256": sha256_text_file(lock_path),
        "compile_errors": errors,
        "sources": sources,
        "files_scanned_by_format": scanned,
        "files_scanned_other": other_files,
        "scan_errors_by_format": errors_by_format,
        "scan_error_files": error_files,
        "rule_files": {os.path.basename(p): sha256_text_file(p) for p in rule_files()},
        "hits": {rid: v[:50] for rid, v in sorted(hits.items())},
        "seconds": round(time.time() - started, 1),
    }
    print(f"goodware: {sum(scanned.values())} files of a known format and {other_files} others scanned, "
          f"{sum(errors_by_format.values())} not scanned, {sum(len(v) for v in hits.values())} hit(s)")
    write_out(doc, "yara-goodware.json")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("samples", "goodware"):
        sys.exit(__doc__)
    sys.exit({"samples": mode_samples, "goodware": mode_goodware}[sys.argv[1]]())
