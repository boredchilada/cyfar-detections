"""YARA fixture runner.

Each case in tests/yara/fixtures/*.yml builds a byte string and lists the rule names that must match it
(an empty list means none may match). Needs yara-python and PyYAML.

  python3 tests/yara/yara_validate.py            # from the repository root

Optional environment: YARA_JSON=<path> writes one record per case (fixture, index, name, expect, got, status) and the
engine versions; YARA_FIXTURES=<glob> limits the run to fixture files whose name matches.

Fixture file: optional top-level rules (a glob under yara/, default tdgate*.yar) names the rule files compiled for
that fixture, then cases.

Case fields: name, expect (list of rule names), and either content (text) or chunks (a list joined in order; each
item is a text string, a mapping {hex: "7f 45 4c 46 ..."} for raw bytes, so a case can hold an ELF header, or a
mapping {fill: "00", count: 70000} that repeats the given bytes, so a case can reach a file-size bound), or a
mapping {utf16le: "text"} for a wide string (UTF-16LE without a byte-order mark).
Options for content: encoding (utf-8 default, utf-16le adds a BOM), base64_wrap (true wraps the content as
"#!/bin/sh / echo '<base64>' | base64 -d | sh"), crlf (true converts every LF to CRLF). Chunk cases take no options.
"""
import base64
import fnmatch
import glob
import json
import os
import sys

import yaml
import yara

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("RULES_ROOT", os.path.abspath(os.path.join(HERE, "..", "..")))


def build_chunks(case):
    if any(key in case for key in ("encoding", "base64_wrap", "crlf")):
        sys.exit(f"case '{case['name']}': chunks cannot be combined with encoding, base64_wrap or crlf")
    data = b""
    for chunk in case["chunks"]:
        if not isinstance(chunk, dict):
            data += chunk.encode("utf-8")
        elif "fill" in chunk:
            data += bytes.fromhex(chunk["fill"]) * chunk["count"]
        elif "utf16le" in chunk:
            data += chunk["utf16le"].encode("utf-16le")
        else:
            data += bytes.fromhex(chunk["hex"])
    return data


def build(case):
    if "chunks" in case:
        return build_chunks(case)
    text = case["content"]
    if case.get("crlf"):
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    data = text.encode("utf-8")
    if case.get("base64_wrap"):
        blob = base64.b64encode(data).decode()
        data = f"#!/bin/sh\necho '{blob}' | base64 -d | sh\n".encode()
    if case.get("encoding") == "utf-16le":
        data = b"\xff\xfe" + text.encode("utf-16le")
    return data


def compile_rules(pattern):
    files = {os.path.basename(p): p for p in sorted(glob.glob(os.path.join(ROOT, "yara", pattern)))}
    if not files:
        sys.exit(f"no rule files match yara/{pattern}")
    return yara.compile(filepaths=files)


def main():
    compiled = {}
    passed = failed = 0
    records = []
    only = os.environ.get("YARA_FIXTURES")
    for fx in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.yml"))):
        if only and not fnmatch.fnmatch(os.path.basename(fx), only):
            continue
        doc = yaml.safe_load(open(fx, encoding="utf-8"))
        pattern = doc.get("rules", "tdgate*.yar")
        if pattern not in compiled:
            compiled[pattern] = compile_rules(pattern)
        rules = compiled[pattern]
        for index, case in enumerate(doc["cases"]):
            got = sorted(m.rule for m in rules.match(data=build(case)))
            want = sorted(case["expect"])
            ok = got == want
            print(f"  [{'PASS' if ok else 'FAIL'}] {case['name']} -- {got if got else 'no match'}")
            if not ok:
                print(f"         expected {want if want else 'no match'}")
            passed += ok
            failed += not ok
            records.append(
                {
                    "fixture": os.path.basename(fx),
                    "index": index,
                    "name": case["name"],
                    "expect": want,
                    "got": got,
                    "status": "PASS" if ok else "FAIL",
                }
            )
    print(f"\nRESULT: {passed} passed, {failed} failed")
    out = os.environ.get("YARA_JSON")
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "engine": {"yara_python": getattr(yara, "__version__", "unknown"), "yara": getattr(yara, "YARA_VERSION", "unknown")},
                    "cases": records,
                },
                handle,
                indent=1,
            )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
