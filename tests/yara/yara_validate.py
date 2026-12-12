"""YARA fixture runner for the TDGate script-loader rules.

Each case in tests/yara/fixtures/*.yml builds a byte string and lists the TDGate rule names that must match it
(an empty list means none may match). Rules are compiled from yara/tdgate*.yar. Needs yara-python and PyYAML.

  python3 tests/yara/yara_validate.py            # from the repository root

Case fields: name, expect (list of rule names), content (text), optional encoding (utf-8 default, utf-16le adds a
BOM), optional base64_wrap (true wraps the content as "#!/bin/sh / echo '<base64>' | base64 -d | sh"),
optional crlf (true converts every LF to CRLF).
"""
import base64
import glob
import os
import sys

import yaml
import yara

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("RULES_ROOT", os.path.abspath(os.path.join(HERE, "..", "..")))


def build(case):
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


def main():
    files = {os.path.basename(p): p for p in sorted(glob.glob(os.path.join(ROOT, "yara", "tdgate*.yar")))}
    rules = yara.compile(filepaths=files)
    passed = failed = 0
    for fx in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.yml"))):
        for case in yaml.safe_load(open(fx, encoding="utf-8"))["cases"]:
            got = sorted(m.rule for m in rules.match(data=build(case)))
            want = sorted(case["expect"])
            ok = got == want
            print(f"  [{'PASS' if ok else 'FAIL'}] {case['name']} -- {got if got else 'no match'}")
            if not ok:
                print(f"         expected {want if want else 'no match'}")
            passed += ok
            failed += not ok
    print(f"\nRESULT: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
