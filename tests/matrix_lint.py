"""Repository lint for the test matrix. Everything here fails the run; warnings are listed.

What it checks, and what it does not:

  1. Magic bytes. No tracked file starts like an ELF, PE or Mach-O executable.
  2. Planted host files. Files planted by tests/host/cases/*.yml are text only and at most 16 KB.
  3. Sample paths. A `sample` or `sample_path` field may only point into the sample root (default /corpus/;
     set MATRIX_SAMPLE_ROOT where the corpus lives). The path is normalised first, so `..` cannot escape.
  4. 64-hex strings. In tests/matrix/ and tests/host/cases/ every 64-character hex string must also be a
     `sha256` value in a rule's meta. A line that assigns a sha256 value anywhere must match a rule's meta, be
     a pinned image digest or, outside those two folders, be listed in the baseline. In every other file a 64-character hex string must be a rule meta sha256, a
     `sha256:` image digest, or listed in tests/matrix/hex-baseline.txt, which holds the strings already in the
     repository (container IDs, ABI data, rule strings). A new one fails. Regenerate the baseline on purpose with
     `python tests/matrix_lint.py --write-hex-baseline` and review the diff.
  5. Private strings. check_naming.py's PRIVATE pattern, plus tracker IDs and internal product names, over the
     matrix files, the harness and the README.
  6. Fixture SIDs. A Suricata fixture whose SIDs are not in suricata/*.rules must say `unpublished: <reason>`.
  7. Fixture size. A fixture over 100 KB fails unless tests/matrix/oversize-baseline.txt lists it.
  8. Host capability table. tests/host/capabilities.yml lists every script in host/.
"""

import os
import posixpath
import re
import subprocess
import sys

import yaml

PRIVATE = re.compile(
    r"code\.cyfar\.ca|\b10\.\d+\.\d+\.\d+\b|\b192\.168\.\d+\.\d+\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b"
    r"|\bFW-\d+\b|\bTRACKER\b|\bFleet\b|\bevt-[0-9a-f]{6,}\b|\bevent[ _-]?id\s*[:=]\s*\S+"
)
HEX64 = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
ASSIGNED_SHA = re.compile(r"(?<!@)sha256\s*[:=]\s*[\"']?([0-9A-Fa-f]{64})")
MAGIC = {
    b"\x7fELF": "ELF",
    b"\xcf\xfa\xed\xfe": "Mach-O",
    b"\xce\xfa\xed\xfe": "Mach-O",
    b"\xfe\xed\xfa\xce": "Mach-O",
    b"\xfe\xed\xfa\xcf": "Mach-O",
    b"\xca\xfe\xba\xbe": "Mach-O universal or Java class",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", "output"}
PLANT_LIMIT = 16 * 1024
FIXTURE_LIMIT = 100 * 1024
SAMPLE_ROOT = posixpath.normpath(os.environ.get("MATRIX_SAMPLE_ROOT", "/corpus")).rstrip("/") + "/"
MATRIX_SCOPE = ("tests/matrix/", "tests/host/cases/")
PRIVATE_SCOPE = ("tests/matrix/", "tests/host/cases/", "tests/matrix_", "tests/host_lane_a.py", "tests/run_matrix.sh", "README.md",
                 "tests/remnux_sample_lane.sh", "tests/yara/remote_run.sh", "tests/yara/sample_lane.py", "tests/yara/goodware_build.py",
                 "tests/host_lane_a.py", "tests/host_lane_b.py")


def tracked_files(repo):
    out = subprocess.run(["git", "-C", repo, "ls-files", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True)
    if out.returncode == 0 and out.stdout.strip():
        return [p for p in out.stdout.splitlines() if os.path.isfile(os.path.join(repo, p))]
    found = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            rel = os.path.relpath(os.path.join(root, name), repo).replace(os.sep, "/")
            if rel != "tests/matrix/internal.local.yml":  # operator file: git-ignored, never part of the tree
                found.append(rel)
    return found


def read_text(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (UnicodeDecodeError, OSError):
        return None


def magic_of(path):
    try:
        with open(path, "rb") as handle:
            head = handle.read(4096)
    except OSError:
        return None  # run() reports the read error as a finding
    for sig, name in MAGIC.items():
        if head.startswith(sig):
            return name
    if head[:2] == b"MZ" and len(head) >= 0x40:
        offset = int.from_bytes(head[0x3C:0x40], "little")
        if offset + 4 <= len(head) and head[offset:offset + 4] == b"PE\0\0":
            return "PE"
    return None


def rule_hashes(repo, files):
    hashes = set()
    for rel in files:
        if rel.startswith("yara/") and rel.endswith(".yar"):
            text = read_text(os.path.join(repo, rel)) or ""
            hashes |= {h.lower() for h in re.findall(r"sha256\s*=\s*\"([0-9a-fA-F]{64})\"", text)}
    return hashes


def planted_sizes(doc):
    base = doc.get("wp_base") or {}
    for part in (base, *(doc.get("cases") or [])):
        for key in ("files", "abs_files", "gz", "bz2", "gz_truncated"):
            for rel, text in (part.get(key) or {}).items():
                yield rel, len(str(text).encode("utf-8")), str(text).encode("utf-8")[:4]


def walk_sample_fields(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("sample", "sample_path"):
                found.append(str(value))
            walk_sample_fields(value, found)
    elif isinstance(node, list):
        for value in node:
            walk_sample_fields(value, found)


HEX_BASELINE = "tests/matrix/hex-baseline.txt"
GOODWARE_LOCK = "tests/yara/goodware.lock"  # third-party archive and tree hashes; checked by lock_errors below
DIGEST_PREFIX = re.compile(r"sha256:$")


def stray_hex(text, known):
    """64-hex strings in a text that are not rule meta hashes or `sha256:<hex>` image digests."""
    found = set()
    for match in HEX64.finditer(text):
        value = match.group(0).lower()
        if value in known or DIGEST_PREFIX.search(text[max(0, match.start() - 7):match.start()]):
            continue
        found.add(value)
    return found


EXIT_LINE = re.compile(r"(?:^|[;{&|]\s*|\s)exit\s+([0-9]+)\s*(?:[;}]|$)")


def exit_sites(script_text):
    """[(line number, exit code)] for every `exit N` statement of a shell script (comments and strings skipped)."""
    sites = []
    for number, line in enumerate(script_text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        code = re.sub(r'"[^"]*"|\'[^\']*\'', '""', line)  # strings first: "$#" and "exit $3" are not statements
        code = code.replace("$#", "").split("#", 1)[0]
        match = EXIT_LINE.search(code)
        if match:
            sites.append((number, int(match.group(1))))
    return sites


def exit_path_errors(rel, doc, script_text):
    """Every `exit N` line of a covered host script is reached by a case (`exits: [line]`, with `expect.exit` equal to N)
    or listed under `unverified:` as `exit@<line>: <reason>`."""
    errors = []
    sites = dict(exit_sites(script_text))
    reached = {}
    claims = {}  # line -> set of output needles of the cases that claim it
    for case in doc.get("cases") or []:
        expect = case.get("expect") or {}
        for line in case.get("exits") or []:
            if line not in sites:
                errors.append(f"{rel}: case {case.get('name')!r} lists exits: {line}, which is not an exit line of {doc.get('script')}")
            elif expect.get("exit") != sites[line]:
                errors.append(f"{rel}: case {case.get('name')!r} lists exit line {line} (exit {sites[line]}) but expects exit "
                              f"{expect.get('exit')}")
            else:
                reached[line] = case.get("name")
                claims.setdefault(line, []).append(frozenset([("out", n) for n in expect.get("stdout") or []] +
                                                              [("err", n) for n in expect.get("stderr") or []]))
    # A case can only prove the line it reaches when its expected output separates it from the other lines that end in
    # the same exit code. Lines whose cases cannot be told apart must be listed together as `exit@a,b,c: <reason>`.
    for a, b in ((x, y) for x in claims for y in claims if x < y and sites[x] == sites[y]):
        for ca in claims[a]:
            for cb in claims[b]:
                if ca <= cb or cb <= ca:
                    errors.append(f"{rel}: exit lines {a} and {b} (both exit {sites[a]}) are claimed by cases whose expected output cannot "
                                  f"tell them apart; give the cases distinguishing stdout or stderr text, or drop the claims and list "
                                  f"the lines together as 'exit@{a},{b}: <reason>'")
    listed = set()
    for entry in doc.get("unverified") or []:
        m = re.match(r"exit@(\d+(?:,\d+)*):\s*\S", str(entry))
        if m:
            listed |= {int(x) for x in m.group(1).split(",")}
    for line, code in sorted(sites.items()):
        if line not in reached and line not in listed:
            errors.append(f"{rel}: {doc.get('script')} line {line} (exit {code}) is neither reached by a case (exits: [{line}]) "
                          f"nor listed under unverified: as 'exit@{line}: <reason>'")
        if line in reached and line in listed:
            errors.append(f"{rel}: exit line {line} is both reached by a case and listed as unverified")
    return errors


def lock_errors(text):
    """Structure of tests/yara/goodware.lock: https sources, hex digests, and no other 64-hex string."""
    import json

    try:
        doc = json.loads(text)
    except ValueError as exc:
        return [f"{GOODWARE_LOCK}: not valid JSON ({exc})"]
    errors = []
    for src in doc.get("sources", []):
        name = src.get("id", "?")
        for field in ("id", "format", "name", "version", "url", "archive_sha256", "tree_sha256", "files"):
            if field not in src:
                errors.append(f"{GOODWARE_LOCK}: source {name} has no {field}")
        if not str(src.get("url", "")).startswith("https://"):
            errors.append(f"{GOODWARE_LOCK}: source {name} url is not https")
        for field in ("archive_sha256", "tree_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(src.get(field, ""))):
                errors.append(f"{GOODWARE_LOCK}: source {name} {field} is not a sha256")
    if len(HEX64.findall(text)) != 2 * len(doc.get("sources", [])):
        errors.append(f"{GOODWARE_LOCK}: holds a 64-hex string that is not an archive or tree digest of a source")
    return errors


def read_hex_baseline(repo):
    text = read_text(os.path.join(repo, HEX_BASELINE)) or ""
    return {line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith("#")}


def write_hex_baseline(repo):
    files = tracked_files(repo)
    known = rule_hashes(repo, files)
    found = set()
    for rel in files:
        if rel in (HEX_BASELINE, GOODWARE_LOCK) or magic_of(os.path.join(repo, rel)):
            continue
        text = read_text(os.path.join(repo, rel))
        if text:
            found |= stray_hex(text, known)
    with open(os.path.join(repo, HEX_BASELINE), "w", encoding="utf-8", newline="\n") as handle:
        handle.write("# 64-hex strings already in the repository. A new one anywhere else fails the lint.\n")
        handle.write("\n".join(sorted(found)) + "\n")
    return len(found)


def run(repo):
    errors, warnings = [], []
    files = tracked_files(repo)
    known = rule_hashes(repo, files)
    hex_baseline = read_hex_baseline(repo)

    baseline = set()
    base_path = os.path.join(repo, "tests", "matrix", "oversize-baseline.txt")
    text = read_text(base_path)
    if text:
        baseline = {line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")}

    published = set()
    for rel in files:
        if rel.startswith("suricata/") and rel.endswith(".rules"):
            published |= set(re.findall(r"sid:(\d+)", read_text(os.path.join(repo, rel)) or ""))

    for rel in files:
        full = os.path.join(repo, rel)
        try:
            with open(full, "rb") as handle:
                handle.read(1)
        except OSError as exc:
            errors.append(f"{rel}: cannot read the file ({exc.strerror or exc}); security software may have blocked it")
            continue
        kind = magic_of(full)
        if kind:
            errors.append(f"{rel}: starts with {kind} executable magic")
        size = os.path.getsize(full)
        if re.match(r"^tests/(fixtures|yara/fixtures|sigma/fixtures)/", rel) and size > FIXTURE_LIMIT:
            if rel in baseline:
                warnings.append(f"{rel}: {size // 1024} KB fixture (listed in the oversize baseline)")
            else:
                errors.append(f"{rel}: fixture is {size // 1024} KB, over the 100 KB limit; shrink it or use body_pad")
        text = read_text(full)
        if text is None:
            continue
        in_matrix = rel.startswith(MATRIX_SCOPE)
        if in_matrix or rel.startswith("tests/yara/fixtures/"):
            if rel.endswith(".yml"):
                found = []
                walk_sample_fields(yaml.safe_load(text), found)
                for value in found:
                    if not posixpath.normpath(value).startswith(SAMPLE_ROOT):
                        errors.append(f"{rel}: sample path {value!r} is outside {SAMPLE_ROOT}")
        if rel == GOODWARE_LOCK:
            errors.extend(lock_errors(text))
        elif in_matrix and rel != HEX_BASELINE:
            for match in HEX64.finditer(text):
                if match.group(0).lower() not in known:
                    errors.append(f"{rel}: 64-hex string that is not a rule meta sha256: {match.group(0)[:16]}...")
        elif rel != HEX_BASELINE:
            for value in sorted(stray_hex(text, known) - hex_baseline):
                errors.append(f"{rel}: new 64-hex string {value[:16]}... (not a rule meta sha256 or image digest, "
                              f"not in {HEX_BASELINE})")
        for match in ASSIGNED_SHA.finditer(text):
            digest = match.group(1).lower()
            if digest not in known and digest not in hex_baseline and not rel.startswith("yara/"):
                errors.append(f"{rel}: sha256 value {digest[:16]}... is not in any rule meta")
        if rel.startswith(PRIVATE_SCOPE):
            for number, line in enumerate(text.splitlines(), 1):
                hit = PRIVATE.search(line)
                if hit:
                    errors.append(f"{rel}:{number}: private or internal string {hit.group(0)!r}")
        if rel.startswith("tests/host/cases/") and rel.endswith(".yml"):
            doc = yaml.safe_load(text) or {}
            script_path = os.path.join(repo, "host", str(doc.get("script", "")))
            if doc.get("script") and os.path.exists(script_path):
                errors.extend(exit_path_errors(rel, doc, read_text(script_path) or ""))
            for plant, length, head in planted_sizes(doc):
                if length > PLANT_LIMIT:
                    errors.append(f"{rel}: planted file {plant} is {length} bytes, over the 16 KB limit")
                kind = MAGIC.get(head) or ("PE" if head[:2] == b"MZ" else None)
                if kind:
                    errors.append(f"{rel}: planted file {plant} starts with {kind} executable magic")
        if rel.startswith("tests/fixtures/") and rel.endswith((".yaml", ".yml")):
            doc = yaml.safe_load(text) or {}
            sids = re.findall(r"sid:(\d+)", doc.get("rule", "") or "")
            missing = [s for s in sids if s not in published]
            if missing and not doc.get("unpublished"):
                errors.append(f"{rel}: SIDs {missing} are not in suricata/*.rules; mark the fixture `unpublished: <reason>` or remove it")
            if doc.get("unpublished") and not missing and sids:
                errors.append(f"{rel}: marked unpublished but its SIDs are published")

    caps_path = os.path.join(repo, "tests", "host", "capabilities.yml")
    host_dir = os.path.join(repo, "host")
    if os.path.isdir(host_dir):
        listed = set()
        if os.path.exists(caps_path):
            listed = {row["script"] for row in (yaml.safe_load(read_text(caps_path)) or {}).get("scripts", [])}
        for name in sorted(os.listdir(host_dir)):
            if os.path.isfile(os.path.join(host_dir, name)) and name not in listed:
                errors.append(f"tests/host/capabilities.yml: no row for host/{name}")
        for name in sorted(listed):
            if not os.path.exists(os.path.join(host_dir, name)):
                errors.append(f"tests/host/capabilities.yml: row for {name} but host/{name} does not exist")

    summary = {"files_scanned": len(files), "rule_meta_hashes": len(known)}
    return {"errors": errors, "warnings": warnings, "summary": summary}


if __name__ == "__main__":
    if "--write-hex-baseline" in sys.argv:
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        print(f"{write_hex_baseline(root)} strings written to {HEX_BASELINE}")
    else:
        result = run(os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
        for e in result["errors"]:
            print("FAIL  " + e)
        print(f"{len(result['errors'])} error(s), {len(result['warnings'])} warning(s)")
        sys.exit(1 if result["errors"] else 0)
