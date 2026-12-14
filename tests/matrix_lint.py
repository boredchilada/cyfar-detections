"""Repository lint for the test matrix. Everything here fails the run; warnings are listed.

What it checks, and what it does not:

  1. Magic bytes. No tracked file starts like an ELF, PE or Mach-O executable.
  2. Planted host files. Files planted by tests/host/cases/*.yml are text only and at most 16 KB.
  3. Sample paths. A `sample` or `sample_path` field may only point into /mnt/storage/corpus/.
  4. 64-hex strings. In tests/matrix/ and tests/host/cases/ every 64-character hex string must also be a
     `sha256` value in a rule's meta. Elsewhere, a line that assigns a sha256 value must match a rule's meta or be
     a pinned image digest. Hex payloads in older fixtures (container IDs, ABI data, rule strings) are not
     sample hashes and are out of scope.
  5. Private strings. check_naming.py's PRIVATE pattern, plus tracker IDs and internal product names, over the
     matrix files, the harness and the README.
  6. Fixture SIDs. A Suricata fixture whose SIDs are not in suricata/*.rules must say `unpublished: <reason>`.
  7. Fixture size. A fixture over 100 KB fails unless tests/matrix/oversize-baseline.txt lists it.
  8. Host capability table. tests/host/capabilities.yml lists every script in host/.
"""

import os
import re
import subprocess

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
SAMPLE_ROOT = "/mnt/storage/corpus/"
MATRIX_SCOPE = ("tests/matrix/", "tests/host/cases/")
PRIVATE_SCOPE = ("tests/matrix/", "tests/host/cases/", "tests/matrix_", "tests/host_lane_a.py", "tests/run_matrix.sh", "README.md")


def tracked_files(repo):
    out = subprocess.run(["git", "-C", repo, "ls-files", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True)
    if out.returncode == 0 and out.stdout.strip():
        return [p for p in out.stdout.splitlines() if os.path.isfile(os.path.join(repo, p))]
    found = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            found.append(os.path.relpath(os.path.join(root, name), repo).replace(os.sep, "/"))
    return found


def read_text(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (UnicodeDecodeError, OSError):
        return None


def magic_of(path):
    with open(path, "rb") as handle:
        head = handle.read(4096)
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
        for key in ("files", "gz", "bz2"):
            for rel, text in (part.get(key) or {}).items():
                yield rel, len(str(text).encode("utf-8"))


def walk_sample_fields(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("sample", "sample_path"):
                found.append(str(value))
            walk_sample_fields(value, found)
    elif isinstance(node, list):
        for value in node:
            walk_sample_fields(value, found)


def run(repo):
    errors, warnings = [], []
    files = tracked_files(repo)
    known = rule_hashes(repo, files)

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
                    if not value.startswith(SAMPLE_ROOT):
                        errors.append(f"{rel}: sample path {value!r} is outside {SAMPLE_ROOT}")
        if in_matrix:
            for match in HEX64.finditer(text):
                if match.group(0).lower() not in known:
                    errors.append(f"{rel}: 64-hex string that is not a rule meta sha256: {match.group(0)[:16]}...")
        for match in ASSIGNED_SHA.finditer(text):
            digest = match.group(1).lower()
            if digest not in known and not rel.startswith("yara/"):
                errors.append(f"{rel}: sha256 value {digest[:16]}... is not in any rule meta")
        if rel.startswith(PRIVATE_SCOPE):
            for number, line in enumerate(text.splitlines(), 1):
                hit = PRIVATE.search(line)
                if hit:
                    errors.append(f"{rel}:{number}: private or internal string {hit.group(0)!r}")
        if rel.startswith("tests/host/cases/") and rel.endswith(".yml"):
            doc = yaml.safe_load(text) or {}
            for plant, length in planted_sizes(doc):
                if length > PLANT_LIMIT:
                    errors.append(f"{rel}: planted file {plant} is {length} bytes, over the 16 KB limit")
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
