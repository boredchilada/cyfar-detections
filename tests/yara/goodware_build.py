#!/usr/bin/env python3
"""Build and verify the YARA goodware corpus from tests/yara/goodware.lock. Runs on the analysis host (Python 3
standard library only); the corpus is never committed. Goodware is third-party software from its official release
location; nothing is executed.

  python3 goodware_build.py build  --root <folder>   # download what is missing, verify, extract
  python3 goodware_build.py verify --root <folder>   # check the stored files against the lock
  python3 goodware_build.py pin <sources.json> > goodware.lock       # first build: download, hash, write the lock

The lock (JSON, which is valid YAML) lists, per source: id, format, name, version, url, archive_sha256 (the download),
tree_sha256 (sha256 over the sorted '<path>\\0<file sha256>\\n' lines of the extracted regular files) and files.
The lane compares tree_sha256 and files on every run. Limits: 1.5 GB and 40,000 files in total.
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = os.path.join(HERE, "goodware.lock")
MAX_BYTES = int(1.5 * 1024 ** 3)
MAX_FILES = 40000


def sha256_stream(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tree_digest(root):
    lines, count, size = [], 0, 0
    for dp, dn, fn in os.walk(root):
        for name in fn:
            path = os.path.join(dp, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            lines.append(f"{rel}\0{sha256_stream(path)}\n")
            count += 1
            size += os.path.getsize(path)
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest(), count, size


def safe_target(root, name):
    target = os.path.realpath(os.path.join(root, name))
    if not target.startswith(os.path.realpath(root) + os.sep):
        raise SystemExit(f"archive member escapes the target folder: {name!r}")
    return target


def extract(archive, root):
    """Extract regular files only (no links, no devices), without execute bits."""
    os.makedirs(root)
    total = 0
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                total += info.file_size
                if total > MAX_BYTES:
                    raise SystemExit("archive expands past the size limit")
                target = safe_target(root, info.filename)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with z.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    else:
        with tarfile.open(archive) as t:
            for member in t:
                if not member.isreg():
                    continue
                total += member.size
                if total > MAX_BYTES:
                    raise SystemExit("archive expands past the size limit")
                target = safe_target(root, member.name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with t.extractfile(member) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    for dp, dn, fn in os.walk(root):
        for name in fn:
            os.chmod(os.path.join(dp, name), 0o644)
        for name in dn:
            os.chmod(os.path.join(dp, name), 0o755)


def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "cyfar-goodware-build/1"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)
    return sha256_stream(dest)


def load_lock():
    with open(LOCK, encoding="utf-8") as handle:
        return json.load(handle)


def arg_root(argv):
    if "--root" not in argv:
        sys.exit("--root <goodware folder> is required")
    return argv[argv.index("--root") + 1]


def cmd_pin(spec_path):
    sources = json.load(open(spec_path))["sources"]
    out = []
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "goodware-pin")
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    for src in sources:
        archive = os.path.join(tmp, src["id"] + ".archive")
        archive_sha = download(src["url"], archive)
        root = os.path.join(tmp, src["id"])
        extract(archive, root)
        digest, count, size = tree_digest(root)
        out.append({**src, "archive_sha256": archive_sha, "tree_sha256": digest, "files": count, "bytes": size})
        print(f"pinned {src['id']}: {count} files, {size} bytes", file=sys.stderr)
    if sum(s["files"] for s in out) > MAX_FILES or sum(s["bytes"] for s in out) > MAX_BYTES:
        raise SystemExit("the corpus would be over its limit (1.5 GB, 40,000 files); largest sources: " +
                         ", ".join(s["id"] for s in sorted(out, key=lambda s: -s["bytes"])[:3]))
    shutil.rmtree(tmp, ignore_errors=True)
    json.dump({"version": 1, "sources": out}, sys.stdout, indent=1)
    print()


def cmd_build(root_dir):
    lock = load_lock()
    os.makedirs(root_dir, exist_ok=True)
    for src in lock["sources"]:
        root = os.path.join(root_dir, src["id"])
        if os.path.isdir(root):
            digest, count, _ = tree_digest(root)
            if digest == src["tree_sha256"] and count == src["files"]:
                print(f"ok      {src['id']}")
                continue
            raise SystemExit(f"{src['id']}: stored files do not match the lock; remove the folder to rebuild it")
        archive = os.path.join(root_dir, "." + src["id"] + ".download")
        sha = download(src["url"], archive)
        if sha != src["archive_sha256"]:
            os.remove(archive)
            raise SystemExit(f"{src['id']}: download hash {sha} does not match the lock")
        extract(archive, root)
        os.remove(archive)
        digest, count, _ = tree_digest(root)
        if digest != src["tree_sha256"] or count != src["files"]:
            raise SystemExit(f"{src['id']}: extracted files do not match the lock")
        print(f"built   {src['id']}")


def cmd_verify(root_dir):
    bad = 0
    for src in load_lock()["sources"]:
        root = os.path.join(root_dir, src["id"])
        if not os.path.isdir(root):
            print(f"missing {src['id']}")
            bad += 1
            continue
        digest, count, _ = tree_digest(root)
        good = digest == src["tree_sha256"] and count == src["files"]
        print(("ok      " if good else "MISMATCH ") + src["id"])
        bad += not good
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1] == "pin":
        cmd_pin(sys.argv[2])
    elif sys.argv[1] == "build":
        cmd_build(arg_root(sys.argv))
    elif sys.argv[1] == "verify":
        sys.exit(cmd_verify(arg_root(sys.argv)))
    else:
        sys.exit(__doc__)
