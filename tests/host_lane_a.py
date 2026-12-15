"""Lane A harness: run a host script against planted text files in a locked-down container.

The container runs as root with every capability dropped, no network, a read-only
root filesystem, the repository mounted read-only, and a tmpfs work directory.
Root is needed because some host scripts exit 2 unless uid is 0; with all
capabilities dropped it cannot touch anything outside the tmpfs. The planted tree
is streamed in as a tar archive and never leaves the container; planted files
are text markers, empty files and names, and are never executed by the harness.

A case file (tests/host/cases/<slug>.yml) lists cases; see the header of the
cogni file for the fields. Results come back as one record per case:
{index, name, status, exit, fired, detail}. A case fires when the script exits 1.
"""

import bz2
import gzip
import io
import os
import posixpath
import shlex
import subprocess
import tarfile

import yaml

# debian:stable-slim (13.x), pinned by digest.
LANE_A_IMAGE = "debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab"
DOCKER_FLAGS = [
    "--rm", "-i",
    "--network", "none",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--read-only",
    "--tmpfs", "/work:rw,size=64m,mode=1777",
    "--tmpfs", "/tmp:rw,size=16m",
]

DRIVER = """\
#!/bin/sh
for d in /work/cases/*/; do
  n=$(basename "$d")
  cd "$d" || continue
  sh "$d/cmd" >"$d/out" 2>"$d/err"
  rc=$?
  printf '@@CASE %s\\n@@RC %s\\n@@OUT\\n' "$n" "$rc"
  cat "$d/out"
  printf '@@ERR\\n'
  cat "$d/err"
  printf '@@END\\n'
done
"""


def load_cases(path):
    """Return (doc, cases) with the shared wp_base merged into cases that ask for it."""
    with open(path, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle)
    base = doc.get("wp_base") or {}
    cases = []
    for case in doc["cases"]:
        case = dict(case)
        if case.get("wp_base"):
            files = dict(base.get("files", {}))
            files.update(case.get("files", {}))
            case["files"] = files
            case["dirs"] = sorted(set(base.get("dirs", [])) | set(case.get("dirs", [])))
        cases.append(case)
    return doc, cases


def _add(tar, name, data, mode=0o644, is_dir=False):
    info = tarfile.TarInfo(name)
    info.mode = mode
    info.uid = info.gid = 0
    info.mtime = 0
    if is_dir:
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def planted_files(case):
    """Yield (relative path, bytes, mode) for every file a case plants."""
    modes = case.get("modes", {})
    for rel, text in case.get("files", {}).items():
        yield rel, text.encode("utf-8"), int(str(modes.get(rel, "644")), 8)
    for rel, text in case.get("gz", {}).items():
        yield rel, gzip.compress(text.encode("utf-8"), mtime=0), int(str(modes.get(rel, "644")), 8)
    for rel, text in case.get("bz2", {}).items():
        yield rel, bz2.compress(text.encode("utf-8")), int(str(modes.get(rel, "644")), 8)
    for rel, text in case.get("gz_truncated", {}).items():
        yield rel, gzip.compress(text.encode("utf-8"), mtime=0)[:-6], int(str(modes.get(rel, "644")), 8)


def dir_mode(case, sub, explicit):
    """Directory mode: 0755 unless the case lists the directory in `modes` (octal string)."""
    if explicit and sub in case.get("modes", {}):
        return int(str(case["modes"][sub]), 8)
    return 0o755


def lane_of(case):
    return case.get("lane", "A")


def build_archive(script, cases, indices=None):
    """Tar of the cases to run. `indices` are the positions in the case file (kept so results map back)."""
    indices = list(range(len(cases))) if indices is None else indices
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        _add(tar, "driver.sh", DRIVER.encode(), 0o755)
        for i, case in zip(indices, (cases[k] for k in indices)):
            root = f"cases/{i:03d}/root"
            for d in ("cases", f"cases/{i:03d}", root):
                try:
                    _add(tar, d, b"", 0o755, is_dir=True)
                except Exception:
                    pass
            made = set()
            for d in case.get("dirs", []):
                parts = d.strip("/").split("/")
                for k in range(1, len(parts) + 1):
                    sub = "/".join(parts[:k])
                    if sub not in made:
                        made.add(sub)
                        _add(tar, f"{root}/{sub}", b"", dir_mode(case, sub, k == len(parts)), is_dir=True)
            for rel, data, mode in planted_files(case):
                parent = posixpath.dirname(rel)
                parts = parent.split("/") if parent else []
                for k in range(1, len(parts) + 1):
                    sub = "/".join(parts[:k])
                    if sub not in made:
                        made.add(sub)
                        _add(tar, f"{root}/{sub}", b"", 0o755, is_dir=True)
                _add(tar, f"{root}/{rel}", data, mode)
            args = [a.replace("{root}", f"/work/{root}") for a in case.get("args", [])]
            env = " ".join(f"{k}={shlex.quote(v.replace('{root}', f'/work/{root}'))}" for k, v in (case.get("env") or {}).items())
            cmd = " ".join(([env] if env else []) + ["sh", shlex.quote(f"/repo/host/{script}")] + [shlex.quote(a) for a in args]) + "\n"
            _add(tar, f"cases/{i:03d}/cmd", cmd.encode(), 0o644)
    return buffer.getvalue()


def parse_output(text):
    results = {}
    current = None
    section = None
    for line in text.splitlines(keepends=True):
        if line.startswith("@@CASE "):
            current = {"out": [], "err": [], "rc": None}
            results[int(line.split()[1])] = current
            section = None
        elif current is None:
            continue
        elif line.startswith("@@RC "):
            current["rc"] = int(line.split()[1])
        elif line.startswith("@@OUT"):
            section = "out"
        elif line.startswith("@@ERR"):
            section = "err"
        elif line.startswith("@@END"):
            section = None
        elif section:
            current[section].append(line)
    return {k: {"rc": v["rc"], "out": "".join(v["out"]), "err": "".join(v["err"])} for k, v in results.items()}


def judge(case, got):
    """Return (status, detail) for one case against its expectation."""
    expect = case.get("expect", {})
    problems = []
    if got is None:
        return "FAIL", "no result returned for this case"
    if got["rc"] != expect.get("exit"):
        problems.append(f"exit {got['rc']}, wanted {expect.get('exit')}")
    for needle in expect.get("stdout", []):
        if needle not in got["out"]:
            problems.append(f"stdout lacks {needle!r}")
    for needle in expect.get("stderr", []):
        if needle not in got["err"]:
            problems.append(f"stderr lacks {needle!r}")
    for needle in expect.get("stdout_absent", []):
        if needle in got["out"]:
            problems.append(f"stdout has {needle!r}")
    if problems:
        seen = " ".join((got["out"] + " | " + got["err"]).split())[:240]
        return "FAIL", "; ".join(problems) + f" [output: {seen}]"
    return "PASS", f"exit {got['rc']} as expected"


def run_lane_a(repo_root, cases_path, timeout=300):
    """Run every case in `cases_path`. Return (engine info, list of result records)."""
    doc, cases = load_cases(cases_path)
    script = doc["script"]
    mine = [i for i, c in enumerate(cases) if lane_of(c) == "A"]
    if not mine:
        return {"lane": "A", "docker_exit": 0, "harness_stderr": "", "image": LANE_A_IMAGE, "flags": " ".join(DOCKER_FLAGS)}, []
    repo = os.path.abspath(repo_root).replace("\\", "/")
    parsed, stderr, docker_exit = {}, "", 0
    # One container per user: a case with `user: "65534:65534"` runs as that user, every other case as root.
    for user in sorted({str(cases[i].get("user", "")) for i in mine}):
        group = [i for i in mine if str(cases[i].get("user", "")) == user]
        command = ["docker", "run"] + DOCKER_FLAGS + (["--user", user] if user else []) + [
            "-v", f"{repo}:/repo:ro", LANE_A_IMAGE, "sh", "-c", "tar -x --no-same-owner -C /work && sh /work/driver.sh"]
        proc = subprocess.run(command, input=build_archive(script, cases, group), capture_output=True, timeout=timeout)
        parsed.update(parse_output(proc.stdout.decode("utf-8", "replace")))
        if proc.returncode:
            docker_exit = proc.returncode
            stderr = proc.stderr.decode("utf-8", "replace")[-400:]
    records = []
    for i in mine:
        case = cases[i]
        status, detail = judge(case, parsed.get(i))
        got = parsed.get(i)
        records.append(
            {
                "index": i,
                "name": case["name"],
                "status": status,
                "exit": got["rc"] if got else None,
                "fired": bool(got and got["rc"] == 1),
                "detail": detail,
            }
        )
    engine = {
        "lane": "A",
        "image": LANE_A_IMAGE,
        "flags": " ".join(DOCKER_FLAGS),
        "harness_stderr": stderr,
        "docker_exit": docker_exit,
    }
    return engine, records


def main():
    import sys

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    path = sys.argv[1]
    engine, records = run_lane_a(repo_root, path)
    bad = 0
    for r in records:
        print(f"  [{r['status']}] {r['name']} -- {r['detail']}")
        bad += r["status"] != "PASS"
    print(f"\nRESULT: {len(records) - bad} passed, {bad} failed")
    if engine["docker_exit"]:
        print(engine["harness_stderr"])
    sys.exit(1 if bad or engine["docker_exit"] else 0)


if __name__ == "__main__":
    main()
