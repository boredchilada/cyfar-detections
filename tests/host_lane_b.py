"""Lane B harness: run a host script in a Kata container on the analysis host, against benign stand-in processes.

Lane A cannot reach checks that need live processes, the script's own absolute paths, or a "this is a host" test. Lane B
does: a Kata container is a small virtual machine with its own kernel, so planted files at absolute paths and stand-in
processes stay inside it and are destroyed with it. The container has no network, every capability dropped,
no-new-privileges, and the script under test comes from a read-only mount. It runs as root.

Stand-in processes are copies of the image's own `sleep` binary under the name a check looks for (`exec -a` sets the
argument 0, a case may also set environment variables, and a case may delete the file so the process shows a deleted
executable). Nothing planted is ever run, and no sample is involved.

A case file (tests/host/cases/<slug>.yml) marks a case `lane: B` and may use, besides the Lane A fields:
  abs_files   {absolute path: text}   written into the container at that path
  abs_dirs    [absolute path]         empty directories
  abs_modes   {absolute path: octal}      mode of an abs_files or abs_dirs entry (default 644 and 755)
  processes   [{comm, argv0, env, deleted}]   stand-ins started before the script, killed after it
  dockerenv   absent (default) | present      the /.dockerenv file Docker creates; the TDGate script refuses to run when it exists
A file-level `pid2_stand_in: true` makes the first process of the container a stand-in named kthreadd, so PID 2 reads
`kthreadd` the way it does on a host; a case may set `pid2_stand_in: false` to run without it (the script's "PID 2 is
not kthreadd" refusal). Docker cannot give a Kata container the VM's own PID namespace, so the stand-in is how a script's
"host PID namespace" test is satisfied. A case may set `user: "65534:65534"` to run as that user. Cases are grouped by
(user, pid2) and each group gets its own container. Before the script runs, every stand-in is checked (comm, argument 0,
environment, executable); a stand-in that is not what the case says makes the case fail with STANDIN-FAIL, never pass.

Environment: MATRIX_REMNUX_SSH (user@host) and MATRIX_REMNUX_WORK (a work folder on the host).
"""
import io
import os
import posixpath
import shlex
import subprocess
import tarfile

import host_lane_a as a

KATA_FLAGS = ["--runtime", "kata", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]

DRIVER = """\
#!/bin/bash
# The stand-in must be the first process this shell starts: it then gets PID 2.
if [ -f /work/pid2 ]; then ( echo kthreadd > /proc/self/comm; while :; do sleep 30; done ) & fi
printf '@@KERNEL %s\\n' "$(uname -r)"
for d in /work/cases/*/; do
  n=$(basename "$d")
  cd "$d" || continue
  bash "$d/cmd" >"$d/out" 2>"$d/err"
  rc=$?
  printf '@@CASE %s\\n@@RC %s\\n@@OUT\\n' "$n" "$rc"
  cat "$d/out"
  printf '@@ERR\\n'
  cat "$d/err"
  printf '@@END\\n'
done
"""


def abs_plan(case):
    """[(absolute path, 'file' or 'dir', octal mode)] for a case, directories first."""
    modes = case.get("abs_modes") or {}
    plan = [(p, "dir", str(modes.get(p, "755"))) for p in case.get("abs_dirs") or []]
    plan += [(p, "file", str(modes.get(p, "644"))) for p in (case.get("abs_files") or {})]
    return plan


def case_command(script, case, index, root):
    """The bash text that sets one case up, runs the script and exits with the script's status."""
    lines = []
    if case.get("dockerenv", "absent") == "absent":
        lines.append("rm -f /.dockerenv /run/.containerenv")
    else:
        lines.append(": > /.dockerenv")
    lines.append(f"mkdir -p /work/stand/{index:03d}")
    for n, (path, kind, mode) in enumerate(abs_plan(case)):
        src = f"/work/cases/{index:03d}/abs/{n}"
        if kind == "dir":
            lines.append(f"mkdir -p {shlex.quote(path)} && chmod {mode} {shlex.quote(path)}")
        else:
            lines.append(f"mkdir -p {shlex.quote(posixpath.dirname(path))} && cp {src} {shlex.quote(path)} && chmod {mode} {shlex.quote(path)}")
    deleted = []
    for k, proc in enumerate(case.get("processes") or []):
        path = f"/work/stand/{index:03d}/{proc['comm']}"
        envs = " ".join(f"{key}={shlex.quote(str(val))}" for key, val in (proc.get("env") or {}).items())
        argv0 = proc.get("argv0") or path
        lines.append(f"cp /bin/sleep {shlex.quote(path)}")
        lines.append(f"( {envs} exec -a {shlex.quote(argv0)} {shlex.quote(path)} 300 ) &")
        lines.append("pids=\"$pids $!\"")
        if proc.get("deleted"):
            deleted.append(path)
    if case.get("processes"):
        lines.append("sleep 0.5")
    for path in deleted:
        lines.append(f"rm -f {shlex.quote(path)}")
    for k, proc in enumerate(case.get("processes") or []):
        path = f"/work/stand/{index:03d}/{proc['comm']}"
        argv0 = proc.get("argv0") or path
        lines.append(f"set -- $pids; shift {k}; sp=$1")
        checks = [f'[ "$(cat /proc/$sp/comm 2>/dev/null)" = {shlex.quote(proc["comm"][:15])} ]',
                  f'[ "$(tr "\\0" "\\n" < /proc/$sp/cmdline 2>/dev/null | head -n1)" = {shlex.quote(argv0)} ]']
        for key, val in (proc.get("env") or {}).items():
            checks.append(f'tr "\\0" "\\n" < /proc/$sp/environ 2>/dev/null | grep -Fxq {shlex.quote(f"{key}={val}")}')
        exe = '[ "$(readlink /proc/$sp/exe 2>/dev/null)" = ' + shlex.quote(path + " (deleted)" if proc.get("deleted") else path) + " ]"
        checks.append(exe)
        lines.append(" && ".join(checks) + f' || {{ echo "STANDIN-FAIL: stand-in {proc["comm"]} is not running as the case says" >&2; exit 97; }}')
    args = [x.replace("{root}", f"/work/{root}") for x in case.get("args", [])]
    env = " ".join(f"{k}={shlex.quote(v.replace('{root}', f'/work/{root}'))}" for k, v in (case.get("env") or {}).items())
    lines.append(" ".join(([env] if env else []) + ["sh", shlex.quote(f"/repo/host/{script}")] + [shlex.quote(x) for x in args]))
    lines.append("rc=$?")
    lines.append("[ -z \"$pids\" ] || { kill $pids 2>/dev/null; wait $pids 2>/dev/null; }")
    for path, kind, mode in reversed(abs_plan(case)):  # leave nothing behind for the next case
        lines.append(f"chmod 755 {shlex.quote(path)} 2>/dev/null; rm -rf {shlex.quote(path)}")
    lines.append("exit $rc")
    return "pids=\n" + "\n".join(lines) + "\n"


def build_archive(doc, cases, indices, pid2=False):
    script = doc["script"]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for d in ("work", "work/cases"):
            a._add(tar, d, b"", 0o755, is_dir=True)
        a._add(tar, "work/driver.sh", DRIVER.encode(), 0o755)
        if pid2:
            a._add(tar, "work/pid2", b"", 0o644)
        for i in indices:
            case = cases[i]
            root = f"cases/{i:03d}/root"
            for d in (f"work/cases/{i:03d}", f"work/{root}"):
                a._add(tar, d, b"", 0o755, is_dir=True)
            for rel, data, mode in a.planted_files(case):
                parent = posixpath.dirname(rel)
                for k in range(1, len(parent.split("/")) + 1 if parent else 1):
                    sub = "/".join(parent.split("/")[:k]) if parent else ""
                    if sub:
                        try:
                            a._add(tar, f"work/{root}/{sub}", b"", 0o755, is_dir=True)
                        except Exception:
                            pass
                a._add(tar, f"work/{root}/{rel}", data, mode)
            a._add(tar, f"work/cases/{i:03d}/abs", b"", 0o755, is_dir=True)
            for n, (path, kind, mode) in enumerate(abs_plan(case)):
                if kind == "file":
                    a._add(tar, f"work/cases/{i:03d}/abs/{n}", case["abs_files"][path].encode("utf-8"), 0o644)
            a._add(tar, f"work/cases/{i:03d}/cmd", case_command(script, case, i, root).encode(), 0o644)
    return buffer.getvalue()


def _ssh(target, command, stdin=None, timeout=300):
    return subprocess.run(["ssh", *SSH_OPTS, target, command], input=stdin, capture_output=True, timeout=timeout)


def run_lane_b(repo_root, cases_path, timeout=600):
    """Run every `lane: B` case in `cases_path`. Return (engine info, list of result records)."""
    doc, cases = a.load_cases(cases_path)
    mine = [i for i, c in enumerate(cases) if a.lane_of(c) == "B"]
    engine = {"lane": "B", "runtime": "kata", "image": a.LANE_A_IMAGE, "flags": " ".join(KATA_FLAGS), "docker_exit": 0,
              "harness_stderr": ""}
    if not mine:
        return engine, []
    target = os.environ.get("MATRIX_REMNUX_SSH")
    work = os.environ.get("MATRIX_REMNUX_WORK")
    if not target or not work:
        engine["not_run"] = "Lane B not run: set MATRIX_REMNUX_SSH and MATRIX_REMNUX_WORK"
        return engine, [{"index": i, "name": cases[i]["name"], "status": "UNVERIFIED", "exit": None, "fired": False,
                         "detail": engine["not_run"]} for i in mine]
    script = doc["script"]
    local_script = os.path.join(repo_root, "host", script)
    remote = _ssh(target, f"mktemp -d {shlex.quote(work)}/matrix-hostb.XXXXXX").stdout.decode().strip()
    if not remote:
        raise SystemExit("Lane B: could not create a work folder on the analysis host")
    cid = None
    try:
        _ssh(target, f"mkdir -p {shlex.quote(remote)}/repo/host")
        subprocess.run(["scp", "-q", *SSH_OPTS, local_script, f"{target}:{remote}/repo/host/{script}"], check=True)
        parsed = {}
        groups = {}
        for i in mine:
            key = (str(cases[i].get("user", "")), bool(cases[i].get("pid2_stand_in", doc.get("pid2_stand_in", False))))
            groups.setdefault(key, []).append(i)
        for (user, pid2), group in sorted(groups.items()):
            user_flag = f" --user {shlex.quote(user)}" if user else ""
            create = _ssh(target, "docker create " + " ".join(shlex.quote(x) for x in KATA_FLAGS) + user_flag +
                          f" -v {shlex.quote(remote)}/repo:/repo:ro {shlex.quote(a.LANE_A_IMAGE)} bash /work/driver.sh")
            cid = create.stdout.decode().strip().splitlines()[-1] if create.stdout.strip() else None
            if not cid:
                engine["docker_exit"] = create.returncode or 1
                engine["harness_stderr"] = create.stderr.decode("utf-8", "replace")[-400:]
                raise RuntimeError("docker create failed")
            copied = _ssh(target, f"docker cp - {cid}:/", stdin=build_archive(doc, cases, group, pid2))
            if copied.returncode:
                engine["docker_exit"] = copied.returncode
                engine["harness_stderr"] = copied.stderr.decode("utf-8", "replace")[-400:]
                raise RuntimeError("docker cp failed")
            started = _ssh(target, f"docker start -a {cid}", timeout=timeout)
            text = started.stdout.decode("utf-8", "replace")
            for line in text.splitlines():
                if line.startswith("@@KERNEL "):
                    engine["guest_kernel"] = line.split(None, 1)[1]
            parsed.update(a.parse_output(text))
            if started.returncode:
                engine["docker_exit"] = started.returncode
                engine["harness_stderr"] = started.stderr.decode("utf-8", "replace")[-400:]
            _ssh(target, f"docker rm -f {cid}")
            cid = None
    except RuntimeError:
        parsed = {}
    finally:
        if cid:
            _ssh(target, f"docker rm -f {cid}")
        _ssh(target, f"rm -r {shlex.quote(remote)}")
    records = []
    for i in mine:
        got = parsed.get(i)
        status, detail = a.judge(cases[i], got)
        records.append({"index": i, "name": cases[i]["name"], "status": status, "exit": got["rc"] if got else None,
                        "fired": bool(got and got["rc"] == 1), "detail": detail})
    return engine, records


def main():
    import sys

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    engine, records = run_lane_b(repo_root, sys.argv[1])
    bad = 0
    for r in records:
        print(f"  [{r['status']}] {r['name']} -- {r['detail']}")
        bad += r["status"] != "PASS"
    print(f"\nRESULT: {len(records) - bad} passed, {bad} failed; guest kernel {engine.get('guest_kernel')}")
    if engine["docker_exit"]:
        print(engine["harness_stderr"])
    sys.exit(1 if bad or engine["docker_exit"] else 0)


if __name__ == "__main__":
    main()
