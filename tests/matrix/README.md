# Test matrix

The definition of the four classes, the pass bar and the statuses is in the [repository README](../../README.md#test-matrix). This page covers the files and the commands.

## Files

| File | Holds |
|---|---|
| `tests/matrix/<engagement>.yml` | Rule-level facts: what each rule does on look-alike input, and an optional public `validation_note`. `TEMPLATE.yml` shows the fields. |
| Case files | The cases themselves: `tests/fixtures/*.yaml` (Suricata), `tests/yara/fixtures/*.yml`, `tests/sigma/fixtures/*.yml`, `tests/host/cases/<engagement>.yml`. Labels go on the cases. |
| `tests/host/capabilities.yml` | What each script in `host/` needs and which test lane covers it. |
| `tests/matrix/oversize-baseline.txt` | Fixtures that were over 100 KB when the size limit began. New oversize fixtures fail the lint. |
| `tests/matrix/internal.local.yml` | Git-ignored. Operator notes and approvals. Never committed. |
| `tests/output/<run-id>/matrix-receipt.json` | Git-ignored. One receipt per run; the newest 20 are kept. |

An engagement is the set of rule files with the same slug: `suricata/<slug>.rules`, `yara/<slug>.yar`, `sigma/<slug>*.yml` and `host/<slug>.sh`.

## Commands

```
bash tests/run_matrix.sh --post <slug>              # one engagement; fails on FAIL, INVALID, MISSING
bash tests/run_matrix.sh                            # every engagement; fails on FAIL and INVALID, lists the rest
bash tests/run_matrix.sh --ci --changed origin/main..HEAD
bash tests/run_matrix.sh --release --post <slug>    # also fails on UNVERIFIED; needs a clean checkout
bash tests/run_matrix.sh --post <slug> --formats suricata,sigma
bash tests/matrix/install-hooks.sh                  # pre-push hook for this clone
```

Modes: `--ci` fails on `FAIL` and `INVALID`, and also on `MISSING` for an engagement that has a `tests/matrix/<slug>.yml` manifest; for an engagement without one it only lists `MISSING`. `--check` fails on `MISSING` for every engagement. `--release` also fails on `UNVERIFIED`, on any untracked or modified file, and on a rule with no `captured` or `derived` malicious case. The default is `--check` with `--post` and `--ci` without it. The repository lint runs every time, even when a push touches no engagement. Label problems fail `--check` and `--release` for every engagement. Under `--ci` they fail only for an engagement that has a manifest; for one without a manifest they are listed. Drift between a fixture's rule text and the published rule, a non-zero benign corpus result, and any lint finding fail in every mode.

The runner needs Docker and Python 3 with PyYAML. Exit code 0 means every selected engagement passed in the chosen mode.

The hook exports the commit being pushed into a temporary folder, finds the engagements the push changes, and runs `--ci` for them. A change to the runner, the Dockerfiles or the hook selects every engagement. `git push --no-verify` skips it.

After unpacking, the hook compares the export with the file list of the commit. A file that is missing or unreadable stops the hook, which names the file and blocks the push without running the matrix. Security software can remove or lock a test file in a temporary export (some fixtures contain strings that scanners flag). On a workstation with such software, set `MATRIX_EXPORT_DIR` to a folder the scanner excludes; the hook creates its export under that folder instead of the system temporary folder. The lint reports a file it cannot read as a finding.

The runner prints the wall-clock time of each lane and records it in the receipt (`lane_seconds`).

## Labels

Put these keys on a case. All are optional; a case with no `class` gets a default.

| Key | Meaning |
|---|---|
| `class` | `malicious`, `suspicious`, `benign` or `edge`. |
| `targets` | Rule ids the case counts for, such as `suricata:1000117001`, `yara:CYFAR_MALWARE_Name`, `sigma:<file stem>`, `host:<script>`. Each must be a rule the runner evaluated on the case: the SIDs in the Suricata fixture's `rule`, the Sigma fixture's `rule`, a rule in the YARA file, the host script. Default: the rules the case expects to fire. A quiet case on a single-rule Suricata fixture defaults to that rule. A quiet YARA case needs `targets`. |
| `provenance` | `captured`: the recorded bytes, unchanged. `derived`: built from a recorded request, a captured file or that file's own output, with identifiers replaced or content shortened. `synthetic`: written by the analyst. `unrecorded`: not known. |
| `near_miss` | On a benign case: what it shares with the rule. |
| `out_of_scope` | On a quiet edge or suspicious case: why the rule should not fire. A quiet case with this label does not count toward the class. |
| `covered_by` | On malicious input another rule owns: that rule's id. That rule must fire on the case in the engagement-wide run. A `covered_by` case never counts toward the malicious minimum. |

The runner also replays every Suricata and Sigma case against all rules of the engagement. A derived `benign` case on which another rule of the engagement fires is a finding; label it. Defaults: a targeted case that fires is `malicious` with provenance `unrecorded`. A targeted case that stays quiet is `benign`. A label that contradicts the expectation is reported as a finding: a `benign` case that fires, a `malicious` case that stays quiet, a quiet `edge` case with no `out_of_scope`.

A case that fires on look-alike input is `suspicious`. Set `scope: fire` for the rule in the manifest. A YARA case built from the rule's own strings is an `edge` case with `provenance: synthetic`. A YARA `malicious` result comes from the sample lane, not from a case (see below).

## Hooks and worktrees

`install-hooks.sh` sets `core.hooksPath` for the clone. In a git worktree that setting lives in the config shared by every worktree, and it points into the worktree's own git directory. Removing that worktree removes the hook for the others. Install from the main checkout.

## Host script cases

`tests/host/cases/<slug>.yml` plants text files in a temporary tree and runs the script on it inside a container. The container runs as root with all capabilities dropped, `--no-new-privileges`, no network, a read-only root filesystem and the repository mounted read-only. Planted files are text only, at most 16 KB, and are never executed.

```yaml
script: <slug>.sh
lane: A
cases:
  - name: kit marker in a plugin file
    class: malicious
    files: {"wp/wp-settings.php": "text", "wp/wp-content/plugins/x/x.php": "text"}
    dirs: [wp/wp-content/mu-plugins]       # empty directories
    gz: {"access.log.gz": "text"}          # stored gzip-compressed
    bz2: {"access.log.bz2": "text"}        # stored bzip2-compressed
    modes: {"wp/locked.php": "000"}        # octal file mode; root without CAP_DAC_OVERRIDE cannot read mode 000
    args: ["{root}/wp"]                    # {root} is the planted tree
    expect: {exit: 1, stdout: ["..."], stderr: ["..."], stdout_absent: ["..."]}
```

Exit 1 means the script found a marker and counts as firing. Exit 0 is quiet. Exit 2 is an error or a coverage gap; use it on an `edge` case with `out_of_scope`. Set `wp_base: true` to start from the shared clean WordPress tree in the file header.

Scripts that need a real host (running processes, host namespaces, a container engine, systemd) are not run in this lane. `capabilities.yml` records why. A branch no lane reaches is reported `UNVERIFIED` with a reason, and `--release` fails on it. The operator can accept a script's listed branches once per revision, the same way as a YARA sample: an entry `{rule: "host:<script>", rule_sha256, approver, date}` under `unverified_accepted` in the git-ignored `internal.local.yml`, and a `validation_note` for the script in the manifest. The report then shows those branches as `UNVERIFIED-ACCEPTED`, and the receipt lists them with the script hash and the note, never the approver.

## Host scripts: Lane A and Lane B

`tests/host/cases/<script name>.yml` lists the cases for one host script. Lane A (the default) plants a text tree in a container that runs as root with every capability dropped, no network, a read-only repository and a tmpfs work folder. A case marked `lane: B` runs in a Kata container on the analysis host (set `MATRIX_REMNUX_SSH` and `MATRIX_REMNUX_WORK`; without them these cases show `UNVERIFIED`, and `--release` fails). Lane B cases can plant files at absolute paths (`abs_files`, `abs_dirs`, `abs_modes`), start benign stand-in processes (`processes`: a copy of `sleep` under the name a check looks for, with an optional `argv0`, environment and deleted executable), and set `dockerenv`. A file-level `pid2_stand_in: true` makes the first process a stand-in named `kthreadd`. Nothing planted is ever run by the harness, no sample is involved, and no seam is added to a published script. A branch no lane reaches is listed under `unverified:` with its reason and fails `--release`. The lint rejects a planted file over 16 KB or one that starts with ELF, PE or Mach-O magic.

## Sample lane and goodware (YARA)

The `malicious` class of a YARA rule is the real sample named by the rule's `meta` `sha256`. Samples live only on the analysis host, in a corpus folder; they never come to the machine that runs the matrix, and the repository holds no sample path or sample bytes.

1. On a clean checkout, run `MATRIX_REMNUX_SSH=<user@host> MATRIX_REMNUX_WORK=<folder> MATRIX_CORPUS_ROOT_HOST=<corpus root> MATRIX_GOODWARE_ROOT_HOST=<goodware> sh tests/remnux_sample_lane.sh <out dir>`. The host refuses a corpus (`MATRIX_SAMPLE_ROOT_HOST`, default the corpus root) whose real path is outside the corpus root; scratch corpora for checks go in a folder under the root. The runner empties the output folder first and ignores any lane JSON whose commit differs from this run, or whose goodware lock differs from this commit's. The commit goes to the host as a `git bundle`. The lane runs in the pinned YARA image with no network and read-only mounts, and never executes a sample. Only three JSON files come back: `yara-samples.json`, `yara-goodware.json` and `yara-lane-receipt.json`. They hold rule names, hashes, sizes, statuses and counts.
2. Run `sh tests/run_matrix.sh --post <slug> --release --samples <out dir>`. The runner ignores results for another commit, and a result for another revision of a rule file counts as `UNVERIFIED`.
3. A sample is found as `<corpus>/by-sha256/<hash>`, or through the corpus manifest. Missing sample, no `meta` `sha256`, or a stored file whose hash differs gives `UNVERIFIED` (the file is not scanned when the hash differs). A verified sample that the rule does not fire on is `FAIL`. A run is limited to 200 samples and 2 GB.
4. `--release` fails on `UNVERIFIED`. The operator can accept one rule once per revision: add `{rule, rule_sha256, approver, date}` under `unverified_accepted` in the git-ignored `internal.local.yml`, where `rule_sha256` is the receipt's hash of the rule file, and give the rule a `validation_note` in the manifest. The receipt then shows `UNVERIFIED-ACCEPTED` with the rule hash and the note, and never the approver.
5. Goodware (benign tier 2): `tests/yara/goodware.lock` pins third-party software by archive hash and by a hash over the extracted files. `tests/yara/goodware_build.py build --root <folder>` rebuilds the corpus on the host and refuses any file that differs from the lock. Each rule names its target formats as `goodware_formats` in the manifest. Files are counted under the format they are detected as (magic bytes, or the extension for php and js), not under the format of their source. A format with no source shows `no goodware for format <f>`, never `0 hits`; the cell stays `PASS` under `--check` and `--ci` (the note lists it) and is `UNVERIFIED` under `--release`. The benign cell is `UNVERIFIED` when a declared format has a source that is not built or does not match the lock, has no scanned file, has a file that could not be scanned, or the rule file did not compile in the lane; under `--release` it is also `UNVERIFIED` when the rule declares no `goodware_formats` or the goodware lane did not run. Any hit is a `FAIL`.

The sample root for the lint is `MATRIX_SAMPLE_ROOT` (default `/corpus/`); a sample path outside it fails the lint.

