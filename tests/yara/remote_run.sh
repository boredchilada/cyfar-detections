#!/bin/sh
# Runs on the analysis host that holds the sample corpus, from a clone of the commit under test (see
# tests/remnux_sample_lane.sh). Builds the pinned YARA image, runs the sample lane and the goodware lane in it with
# no network and read-only mounts, and leaves exactly two JSON files in the output folder:
#   yara-samples.json   per rule: status, hashes, sizes (no bytes, no paths)
#   yara-lane-receipt.json   commit, bundle hash, engine and image ids, corpus and lock hashes, counts
#
#   sh tests/yara/remote_run.sh <repo clone> <out dir> [bundle sha256]
# Environment: CORPUS_ROOT_HOST (the one folder tree sample corpora may live in), SAMPLE_ROOT_HOST (the corpus used; its
# real path must be inside CORPUS_ROOT_HOST), GOODWARE_ROOT_HOST (the goodware folder, required),
# YARA_ONLY (comma list of rule file names to include), SAMPLE_COMMIT.
set -eu
repo=$1
out=$2
bundle_sha=${3:-}
allowed=${CORPUS_ROOT_HOST:?set CORPUS_ROOT_HOST}
corpus=${SAMPLE_ROOT_HOST:?set SAMPLE_ROOT_HOST}
goodware=${GOODWARE_ROOT_HOST:?set GOODWARE_ROOT_HOST}
real_allowed=$(realpath "$allowed")
corpus=$(realpath "$corpus")
case "$corpus/" in
  "$real_allowed"/*) ;;
  *) echo "refusing to scan a corpus whose real path is outside the configured corpus root" >&2; exit 5 ;;
esac
mkdir -p "$out"
rm -f "$out"/yara-samples.json "$out"/yara-goodware.json "$out"/yara-lane-receipt.json
image=cyfar-matrix-yara-lane
docker build -q -t "$image" "$repo/tests/yara" > "$out/.build"
image_id=$(docker image inspect --format '{{.Id}}' "$image")
rm -f "$out/.build"
flags="--rm --user $(id -u):$(id -g) --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 4g"
run() {
  # $1 = mode, then extra -v/-e options; the repo and corpus are read-only, only /out is writable
  mode=$1
  shift
  docker run $flags --entrypoint python3 \
    -v "$repo:/repo:ro" -v "$out:/out" \
    -e RULES_ROOT=/repo -e SAMPLE_COMMIT="${SAMPLE_COMMIT:-}" -e YARA_ONLY="${YARA_ONLY:-}" \
    "$@" "$image" /repo/tests/yara/sample_lane.py "$mode"
}
run samples -v "$corpus:/corpus:ro" -e SAMPLE_ROOT=/corpus -e SAMPLE_ROOT_HOST="$corpus"
if [ -d "$goodware" ]; then
  run goodware -v "$goodware:/goodware:ro" -e GOODWARE_ROOT=/goodware
else
  echo "no goodware corpus at $goodware; goodware lane not run" >&2
fi
python3 - "$out" "$image_id" "$bundle_sha" "${SAMPLE_COMMIT:-}" <<'PY'
import hashlib, json, os, sys, time
out, image_id, bundle_sha, commit = sys.argv[1:5]
def load(name):
    path = os.path.join(out, name)
    return json.load(open(path)) if os.path.exists(path) else None
samples, good = load("yara-samples.json"), load("yara-goodware.json")
receipt = {
    "schema": 1,
    "kind": "yara-lane-receipt",
    "commit": commit,
    "bundle_sha256": bundle_sha or None,
    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "image_id": image_id,
    "docker_flags": "--network none --read-only --cap-drop ALL --security-opt no-new-privileges, repo and corpus mounted read-only",
    "engine": (samples or good or {}).get("engine"),
    "samples": (samples or {}).get("counts"),
    "corpus": (samples or {}).get("corpus"),
    "goodware": None if good is None else {"lock_sha256": good["lock_sha256"], "commit": good["commit"],
                                           "files_scanned_by_format": good["files_scanned_by_format"],
                                           "scan_errors_by_format": good["scan_errors_by_format"],
                                           "sources": {k: v["status"] for k, v in good["sources"].items()}},
    "corpus_inside_configured_root": True,
}
with open(os.path.join(out, "yara-lane-receipt.json"), "w") as handle:
    json.dump(receipt, handle, indent=1, sort_keys=True)
PY
# the lane output folder must hold only these JSON files
extra=$(ls -A "$out" | grep -v -E '^(yara-samples\.json|yara-goodware\.json|yara-lane-receipt\.json)$' || true)
if [ -n "$extra" ]; then echo "unexpected file in the output folder: $extra" >&2; exit 4; fi
ls -l "$out"
