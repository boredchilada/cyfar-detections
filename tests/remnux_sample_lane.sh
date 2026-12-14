#!/bin/sh
# Run the YARA sample lane and the goodware lane on the analysis host that holds the sample corpus.
# The commit under test goes there as a git bundle; only JSON comes back. No sample bytes, paths or strings leave
# the analysis host, and no sample is copied to this machine.
#
#   MATRIX_REMNUX_SSH=<user@host> sh tests/remnux_sample_lane.sh <out dir> [rule file names, comma separated]
#   sh tests/run_matrix.sh --release --post <slug> --samples <out dir>
#
# Environment, all required: MATRIX_REMNUX_SSH, MATRIX_REMNUX_WORK (a work folder on the host),
# MATRIX_SAMPLE_ROOT_HOST and MATRIX_GOODWARE_ROOT_HOST (the corpus folders on the host).
# Needs a clean checkout: the bundle is made from HEAD.
set -eu
host=${MATRIX_REMNUX_SSH:?set MATRIX_REMNUX_SSH to the analysis host, for example user@host}
out=${1:?usage: remnux_sample_lane.sh <out dir> [rule file names]}
only=${2:-}
work=${MATRIX_REMNUX_WORK:?set MATRIX_REMNUX_WORK to a work folder on the analysis host}
corpus_host=${MATRIX_SAMPLE_ROOT_HOST:?set MATRIX_SAMPLE_ROOT_HOST to the sample corpus folder on the host}
goodware_host=${MATRIX_GOODWARE_ROOT_HOST:?set MATRIX_GOODWARE_ROOT_HOST to the goodware folder on the host}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
if [ -n "$(git -C "$repo" status --porcelain)" ]; then
  echo "remnux_sample_lane.sh: the checkout has uncommitted changes; commit or stash first" >&2
  exit 2
fi
commit=$(git -C "$repo" rev-parse HEAD)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT
git -C "$repo" bundle create "$tmp/repo.bundle" HEAD > /dev/null 2>&1
bundle_sha=$(sha256sum "$tmp/repo.bundle" | cut -d' ' -f1)
ssh_opts="-o BatchMode=yes -o ConnectTimeout=15"
# shellcheck disable=SC2086
remote=$(ssh $ssh_opts "$host" "mktemp -d '$work/matrix-lane.XXXXXX'")
cleanup_remote() { ssh $ssh_opts "$host" "rm -r '$remote'" > /dev/null 2>&1 || true; }
trap 'cleanup_remote; rm -r "$tmp"' EXIT
scp -q $ssh_opts "$tmp/repo.bundle" "$host:$remote/repo.bundle"
ssh $ssh_opts "$host" "cd '$remote' && git clone -q repo.bundle repo && git -c advice.detachedHead=false -C repo checkout -q $commit && \
  SAMPLE_COMMIT=$commit YARA_ONLY='$only' SAMPLE_ROOT_HOST='$corpus_host' \
  GOODWARE_ROOT_HOST='$goodware_host' \
  sh repo/tests/yara/remote_run.sh '$remote/repo' '$remote/out' $bundle_sha"
# Fetch exactly these named JSON files. Never a folder, never a wildcard.
for name in yara-samples.json yara-goodware.json yara-lane-receipt.json; do
  if ssh $ssh_opts "$host" "test -f '$remote/out/$name'"; then
    scp -q $ssh_opts "$host:$remote/out/$name" "$out/$name"
  fi
done
echo "wrote:"
ls -l "$out"
