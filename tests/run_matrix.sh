#!/bin/sh
# Test matrix runner. Usage: tests/run_matrix.sh [--post <slug>] [--ci|--check|--release] [--changed <a>..<b>]
#                                                 [--changed-list <file>] [--formats suricata,yara,sigma,host]
# Needs docker and python3 (or python) with PyYAML on the host. See tests/matrix/README.md.
here=$(cd "$(dirname "$0")" && pwd)
if command -v cygpath >/dev/null 2>&1; then here=$(cygpath -m "$here"); fi
for py in python3 python; do
  if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import yaml' >/dev/null 2>&1; then
    exec "$py" "$here/matrix_run.py" "$@"
  fi
done
echo "run_matrix.sh: needs python3 with PyYAML (pip install pyyaml)" >&2
exit 2
