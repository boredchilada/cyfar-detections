#!/bin/sh
# Install the pre-push hook for this clone. The hook is copied into the git directory (untracked) and
# core.hooksPath points there. This replaces .git/hooks for this clone, so copy any other hooks you use
# into the same folder.
# In a git worktree, core.hooksPath is written to the config shared by every worktree and points into this
# worktree's git directory; removing the worktree removes the hook for the others. Install from the main checkout.
set -e
here=$(cd "$(dirname "$0")" && pwd)
gitdir=$(git -C "$here" rev-parse --absolute-git-dir)
dest="$gitdir/matrix-hooks"
mkdir -p "$dest"
cp "$here/hooks/pre-push" "$dest/pre-push"
chmod +x "$dest/pre-push"
git -C "$here" config core.hooksPath "$dest"
echo "installed $dest/pre-push"
