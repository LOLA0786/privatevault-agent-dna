#!/usr/bin/env bash
# Remove the AMLSim transactions extract and Rust build artifacts from
# git history with git-filter-repo.
#
# This REWRITES HISTORY in the clone where it is run. It does not push.
# The default is a dry run. Read docs/operations/purge-git-history.md
# before passing --apply. After a rewrite, updating the remote is a
# force-push, which this script will not do.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if [[ "${1:-}" == "--apply" ]]; then
  apply=1
elif [[ -z "${1:-}" ]]; then
  apply=0
else
  echo "usage: scripts/purge-history.sh [--apply]" >&2
  exit 2
fi

if ! command -v git-filter-repo >/dev/null 2>&1; then
  echo "git-filter-repo is not on PATH." >&2
  echo "Install it, then re-run. Debian/Ubuntu: apt-get install git-filter-repo" >&2
  echo "Or: pip install git-filter-repo" >&2
  if [[ "$apply" -eq 0 ]]; then
    echo >&2
    echo "Dry run only: history was not rewritten." >&2
  else
    exit 1
  fi
fi

echo "Paths that would be removed from every commit:"
echo "  data/amlsim/transactions.csv"
echo "  rust/target/**"
echo "  *.rlib"
echo "  *.rmeta"
echo
echo "Command:"
echo "  git filter-repo --invert-paths \\"
echo "    --path data/amlsim/transactions.csv \\"
echo "    --path-glob 'rust/target/**' \\"
echo "    --path-glob '*.rlib' \\"
echo "    --path-glob '*.rmeta' \\"
echo "    --force"

if [[ "$apply" -eq 0 ]]; then
  echo
  echo "Dry run. History was not rewritten."
  echo "After review: scripts/purge-history.sh --apply"
  exit 0
fi

echo
echo "Rewriting history in this clone. This does not push."
git filter-repo --invert-paths \
  --path data/amlsim/transactions.csv \
  --path-glob 'rust/target/**' \
  --path-glob '*.rlib' \
  --path-glob '*.rmeta' \
  --force
echo "Done. The remote still has the old history. This script did not push."
