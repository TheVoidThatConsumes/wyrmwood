#!/bin/sh
# Install the repository's git hooks (pre-push checks) into this clone.
set -eu

root=$(git rev-parse --show-toplevel)
chmod +x "$root/scripts/git-hooks/pre-push"
git config core.hooksPath scripts/git-hooks
echo "installed: core.hooksPath=scripts/git-hooks"
echo "  pre-push runs pytest, sigma-lint, shell syntax and whitespace checks"
echo "  bypass once with: SKIP_PREPUSH=1 git push"
