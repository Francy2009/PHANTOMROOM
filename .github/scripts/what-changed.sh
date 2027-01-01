#!/usr/bin/env bash
# Says whether the CI has something to compile: `code=true`, or `code=false` if
# only texts and pictures of the README have changed. When in doubt, `true`.
#
# A branch is compared with `main`, and not with the push before: the checks of
# that one may have failed, or have been stopped by this one.
#
#   BEFORE=commit COMPLETE=true|false .github/scripts/what-changed.sh
set -euo pipefail

main=$(git rev-parse --verify --quiet origin/main || true)
if [ "${COMPLETE:-}" = true ] || [ -z "$main" ]; then
  echo "code=true"
  exit
fi

base=$(git merge-base HEAD "$main" || true)
# On `main` itself: what it was before this push.
if [ "$base" = "$(git rev-parse HEAD)" ]; then
  base=$(git rev-parse --verify --quiet "${BEFORE:-none}^{commit}" || true)
fi
if [ -z "$base" ]; then
  echo "code=true"
  exit
fi

# Without renames, or a source file that becomes a text would not be seen.
changed=$(git diff --no-renames --name-only "$base" HEAD)
# Nothing at all: a new branch, or a run started by hand.
if [ -n "$changed" ] && ! grep -qvE '\.md$|^LICENSE$|^docs/images/' <<< "$changed"; then
  echo "code=false"
else
  echo "code=true"
fi
