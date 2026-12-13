#!/usr/bin/env bash
# merge.sh <pr-number>: merge a PR ONLY if all its checks passed (stand-in for branch protection,
# which GitHub Free does not offer on private repos), then update local main.
source "$(dirname "$0")/lib.sh"
echo "waiting for checks on PR #$1 ..."
sleep 5
gh pr checks "$1" --watch --interval 5 >/dev/null 2>&1 || true
if ! gh pr checks "$1" >/dev/null 2>&1; then
  gh pr checks "$1" || true
  echo "REFUSED: PR #$1 has failing or missing checks - not merging."
  exit 1
fi
gh pr merge "$1" --merge --delete-branch
git switch -q main && git pull -q --ff-only
echo "deploy started: $(gh run list -w deploy.yml -L 1 --json url -q '.[0].url')"
