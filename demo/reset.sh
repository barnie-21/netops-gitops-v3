#!/usr/bin/env bash
# reset.sh: close the demo PRs and put the intent back to the demo-baseline tag.
source "$(dirname "$0")/lib.sh"
git switch -q main && git pull -q --ff-only
for n in $(gh pr list --state open --json number,headRefName \
           -q '.[] | select(.headRefName|test("^(demo/|siem/|revert-)")) | .number'); do
  gh pr close "$n" --delete-branch >/dev/null && echo "closed PR #$n"
done
git checkout demo-baseline -- intent tests/policy.yml
git rm -r -q --ignore-unmatch audit
if git diff --cached --quiet; then echo "already at baseline"; exit 0; fi
read -rp "Commit message for the reset: " msg
git commit -q -m "$msg"
git push -q origin main
echo "pushed - the baseline is being deployed"
