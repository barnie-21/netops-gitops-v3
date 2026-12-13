#!/usr/bin/env bash
# reset.sh - put intent + expected policy back to the "demo-baseline" tag and deploy it,
# so the scenarios can be presented again. Closes leftover demo PRs. (Demo only.)
source "$(dirname "$0")/lib.sh"
git switch -q main && git pull -q --ff-only
for n in $(gh pr list --state open --json number,headRefName \
           -q '.[] | select(.headRefName|test("^(demo/|siem/|revert-)")) | .number'); do
  gh pr close "$n" --delete-branch >/dev/null && echo "closed PR #$n"
done
git checkout demo-baseline -- intent tests/policy.yml
git rm -r -q --ignore-unmatch audit
if git diff --cached --quiet; then echo "already at baseline"; exit 0; fi
git commit -q -m "Demo reset: back to baseline intent"
git push -q origin main
echo "pushed - deploy of the baseline started"
