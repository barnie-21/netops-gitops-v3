#!/usr/bin/env bash
# One-time GitHub setup (run in WSL from ~/netops-gitops-v3 after `gh auth login`):
#   private repo + push, secrets, self-hosted runner (label "netops"), branch protection on main.
# Usage: bash scripts/setup/github.sh [repo-name]
set -euo pipefail
REPO_NAME=${1:-netops-gitops-v3}
cd "$(dirname "$0")/../.."

gh auth status >/dev/null 2>&1 || { echo "run 'gh auth login' first"; exit 1; }
OWNER=$(gh api user -q .login)
UID_GH=$(gh api user -q .id)
FULL="$OWNER/$REPO_NAME"

echo "== git repo"
[ -d .git ] || git init -q -b main
git config user.name "$OWNER"
git config user.email "${UID_GH}+${OWNER}@users.noreply.github.com"   # GitHub no-reply address
git add -A
git commit -q -m "Network GitOps pipeline: intent, templates, Batfish + live tests, CI" || true

echo "== private repo $FULL"
if gh repo view "$FULL" >/dev/null 2>&1; then
  git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/$FULL.git"
  git push -q -u origin main
else
  gh repo create "$REPO_NAME" --private --source . --remote origin --push
fi

echo "== secrets"
gh secret set NETCONF_USER -R "$FULL" -b "${NETCONF_USER:-admin}"
gh secret set NETCONF_PASS -R "$FULL" -b "${NETCONF_PASS:-admin}"

echo "== let workflows open PRs (auto-revert after rollback, SIEM expiry clean-up)"
gh api -X PUT "repos/$FULL/actions/permissions/workflow" \
  -F can_approve_pull_request_reviews=true -f default_workflow_permissions=read >/dev/null

echo "== self-hosted runner (~/actions-runner-v3)"
mkdir -p ~/actions-runner-v3
pushd ~/actions-runner-v3 >/dev/null
if [ ! -f config.sh ]; then
  VER=$(gh api repos/actions/runner/releases/latest -q .tag_name | sed 's/^v//')
  curl -sSL -o runner.tgz "https://github.com/actions/runner/releases/download/v$VER/actions-runner-linux-x64-$VER.tar.gz"
  tar xzf runner.tgz && rm runner.tgz
  sudo ./bin/installdependencies.sh >/dev/null
fi
TOKEN=$(gh api -X POST "repos/$FULL/actions/runners/registration-token" -q .token)
./config.sh --unattended --replace --url "https://github.com/$FULL" --token "$TOKEN" \
  --name wsl-netops3 --labels netops3 >/dev/null
pkill -f "actions-runner-v3/bin/Runner.Listener" 2>/dev/null || true
nohup ./run.sh > ~/actions-runner-v3/runner.log 2>&1 &
popd >/dev/null
echo "runner started (log: ~/actions-runner-v3/runner.log)"

echo "== branch protection: PRs must pass the 'verify' check"
if gh api -X PUT "repos/$FULL/branches/main/protection" --input - >/dev/null 2>&1 <<'EOF'
{"required_status_checks": {"strict": true, "contexts": ["verify"]},
 "enforce_admins": true,
 "required_pull_request_reviews": null,
 "restrictions": null}
EOF
then
  echo "branch protection ON"
else
  echo "!! branch protection could not be set - private repos need GitHub Pro (free with the"
  echo "!! GitHub Student Developer Pack). The pipeline still runs; only the merge button isn't locked."
fi
echo "done: https://github.com/$FULL"
