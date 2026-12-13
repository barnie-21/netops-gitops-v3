#!/usr/bin/env bash
# One-time GitHub setup: private repo, secrets, self-hosted runner, branch protection.
# Commit your work first. Usage: bash scripts/setup/github.sh [repo-name]
set -euo pipefail
REPO_NAME=${1:-netops-gitops-v3}
cd "$(dirname "$0")/../.."

gh auth status >/dev/null 2>&1 || { echo "run 'gh auth login' first"; exit 1; }
if [ -n "$(git status --porcelain)" ]; then echo "commit your changes first"; exit 1; fi
OWNER=$(gh api user -q .login)
FULL="$OWNER/$REPO_NAME"

echo "== repo $FULL"
if gh repo view "$FULL" >/dev/null 2>&1; then
  git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/$FULL.git"
  git push -q -u origin main
else
  gh repo create "$REPO_NAME" --private --source . --remote origin --push
fi

echo "== secrets"
gh secret set NETCONF_USER -R "$FULL" -b "${NETCONF_USER:-admin}"
gh secret set NETCONF_PASS -R "$FULL" -b "${NETCONF_PASS:-admin}"

echo "== allow workflows to open pull requests"
gh api -X PUT "repos/$FULL/actions/permissions/workflow" \
  -F can_approve_pull_request_reviews=true -f default_workflow_permissions=read >/dev/null

echo "== runner in ~/actions-runner-v3"
mkdir -p ~/actions-runner-v3 && cd ~/actions-runner-v3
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
nohup ./run.sh > runner.log 2>&1 &
echo "runner started (log: ~/actions-runner-v3/runner.log)"

echo "== branch protection (needs GitHub Pro on a private repo)"
if gh api -X PUT "repos/$FULL/branches/main/protection" --input - >/dev/null 2>&1 <<'EOF'
{"required_status_checks": {"strict": true, "contexts": ["verify"]},
 "enforce_admins": true, "required_pull_request_reviews": null, "restrictions": null}
EOF
then echo "branch protection on"
else echo "branch protection not available - demo/merge.sh enforces green checks instead"
fi
echo "done: https://github.com/$FULL"
