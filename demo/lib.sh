# Helpers used by the demo scripts.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
. ~/.venvs/netops3/bin/activate

# start_branch <name>: new branch from the latest main
start_branch() {
  git switch -q main && git pull -q --ff-only
  git branch -D "$1" >/dev/null 2>&1 || true
  git switch -q -c "$1"
}

# open_pr <title> <body>: commit (you type the message), push, open the PR, back to main
open_pr() {
  read -rp "Commit message [$1]: " msg
  git commit -q -am "${msg:-$1}"
  git push -q -f -u origin HEAD
  gh pr create --base main --title "$1" --body "$2" 2>/dev/null || gh pr view --json url -q .url
  git switch -q main
}

# insert_after <file> <text of the line to insert after> <new line>
insert_after() {
  python - "$@" <<'EOF'
import sys
path, anchor, new = sys.argv[1:4]
lines = open(path, encoding="utf-8").read().split("\n")
hits = [i for i, line in enumerate(lines) if anchor in line]
assert len(hits) == 1, f"anchor found {len(hits)} times in {path}: {anchor}"
lines.insert(hits[0] + 1, new)
open(path, "w", encoding="utf-8", newline="\n").write("\n".join(lines))
EOF
}
