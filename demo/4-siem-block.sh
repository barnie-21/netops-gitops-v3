#!/usr/bin/env bash
# Demo 4: a SIEM password-spraying alert becomes a block pull request (15-minute block for the demo).
source "$(dirname "$0")/lib.sh"
git switch -q main && git pull -q --ff-only
echo "--- safety rules (dry run, nothing changes) ---"
for a in allowlisted success low; do python scripts/siem/siem_block.py "samples/alert-$a.json" --dry-run || true; done
echo "--- real alert ---"
python scripts/siem/siem_block.py samples/alert-spray.json --ttl "${TTL:-15m}"
