#!/usr/bin/env bash
# Scenario 4 (stretch) - the SIEM turns a password-spraying alert against web1 into a block PR.
# TTL defaults to 15 minutes for the demo (real default: 24h, then 7d for repeat offenders).
source "$(dirname "$0")/lib.sh"
git switch -q main && git pull -q --ff-only
echo "--- safety rails (dry run, nothing changes) ---"
for a in allowlisted success low; do python scripts/siem/siem_block.py "samples/alert-$a.json" --dry-run || true; done
echo "--- real alert ---"
python scripts/siem/siem_block.py samples/alert-spray.json --ttl "${TTL:-15m}"
