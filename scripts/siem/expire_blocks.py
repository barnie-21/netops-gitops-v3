#!/usr/bin/env python3
"""Expire SIEM blocks (stretch goal).

Expiry is guaranteed by render.py: an entry past its `expires` time is never rendered, so the
scheduled workflow only has to re-deploy main to remove it from the routers on time.
This script reports expired entries and (optionally) cleans them out of intent/blocklist.yml.

Exit codes: 0 nothing expired | 3 expired entries present (still listed in the file)
Usage: python scripts/siem/expire_blocks.py            # report only
       python scripts/siem/expire_blocks.py --remove   # also delete them from the file + audit
"""
from __future__ import annotations

import argparse
import sys

from siem_block import as_dt, audit, load_blocklist, save_blocklist, utcnow


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--remove", action="store_true")
    args = ap.parse_args()

    now = utcnow()
    bl = load_blocklist()
    expired = [b for b in bl["blocks"] if as_dt(b["expires"]) <= now]
    for b in expired:
        print(f"expired: {b['prefix']} (alert {b['alert_id']}, expired {b['expires']})")
    if not expired:
        print("no expired blocks")
        return 0
    if args.remove:
        bl["blocks"] = [b for b in bl["blocks"] if as_dt(b["expires"]) > now]
        save_blocklist(bl)
        for b in expired:
            audit("siem-decisions.jsonl", {"time": now.isoformat(), "alert_id": b["alert_id"],
                                           "src_ip": str(b["prefix"]).split("/")[0],
                                           "decision": "expire", "why": "block reached its expiry time"})
        print(f"removed {len(expired)} expired block(s) from intent/blocklist.yml")
    return 3


if __name__ == "__main__":
    sys.exit(main())
