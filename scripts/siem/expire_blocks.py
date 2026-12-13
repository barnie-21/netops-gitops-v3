#!/usr/bin/env python3
"""List expired SIEM blocks; with --remove, delete them from intent/blocklist.yml.

Exit code 3 means expired blocks are still listed (the scheduled workflow then redeploys).
"""
import argparse
import sys

from siem_block import as_dt, audit, load_blocklist, save_blocklist, utcnow


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args()

    now = utcnow()
    blocklist = load_blocklist()
    expired = [b for b in blocklist["blocks"] if as_dt(b["expires"]) <= now]
    if not expired:
        print("no expired blocks")
        return 0
    for b in expired:
        print(f"expired: {b['prefix']} (alert {b['alert_id']}, expired {b['expires']})")

    if args.remove:
        blocklist["blocks"] = [b for b in blocklist["blocks"] if as_dt(b["expires"]) > now]
        save_blocklist(blocklist)
        for b in expired:
            audit("siem-decisions.jsonl", {"time": now.isoformat(), "alert_id": b["alert_id"],
                                           "src_ip": str(b["prefix"]).split("/")[0],
                                           "decision": "expire", "why": "block reached its expiry time"})
        print(f"removed {len(expired)} expired block(s)")
    return 3


if __name__ == "__main__":
    sys.exit(main())
