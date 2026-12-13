#!/usr/bin/env python3
"""Turn a SIEM brute-force alert into a pull request that blocks the attacker.

The block goes through the normal pipeline (Batfish, deploy, live tests) like any other change.
Safety rules: block only high-confidence attacks, never block the allowlist, escalate to a human when
a login succeeded or the attacker comes back a third time, max 5 blocks per hour, kill switch
(file SIEM_KILL_SWITCH or SIEM_AUTOBLOCK=off). Every decision is written to audit/.

Usage: python scripts/siem/siem_block.py samples/alert-spray.json [--dry-run] [--no-git] [--ttl 15m]
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
BLOCKLIST = ROOT / "intent" / "blocklist.yml"
ALLOWLIST = ROOT / "inventory" / "allowlist.yml"
AUDIT_DIR = ROOT / "audit"
KILL_SWITCH = ROOT / "SIEM_KILL_SWITCH"
MAX_PER_HOUR = int(os.environ.get("SIEM_MAX_BLOCKS_PER_HOUR", "5"))
DURATIONS = [timedelta(hours=24), timedelta(days=7)]  # 1st and 2nd offence; 3rd goes to a human

HEADER = """---
# Dynamic blocks opened by scripts/siem/siem_block.py (stretch goal). Do not hand-edit in normal use.
# Rendered as deny lines at the top of `acl`, seq 10..990. Expired entries are skipped at render
# time and removed by scripts/siem/expire_blocks.py (scheduled workflow).
"""


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def as_dt(value):
    d = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def load_blocklist():
    data = yaml.safe_load(BLOCKLIST.read_text(encoding="utf-8")) or {}
    data["blocks"] = data.get("blocks") or []
    return data


class IndentedDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):  # indent lists the way yamllint wants
        return super().increase_indent(flow, False)


def save_blocklist(data):
    for b in data["blocks"]:
        for key in ("created", "expires"):
            b[key] = as_dt(b[key]).isoformat().replace("+00:00", "Z")
    body = yaml.dump(data, Dumper=IndentedDumper, sort_keys=False, width=1000)
    BLOCKLIST.write_text(HEADER + body, encoding="utf-8", newline="\n")


def audit(filename, record):
    AUDIT_DIR.mkdir(exist_ok=True)
    with open(AUDIT_DIR / filename, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def prior_blocks(ip):
    path = AUDIT_DIR / "siem-decisions.jsonl"
    if not path.exists():
        return 0
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return sum(1 for r in records if r["decision"] == "block" and r["src_ip"] == ip)


def parse_ttl(text):
    m = re.fullmatch(r"(\d+)([mhd])", text)
    if not m:
        raise argparse.ArgumentTypeError("use e.g. 15m, 24h, 7d")
    unit = {"m": "minutes", "h": "hours", "d": "days"}[m[2]]
    return timedelta(**{unit: int(m[1])})


def human(td):
    s = int(td.total_seconds())
    if s % 86400 == 0 and s >= 2 * 86400:
        return f"{s // 86400}d"
    return f"{s // 3600}h" if s % 3600 == 0 else f"{s // 60}m"


def confidence(alert):
    if alert.get("success_after_failures"):
        return "escalate", "failures were followed by a SUCCESSFUL login - possible compromise, needs a human"
    if alert.get("threat_intel_match"):
        return "block", "source is on a threat-intel feed"
    f, u, w = alert["failures"], len(set(alert.get("usernames", []))), alert["window_seconds"]
    if f >= 20 and u >= 5 and w <= 600:
        return "block", f"password spraying: {f} failures across {u} usernames in {w}s"
    if f >= 50 and w <= 300:
        return "block", f"brute-force burst: {f} failures in {w}s"
    return "ignore", f"below threshold ({f} failures, {u} usernames, {w}s)"


def decide(alert, blocklist, now, ttl):
    """Return (decision, reason, duration)."""
    ip = ipaddress.IPv4Address(alert["src_ip"])
    if KILL_SWITCH.exists() or os.environ.get("SIEM_AUTOBLOCK", "on").lower() == "off":
        return "refuse", "kill switch is ON - automatic blocking disabled", None
    for a in (yaml.safe_load(ALLOWLIST.read_text(encoding="utf-8")) or {}).get("allowlist", []):
        if ip in ipaddress.IPv4Network(a["prefix"]):
            return "refuse", f"{ip} is allowlisted ({a['owner']})", None
    blocks = blocklist["blocks"]
    active = [b for b in blocks if as_dt(b["expires"]) > now]
    if any(ip in ipaddress.IPv4Network(b["prefix"]) for b in active):
        return "duplicate", f"{ip} is already blocked", None
    if sum(1 for b in blocks if as_dt(b["created"]) > now - timedelta(hours=1)) >= MAX_PER_HOUR:
        return "refuse", f"rate cap reached ({MAX_PER_HOUR} blocks/hour) - check the SIEM", None
    if len(active) >= blocklist.get("max_blocks", 99):
        return "refuse", "blocklist is full", None
    verdict, why = confidence(alert)
    if verdict != "block":
        return verdict, why, None
    n = prior_blocks(str(ip))
    if n >= len(DURATIONS):
        return "escalate", f"repeat offender ({n} earlier blocks) - human review", None
    duration = ttl or DURATIONS[n]
    return "block", f"{why}; offence #{n + 1} -> blocked for {human(duration)}", duration


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("alert", type=Path)
    parser.add_argument("--dry-run", action="store_true", help="decide and log only, change nothing")
    parser.add_argument("--no-git", action="store_true", help="edit files but do not branch, commit or open a PR")
    parser.add_argument("--ttl", type=parse_ttl, help="block duration for demos, e.g. 15m")
    args = parser.parse_args()

    alert = json.loads(args.alert.read_text(encoding="utf-8"))
    ip = alert["src_ip"]
    now = utcnow()
    use_git = not (args.dry_run or args.no_git)
    if use_git:
        if git("status", "--porcelain", "--untracked-files=no"):
            sys.exit("working tree has uncommitted changes - commit or stash first")
        start_branch = git("rev-parse", "--abbrev-ref", "HEAD")
        git("fetch", "-q", "origin", "main")
        branch = f"siem/block-{ip.replace('.', '-')}-{now:%Y%m%d%H%M%S}"
        git("switch", "-q", "-c", branch, "origin/main")

    blocklist = load_blocklist()
    decision, why, duration = decide(alert, blocklist, now, args.ttl)
    record = {"time": now.isoformat(), "alert_id": alert["id"], "src_ip": ip,
              "decision": decision, "why": why, "alert": alert}
    print(f"[{decision.upper()}] {ip}: {why}")

    if args.dry_run:
        audit("siem-dry-run.jsonl", record)
        return 0

    audit("siem-decisions.jsonl", record)
    if decision == "block":
        expires = now + duration
        blocklist["blocks"].append({"prefix": f"{ip}/32", "created": now, "expires": expires,
                                    "reason": why, "alert_id": alert["id"]})
        save_blocklist(blocklist)
        print(f"  added to intent/blocklist.yml (expires {expires.isoformat()})")

    if not use_git:
        return 2 if decision in ("refuse", "escalate") else 0

    if decision != "block":  # keep the audit record on a branch, no PR
        git("add", "audit/")
        git("commit", "-q", "-m", f"SIEM audit: {decision} {ip} ({alert['id']})")
        git("push", "-q", "-u", "origin", branch)
        print(f"  audit record pushed on branch {branch} (no block PR)")
        git("switch", "-q", start_branch)
        return 2 if decision in ("refuse", "escalate") else 0

    title = f"SIEM: block {ip} for {human(duration)} ({alert['id']})"
    body = (f"Automatic block request from the SIEM.\n\n* **Alert:** `{alert['id']}` ({alert.get('type', 'n/a')})\n"
            f"* **Source:** `{ip}`\n* **Why:** {why}\n* **Expires:** {expires.isoformat()}\n\n"
            "Batfish verifies that the block works and does not hit allowlisted infrastructure "
            "before this can be merged.\n\n```json\n" + json.dumps(alert, indent=2) + "\n```")
    git("add", "intent/blocklist.yml", "audit/")
    git("commit", "-q", "-m", title)
    git("push", "-q", "-u", "origin", branch)
    url = subprocess.run(["gh", "pr", "create", "--base", "main", "--head", branch, "--title", title,
                          "--body", body], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    print(f"  opened {url}")
    git("switch", "-q", start_branch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
