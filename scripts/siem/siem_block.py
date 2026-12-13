#!/usr/bin/env python3
"""SIEM alert -> block pull request (stretch goal).

A brute-force alert does NOT touch a router. It becomes a Git change (intent/blocklist.yml) on a
new branch + PR, so the block goes through the same lint -> Batfish -> deploy -> post-check pipeline.

Safety rails (see the appendix of the project plan):
  * high confidence only: password spraying (>=20 failures, >=5 usernames, <=10 min),
    a fast burst (>=50 failures in <=5 min), or a threat-intel match
  * failures followed by a SUCCESS -> escalate to a human, never auto-block
  * allowlist (inventory/allowlist.yml) is never blocked
  * de-duplication, max SIEM_MAX_BLOCKS_PER_HOUR (default 5), kill switch (file SIEM_KILL_SWITCH
    in the repo root, or SIEM_AUTOBLOCK=off)
  * escalating duration for repeat offenders: 24 h -> 7 d -> human review
  * every decision is appended to audit/siem-decisions.jsonl with the alert that caused it
  * --dry-run: decide and log to audit/siem-dry-run.jsonl only (to measure false positives)

Usage: python scripts/siem/siem_block.py samples/alert-spray.json [--dry-run] [--no-git] [--ttl 3m]
"""
from __future__ import annotations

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
ESCALATION = [timedelta(hours=24), timedelta(days=7)]  # 3rd offence -> human review

HEADER = """---
# Dynamic blocks opened by scripts/siem/siem_block.py (stretch goal). Do not hand-edit in normal use.
# Rendered as deny lines at the top of `acl`, seq 10..990. Expired entries are skipped at render
# time and removed by scripts/siem/expire_blocks.py (scheduled workflow).
"""


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def as_dt(v) -> datetime:
    d = v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def load_blocklist() -> dict:
    data = yaml.safe_load(BLOCKLIST.read_text(encoding="utf-8")) or {}
    data.setdefault("blocks", [])
    data["blocks"] = data["blocks"] or []
    return data


class _IndentedDumper(yaml.SafeDumper):
    """Indent list items under their key, as yamllint expects (`blocks:\\n  - prefix: ...`)."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def save_blocklist(data: dict) -> None:
    for b in data["blocks"]:
        for k in ("created", "expires"):
            b[k] = as_dt(b[k]).isoformat().replace("+00:00", "Z")
    body = yaml.dump(data, Dumper=_IndentedDumper, sort_keys=False, width=1000)
    BLOCKLIST.write_text(HEADER + body, encoding="utf-8", newline="\n")


def audit(name: str, record: dict) -> None:
    AUDIT_DIR.mkdir(exist_ok=True)
    with open(AUDIT_DIR / name, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def prior_blocks(ip: str) -> int:
    path = AUDIT_DIR / "siem-decisions.jsonl"
    if not path.exists():
        return 0
    return sum(1 for ln in path.read_text(encoding="utf-8").splitlines()
               if ln.strip() and (r := json.loads(ln))["decision"] == "block" and r["src_ip"] == ip)


def parse_ttl(s: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([mhd])", s)
    if not m:
        raise argparse.ArgumentTypeError("use e.g. 3m, 24h, 7d")
    unit = {"m": "minutes", "h": "hours", "d": "days"}[m[2]]
    return timedelta(**{unit: int(m[1])})


def human(td: timedelta) -> str:
    s = int(td.total_seconds())
    if s % 86400 == 0 and s >= 2 * 86400:
        return f"{s // 86400}d"
    return f"{s // 3600}h" if s % 3600 == 0 else f"{s // 60}m"


def confidence(alert: dict) -> tuple[str, str]:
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


def decide(alert: dict, bl: dict, now: datetime, ttl: timedelta | None) -> tuple[str, str, timedelta | None]:
    ip = ipaddress.IPv4Address(alert["src_ip"])
    if KILL_SWITCH.exists() or os.environ.get("SIEM_AUTOBLOCK", "on").lower() == "off":
        return "refuse", "kill switch is ON - automatic blocking disabled", None
    for a in (yaml.safe_load(ALLOWLIST.read_text(encoding="utf-8")) or {}).get("allowlist", []):
        if ip in ipaddress.IPv4Network(a["prefix"]):
            return "refuse", f"{ip} is allowlisted ({a['owner']})", None
    active = [b for b in bl["blocks"] if as_dt(b["expires"]) > now]
    if any(ip in ipaddress.IPv4Network(b["prefix"]) for b in active):
        return "duplicate", f"{ip} is already blocked", None
    if sum(1 for b in bl["blocks"] if as_dt(b["created"]) > now - timedelta(hours=1)) >= MAX_PER_HOUR:
        return "refuse", f"rate cap reached ({MAX_PER_HOUR} blocks/hour) - possible runaway, check the SIEM", None
    if len(active) >= bl.get("max_blocks", 99):
        return "refuse", "blocklist is full", None
    verdict, why = confidence(alert)
    if verdict != "block":
        return verdict, why, None
    n = prior_blocks(str(ip))
    if n >= len(ESCALATION):
        return "escalate", f"repeat offender ({n} earlier blocks) - human review instead of another auto-block", None
    duration = ttl or ESCALATION[n]
    return "block", f"{why}; offence #{n + 1} -> blocked for {human(duration)}", duration


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("alert", type=Path)
    ap.add_argument("--dry-run", action="store_true", help="decide + log only, change nothing")
    ap.add_argument("--no-git", action="store_true", help="edit files but do not branch/commit/PR")
    ap.add_argument("--ttl", type=parse_ttl, help="override block duration (demo), e.g. 3m")
    args = ap.parse_args()

    alert = json.loads(args.alert.read_text(encoding="utf-8"))
    now = utcnow()
    use_git = not (args.dry_run or args.no_git)
    if use_git:  # start from the latest main so the PR is clean
        if git("status", "--porcelain", "--untracked-files=no"):
            sys.exit("working tree has uncommitted changes - commit or stash first")
        start_branch = git("rev-parse", "--abbrev-ref", "HEAD")
        git("fetch", "-q", "origin", "main")
        branch = f"siem/block-{alert['src_ip'].replace('.', '-')}-{now:%Y%m%d%H%M%S}"
        git("switch", "-q", "-c", branch, "origin/main")

    bl = load_blocklist()
    decision, why, duration = decide(alert, bl, now, args.ttl)
    record = {"time": now.isoformat(), "alert_id": alert["id"], "src_ip": alert["src_ip"],
              "decision": decision, "why": why, "alert": alert}
    print(f"[{decision.upper()}] {alert['src_ip']}: {why}")

    if args.dry_run:
        audit("siem-dry-run.jsonl", record)
        return 0

    audit("siem-decisions.jsonl", record)
    if decision == "block":
        bl["blocks"].append({"prefix": f"{alert['src_ip']}/32", "created": now, "expires": now + duration,
                             "reason": why, "alert_id": alert["id"]})
        save_blocklist(bl)
        print(f"  added to intent/blocklist.yml (expires {(now + duration).isoformat()})")

    if not use_git:
        return 0 if decision in ("block", "duplicate", "ignore") else 2
    if decision != "block":  # keep the audit record, but no PR
        git("add", "audit/")
        git("commit", "-q", "-m", f"SIEM audit: {decision} {alert['src_ip']} ({alert['id']})")
        git("push", "-q", "-u", "origin", branch)
        print(f"  audit record pushed on branch {branch} (no block PR)")
        git("switch", "-q", start_branch)
        return 2 if decision in ("refuse", "escalate") else 0

    title = f"SIEM: block {alert['src_ip']} for {human(duration)} ({alert['id']})"
    git("add", "intent/blocklist.yml", "audit/")
    git("commit", "-q", "-m", title)
    git("push", "-q", "-u", "origin", branch)
    body = (f"Automatic block request from the SIEM.\n\n* **Alert:** `{alert['id']}` ({alert.get('type', 'n/a')})\n"
            f"* **Source:** `{alert['src_ip']}`\n* **Why:** {why}\n* **Expires:** {(now + duration).isoformat()}\n\n"
            "The pipeline will verify with Batfish that the block works and does not hit allowlisted "
            "infrastructure before this can be merged.\n\n```json\n" + json.dumps(alert, indent=2) + "\n```")
    url = subprocess.run(["gh", "pr", "create", "--base", "main", "--head", branch, "--title", title,
                          "--body", body], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    print(f"  opened {url}")
    git("switch", "-q", start_branch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
