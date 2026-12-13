#!/usr/bin/env python3
"""Deploy the rendered configs, one site at a time, and roll back if anything breaks.

Steps:
  1. Save a checkpoint of every router's current config.
  2. For each site (branch1, branch2, hq):
       - load the new config into a config session
       - commit it with a timer (the router undoes it by itself if we never confirm)
       - run checks: health checks for the first sites, all live tests for the last site
       - checks pass -> confirm.   checks fail -> roll everything back.
  3. Success: save the config on every router.

Usage:
  python scripts/pipeline_deploy.py              # site by site
  python scripts/pipeline_deploy.py --no-canary  # all sites at once (first build)
"""
import argparse
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

import eapi

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "build" / "deploy-report.md"
lines = []


def log(msg):
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{stamp}] {msg}", flush=True)
    lines.append(f"- `{stamp}` {msg}")


def save_report(title):
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(f"## {title}\n\n" + "\n".join(lines) + "\n", encoding="utf-8")


def run_checks(label, health_only):
    """Run tests/post with pytest. Health only = OSPF and BGP neighbor checks."""
    cmd = [sys.executable, "-m", "pytest", "tests/post", "-q", "-p", "no:cacheprovider", "--no-header"]
    if health_only:
        cmd += ["-k", "adjacencies or bgp_sessions"]
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    print(result.stdout[-3000:])
    log(f"checks ({label}): {result.stdout.strip().splitlines()[-1]}")
    for line in result.stdout.splitlines():
        if line.startswith("FAILED"):
            log(f"  FAILED: {line.split(' - ')[0].replace('FAILED ', '')}")
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-canary", action="store_true", help="deploy all sites in one stage")
    parser.add_argument("--timer", type=int, default=300, help="seconds before a router undoes an unconfirmed change")
    args = parser.parse_args()

    inventory = yaml.safe_load((ROOT / "inventory/devices.yml").read_text(encoding="utf-8"))
    devices = inventory["devices"]
    ip = {name: d["mgmt_ip"] for name, d in devices.items()}

    # Build the list of stages: [(site, [routers]), ...] in deploy_order
    if args.no_canary:
        stages = [("all sites", list(devices))]
    else:
        sites = sorted(inventory["sites"], key=lambda s: inventory["sites"][s]["deploy_order"])
        stages = [(site, [n for n, d in devices.items() if d["site"] == site]) for site in sites]

    session = "pipeline-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")

    # 1. Checkpoint
    for name in devices:
        eapi.checkpoint(ip[name])
    log(f"checkpoint saved on {len(devices)} routers")

    # 2. Deploy site by site
    pending = []   # routers committed with a timer but not confirmed yet
    ok = True
    try:
        for i, (site, routers) in enumerate(stages):
            for name in routers:
                config = (ROOT / "build/snapshot/configs" / f"{name}.cfg").read_text(encoding="utf-8")
                eapi.load_session(ip[name], session, config)
                eapi.commit_timer(ip[name], session, args.timer)
                pending.append(name)
            log(f"{site}: committed with a {args.timer}s auto-revert timer")

            time.sleep(15)  # give OSPF and BGP time to converge
            last_stage = i == len(stages) - 1
            ok = run_checks(site, health_only=not last_stage)
            if not ok:
                break

            for name in routers:
                eapi.confirm(ip[name], session)
                pending.remove(name)
            log(f"{site}: confirmed")
    except Exception as e:
        log(f"deploy error: {e}")
        ok = False

    # 3a. Success
    if ok:
        for name in devices:
            eapi.save(ip[name])
        log("all sites verified on the live network - saved")
        save_report("Deploy succeeded")
        return 0

    # 3b. Failure: undo the pending change, then restore the checkpoint everywhere
    log("rolling back every router")
    for name in pending:
        try:
            eapi.abort(ip[name], session)
        except Exception:
            pass  # the checkpoint restore below still fixes it
    for name in devices:
        eapi.rollback(ip[name])
    log("checkpoint restored on all routers")

    time.sleep(15)
    if run_checks("after rollback", health_only=False):
        log("network restored to the pre-deploy state")
    else:
        log("WARNING: network still unhealthy after rollback")
    save_report("Deploy failed checks - automatically rolled back")
    return 1


if __name__ == "__main__":
    sys.exit(main())
