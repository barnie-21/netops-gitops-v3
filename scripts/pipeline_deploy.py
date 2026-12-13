#!/usr/bin/env python3
"""v3 deploy stage: checkpoint -> site-by-site (canary) deploy with commit timers -> keep or roll back.

  0. checkpoint      every managed router: running-config -> flash:pre-deploy.cfg
  1. per site, in deploy_order (branch1, branch2, hq):
       load the rendered config into a config session (nothing applied), log the diff
       commit with a timer: EOS reverts BY ITSELF unless confirmed (safe even if this script dies)
       health checks (OSPF + BGP neighbors)  ->  confirm, or roll everything back
  2. after the last site: full live tests (every flow in tests/policy.yml)
  3a pass: confirm + save        3b fail: abort pending sessions + configure replace on every router

--no-canary deploys all sites in one stage (use it for the very first build).
Writes build/deploy-report.md for the CI summary.
Usage: python scripts/pipeline_deploy.py [--no-canary] [--timer 300]
"""
from __future__ import annotations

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
log_lines: list[str] = []


def log(msg: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{stamp}] {msg}", flush=True)
    log_lines.append(f"- `{stamp}` {msg}")


def checks(label: str, health_only: bool) -> bool:
    log(f"{'health' if health_only else 'full live'} checks ({label}) running")
    cmd = [sys.executable, "-m", "pytest", "tests/post", "-q", "-p", "no:cacheprovider", "-rf", "--no-header"]
    if health_only:
        cmd += ["-k", "adjacencies or bgp_sessions"]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    print(r.stdout[-4000:])
    summary = (r.stdout.strip().splitlines() or ["no output"])[-1]
    log(f"checks ({label}): {summary}")
    for ln in r.stdout.splitlines():
        if ln.startswith("FAILED"):
            log(f"  FAILED: {ln.split(' - ')[0].replace('FAILED ', '')}")
    return r.returncode == 0


def write_report(title: str) -> None:
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(f"## {title}\n\n" + "\n".join(log_lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-canary", action="store_true", help="one stage for all sites (first build)")
    ap.add_argument("--timer", type=int, default=300, help="commit timer in seconds (auto-revert)")
    args = ap.parse_args()

    inv = yaml.safe_load((ROOT / "inventory/devices.yml").read_text(encoding="utf-8"))
    devices = inv["devices"]
    sites = sorted(inv["sites"], key=lambda s: inv["sites"][s]["deploy_order"])
    stages = [("all sites", list(devices))] if args.no_canary else \
        [(s, [d for d in devices if devices[d]["site"] == s]) for s in sites]
    host = {d: devices[d]["mgmt_ip"] for d in devices}
    session = "pipeline-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")

    for d in devices:
        eapi.checkpoint(host[d])
    log(f"checkpoint saved on {len(devices)} routers ({eapi.CHECKPOINT}); session {session}")

    pending: list[str] = []
    ok = True
    try:
        for i, (label, names) in enumerate(stages):
            for d in names:
                cfg = (ROOT / "build/snapshot/configs" / f"{d}.cfg").read_text(encoding="utf-8")
                eapi.load_session(host[d], session, cfg)
                diff = eapi.session_diff(host[d], session)
                # the admin password line always differs (EOS re-hashes the secret), so skip it
                changed = sum(1 for ln in diff.splitlines()
                              if ln[:1] in "+-" and ln[:3] not in ("---", "+++") and "username" not in ln)
                log(f"{d}: {changed} changed line(s)")
            for d in names:
                eapi.commit_timer(host[d], session, args.timer)
                pending.append(d)
            log(f"stage '{label}' committed with a {args.timer}s auto-revert timer")
            time.sleep(15)  # let OSPF/BGP converge
            last = i == len(stages) - 1
            ok = checks(label, health_only=not last)
            if not ok:
                break
            for d in names:
                eapi.confirm(host[d], session)
                pending.remove(d)
            log(f"stage '{label}' confirmed")
    except Exception as e:  # any deploy error -> roll everything back
        log(f"deploy FAILED: {type(e).__name__}: {str(e)[:300]}")
        ok = False

    if ok:
        for d in devices:
            eapi.save(host[d])
        log("all sites verified on the live network - saved to startup-config")
        write_report("Deploy succeeded")
        return 0

    log("rolling back every router")
    for d in pending:
        try:
            eapi.abort(host[d], session)
            log(f"{d}: pending session aborted")
        except Exception as e:
            log(f"{d}: abort failed ({str(e)[:120]}) - using checkpoint")
    for d in devices:
        try:
            eapi.rollback(host[d])
        except Exception as e:
            log(f"ROLLBACK FAILED on {d}: {e} - manual action needed")
    log("configure replace from checkpoint done on all routers")
    time.sleep(15)
    healthy = checks("after rollback", health_only=False)
    log("network restored to the pre-deploy state" if healthy else "WARNING: network still unhealthy after rollback")
    write_report("Deploy failed checks - automatically rolled back")
    return 1


if __name__ == "__main__":
    sys.exit(main())
