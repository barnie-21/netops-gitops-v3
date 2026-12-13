"""Post-deployment checks against the LIVE lab (run by scripts/pipeline_deploy.py).

Health  : OSPF + BGP neighbors on every managed router  (run after each canary stage)
Traffic : every flow in tests/policy.yml with real curl  (run after the last stage)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import POLICY, expected, load  # noqa: E402

LAB = os.environ.get("CLAB_PREFIX", "clab-netops3")
EP = POLICY["endpoints"]
DEVICES = load("inventory/devices.yml")["devices"]


def dexec(node: str, *cmd: str, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", f"{LAB}-{node}", *cmd],
                          capture_output=True, text=True, timeout=timeout, check=False)


def cli_json(router: str, command: str) -> dict:
    return json.loads(dexec(router, "Cli", "-p", "15", "-c", f"{command} | json").stdout or "{}")


def _count(x, key: str, value: str) -> int:
    if isinstance(x, dict):
        return (str(x.get(key, "")).lower() == value) + sum(_count(v, key, value) for v in x.values())
    if isinstance(x, list):
        return sum(_count(v, key, value) for v in x)
    return 0


def _wait_for(router: str, want: int, probe) -> int:
    deadline = time.time() + 90  # OSPF/BGP need time to converge after a change
    while True:
        got = probe(router)
        if got >= want or time.time() > deadline:
            return got
        time.sleep(5)


OSPF_ROUTERS = [d for d, v in DEVICES.items() if any(i.get("ospf") == "p2p" for i in v["interfaces"].values())]
BGP_ROUTERS = [d for d, v in DEVICES.items() if v.get("bgp")]


@pytest.mark.parametrize("router", OSPF_ROUTERS)
def test_ospf_adjacencies_full(router):
    want = sum(1 for i in DEVICES[router]["interfaces"].values() if i.get("ospf") == "p2p")
    got = _wait_for(router, want,
                    lambda r: _count(cli_json(r, "show ip ospf neighbor"), "adjacencyState", "full"))
    assert got == want, f"{router}: {got}/{want} OSPF neighbors FULL"


@pytest.mark.parametrize("router", BGP_ROUTERS)
def test_bgp_sessions_established(router):
    want = len(DEVICES[router]["bgp"]["neighbors"])
    got = _wait_for(router, want,
                    lambda r: _count(cli_json(r, "show ip bgp summary"), "peerState", "established"))
    assert got == want, f"{router}: {got}/{want} BGP sessions Established"


@pytest.mark.parametrize("flow", POLICY["flows"], ids=lambda f: f["name"])
def test_live_flow(flow):
    src, dst = EP[flow["src"]], EP[flow["dst"]]
    url = f"{flow.get('scheme', 'http')}://{dst['ip']}:{flow['port']}/"
    want = expected(flow)
    # retry an allowed flow a few times (routing settling); a denied flow is tried once
    for _ in range(3 if want == "allow" else 1):
        code = dexec(src["host"], "curl", "-sk", "-o", "/dev/null", "-m", "3",
                     "-w", "%{http_code}", url).stdout.strip()
        got = "deny" if code in ("", "000") else "allow"
        if got == want:
            break
        time.sleep(3)
    assert got == want, f"{src['host']} -> {url}: expected {want}, got {got} (http {code or 'none'})"
