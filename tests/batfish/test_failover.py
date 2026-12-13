"""v3 failover: Batfish copies the snapshot, 'breaks' a link or router, and re-checks the flows.
Nothing is touched on the real network."""
from __future__ import annotations

import pytest
from pybatfish.datamodel import HeaderConstraints, PathConstraints
from pybatfish.datamodel.primitives import Interface

from common import POLICY, expected

EP = POLICY["endpoints"]
FLOWS = {f["name"]: f for f in POLICY["flows"]}


def _iface(spec: str) -> Interface:
    node, rest = spec.split("[", 1)
    return Interface(hostname=node, interface=rest.rstrip("]"))


@pytest.mark.parametrize("case", POLICY["failover"], ids=lambda c: c["name"])
def test_still_works_when(bf, case, report):
    fork = f"fail-{case['name']}"
    bf.fork_snapshot("candidate", name=fork, overwrite=True,
                     deactivate_nodes=case.get("nodes"),
                     deactivate_interfaces=[_iface(i) for i in case.get("interfaces", [])] or None)
    bf.set_snapshot("candidate")  # fork_snapshot switches the session to the fork; switch back
    broken = []
    for name in case["flows"]:
        flow = FLOWS[name]
        src, dst = EP[flow["src"]], EP[flow["dst"]]
        df = bf.q.reachability(
            pathConstraints=PathConstraints(startLocation=f"@enter({src['enter']})"),
            headers=HeaderConstraints(srcIps=src["ip"], dstIps=dst["ip"], ipProtocols=["tcp"],
                                      dstPorts=str(flow["port"])),
            actions="SUCCESS",
        ).answer(snapshot=fork).frame()
        if (not df.empty) != (expected(flow) == "allow"):
            broken.append(name)
    if broken:
        report(f"### ❌ Not resilient: with `{case['name']}` these flows break: `{', '.join(broken)}`")
    assert not broken, f"{case['name']}: {broken} break"
