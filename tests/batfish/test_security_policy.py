"""Security policy checks on the candidate snapshot (before anything touches a router)."""
from __future__ import annotations

import pytest
from pybatfish.datamodel import HeaderConstraints, PathConstraints

from common import POLICY, ZONES, expected

EP = POLICY["endpoints"]


def _trace(row) -> str:
    """One-line hop summary of the first trace, e.g. edge1 -> core1 -> dc1 (DELIVERED_TO_SUBNET)."""
    t = row["Traces"][0]
    return " -> ".join(h.node for h in t.hops) + f" ({t.disposition})"


@pytest.mark.parametrize("flow", POLICY["flows"], ids=lambda f: f["name"])
def test_policy_flow(bf, flow, report):
    src, dst = EP[flow["src"]], EP[flow["dst"]]
    df = bf.q.reachability(
        pathConstraints=PathConstraints(startLocation=f"@enter({src['enter']})"),
        headers=HeaderConstraints(srcIps=src["ip"], dstIps=dst["ip"],
                                  ipProtocols=["tcp"], dstPorts=str(flow["port"])),
        actions="SUCCESS",
    ).answer().frame()
    reachable = not df.empty
    want = expected(flow)
    if want == "deny" and reachable:
        report(f"### ❌ `{flow['name']}` should be BLOCKED but is reachable\n"
               f"`{src['ip']} -> {dst['ip']}:tcp/{flow['port']}` path: `{_trace(df.iloc[0])}`")
    if want == "allow" and not reachable:
        report(f"### ❌ `{flow['name']}` should be ALLOWED but is blocked\n"
               f"`{src['ip']} -> {dst['ip']}:tcp/{flow['port']}`")
    assert reachable == (want == "allow")


@pytest.mark.parametrize("zone", POLICY["never_from_internet"])
def test_internet_never_reaches(bf, zone, report):
    """Exhaustive: ANY source, ANY protocol/port, entering from the internet link."""
    df = bf.q.reachability(
        pathConstraints=PathConstraints(startLocation=f"@enter({POLICY['internet_entry']})"),
        headers=HeaderConstraints(dstIps=str(ZONES[zone])),
        actions="SUCCESS",
    ).answer().frame()
    if not df.empty:
        f = df.iloc[0]["Flow"]
        report(f"### 🚨 Internet can reach the **{zone}** zone\n"
               f"Example flow: `{f.srcIp} -> {f.dstIp} {f.ipProtocol} dport={f.dstPort}`, "
               f"path: `{_trace(df.iloc[0])}`")
    assert df.empty, f"internet can reach {zone} ({ZONES[zone]})"


@pytest.mark.parametrize("node,acl", [tuple(g) for g in POLICY["db_guards"]])
def test_no_acl_permits_traffic_to_db(bf, node, acl, report):
    """searchFilters: does this ACL, on its own, permit anything at all to the db zone?"""
    df = bf.q.searchFilters(
        headers=HeaderConstraints(dstIps=str(ZONES["db"])),
        nodes=node, filters=acl, action="permit",
    ).answer().frame()
    if not df.empty:
        r = df.iloc[0]
        report(f"### ❌ {node} `{acl}` permits traffic to db\n"
               f"Example: `{r['Flow'].srcIp} -> {r['Flow'].dstIp} {r['Flow'].ipProtocol}` "
               f"matched line: `{r['Line_Content']}`")
    assert df.empty, f"{node} {acl} permits traffic to the db zone"
