"""Differential reachability: which flows does this PR open or close compared to main?"""
from __future__ import annotations

import ipaddress

import pytest

from common import POLICY, ZONES

APP_ENTRY = POLICY["endpoints"]["app"]["enter"]  # the only place allowed to reach db


def _flow_str(f) -> str:
    port = f" dport {f.dstPort}" if f.ipProtocol in ("TCP", "UDP") else ""
    start = f"{f.ingressNode}[{f.ingressInterface}]" if f.ingressInterface else f"{f.ingressNode} (router itself)"
    return f"{start} {f.srcIp} -> {f.dstIp} {f.ipProtocol}{port}"


def test_differential_reachability(bf, report):
    if not bf.netops_has_base:
        pytest.skip("BASE_SNAPSHOT not set (no main-branch snapshot to compare against)")
    df = bf.q.differentialReachability().answer(snapshot="candidate", reference_snapshot="base").frame()

    rows, regressions = [], []
    for _, r in df.iterrows():
        f = r["Flow"]
        before = r["Reference_Traces"][0].disposition if r["Reference_Traces"] else "-"
        after = r["Snapshot_Traces"][0].disposition if r["Snapshot_Traces"] else "-"
        opened = "DELIVERED" in after or "ACCEPTED" in after or "EXITS" in after
        rows.append(f"| `{_flow_str(f)}` | {before} | {after} | {'🔓 opened' if opened else '🔒 closed'} |")
        start = f"{f.ingressNode}[{f.ingressInterface}]"
        if opened and ipaddress.IPv4Address(f.dstIp) in ZONES["db"] and start != APP_ENTRY:
            regressions.append(_flow_str(f))

    if rows:
        report("### Δ Flows changed by this PR (vs main)\n"
               "| Example flow | Before (main) | After (PR) | Change |\n|---|---|---|---|\n" + "\n".join(rows))
    else:
        report("### Δ Flows changed by this PR (vs main)\nNo reachability changes.")
    assert not regressions, f"PR opens new paths into the db zone: {regressions}"
