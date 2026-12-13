"""v3 routing checks: BGP sessions, route leaks to the ISPs, and branch traffic staying on the WAN."""
from __future__ import annotations

import ipaddress

import pytest
from pybatfish.datamodel import HeaderConstraints

from common import POLICY

EP = POLICY["endpoints"]
LEAKS = POLICY["route_leaks"]


def test_all_bgp_sessions_establish(bf, report):
    df = bf.q.bgpSessionStatus().answer().frame()
    bad = df[df["Established_Status"] != "ESTABLISHED"]
    if len(bad):
        report("### BGP sessions that will not come up\n"
               + bad[["Node", "Remote_Node", "Remote_IP", "Established_Status"]].to_markdown(index=False))
    assert len(df) > 0, "no BGP sessions found"
    assert bad.empty, f"{len(bad)} BGP session(s) would not establish"


@pytest.mark.parametrize("isp", LEAKS["external"])
def test_no_route_leak_to(bf, isp, report):
    """The ISPs may learn our public prefix and nothing private."""
    df = bf.q.routes(nodes=isp, protocols="bgp").answer().frame()
    learned = {ipaddress.IPv4Network(n) for n in df["Network"]}
    private = [str(n) for n in learned
               if any(n.subnet_of(ipaddress.IPv4Network(p)) for p in LEAKS["must_never_learn"])]
    if private:
        report(f"### 🚨 Route leak: {isp} learned private prefixes from us\n`{', '.join(sorted(private))}`")
    assert not private, f"{isp} learned private prefixes: {private}"
    missing = [p for p in LEAKS["may_learn_from_us"] if ipaddress.IPv4Network(p) not in learned]
    assert not missing, f"{isp} does not learn our public prefix(es) {missing} - the website is unreachable"


@pytest.mark.parametrize("rule", POLICY["wan_paths"], ids=lambda r: f"{r['src']}-to-{r['dst']}")
def test_branch_traffic_uses_wan(bf, rule, report):
    src, dst = EP[rule["src"]], EP[rule["dst"]]
    df = bf.q.traceroute(startLocation=f"@enter({src['enter']})",
                         headers=HeaderConstraints(srcIps=src["ip"], dstIps=dst["ip"], ipProtocols=["tcp"],
                                                   dstPorts=str(rule["port"]))).answer().frame()
    assert not df.empty, "no trace"
    for trace in df.iloc[0]["Traces"]:
        nodes = [h.node for h in trace.hops]
        bad = [n for n in rule["must_not_pass"] if n in nodes]
        if rule["must_pass"] not in nodes or bad:
            report(f"### ❌ {rule['src']} -> {rule['dst']} takes the wrong path\n`{' -> '.join(nodes)}`")
        assert rule["must_pass"] in nodes, f"path {nodes} does not use {rule['must_pass']}"
        assert not bad, f"path {nodes} crosses {bad}"
