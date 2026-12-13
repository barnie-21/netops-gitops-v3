"""Stretch goal: SIEM blocks must work, and must never hit allowlisted infrastructure."""
from __future__ import annotations

import ipaddress

import pytest
from pybatfish.datamodel import HeaderConstraints, PathConstraints

from common import POLICY, ZONES, active_blocks, load

ENTRY = f"@enter({POLICY['internet_entry']})"
WEB = POLICY["endpoints"]["web"]["ip"]
# allowlisted sources that live on the internet side (internal/mgmt ranges can't arrive there)
INTERNET_ALLOW = [a for a in load("inventory/allowlist.yml").get("allowlist", [])
                  if ipaddress.IPv4Network(a["prefix"]).subnet_of(ZONES["internet"])]


@pytest.mark.parametrize("entry", INTERNET_ALLOW, ids=lambda a: a["prefix"])
def test_allowlisted_sources_still_reach_web(bf, entry, report):
    df = bf.q.reachability(
        pathConstraints=PathConstraints(startLocation=ENTRY),
        headers=HeaderConstraints(srcIps=entry["prefix"], dstIps=WEB, ipProtocols=["tcp"], dstPorts="80"),
        actions="FAILURE",
    ).answer().frame()
    if not df.empty:
        report(f"### 🚫 Allowlisted `{entry['prefix']}` ({entry['owner']}) is blocked from web\n"
               f"Example: `{df.iloc[0]['Flow'].srcIp}` -> `{WEB}:80` is {df.iloc[0]['Traces'][0].disposition}")
    assert df.empty, f"allowlisted {entry['prefix']} ({entry['owner']}) can no longer reach web"


@pytest.mark.parametrize("prefix", [str(p) for p in active_blocks()])
def test_active_blocks_are_enforced(bf, prefix):
    df = bf.q.reachability(
        pathConstraints=PathConstraints(startLocation=ENTRY),
        headers=HeaderConstraints(srcIps=prefix, dstIps=WEB),
        actions="SUCCESS",
    ).answer().frame()
    assert df.empty, f"blocked source {prefix} can still reach the website"
