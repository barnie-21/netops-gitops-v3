"""Helpers shared by the Batfish and post-deployment tests."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def load(rel: str) -> dict:
    path = ROOT / rel
    if not path.exists():
        return {}
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


POLICY = load("tests/policy.yml")
ZONES = {k: ipaddress.IPv4Network(v) for k, v in load("inventory/zones.yml")["zones"].items()}


def active_blocks(now: datetime | None = None) -> list[ipaddress.IPv4Network]:
    """Blocklist entries (stretch goal) that have not expired yet."""
    now = now or datetime.now(timezone.utc)
    out = []
    for b in load("intent/blocklist.yml").get("blocks", []) or []:
        if datetime.fromisoformat(str(b["expires"]).replace("Z", "+00:00")) > now:
            out.append(ipaddress.IPv4Network(b["prefix"]))
    return out


def expected(flow: dict) -> str:
    """Policy expectation, adjusted for active SIEM blocks on the flow's source."""
    src_ip = ipaddress.IPv4Address(POLICY["endpoints"][flow["src"]]["ip"])
    if flow["expect"] == "allow" and any(src_ip in net for net in active_blocks()):
        return "deny"
    return flow["expect"]
