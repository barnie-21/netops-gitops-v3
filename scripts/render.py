#!/usr/bin/env python3
"""Render the YAML source of truth (v3: sites, OSPF + BGP, routing policy, ACLs).

Outputs (generated - never edit by hand):
  build/snapshot/configs/<device>.cfg  full EOS config: Batfish analyzes it AND the pipeline deploys it
                                       (external routers are copied in from lab/external/ so Batfish
                                       can simulate BGP end to end)
  lab/startup/<device>.cfg             bootstrap config -> Containerlab startup-config

Usage:
  python scripts/render.py           validate + render + write files
  python scripts/render.py --check   validate + render in memory only (for CI lint)
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

ROOT = Path(__file__).resolve().parents[1]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- inventory
class Interface(Strict):
    ip: ipaddress.IPv4Interface
    description: str = ""
    ospf: Literal["p2p", "passive", "none"] = "none"


class Neighbor(Strict):
    ip: ipaddress.IPv4Address
    remote_as: int = Field(ge=1, le=4294967295)
    description: str = ""
    route_map_in: Optional[str] = None
    route_map_out: Optional[str] = None


class Bgp(Strict):
    asn: int = Field(ge=1, le=4294967295)
    distance_ebgp: Optional[int] = Field(default=None, ge=1, le=255)
    networks: list[ipaddress.IPv4Network] = []
    neighbors: list[Neighbor] = Field(min_length=1)


class Device(Strict):
    site: str
    mgmt_ip: ipaddress.IPv4Address
    loopback: ipaddress.IPv4Interface
    interfaces: dict[str, Interface]
    ospf_default_originate: bool = False
    ospf_redistribute_bgp: bool = False
    bgp: Optional[Bgp] = None

    @field_validator("interfaces")
    @classmethod
    def ethernet_names(cls, v: dict[str, Interface]) -> dict[str, Interface]:
        for name in v:
            if not re.fullmatch(r"Ethernet\d+", name):
                raise ValueError(f"interface {name!r} must be named Ethernet<N>")
        return v


class Site(Strict):
    description: str
    deploy_order: int = Field(ge=1)


class External(Strict):
    mgmt_ip: ipaddress.IPv4Address
    config: str


class Mgmt(Strict):
    vrf: str
    gateway: ipaddress.IPv4Address
    prefix_len: int = Field(ge=8, le=30)


class Ospf(Strict):
    process_id: int = Field(ge=1, le=65535)
    area: ipaddress.IPv4Address


class Inventory(Strict):
    mgmt: Mgmt
    ospf: Ospf
    sites: dict[str, Site]
    devices: dict[str, Device]
    external: dict[str, External] = {}


class Zones(Strict):
    zones: dict[str, ipaddress.IPv4Network]


# ---------------------------------------------------------------- routing policy
PL_ENTRY = re.compile(r"^(\d+\.\d+\.\d+\.\d+/\d+)( (le|ge) \d+){0,2}$")


class RouteMapEntry(Strict):
    seq: int = Field(ge=1, le=65535)
    action: Literal["permit", "deny"]
    match_prefix_list: Optional[str] = None
    set_local_preference: Optional[int] = Field(default=None, ge=0)


class Routing(Strict):
    prefix_lists: dict[str, list[str]] = {}
    route_maps: dict[str, list[RouteMapEntry]] = {}

    @field_validator("prefix_lists")
    @classmethod
    def entries_valid(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        for name, entries in v.items():
            for e in entries:
                m = PL_ENTRY.match(e)
                if not m:
                    raise ValueError(f"prefix-list {name}: bad entry {e!r} (use 'A.B.C.D/N [le N] [ge N]')")
                ipaddress.IPv4Network(m.group(1))
        return v


# ---------------------------------------------------------------- ACL intent
class Rule(Strict):
    seq: int = Field(ge=1, le=65535)
    action: Literal["permit", "deny"]
    protocol: Literal["ip", "tcp", "udp", "icmp", "ospf"]
    src: str = "any"
    dst: str = "any"
    src_port: Optional[int] = Field(default=None, ge=1, le=65535)
    dst_port: Optional[int] = Field(default=None, ge=1, le=65535)
    remark: str = ""  # documentation only, not rendered

    @model_validator(mode="after")
    def ports_need_l4(self) -> "Rule":
        if (self.src_port or self.dst_port) and self.protocol not in ("tcp", "udp"):
            raise ValueError(f"seq {self.seq}: ports are only allowed with tcp/udp")
        return self


class Acl(Strict):
    name: str = Field(pattern=r"^[A-Z][A-Z0-9_-]*$")
    device: str
    interfaces: list[str] = Field(min_length=1)
    direction: Literal["in"] = "in"
    rules: list[Rule] = Field(min_length=1)

    @model_validator(mode="after")
    def seq_order(self) -> "Acl":
        seqs = [r.seq for r in self.rules]
        if seqs != sorted(set(seqs)):
            raise ValueError(f"{self.name}: sequence numbers must be unique and increasing")
        return self


class Intent(Strict):
    acls: list[Acl] = []


# ---------------------------------------------------------------- SIEM blocks (stretch goal)
BLOCK_SEQ_MAX = 990  # blocks use seq 10..990; the ACL's own rules must start at >= 1000


class Block(Strict):
    prefix: ipaddress.IPv4Network
    created: datetime
    expires: datetime
    reason: str
    alert_id: str

    @field_validator("created", "expires")
    @classmethod
    def utc(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


class Blocklist(Strict):
    acl: str
    max_blocks: int = Field(default=99, ge=1, le=99)
    blocks: list[Block] = []


class AllowEntry(Strict):
    prefix: ipaddress.IPv4Network
    owner: str


class Allowlist(Strict):
    allowlist: list[AllowEntry] = []


def apply_blocks(intent: Intent, bl: Blocklist, allow: Allowlist, now: datetime) -> list[str]:
    """Validate the blocklist and prepend active blocks as deny rules to the target ACL."""
    errors = []
    targets = [a for a in intent.acls if a.name == bl.acl]
    if len(targets) != 1:
        return [f"blocklist: ACL {bl.acl!r} must exist exactly once (found {len(targets)})"]
    acl = targets[0]
    if acl.rules[0].seq <= BLOCK_SEQ_MAX:
        errors.append(f"blocklist: {acl.name} rules must start above seq {BLOCK_SEQ_MAX}")
    active = sorted((b for b in bl.blocks if b.expires > now), key=lambda b: b.created)
    if len(active) > bl.max_blocks:
        errors.append(f"blocklist: {len(active)} active blocks exceeds max_blocks={bl.max_blocks}")
    seen = set()
    for b in active:
        for a in allow.allowlist:
            if b.prefix.overlaps(a.prefix):
                errors.append(f"blocklist: {b.prefix} overlaps allowlisted {a.prefix} ({a.owner})")
        if b.prefix in seen:
            errors.append(f"blocklist: {b.prefix} listed twice")
        seen.add(b.prefix)
    if not errors:
        acl.rules[:0] = [Rule(seq=10 * (i + 1), action="deny", protocol="ip", src=str(b.prefix))
                         for i, b in enumerate(active)]
    return errors


# ---------------------------------------------------------------- helpers
def load_yaml(rel: str) -> dict:
    with open(ROOT / rel, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def resolve(ref: str, zones: dict[str, ipaddress.IPv4Network]) -> Optional[ipaddress.IPv4Network]:
    """'any' -> None, 'zone:web' -> zone prefix, '10.1.0.0/16' -> that prefix."""
    if ref == "any":
        return None
    if ref.startswith("zone:"):
        zone = ref[5:]
        if zone not in zones:
            raise ValueError(f"unknown zone {zone!r} (known: {', '.join(zones)})")
        return zones[zone]
    try:
        return ipaddress.IPv4Network(ref)
    except ValueError as e:
        raise ValueError(f"{ref!r} is not 'any', 'zone:<name>' or a valid network ({e})") from None


def cross_check(inv: Inventory, zones: dict, intent: Intent, routing: Routing) -> list[str]:
    """Checks that span several files (the schemas can't see these)."""
    errors: list[str] = []
    for dname, dev in inv.devices.items():
        if dev.site not in inv.sites:
            errors.append(f"{dname}: unknown site {dev.site!r}")
        if dev.bgp:
            for n in dev.bgp.neighbors:
                for rm in (n.route_map_in, n.route_map_out):
                    if rm and rm not in routing.route_maps:
                        errors.append(f"{dname}: neighbor {n.ip} uses unknown route-map {rm!r}")
        if (dev.ospf_redistribute_bgp or dev.ospf_default_originate) and not any(
                i.ospf != "none" for i in dev.interfaces.values()):
            errors.append(f"{dname}: OSPF options set but no interface runs OSPF")
    for rm, entries in routing.route_maps.items():
        for e in entries:
            if e.match_prefix_list and e.match_prefix_list not in routing.prefix_lists:
                errors.append(f"route-map {rm} seq {e.seq}: unknown prefix-list {e.match_prefix_list!r}")
    for name, ext in inv.external.items():
        if not (ROOT / ext.config).exists():
            errors.append(f"external {name}: {ext.config} not found")

    bindings: set[tuple] = set()
    names: set[tuple] = set()
    for acl in intent.acls:
        dev = inv.devices.get(acl.device)
        if dev is None:
            errors.append(f"ACL {acl.name}: unknown device {acl.device!r}")
            continue
        for ifname in acl.interfaces:
            if ifname not in dev.interfaces:
                errors.append(f"ACL {acl.name}: {acl.device} has no interface {ifname}")
            if (acl.device, ifname, acl.direction) in bindings:
                errors.append(f"ACL {acl.name}: {acl.device} {ifname} already has an '{acl.direction}' ACL")
            bindings.add((acl.device, ifname, acl.direction))
        if (acl.device, acl.name) in names:
            errors.append(f"ACL {acl.name}: defined twice on {acl.device}")
        names.add((acl.device, acl.name))
        for r in acl.rules:
            for field in ("src", "dst"):
                try:
                    resolve(getattr(r, field), zones)
                except ValueError as e:
                    errors.append(f"ACL {acl.name} seq {r.seq} {field}: {e}")

    seen: dict[ipaddress.IPv4Address, str] = {}
    for dname, dev in inv.devices.items():
        addrs = [("Loopback0", dev.loopback.ip), ("Management0", dev.mgmt_ip)]
        addrs += [(n, i.ip.ip) for n, i in dev.interfaces.items()]
        for iname, ip in addrs:
            where = f"{dname} {iname}"
            if ip in seen:
                errors.append(f"duplicate IP {ip}: {seen[ip]} and {where}")
            seen[ip] = where
    return errors


def eos_rule(r: Rule, src, dst) -> str:
    parts = [str(r.seq), r.action, r.protocol, str(src) if src else "any"]
    if r.src_port:
        parts += ["eq", str(r.src_port)]
    parts.append(str(dst) if dst else "any")
    if r.dst_port:
        parts += ["eq", str(r.dst_port)]
    return " ".join(parts)


def device_context(name: str, dev: Device, inv: Inventory, zones: dict, intent: Intent,
                   routing: Routing) -> dict:
    acls_here = [a for a in intent.acls if a.device == name]
    acl_on = {ifname: a.name for a in acls_here for ifname in a.interfaces}

    interfaces = []
    for iname in sorted(dev.interfaces, key=lambda n: int(n[len("Ethernet"):])):
        i = dev.interfaces[iname]
        interfaces.append({
            "name": iname,
            "description": i.description,
            "cidr": i.ip.with_prefixlen,
            "network": str(i.ip.network),
            "ospf": i.ospf,
            "acl_in": acl_on.get(iname),
        })

    acls = [{"name": a.name,
             "rules": [{"eos": eos_rule(r, resolve(r.src, zones), resolve(r.dst, zones))} for r in a.rules]}
            for a in acls_here]

    bgp = None
    used_rm: list[str] = []
    if dev.bgp:
        bgp = {
            "asn": dev.bgp.asn,
            "distance_ebgp": dev.bgp.distance_ebgp,
            "networks": [str(n) for n in dev.bgp.networks],
            "neighbors": [{"ip": str(n.ip), "remote_as": n.remote_as, "description": n.description or "peer",
                           "route_map_in": n.route_map_in, "route_map_out": n.route_map_out}
                          for n in dev.bgp.neighbors],
        }
        for n in dev.bgp.neighbors:
            for rm in (n.route_map_in, n.route_map_out):
                if rm and rm not in used_rm:
                    used_rm.append(rm)
    used_pl: list[str] = []
    for rm in used_rm:
        for e in routing.route_maps[rm]:
            if e.match_prefix_list and e.match_prefix_list not in used_pl:
                used_pl.append(e.match_prefix_list)

    return {
        "hostname": name,
        "site": dev.site,
        # Same env vars the deploy scripts use. Lab default: admin/admin.
        "admin_user": os.environ.get("NETCONF_USER") or "admin",
        "admin_password": os.environ.get("NETCONF_PASS") or "admin",
        "mgmt": {"vrf": inv.mgmt.vrf, "ip": str(dev.mgmt_ip), "prefix_len": inv.mgmt.prefix_len,
                 "gateway": str(inv.mgmt.gateway)},
        "router_id": str(dev.loopback.ip),
        "loopback": {"cidr": dev.loopback.with_prefixlen, "network": str(dev.loopback.network)},
        "interfaces": interfaces,
        "acls": acls,
        "ospf": {
            "enabled": any(i["ospf"] != "none" for i in interfaces),
            "process_id": inv.ospf.process_id,
            "area": str(inv.ospf.area),
            "redistribute_bgp": dev.ospf_redistribute_bgp,
            "default_originate": dev.ospf_default_originate,
        },
        "bgp": bgp,
        "prefix_lists": [{"name": p, "entries": routing.prefix_lists[p]} for p in used_pl],
        "route_maps": [{"name": r, "entries": [e.model_dump() for e in routing.route_maps[r]]} for r in used_rm],
    }


OUTPUTS = {
    "build/snapshot/configs/{}.cfg": "eos.j2",  # Batfish snapshot AND what gets deployed
    "lab/startup/{}.cfg": "bootstrap.j2",
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="validate and render without writing files")
    args = ap.parse_args()

    try:
        inv = Inventory.model_validate(load_yaml("inventory/devices.yml"))
        zones = Zones.model_validate(load_yaml("inventory/zones.yml")).zones
        intent = Intent.model_validate(load_yaml("intent/acls.yml"))
        routing = Routing.model_validate(load_yaml("intent/routing.yml"))
        blocklist = Blocklist.model_validate(load_yaml("intent/blocklist.yml")) \
            if (ROOT / "intent/blocklist.yml").exists() else None
        allow = Allowlist.model_validate(load_yaml("inventory/allowlist.yml")) \
            if (ROOT / "inventory/allowlist.yml").exists() else Allowlist()
    except ValidationError as e:
        print(f"SCHEMA ERROR\n{e}", file=sys.stderr)
        return 1

    errors = apply_blocks(intent, blocklist, allow, datetime.now(timezone.utc)) if blocklist else []
    errors += cross_check(inv, zones, intent, routing)
    if errors:
        print("INTENT ERRORS", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    env = Environment(
        loader=FileSystemLoader(ROOT / "templates"),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )

    def emit(rel: str, text: str) -> None:
        out = ROOT / rel
        if args.check:
            print(f"ok    {rel}")
        else:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {rel}")

    for name, dev in inv.devices.items():
        ctx = device_context(name, dev, inv, zones, intent, routing)
        for pattern, template in OUTPUTS.items():
            emit(pattern.format(name), env.get_template(template).render(**ctx))
    for name, ext in inv.external.items():   # external routers: copied as-is into the Batfish snapshot
        if args.check:
            print(f"ok    build/snapshot/configs/{name}.cfg (external)")
        else:
            dst = ROOT / "build/snapshot/configs" / f"{name}.cfg"
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / ext.config, dst)
            print(f"wrote build/snapshot/configs/{name}.cfg (external, copied)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
