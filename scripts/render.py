#!/usr/bin/env python3
"""Turn the YAML source of truth into router configs.

Writes build/snapshot/configs/<router>.cfg (checked by Batfish, then deployed)
and lab/startup/<router>.cfg (Containerlab boot config).
Use --check to validate without writing files.
"""
import argparse
import ipaddress
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

ROOT = Path(__file__).resolve().parents[1]
IP, NET, IFACE = ipaddress.IPv4Address, ipaddress.IPv4Network, ipaddress.IPv4Interface
ASN = Field(ge=1, le=4294967295)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---- inventory/devices.yml
class Interface(Model):
    ip: IFACE
    description: str = ""
    ospf: Literal["p2p", "passive", "none"] = "none"


class Neighbor(Model):
    ip: IP
    remote_as: int = ASN
    description: str = ""
    route_map_in: Optional[str] = None
    route_map_out: Optional[str] = None


class Bgp(Model):
    asn: int = ASN
    distance_ebgp: Optional[int] = Field(default=None, ge=1, le=255)
    networks: list[NET] = []
    neighbors: list[Neighbor] = Field(min_length=1)


class Device(Model):
    site: str
    mgmt_ip: IP
    loopback: IFACE
    interfaces: dict[str, Interface]
    ospf_default_originate: bool = False
    ospf_redistribute_bgp: bool = False
    bgp: Optional[Bgp] = None

    @field_validator("interfaces")
    @classmethod
    def ethernet_names(cls, v):
        bad = [n for n in v if not re.fullmatch(r"Ethernet\d+", n)]
        if bad:
            raise ValueError(f"interfaces must be named Ethernet<N>: {bad}")
        return v


class Mgmt(Model):
    vrf: str
    gateway: IP
    prefix_len: int = Field(ge=8, le=30)


class Ospf(Model):
    process_id: int = Field(ge=1, le=65535)
    area: IP


class Site(Model):
    description: str
    deploy_order: int = Field(ge=1)


class External(Model):
    mgmt_ip: IP
    config: str


class Inventory(Model):
    mgmt: Mgmt
    ospf: Ospf
    sites: dict[str, Site]
    devices: dict[str, Device]
    external: dict[str, External] = {}


# ---- intent/routing.yml
class RouteMapEntry(Model):
    seq: int = Field(ge=1, le=65535)
    action: Literal["permit", "deny"]
    match_prefix_list: Optional[str] = None
    set_local_preference: Optional[int] = Field(default=None, ge=0)


class Routing(Model):
    prefix_lists: dict[str, list[str]] = {}
    route_maps: dict[str, list[RouteMapEntry]] = {}

    @field_validator("prefix_lists")
    @classmethod
    def valid_entries(cls, v):
        for name, entries in v.items():
            for e in entries:
                m = re.fullmatch(r"(\S+)( (le|ge) \d+){0,2}", e)
                if not m:
                    raise ValueError(f"prefix-list {name}: bad entry {e!r}")
                NET(m.group(1))
        return v


# ---- intent/acls.yml
class Rule(Model):
    seq: int = Field(ge=1, le=65535)
    action: Literal["permit", "deny"]
    protocol: Literal["ip", "tcp", "udp", "icmp", "ospf"]
    src: str = "any"
    dst: str = "any"
    src_port: Optional[int] = Field(default=None, ge=1, le=65535)
    dst_port: Optional[int] = Field(default=None, ge=1, le=65535)
    remark: str = ""

    @model_validator(mode="after")
    def ports_need_tcp_udp(self):
        if (self.src_port or self.dst_port) and self.protocol not in ("tcp", "udp"):
            raise ValueError(f"seq {self.seq}: ports are only allowed with tcp/udp")
        return self


class Acl(Model):
    name: str = Field(pattern=r"^[A-Z][A-Z0-9_-]*$")
    device: str
    interfaces: list[str] = Field(min_length=1)
    direction: Literal["in"] = "in"
    rules: list[Rule] = Field(min_length=1)

    @model_validator(mode="after")
    def seq_order(self):
        seqs = [r.seq for r in self.rules]
        if seqs != sorted(set(seqs)):
            raise ValueError(f"{self.name}: sequence numbers must be unique and increasing")
        return self


class Intent(Model):
    acls: list[Acl] = []


# ---- SIEM blocks: intent/blocklist.yml + inventory/allowlist.yml
class Block(Model):
    prefix: NET
    created: datetime
    expires: datetime
    reason: str
    alert_id: str

    @field_validator("created", "expires")
    @classmethod
    def utc(cls, v):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


class Blocklist(Model):
    acl: str
    max_blocks: int = Field(default=99, ge=1, le=99)
    blocks: list[Block] = []


class AllowEntry(Model):
    prefix: NET
    owner: str


class Allowlist(Model):
    allowlist: list[AllowEntry] = []


def load(rel):
    path = ROOT / rel
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def resolve(ref, zones):
    """'any' -> None, 'zone:web' -> the zone's network, '10.1.0.0/16' -> that network."""
    if ref == "any":
        return None
    if ref.startswith("zone:"):
        if ref[5:] not in zones:
            raise ValueError(f"unknown zone {ref[5:]!r}")
        return zones[ref[5:]]
    try:
        return NET(ref)
    except ValueError:
        raise ValueError(f"{ref!r} is not 'any', 'zone:<name>' or a network") from None


def apply_blocks(intent, blocklist, allow):
    """Put active SIEM blocks at the top of their ACL (seq 10, 20, ...)."""
    errors = []
    acl = next((a for a in intent.acls if a.name == blocklist.acl), None)
    if acl is None:
        return [f"blocklist: ACL {blocklist.acl} not found"]
    if acl.rules[0].seq < 1000:
        errors.append(f"blocklist: {acl.name} rules must start at seq 1000 or higher")
    now = datetime.now(timezone.utc)
    active = sorted((b for b in blocklist.blocks if b.expires > now), key=lambda b: b.created)
    if len(active) > blocklist.max_blocks:
        errors.append(f"blocklist: more than {blocklist.max_blocks} active blocks")
    for b in active:
        for a in allow.allowlist:
            if b.prefix.overlaps(a.prefix):
                errors.append(f"blocklist: {b.prefix} overlaps allowlisted {a.prefix} ({a.owner})")
    if len({b.prefix for b in active}) != len(active):
        errors.append("blocklist: a prefix is listed twice")
    if not errors:
        acl.rules[:0] = [Rule(seq=10 * (i + 1), action="deny", protocol="ip", src=str(b.prefix))
                         for i, b in enumerate(active)]
    return errors


def cross_check(inv, zones, intent, routing):
    """Checks that need more than one file."""
    errors = []
    for name, dev in inv.devices.items():
        if dev.site not in inv.sites:
            errors.append(f"{name}: unknown site {dev.site}")
        for n in dev.bgp.neighbors if dev.bgp else []:
            for rm in (n.route_map_in, n.route_map_out):
                if rm and rm not in routing.route_maps:
                    errors.append(f"{name}: unknown route-map {rm}")
    for rm, entries in routing.route_maps.items():
        for e in entries:
            if e.match_prefix_list and e.match_prefix_list not in routing.prefix_lists:
                errors.append(f"route-map {rm}: unknown prefix-list {e.match_prefix_list}")
    for name, ext in inv.external.items():
        if not (ROOT / ext.config).exists():
            errors.append(f"external {name}: {ext.config} not found")

    used = set()
    for acl in intent.acls:
        dev = inv.devices.get(acl.device)
        if dev is None:
            errors.append(f"ACL {acl.name}: unknown device {acl.device}")
            continue
        for ifname in acl.interfaces:
            if ifname not in dev.interfaces:
                errors.append(f"ACL {acl.name}: {acl.device} has no {ifname}")
            if (acl.device, ifname) in used:
                errors.append(f"ACL {acl.name}: {acl.device} {ifname} already has an ACL")
            used.add((acl.device, ifname))
        for r in acl.rules:
            for ref in (r.src, r.dst):
                try:
                    resolve(ref, zones)
                except ValueError as e:
                    errors.append(f"ACL {acl.name} seq {r.seq}: {e}")

    seen = {}
    for name, dev in inv.devices.items():
        for where, ip in [("Loopback0", dev.loopback.ip), ("Management0", dev.mgmt_ip)] + \
                         [(i, x.ip.ip) for i, x in dev.interfaces.items()]:
            if ip in seen:
                errors.append(f"duplicate IP {ip}: {seen[ip]} and {name} {where}")
            seen[ip] = f"{name} {where}"
    return errors


def eos_rule(r, zones):
    src, dst = resolve(r.src, zones), resolve(r.dst, zones)
    parts = [str(r.seq), r.action, r.protocol, str(src) if src else "any"]
    if r.src_port:
        parts += ["eq", str(r.src_port)]
    parts.append(str(dst) if dst else "any")
    if r.dst_port:
        parts += ["eq", str(r.dst_port)]
    return " ".join(parts)


def device_context(name, dev, inv, zones, intent, routing):
    """Everything the templates need for one router."""
    acls = [a for a in intent.acls if a.device == name]
    acl_on = {ifname: a.name for a in acls for ifname in a.interfaces}
    interfaces = [{"name": n, "description": i.description, "cidr": i.ip.with_prefixlen,
                   "network": str(i.ip.network), "ospf": i.ospf, "acl_in": acl_on.get(n)}
                  for n, i in sorted(dev.interfaces.items(), key=lambda kv: int(kv[0][8:]))]

    bgp, route_maps = None, []
    if dev.bgp:
        bgp = {"asn": dev.bgp.asn, "distance_ebgp": dev.bgp.distance_ebgp,
               "networks": [str(n) for n in dev.bgp.networks],
               "neighbors": [{"ip": str(n.ip), "remote_as": n.remote_as, "description": n.description or "peer",
                              "route_map_in": n.route_map_in, "route_map_out": n.route_map_out}
                             for n in dev.bgp.neighbors]}
        for n in dev.bgp.neighbors:
            for rm in (n.route_map_in, n.route_map_out):
                if rm and rm not in route_maps:
                    route_maps.append(rm)
    prefix_lists = []
    for rm in route_maps:
        for e in routing.route_maps[rm]:
            if e.match_prefix_list and e.match_prefix_list not in prefix_lists:
                prefix_lists.append(e.match_prefix_list)

    return {
        "hostname": name,
        "site": dev.site,
        "admin_user": os.environ.get("NETCONF_USER") or "admin",
        "admin_password": os.environ.get("NETCONF_PASS") or "admin",
        "mgmt": {"vrf": inv.mgmt.vrf, "ip": str(dev.mgmt_ip), "prefix_len": inv.mgmt.prefix_len,
                 "gateway": str(inv.mgmt.gateway)},
        "router_id": str(dev.loopback.ip),
        "loopback": {"cidr": dev.loopback.with_prefixlen, "network": str(dev.loopback.network)},
        "interfaces": interfaces,
        "acls": [{"name": a.name, "rules": [{"eos": eos_rule(r, zones)} for r in a.rules]} for a in acls],
        "ospf": {"enabled": any(i["ospf"] != "none" for i in interfaces),
                 "process_id": inv.ospf.process_id, "area": str(inv.ospf.area),
                 "redistribute_bgp": dev.ospf_redistribute_bgp, "default_originate": dev.ospf_default_originate},
        "bgp": bgp,
        "prefix_lists": [{"name": p, "entries": routing.prefix_lists[p]} for p in prefix_lists],
        "route_maps": [{"name": r, "entries": [e.model_dump() for e in routing.route_maps[r]]} for r in route_maps],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate only, write nothing")
    args = parser.parse_args()

    try:
        inv = Inventory.model_validate(load("inventory/devices.yml"))
        zones = {k: NET(v) for k, v in load("inventory/zones.yml")["zones"].items()}
        intent = Intent.model_validate(load("intent/acls.yml"))
        routing = Routing.model_validate(load("intent/routing.yml"))
        blocklist = Blocklist.model_validate(load("intent/blocklist.yml")) if load("intent/blocklist.yml") else None
        allow = Allowlist.model_validate(load("inventory/allowlist.yml"))
    except (ValidationError, ValueError) as e:
        print(f"SCHEMA ERROR\n{e}", file=sys.stderr)
        return 1

    errors = apply_blocks(intent, blocklist, allow) if blocklist else []
    errors += cross_check(inv, zones, intent, routing)
    if errors:
        print("INTENT ERRORS", *[f"  - {e}" for e in errors], sep="\n", file=sys.stderr)
        return 1

    env = Environment(loader=FileSystemLoader(ROOT / "templates"), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    outputs = {"build/snapshot/configs/{}.cfg": "eos.j2", "lab/startup/{}.cfg": "bootstrap.j2"}

    for name, dev in inv.devices.items():
        ctx = device_context(name, dev, inv, zones, intent, routing)
        for path, template in outputs.items():
            text = env.get_template(template).render(**ctx)
            write(path.format(name), text, args.check)
    for name, ext in inv.external.items():   # other companies' routers: copied as-is for Batfish
        write(f"build/snapshot/configs/{name}.cfg", (ROOT / ext.config).read_text(encoding="utf-8"), args.check)
    return 0


def write(rel, text, check_only):
    if check_only:
        print(f"ok    {rel}")
        return
    out = ROOT / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {rel}")


if __name__ == "__main__":
    sys.exit(main())
