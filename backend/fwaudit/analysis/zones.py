"""Trust classification of zones and interfaces, always with the evidence used.

Evidence strength: administrator override > explicit role > default route > public address > name.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..model import ANY, FirewallConfig, Interface
from ..sets import cidr_range, is_public4

KINDS = ("external", "internal", "dmz", "mgmt", "vpn", "guest", "unknown")
_NAME = [
    ("mgmt", re.compile(r"(?:^|[^a-z])(?:mgmt|management|oob|admin[-_ ]?net)", re.I)),
    ("guest", re.compile(r"guest|visitor|byod|ضيوف|زوار", re.I)),
    ("dmz", re.compile(r"(?:^|[^a-z])dmz|perimeter|extranet", re.I)),
    ("external", re.compile(r"(?:^|[^a-z])(?:wan\d*|internet|outside|untrust(?:ed)?|external|isp\d*|public)(?:[^a-z]|$)|انترنت|إنترنت", re.I)),
    ("vpn", re.compile(r"vpn|ipsec|tunnel|ssl\.|globalprotect|anyconnect", re.I)),
    ("internal", re.compile(r"(?:^|[^a-z])(?:lan\d*|internal|inside|trust(?:ed)?|users?|servers?|srv|corp|office|data ?center|dc|voice|voip|prod|core|db|branch)(?:[^a-z]|$)|داخلي", re.I)),
]


@dataclass
class ZoneClass:
    kind: str = "unknown"
    confidence: int = 0
    evidence: list[dict] = field(default_factory=list)     # {code, detail}


class ZoneModel:
    def __init__(self, cfg: FirewallConfig, overrides: dict[str, str] | None = None):
        self.cfg = cfg
        self.overrides = overrides or {}
        self.by_if: dict[tuple[str, str], Interface] = {(i.scope, i.name): i for i in cfg.interfaces}
        self.members: dict[tuple[str, str], list[str]] = {(z.scope, z.name): z.interfaces for z in cfg.zones}
        self.default_if = {(r.scope, r.interface) for r in cfg.routes if r.dst in ("0.0.0.0/0", "::/0") and r.interface}
        self.cache: dict[tuple[str, str], ZoneClass] = {}

    def classify(self, scope: str, name: str) -> ZoneClass:
        k = (scope, name)
        if k not in self.cache:
            self.cache[k] = self._classify(scope, name)
        return self.cache[k]

    def _classify(self, scope: str, name: str) -> ZoneClass:
        if name in self.overrides and self.overrides[name] in KINDS:
            return ZoneClass(self.overrides[name], 100, [{"code": "override", "detail": name}])
        if name == ANY:
            return ZoneClass("unknown", 100, [{"code": "any_zone", "detail": name}])
        cands: list[ZoneClass] = []
        itf = self.by_if.get((scope, name))
        mem = self.members.get((scope, name))
        if itf:
            cands.append(self._interface(itf))
        if (scope, name) in self.default_if:
            cands.append(ZoneClass("external", 90, [{"code": "default_route", "detail": name}]))
        for m in mem or []:
            i = self.by_if.get((scope, m))
            c = self._interface(i) if i else ZoneClass()
            if (scope, m) in self.default_if:
                c = max(c, ZoneClass("external", 90, [{"code": "default_route", "detail": m}]), key=lambda z: z.confidence)
            if c.kind != "unknown":
                cands.append(c)
        cands.append(self._by_name(name))
        best = max(cands, key=lambda z: (z.confidence, z.kind == "external"), default=ZoneClass())
        return best if best.confidence else ZoneClass("unknown", 0, [{"code": "no_evidence", "detail": name}])

    def _by_name(self, *texts: str) -> ZoneClass:
        for t in texts:
            if t:
                for kind, rx in _NAME:
                    if rx.search(t):
                        return ZoneClass(kind, 60, [{"code": "name", "detail": t}])
        return ZoneClass()

    def _interface(self, i: Interface) -> ZoneClass:
        if i.extra.get("dedicated_mgmt"):
            return ZoneClass("mgmt", 95, [{"code": "dedicated_mgmt", "detail": i.name}])
        if i.role in ("wan", "dmz"):
            return ZoneClass("external" if i.role == "wan" else "dmz", 95, [{"code": "role", "detail": f"{i.name}: {i.role}"}])
        if i.security_level == 0:
            return ZoneClass("external", 95, [{"code": "security_level", "detail": f"{i.name}: 0"}])
        if (i.scope, i.name) in self.default_if or (i.zone and (i.scope, i.zone) in self.default_if and i.extra.get("sdwan")):
            return ZoneClass("external", 90, [{"code": "default_route", "detail": i.name}])
        if i.kind == "tunnel" or i.name.startswith(("ssl.", "tunnel.")):
            return ZoneClass("vpn", 90, [{"code": "tunnel", "detail": i.name}])
        for ip in i.ips:
            try:
                f, r = cidr_range(ip.split("/")[0])
            except ValueError:
                continue
            if f == 4 and is_public4(*r):
                return ZoneClass("external", 75, [{"code": "public_ip", "detail": f"{i.name}: {ip}"}])
        by_name = self._by_name(i.name, i.alias, i.description)
        if i.role == "lan":
            if by_name.kind in ("mgmt", "guest"):
                return by_name
            return ZoneClass("internal", 90, [{"code": "role", "detail": f"{i.name}: lan"}])
        if by_name.confidence:
            return by_name
        if i.security_level == 100:
            return ZoneClass("internal", 90, [{"code": "security_level", "detail": f"{i.name}: 100"}])
        if i.ips:
            return ZoneClass("internal", 50, [{"code": "private_ip", "detail": f"{i.name}: {i.ips[0]}"}])
        return ZoneClass()

    def kinds(self, scope: str, names: list[str]) -> set[str]:
        """Classes reached by a rule side. 'any' expands to every zone class seen on the device."""
        if ANY in names:
            all_names = [i.name for i in self.cfg.interfaces if i.scope == scope and i.enabled and not i.extra.get("no_transit")] + \
                        [z.name for z in self.cfg.zones if z.scope == scope]
            return {self.classify(scope, n).kind for n in all_names} or {"unknown"}
        return {self.classify(scope, n).kind for n in names} or {"unknown"}

    def confidence(self, scope: str, names: list[str]) -> int:
        return min((self.classify(scope, n).confidence or 40 for n in names), default=40)
