"""Resolve names used by rules into exact sets, following groups with cycle protection."""
from __future__ import annotations

from collections import defaultdict

from ..model import ANY, AddressGroup, AddressObject, FirewallConfig, NatRule, ServiceGroup, ServiceObject
from ..sets import (ADDR_ANY, ADDR_ANY4, ADDR_EMPTY, FULL4, FULL6, SVC_ANY, SVC_EMPTY, AddressSet, ServiceSet, cidr_range,
                    compact, norm)

SHARED = ("shared", "global")
MAX_NEST = 64


class Resolver:
    def __init__(self, cfg: FirewallConfig):
        self.cfg = cfg
        self.addr: dict[tuple[str, str], AddressObject] = {(a.scope, a.name): a for a in cfg.addresses}
        self.agrp: dict[tuple[str, str], AddressGroup] = {(g.scope, g.name): g for g in cfg.address_groups}
        self.svc: dict[tuple[str, str], ServiceObject] = {(s.scope, s.name): s for s in cfg.services}
        self.sgrp: dict[tuple[str, str], ServiceGroup] = {(g.scope, g.name): g for g in cfg.service_groups}
        self.vip: dict[tuple[str, str], NatRule] = {(n.scope, n.name): n for n in cfg.nat_rules if n.referenced_as_object}
        self._ac: dict[tuple[str, str], AddressSet] = {}
        self._sc: dict[tuple[str, str], ServiceSet] = {}
        self.unresolved: dict[str, set[tuple[str, str]]] = defaultdict(set)   # kind -> {(scope, name)}
        self.cycles: set[tuple[str, str]] = set()
        self.depth: dict[tuple[str, str], int] = {}
        self.v6_rules = any(a.v6 for a in cfg.addresses)

    def find(self, table: dict, scope: str, name: str):
        for sc in (scope, *SHARED):
            if (sc, name) in table:
                return table[sc, name]
        return None

    # ------------------------------------------------------------- addresses
    def address(self, scope: str, name: str) -> AddressSet:
        key = (scope, name)
        if key not in self._ac:
            self._ac[key] = self._address(scope, name, ())
        return self._ac[key]

    def _address(self, scope: str, name: str, stack: tuple) -> AddressSet:
        o = self.find(self.addr, scope, name)
        if o is not None:
            if o.kind == "none":
                return ADDR_EMPTY
            if o.opaque_family is not None:
                return AddressSet(norm(o.v4), norm(o.v6), frozenset({(o.opaque_family, name)}))
            return AddressSet(norm(o.v4), norm(o.v6))
        if name in (ANY, "any4") or (name == "all" and self.cfg.device.vendor == "fortios"):
            return ADDR_ANY if name == ANY and self.cfg.device.vendor != "fortios" else ADDR_ANY4
        if name == "any6":
            return AddressSet((), FULL6)
        v = self.find(self.vip, scope, name)
        if v is not None:
            return AddressSet(atoms=frozenset({("vip", name)}))
        g = self.find(self.agrp, scope, name)
        if g is not None:
            if name in stack or len(stack) > MAX_NEST:
                self.cycles.add((scope, name))
                return ADDR_EMPTY
            if g.dynamic:
                self.depth[scope, name] = 1
                return AddressSet(atoms=frozenset({(0, name)}))
            out, depth = ADDR_EMPTY, 0
            for m in g.members:
                out = out.union(self._ac.get((scope, m)) or self._address(scope, m, stack + (name,)))
                depth = max(depth, self.depth.get((scope, m), 0))
            self.depth[scope, name] = depth + 1
            for m in g.exclude:
                ex = self._address(scope, m, stack + (name,))
                out = out.diff(ex)
                if ex.atoms:               # excluded content unknown: result is not exact
                    out = AddressSet(out.v4, out.v6, out.atoms | {(0, f"{name} (exclusion)")})
            self._ac[scope, name] = out
            return out
        if name.startswith("isdb:"):
            return AddressSet(atoms=frozenset({(4, name)}))
        try:                                            # literal
            if "-" in name and "/" not in name:
                lo, hi = name.split("-", 1)
                f, a = cidr_range(lo)
                r = (a[0], cidr_range(hi)[1][1])
            else:
                f, r = cidr_range(name)
            return AddressSet((r,)) if f == 4 else AddressSet((), (r,))
        except ValueError:
            pass
        self.unresolved["address"].add((scope, name))
        return AddressSet(atoms=frozenset({(0, f"?{name}")}))

    def addresses(self, scope: str, names: list[str], negate: bool = False) -> AddressSet:
        out = ADDR_EMPTY
        for n in names:
            out = out.union(self.address(scope, n))
        if negate:
            full = AddressSet(FULL4 if out.v4 or not out.v6 else (), FULL6 if out.v6 else ())
            res = full.diff(out)
            if out.atoms:                               # complement of unknown content is unknown
                return AddressSet(atoms=frozenset({(0, "!" + ",".join(sorted(str(a[1]) for a in out.atoms)))}))
            return res
        return out

    # ------------------------------------------------------------- services
    def service(self, scope: str, name: str) -> ServiceSet:
        key = (scope, name)
        if key not in self._sc:
            self._sc[key] = self._service(scope, name, ())
        return self._sc[key]

    @staticmethod
    def from_entries(entries, atoms=frozenset()) -> ServiceSet:
        by: dict[int, list] = defaultdict(list)
        for e in entries:
            if e.proto is None:
                return SVC_ANY
            dst = (0, 65535) if e.dst == (1, 65535) else e.dst
            by[e.proto].append((e.src, dst))
        return ServiceSet(tuple((p, compact(tuple(r))) for p, r in sorted(by.items())), False, atoms)

    def _service(self, scope: str, name: str, stack: tuple) -> ServiceSet:
        o = self.find(self.svc, scope, name)
        if o is not None:
            if o.opaque:
                return ServiceSet(atoms=frozenset({name}))
            return self.from_entries(o.entries)
        g = self.find(self.sgrp, scope, name)
        if g is not None:
            if name in stack or len(stack) > MAX_NEST:
                self.cycles.add((scope, name))
                return SVC_EMPTY
            out, depth = SVC_EMPTY, 0
            for m in g.members:
                out = out.union(self._service(scope, m, stack + (name,)))
                depth = max(depth, self.depth.get((scope, m), 0))
            self.depth[scope, name] = depth + 1
            return out
        if name == ANY:
            return SVC_ANY
        if self.cfg.device.vendor == "fortios":
            from ..parsers.fortios.facts import BUILTIN_SERVICES
            if name in BUILTIN_SERVICES:
                from ..model import ServiceEntry
                return self.from_entries([ServiceEntry(proto=p, src=(lo, lo) if p == 1 and lo else (0, 65535),
                                                       dst=(0, 65535) if p in (1, 58, 47, 50) else (lo, hi))
                                          for p, lo, hi in BUILTIN_SERVICES[name]])
        self.unresolved["service"].add((scope, name))
        return ServiceSet(atoms=frozenset({f"?{name}"}))

    def services(self, scope: str, names: list[str], negate: bool = False) -> ServiceSet:
        out = SVC_EMPTY
        for n in names:
            out = out.union(self.service(scope, n))
        if negate:
            return ServiceSet(atoms=frozenset({"!" + ",".join(sorted(out.atoms))})) if out.atoms else SVC_ANY.diff(out)
        return out

    def vip_members(self, scope: str, names: list[str]) -> list[NatRule]:
        out: list[NatRule] = []
        seen: set[str] = set()

        def walk(n: str, d: int) -> None:
            if n in seen or d > MAX_NEST:
                return
            seen.add(n)
            if v := self.find(self.vip, scope, n):
                out.append(v)
            elif g := self.find(self.agrp, scope, n):
                for m in g.members:
                    walk(m, d + 1)
        for n in names:
            walk(n, 0)
        return out
