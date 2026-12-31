"""Exact set algebra used by relationship analysis.

Addresses are unions of integer intervals (IPv4 and IPv6 separately) plus *atoms*: opaque
elements (FQDN, geography, dynamic group, unresolved reference) whose IP content is not
known from the configuration. An atom is only ever considered covered by the same atom or by
the complete address space, so every "covers" answer is a proof, never a guess.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Iterable

Ivs = tuple[tuple[int, int], ...]
V4_MAX = 2**32 - 1
V6_MAX = 2**128 - 1
FULL4: Ivs = ((0, V4_MAX),)
FULL6: Ivs = ((0, V6_MAX),)
P_FULL = (0, 65535)


def norm(items: Iterable[tuple[int, int]]) -> Ivs:
    out: list[list[int]] = []
    for lo, hi in sorted(items):
        if hi < lo:
            continue
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1][1] = hi
        else:
            out.append([lo, hi])
    return tuple((a, b) for a, b in out)


def iv_subset(a: Ivs, b: Ivs) -> bool:
    """a is a subset of b (both normalised)."""
    if not a:
        return True
    if not b or a[0][0] < b[0][0] or a[-1][1] > b[-1][1]:
        return False
    j = 0
    for lo, hi in a:
        while j < len(b) and b[j][1] < lo:
            j += 1
        if j == len(b) or b[j][0] > lo or b[j][1] < hi:
            return False
    return True


def iv_overlap(a: Ivs, b: Ivs) -> bool:
    if not a or not b or a[0][0] > b[-1][1] or b[0][0] > a[-1][1]:
        return False
    i = j = 0
    while i < len(a) and j < len(b):
        if a[i][1] < b[j][0]:
            i += 1
        elif b[j][1] < a[i][0]:
            j += 1
        else:
            return True
    return False


def iv_intersect(a: Ivs, b: Ivs) -> Ivs:
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def iv_diff(a: Ivs, b: Ivs) -> Ivs:
    out = []
    j = 0
    for lo, hi in a:
        cur = lo
        while j < len(b) and b[j][1] < cur:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= hi:
            if b[k][0] > cur:
                out.append((cur, b[k][0] - 1))
            cur = max(cur, b[k][1] + 1)
            if cur > hi:
                break
            k += 1
        if cur <= hi:
            out.append((cur, hi))
    return tuple(out)


def iv_size(a: Ivs) -> int:
    return sum(h - lo + 1 for lo, h in a)


# --------------------------------------------------------------------------- addresses
@dataclass(frozen=True)
class AddressSet:
    v4: Ivs = ()
    v6: Ivs = ()
    # (family, name): family 4/6/0 or "vip" (a destination translation, matched only by itself)
    atoms: frozenset = field(default_factory=frozenset)

    @cached_property
    def _hash(self) -> int:
        return hash((self.v4, self.v6, self.atoms))

    def __hash__(self) -> int:
        return self._hash

    @property
    def empty(self) -> bool:
        return not (self.v4 or self.v6 or self.atoms)

    @property
    def is_any(self) -> bool:
        """Covers the whole IPv4 space (and IPv6 when the rule carries IPv6 at all)."""
        return self.v4 == FULL4 and self.v6 in ((), FULL6)

    @property
    def size4(self) -> int:
        return iv_size(self.v4)

    @property
    def resolved(self) -> bool:
        return not self.atoms

    def _covers_atom(self, atom) -> bool:
        if atom in self.atoms:
            return True
        fam = atom[0]
        if fam == "vip":
            return False
        if fam == 4:
            return self.v4 == FULL4
        if fam == 6:
            return self.v6 == FULL6
        return self.v4 == FULL4 and self.v6 == FULL6

    def covers(self, other: "AddressSet") -> bool:
        return (iv_subset(other.v4, self.v4) and iv_subset(other.v6, self.v6)
                and all(self._covers_atom(a) for a in other.atoms))

    def overlaps(self, other: "AddressSet") -> bool:
        """Definite overlap only."""
        if iv_overlap(self.v4, other.v4) or iv_overlap(self.v6, other.v6):
            return True
        if self.atoms & other.atoms:
            return True
        return any(other._covers_atom(a) for a in self.atoms) or any(self._covers_atom(a) for a in other.atoms)

    def may_overlap(self, other: "AddressSet") -> bool:
        if self.empty or other.empty:
            return False
        if self.overlaps(other):
            return True
        def fams(s):
            f = {a[0] for a in s.atoms}
            return f
        for x, y in ((self, other), (other, self)):
            f = fams(x)
            if (4 in f or 0 in f) and (y.v4 or fams(y) & {4, 0}):
                return True
            if (6 in f or 0 in f) and (y.v6 or fams(y) & {6, 0}):
                return True
        return False

    def union(self, o: "AddressSet") -> "AddressSet":
        if o is self:
            return self
        return AddressSet(norm(self.v4 + o.v4), norm(self.v6 + o.v6), self.atoms | o.atoms)

    def diff(self, o: "AddressSet") -> "AddressSet":
        """Over-approximation of self minus o (never drops something not proven covered)."""
        return AddressSet(iv_diff(self.v4, o.v4), iv_diff(self.v6, o.v6),
                          frozenset(a for a in self.atoms if not o._covers_atom(a)))

    def intersect(self, o: "AddressSet") -> "AddressSet":
        """Exact on intervals; atoms kept only when provably common."""
        return AddressSet(iv_intersect(self.v4, o.v4), iv_intersect(self.v6, o.v6),
                          frozenset(a for a in self.atoms if o._covers_atom(a))
                          | frozenset(a for a in o.atoms if self._covers_atom(a)))


ADDR_EMPTY = AddressSet()
ADDR_ANY4 = AddressSet(FULL4)
ADDR_ANY = AddressSet(FULL4, FULL6)


# --------------------------------------------------------------------------- services
Rect = tuple[tuple[int, int], tuple[int, int]]    # (source ports | icmp type, dest ports | icmp code)
R_FULL: Rect = (P_FULL, P_FULL)


def _rect_minus(r: Rect, s: Rect) -> list[Rect]:
    (a1, a2), (b1, b2) = r
    (c1, c2), (d1, d2) = s
    lo, hi = max(a1, c1), min(a2, c2)
    dlo, dhi = max(b1, d1), min(b2, d2)
    if lo > hi or dlo > dhi:
        return [r]
    out: list[Rect] = []
    if a1 < lo:
        out.append(((a1, lo - 1), (b1, b2)))
    if hi < a2:
        out.append(((hi + 1, a2), (b1, b2)))
    if b1 < dlo:
        out.append(((lo, hi), (b1, dlo - 1)))
    if dhi < b2:
        out.append(((lo, hi), (dhi + 1, b2)))
    return out


def rects_minus(a: tuple[Rect, ...], b: tuple[Rect, ...]) -> tuple[Rect, ...]:
    rem = list(a)
    for s in b:
        nxt: list[Rect] = []
        for r in rem:
            nxt.extend(_rect_minus(r, s))
        rem = nxt
        if not rem:
            break
    return tuple(rem)


def rects_overlap(a: tuple[Rect, ...], b: tuple[Rect, ...]) -> bool:
    return any(x[0][0] <= y[0][1] and y[0][0] <= x[0][1] and x[1][0] <= y[1][1] and y[1][0] <= x[1][1]
               for x in a for y in b)


@dataclass(frozen=True)
class ServiceSet:
    """protocol number -> rectangles; ``rest`` = every protocol not listed is fully included."""
    protos: tuple[tuple[int, tuple[Rect, ...]], ...] = ()
    rest: bool = False
    atoms: frozenset = field(default_factory=frozenset)

    @cached_property
    def _hash(self) -> int:
        return hash((self.protos, self.rest, self.atoms))

    def __hash__(self) -> int:
        return self._hash

    @cached_property
    def map(self) -> dict[int, tuple[Rect, ...]]:
        return dict(self.protos)

    def get(self, p: int) -> tuple[Rect, ...]:
        return self.map.get(p, (R_FULL,) if self.rest else ())

    @property
    def is_any(self) -> bool:
        return self.rest and not self.protos

    @property
    def empty(self) -> bool:
        return not self.rest and not self.atoms and not any(r for _, r in self.protos)

    @property
    def icmp_only(self) -> bool:
        return not self.empty and not self.rest and not self.atoms and all(p in (1, 58) for p, r in self.protos if r)

    def covers(self, o: "ServiceSet") -> bool:
        if self.is_any:
            return True
        if o.rest and not self.rest:
            return False
        if not o.atoms <= self.atoms:
            return False
        for p in set(self.map) | set(o.map):
            if rects_minus(o.get(p), self.get(p)):
                return False
        return True

    def overlaps(self, o: "ServiceSet") -> bool:
        if self.empty or o.empty:
            return False
        if self.is_any or o.is_any or self.atoms & o.atoms:
            return True
        if self.rest and o.rest:
            return True
        return any(rects_overlap(self.get(p), o.get(p)) for p in set(self.map) | set(o.map))

    def diff(self, o: "ServiceSet") -> "ServiceSet":
        if o.is_any:
            return SVC_EMPTY
        protos, rest = [], self.rest and not o.rest
        for p in sorted(set(self.map) | set(o.map)):
            r = rects_minus(self.get(p), o.get(p))
            if r or rest:
                protos.append((p, r))
        return ServiceSet(tuple(protos), rest, self.atoms - o.atoms)

    def intersect(self, o: "ServiceSet") -> "ServiceSet":
        if self.is_any:
            return o
        if o.is_any:
            return self
        protos, rest = [], self.rest and o.rest
        for p in sorted(set(self.map) | set(o.map)):
            rs = []
            for x in self.get(p):
                for y in o.get(p):
                    a = (max(x[0][0], y[0][0]), min(x[0][1], y[0][1]))
                    b = (max(x[1][0], y[1][0]), min(x[1][1], y[1][1]))
                    if a[0] <= a[1] and b[0] <= b[1]:
                        rs.append((a, b))
            if rs or rest:
                protos.append((p, tuple(rs)))
        return ServiceSet(tuple(protos), rest, self.atoms & o.atoms)

    def union(self, o: "ServiceSet") -> "ServiceSet":
        if self.is_any or o.is_any:
            return SVC_ANY
        protos = []
        for p in sorted(set(self.map) | set(o.map)):
            protos.append((p, compact(self.get(p) + o.get(p))))
        rest = self.rest or o.rest
        return ServiceSet(tuple((p, r) for p, r in protos if r or rest), rest, self.atoms | o.atoms)

    def port_count(self, proto: int) -> int:
        return iv_size(norm(r[1] for r in self.get(proto)))

    def dst_ports(self, proto: int) -> Ivs:
        return norm(r[1] for r in self.get(proto))


def compact(rects: tuple[Rect, ...]) -> tuple[Rect, ...]:
    """Merge rectangles sharing the same source range; drop duplicates."""
    by_src: dict[tuple[int, int], list[tuple[int, int]]] = {}
    for s, d in rects:
        by_src.setdefault(s, []).append(d)
    if P_FULL in by_src and P_FULL in by_src[P_FULL]:
        return (R_FULL,)
    return tuple((s, d) for s in sorted(by_src) for d in norm(by_src[s]))


SVC_ANY = ServiceSet(rest=True)
SVC_EMPTY = ServiceSet()


# --------------------------------------------------------------------------- name sets
@dataclass(frozen=True)
class NameSet:
    """Finite set of names, or everything."""
    names: frozenset = field(default_factory=frozenset)
    any: bool = False

    @property
    def is_any(self) -> bool:
        return self.any

    @property
    def empty(self) -> bool:
        return not self.any and not self.names

    def covers(self, o: "NameSet") -> bool:
        return self.any or (not o.any and o.names <= self.names)

    def overlaps(self, o: "NameSet") -> bool:
        if self.empty or o.empty:
            return False
        return self.any or o.any or bool(self.names & o.names)

    def diff(self, o: "NameSet") -> "NameSet":
        if o.any:
            return NameSet()
        return self if self.any else NameSet(self.names - o.names)

    def intersect(self, o: "NameSet") -> "NameSet":
        if self.any:
            return o
        return self if o.any else NameSet(self.names & o.names)


NAMES_ANY = NameSet(any=True)


def names(items: Iterable[str]) -> NameSet:
    items = frozenset(items)
    return NAMES_ANY if not items or "any" in items else NameSet(items)


# --------------------------------------------------------------------------- multi-dimensional
def subtract_box(box: tuple, other: tuple) -> list[tuple]:
    """box minus other for tuples of dimension sets. Result pieces are disjoint and together
    over-approximate the true difference, therefore an empty result proves coverage."""
    for a, b in zip(box, other):
        if not a.overlaps(b):
            return [box]
    pieces, cur = [], list(box)
    for d, b in enumerate(other):
        rest = cur[d].diff(b)
        if not rest.empty:
            pieces.append(tuple(cur[:d] + [rest] + cur[d + 1:]))
        inter = cur[d].intersect(b)
        if inter.empty:
            return [box]
        cur[d] = inter
    return pieces


def covered_by_union(box: tuple, others: Iterable[tuple], cap: int = 400) -> bool | None:
    """True = proven covered, False = something remains, None = gave up (too complex)."""
    rem = [box]
    for o in others:
        nxt: list[tuple] = []
        for b in rem:
            nxt.extend(subtract_box(b, o))
        rem = nxt
        if not rem:
            return True
        if len(rem) > cap:
            return None
    return False


# --------------------------------------------------------------------------- helpers
@lru_cache(maxsize=65536)
def cidr_range(text: str) -> tuple[int, tuple[int, int]]:
    """Return (family, (lo, hi)). Raises ValueError for anything invalid."""
    net = ipaddress.ip_network(text, strict=False)
    return net.version, (int(net.network_address), int(net.broadcast_address))


def fmt_range(lo: int, hi: int, family: int = 4) -> str:
    cls = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
    if lo == hi:
        return str(cls(lo))
    nets = list(ipaddress.summarize_address_range(cls(lo), cls(hi)))
    return str(nets[0]) if len(nets) == 1 else f"{cls(lo)}-{cls(hi)}"


def fmt_ports(ivs: Iterable[tuple[int, int]]) -> str:
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in ivs)


PRIVATE4 = norm(cidr_range(c)[1] for c in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "0.0.0.0/8",
    "224.0.0.0/3"))
# documentation ranges behave as public addresses in audits and samples
DOC4 = norm(cidr_range(c)[1] for c in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
INTERNAL4 = iv_diff(PRIVATE4, DOC4)


def is_public4(lo: int, hi: int) -> bool:
    return not iv_overlap(((lo, hi),), INTERNAL4)
