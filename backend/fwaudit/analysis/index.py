"""Bitmask index over rule boxes: which rules cover / overlap a rule in every dimension.

Every distinct value of a dimension is mapped to intervals on one integer axis. Sweeping over the
interval boundaries gives, for each elementary cell, the bitmask of rules whose value contains it.
Then for a value v:   rules overlapping v = OR over the cells of v
                      rules covering v    = AND over the cells of v
so no pairwise comparison of values is needed.
"""
from __future__ import annotations

from bisect import bisect_left

from ..sets import FULL4, FULL6, AddressSet, NameSet, ServiceSet

BLOCK = 48
_OPAQUE4, _OPAQUE6 = {4, 0}, {6, 0}
V6 = 1 << 33                         # offsets keep the spaces apart on the axis
ATOM = V6 + (1 << 129)


def _addresses(vals: list[AddressSet]) -> list[list[tuple[int, int]]]:
    atoms = sorted({a for v in vals for a in v.atoms}, key=str)
    pos = {a: ATOM + 2 * i for i, a in enumerate(atoms)}
    out = []
    for v in vals:
        iv = [(lo, hi) for lo, hi in v.v4] + [(V6 + lo, V6 + hi) for lo, hi in v.v6]
        own = {pos[a] for a in v.atoms}
        f4, f6 = v.v4 == FULL4, v.v6 == FULL6
        if f4 or f6:                 # the whole address space contains unknown content of that family
            own |= {pos[a] for a in atoms if (a[0] == 4 and f4) or (a[0] == 6 and f6) or (a[0] == 0 and f4 and f6)}
        out.append(iv + [(p, p) for p in sorted(own)])
    return out


def _services(vals: list[ServiceSet]) -> list[list[tuple[int, int]]]:
    protos = sorted({p for v in vals for p, _ in v.protos}) + [None]          # None: any protocol not mentioned
    space, cells = {}, {}
    n = 0
    for p in protos:
        pts = sorted({x for v in vals for (s, _) in v.get(-1 if p is None else p) for x in (s[0], s[1] + 1)} or {0})
        cells[p] = pts
        for x in pts:
            space[p, x] = n * (1 << 17)
            n += 1
    atoms = {a: n * (1 << 17) + 2 * i for i, a in enumerate(sorted({a for v in vals for a in v.atoms}))}
    full = [(space[p, x], space[p, x] + 65535) for p in protos for x in cells[p]] + [(x, x) for x in atoms.values()]
    out = []
    for v in vals:
        if v.is_any:
            out.append(full)
            continue
        iv = []
        for p in protos:
            for (slo, shi), (dlo, dhi) in v.get(-1 if p is None else p):
                iv += [(space[p, x] + dlo, space[p, x] + dhi) for x in cells[p] if slo <= x <= shi]
        out.append(iv + [(atoms[a], atoms[a]) for a in v.atoms])
    return out


def _names(vals: list[NameSet]) -> list[list[tuple[int, int]]]:
    pos = {n: 2 * i for i, n in enumerate(sorted({n for v in vals for n in v.names}))}
    end = 2 * len(pos)                                                        # cell for "any other name"
    return [[(0, end)] if v.any else [(pos[n], pos[n]) for n in v.names] for v in vals]


def _merge(iv: list[tuple[int, int]]) -> list[tuple[int, int]]:
    iv = sorted(set(iv))
    out: list[tuple[int, int]] = []
    for lo, hi in iv:
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return out


def sweep(masks: list[int], ivs: list[list[tuple[int, int]]]) -> tuple[list[int], list[int]]:
    """(overlap mask, cover mask) for every value."""
    toggles: dict[int, int] = {}
    ivs = [_merge(x) for x in ivs]
    for m, iv in zip(masks, ivs):
        for lo, hi in iv:
            toggles[lo] = toggles.get(lo, 0) ^ m
            toggles[hi + 1] = toggles.get(hi + 1, 0) ^ m
    axis = sorted(toggles)
    owners, cur, seen = [], 0, {}
    for x in axis:
        cur ^= toggles[x]
        owners.append(seen.setdefault(cur, cur))
    n = len(owners)
    b_or, b_and = [], []
    for i in range(0, n, BLOCK):
        o, a = 0, -1
        for m in owners[i:i + BLOCK]:
            o |= m
            a &= m
        b_or.append(o)
        b_and.append(a)
    over, cover = [], []
    for iv in ivs:
        o, c = 0, -1
        for lo, hi in iv:
            i, j = bisect_left(axis, lo), bisect_left(axis, hi + 1)
            while i < j:
                if i % BLOCK == 0 and i + BLOCK <= j:
                    o |= b_or[i // BLOCK]
                    c &= b_and[i // BLOCK]
                    i += BLOCK
                else:
                    m = owners[i]
                    o |= m
                    c &= m
                    i += 1
        over.append(o)
        cover.append(c)
    return over, cover


def _may(vals: list, masks: list[int], over: list[int]) -> list[int]:
    """Overlap including opaque content that could be anything."""
    if isinstance(vals[0], ServiceSet):
        opaque = sum(m for v, m in zip(vals, masks) if v.atoms)
        full = sum(masks)
        return [full if v.atoms else o | opaque for v, o in zip(vals, over)]
    if isinstance(vals[0], NameSet):
        return over

    def fams(v, want, iv):
        a = any(x[0] in want for x in v.atoms)
        return a, a or bool(iv)
    f4 = [fams(v, _OPAQUE4, v.v4) for v in vals]
    f6 = [fams(v, _OPAQUE6, v.v6) for v in vals]
    out = list(over)
    for f in (f4, f6):
        o_mask = sum(m for (o, _), m in zip(f, masks) if o)
        h_mask = sum(m for (_, h), m in zip(f, masks) if h)
        out = [x | (h_mask if o else 0) | (o_mask if h else 0) for x, (o, h) in zip(out, f)]
    return out


class Masks:
    """cover[j]: rules covering rule j; inside[j]: rules covered by j; over/may: (possible) overlap."""

    def __init__(self, boxes: list[tuple]):
        n = len(boxes)
        full = (1 << n) - 1
        self.cover, self.over, self.may = [full] * n, [full] * n, [full] * n
        for d in range(len(boxes[0]) if boxes else 0):
            who: dict = {}
            for i, b in enumerate(boxes):
                who[b[d]] = who.get(b[d], 0) | (1 << i)
            if len(who) == 1:
                continue                     # identical everywhere: covers and overlaps everything
            vals, masks = list(who), list(who.values())
            conv = _addresses if isinstance(vals[0], AddressSet) else _services if isinstance(vals[0], ServiceSet) else _names
            over, cover = sweep(masks, conv(vals))
            may = _may(vals, masks, over)
            row = {v: (o, c, m) for v, o, c, m in zip(vals, over, cover, may)}
            for j, b in enumerate(boxes):
                o, c, m = row[b[d]]
                self.over[j] &= o
                self.cover[j] &= c
                self.may[j] &= m
        self.inside = [0] * n
        for j, c in enumerate(self.cover):
            for i in bits(c):
                self.inside[i] |= 1 << j


def bits(m: int):
    while m:
        low = m & -m
        yield low.bit_length() - 1
        m ^= low
