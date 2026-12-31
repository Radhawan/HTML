"""The bitmask index must agree with the pairwise definitions for every kind of value."""
import random

import pytest

from fwaudit.analysis.index import Masks
from fwaudit.sets import ADDR_ANY, ADDR_ANY4, FULL6, SVC_ANY, AddressSet, NameSet, ServiceSet, norm


def addr(r):
    k = r.randrange(12)
    if k == 0:
        return ADDR_ANY
    if k == 1:
        return ADDR_ANY4
    if k == 2:
        return AddressSet((), FULL6)
    iv = lambda: norm(tuple(sorted((x := r.randrange(60), x + r.randrange(12))) for _ in range(r.randrange(1, 4))))  # noqa: E731
    v4 = tuple(tuple(x) for x in iv())
    at = frozenset((r.choice([4, 6, 0, "vip"]), f"n{r.randrange(4)}") for _ in range(r.randrange(3))) if k < 6 else frozenset()
    return AddressSet(() if k == 5 and at else v4, tuple(tuple(x) for x in iv()) if k == 7 else (), at)


def svc(r):
    k = r.randrange(10)
    if k == 0:
        return SVC_ANY
    base = {}
    for p in r.sample([6, 17, 1], r.randrange(1, 3)):
        rects = set()
        for _ in range(r.randrange(1, 3)):
            a = r.randrange(40)
            s = (0, 65535) if r.random() < .8 else (r.randrange(20), 30)
            rects.add((s, (a, a + r.randrange(10))))
        base[p] = tuple(sorted(rects))
    s = ServiceSet(tuple(sorted(base.items())), False, frozenset({"x"}) if k == 1 else frozenset())
    return SVC_ANY.diff(s) if k == 2 else s


def name(r):
    return NameSet(any=True) if r.random() < .25 else NameSet(frozenset(r.sample("abcd", r.randrange(1, 4))))


@pytest.mark.parametrize("seed", range(10))
def test_matches_pairwise(seed):
    r = random.Random(seed)
    for _ in range(12):
        boxes = [(addr(r), svc(r), name(r)) for _ in range(r.randrange(2, 28))]
        boxes = [b for b in boxes if not any(d.empty for d in b)]
        m = Masks(boxes)
        for j, b in enumerate(boxes):
            for i, a in enumerate(boxes):
                assert bool(m.over[j] >> i & 1) == all(x.overlaps(y) for x, y in zip(a, b)), (a, b)
                cov = all(x.covers(y) for x, y in zip(a, b))
                assert bool(m.cover[j] >> i & 1) == cov == bool(m.inside[i] >> j & 1), (a, b)
                may = a[0].may_overlap(b[0]) and (a[1].overlaps(b[1]) or bool(a[1].atoms or b[1].atoms)) and a[2].overlaps(b[2])
                assert bool(m.may[j] >> i & 1) == may, (a, b)
