"""Rule relationships are verified by an independent oracle: every packet of a small universe is
evaluated first-match, exactly like the firewall does it.

Soundness   : a rule reported as fully shadowed never matches any packet.
Completeness: a rule that never matches any packet is reported.
Bypass      : when packets a deny rule wants are allowed earlier, a bypass finding names it.
"""
from __future__ import annotations

import itertools
import random

import pytest

from .helpers import audit, conf, pol

SRC = {"h1": {"h1"}, "h2": {"h2"}, "both": {"h1", "h2"}, "all": {"h1", "h2", "x"}}
SVC = {"S1": {1000}, "S2": {1001}, "S3": {1002}, "R12": {1000, 1001}, "R123": {1000, 1001, 1002}, "ALL": {1000, 1001, 1002, -1}}
DST = {"web": {"web"}, "all": {"web", "y"}}
SZ = {"lan": {"lan"}, "vpn1": {"vpn1"}, "lan vpn1": {"lan", "vpn1"}, "any": {"lan", "vpn1", "dmz"}}
PRE = """config firewall addrgrp
    edit "both"
        set member "h1" "h2"
    next
end
config firewall service custom
    edit "S1"
        set tcp-portrange 1000
    next
    edit "S2"
        set tcp-portrange 1001
    next
    edit "S3"
        set tcp-portrange 1002
    next
    edit "R12"
        set tcp-portrange 1000-1001
    next
    edit "R123"
        set tcp-portrange 1000-1002
    next
end"""
DEAD = {"REL_DENY_SHADOWED", "REL_ALLOW_SHADOWED", "REL_DUPLICATE", "REL_REDUNDANT", "REL_INSPECTION_BYPASS", "REL_SHADOWED_UNION"}
PACKETS = list(itertools.product(["h1", "h2", "x"], ["web", "y"], [1000, 1001, 1002, -1], ["lan", "vpn1", "dmz"]))


def random_table(rng: random.Random, n: int):
    out = []
    for i in range(1, n + 1):
        out.append((i, rng.choice(list(SRC)), rng.choice(list(DST)), rng.choice(list(SVC)), rng.choice(list(SZ)), rng.choice(["accept", "accept", "deny"])))
    return out


def match(r, p):
    return p[0] in SRC[r[1]] and p[1] in DST[r[2]] and p[2] in SVC[r[3]] and p[3] in SZ[r[4]]


def truth(table):
    """rule id -> (packets it decides, packets taken by an earlier rule with the other action).
    A smaller rule placed above a wider one of the other action is a deliberate exception, not theft."""
    area = {r[0]: frozenset(i for i, p in enumerate(PACKETS) if match(r, p)) for r in table}
    out = {r[0]: [0, 0] for r in table}
    for p in PACKETS:
        first = next((r for r in table if match(r, p)), None)
        if first:
            out[first[0]][0] += 1
            for r in table:
                if r is not first and match(r, p) and r[5] != first[5] and not area[first[0]] < area[r[0]]:
                    out[r[0]][1] += 1
    return out


@pytest.mark.parametrize("seed", range(12))
def test_shadowing_matches_packet_enumeration(seed):
    rng = random.Random(seed)
    for _ in range(40):
        table = random_table(rng, rng.randint(2, 9))
        res = audit(conf(*[pol(i, src=z, dst="dmz", s=s, d=d, svc=v, act=a) for i, s, d, v, z, a in table], pre=PRE))
        reported: dict[int, set[str]] = {}
        for f in res.findings:
            if f.check_id.startswith("REL_"):
                reported.setdefault(int(f.subject.id), set()).add(f.check_id)
        real = truth(table)
        assert not res.stats.get("relation_unproven")
        for r in table:
            reach, stolen = real[r[0]]
            got = reported.get(r[0], set())
            assert (reach == 0) == bool(got & DEAD), (table, r, got)
            if "REL_DENY_SHADOWED" in got or "REL_ALLOW_SHADOWED" in got:
                assert stolen, (table, r, got)
            cleanup = (r[1], r[2], r[3]) == ("all", "all", "ALL")      # allow rules above an any/any deny are normal
            if r[5] == "deny" and stolen and not cleanup:
                want = {"REL_DENY_SHADOWED", "REL_SHADOWED_UNION"} | ({"REL_PARTIAL_BYPASS"} if reach else set())
                assert got & want, (table, r, got)
            if "REL_PARTIAL_BYPASS" in got:
                assert stolen and reach, (table, r, got, reported)


@pytest.mark.parametrize("seed", range(6))
def test_removing_a_rule_reported_redundant_changes_nothing(seed):
    rng = random.Random(1000 + seed)
    checked = 0
    for _ in range(40):
        table = random_table(rng, rng.randint(2, 8))
        res = audit(conf(*[pol(i, src=z, dst="dmz", s=s, d=d, svc=v, act=a) for i, s, d, v, z, a in table], pre=PRE))

        def verdicts(t):
            return [next((r[5] for r in t if match(r, p)), "deny") for p in PACKETS]
        for f in res.findings:
            if f.check_id in ("REL_REDUNDANT_LATER", "REL_REDUNDANT", "REL_DUPLICATE"):
                checked += 1
                assert verdicts(table) == verdicts([r for r in table if str(r[0]) != f.subject.id]), (table, f.check_id, f.subject.id)
    assert checked > 5
