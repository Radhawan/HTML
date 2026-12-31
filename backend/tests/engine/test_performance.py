"""Large input. Limits are generous, so the tests fail on a wrong algorithm and not on a slow computer."""
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

from .helpers import audit, conf, pol

pytestmark = pytest.mark.slow
BACKEND = Path(__file__).resolve().parents[2]


def large(n: int) -> bytes:
    r = random.Random(1)
    o = ["#config-version=FG600E-7.4.3-FW-build2573-240201:opmode=0:vdom=0:user=admin", "config system global", 'set hostname "LARGE"', "end", "config system interface"]
    for i in range(20):
        o += [f'edit "p{i}"', f"set ip 10.{i}.0.1 255.255.0.0", "set role " + ("lan" if i else "wan"), "next"]
    o += ["end", "config firewall address"]
    for i in range(n):
        o += [f'edit "a{i}"', f"set subnet 10.{r.randrange(20)}.{r.randrange(256)}.0 255.255.255.{r.choice([0, 128, 255])}", "next"]
    o += ["end", "config firewall addrgrp"]
    for i in range(n // 10):
        o += [f'edit "g{i}"', "set member " + " ".join(f'"a{r.randrange(n)}"' for _ in range(12)), "next"]
    o += ["end", "config firewall service custom"]
    for i in range(300):
        o += [f'edit "s{i}"', f"set tcp-portrange {r.randrange(1, 65000)}", "next"]
    o += ["end", "config firewall policy"]

    def addr() -> str:
        return f'"g{r.randrange(n // 10)}"' if r.random() < .5 else f'"a{r.randrange(n)}"' if r.random() < .95 else '"all"'
    for i in range(1, n + 1):
        o += [f"edit {i}", f'set name "rule-{i}"', f'set srcintf "p{r.randrange(20)}"', f'set dstintf "p{r.randrange(20)}"', "set action accept" if r.random() < .85 else "set status enable", "set srcaddr " + addr(), "set dstaddr " + addr(),
              'set schedule "always"', "set service " + " ".join(f'"s{r.randrange(300)}"' for _ in range(3)), "set logtraffic all", "next"]
    return "\n".join([*o, "end"]).encode()


def measure(raw: bytes) -> dict:
    """Run in a new process, so that the peak memory belongs to this input only."""
    code = ("import sys,time,json,resource\nfrom fwaudit.engine import run\nraw=sys.stdin.buffer.read()\nt=time.perf_counter()\nr=run(raw)\n"
            "print(json.dumps({'seconds':time.perf_counter()-t,'mib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,'rules':len(r.config.rules),'findings':len(r.findings),'unproven':r.stats.get('relation_unproven') or 0,"
            "'errors':r.stats.get('module_errors') or []}))")
    return json.loads(subprocess.run([sys.executable, "-c", code], input=raw, capture_output=True, cwd=BACKEND, check=True, timeout=120).stdout)


def test_thousands_of_rules(capsys):
    small, big = measure(large(1000)), measure(large(4000))
    with capsys.disabled():
        for m in (small, big):
            print(f"\n{m['rules']} rules: {m['seconds']:.1f} s, {m['mib']:.0f} MiB, {m['findings']} findings", end="")
    assert big["rules"] == 4000 and not big["errors"] and not big["unproven"]
    assert big["seconds"] < 40 and big["mib"] < 700
    assert big["seconds"] < 16 * max(small["seconds"], .2)          # four times the rules, clearly below quadratic growth plus noise


def test_rules_that_all_overlap():
    """Every rule touches every other rule: the worst case for the relationship analysis."""
    m = measure(conf(*[pol(i, s="all", d="all") for i in range(1, 1501)]))
    assert m["rules"] == 1500 and m["seconds"] < 40 and not m["errors"]


def test_deep_group_nesting():
    groups = "config firewall addrgrp\n" + "".join(f'edit "n{i}"\nset member "n{i + 1}" "n{i + 2}"\nnext\n' for i in range(400)) + 'edit "n400"\nset member "all"\nnext\nedit "n401"\nset member "n0"\nnext\nend\n'
    m = measure(conf(pol(1, s="n0"), pre=groups))
    assert m["seconds"] < 20 and not m["errors"]


def test_a_limited_comparison_is_reported():
    """More overlapping rules than the engine compares: the user must be told, not only the statistics."""
    svcs = "config firewall service custom\n" + "".join(f'edit "u{i}"\nset tcp-portrange {1000 + 2 * i}\nnext\n' for i in range(320)) + "end\n"
    res = audit(conf(*[pol(i + 1, s="h1", svc=f"u{i}") for i in range(320)], pol(900, s="lan-net", svc="ALL"), pre=svcs))
    issue = next(x for x in res.config.parse.issues if x.code == "relations_limited")
    assert issue.level == "warning" and issue.detail == "900"
    out = next(o for o in res.outcomes if o.check_id == "REL_SHADOWED_UNION")
    assert out.status == "not_assessable" and "900" in out.detail
