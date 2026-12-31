"""Measure detection quality against hand-written ground truth (python -m fwaudit.evaluate samples).

The numbers describe the synthetic samples only. They are not an accuracy claim for real networks.
"""
from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

import yaml

from .analysis.base import AuditOptions
from .engine import run


def evaluate(root: Path, now: datetime | None = None) -> list[dict]:
    out = []
    for exp in sorted(root.rglob("*.expected.yaml")):
        cfg = next(p for p in exp.parent.iterdir() if p.name.startswith(exp.name.removesuffix(".expected.yaml") + ".") and p != exp)
        want = {(c, s) for c, subs in (yaml.safe_load(exp.read_text("utf-8")) or {}).items() for s in subs}
        res = run(cfg.read_bytes(), AuditOptions(now=now))
        got = {(f.check_id, f.subject.id) for f in res.findings}
        out.append({"file": f"{exp.parent.name}/{cfg.name}", "expected": len(want), "reported": len(got), "true_positive": len(want & got),
                    "missed": sorted(want - got), "unexpected": sorted(got - want), "coverage_pct": res.config.parse.coverage_pct, "seconds": sum(res.timings.values())})
    return out


if __name__ == "__main__":
    rows = evaluate(Path(sys.argv[1] if len(sys.argv) > 1 else "samples"))
    tp, e, r = (sum(x[k] for x in rows) for k in ("true_positive", "expected", "reported"))
    for x in rows:
        print(f"{x['file']:44} expected {x['expected']:4} reported {x['reported']:4} correct {x['true_positive']:4} missed {len(x['missed'])} unexpected {len(x['unexpected'])} parsed {x['coverage_pct']}%")
        for k in ("missed", "unexpected"):
            for c, s in x[k]:
                print(f"    {k}: {c} {s}")
    print(f"synthetic samples only: recall {tp}/{e}, precision {tp}/{r}")
    sys.exit(any(x["missed"] or x["unexpected"] for x in rows))
