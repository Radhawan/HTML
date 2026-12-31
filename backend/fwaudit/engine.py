"""Audit pipeline: decode -> detect -> parse -> analyse -> score -> remediation -> result.

Pure function of its input. No network, no file system, no database, nothing is executed.
"""
from __future__ import annotations

import hashlib
import time
from collections import Counter
from typing import Any, Callable

from pydantic import BaseModel, Field

from . import ENGINE_VERSION
from .analysis import MODULES
from .analysis.base import AuditOptions, CheckOutcome, Context, Evidence, Finding
from .catalog import CHECKS
from .model import FirewallConfig, SourceRef
from .parsers.base import Detection, ParseError, SourceText, decode, detect, get_parser
from .remediation import build as build_remediation
from .scoring import SEVERITIES, posture

Progress = Callable[[str, int], None]
SNIPPET_LINES = 40
MAX_FINDINGS = 20_000


class AuditResult(BaseModel):
    engine_version: str = ENGINE_VERSION
    sha256: str
    size: int
    encoding: str = "utf-8"
    detections: list[dict[str, Any]] = Field(default_factory=list)
    config: FirewallConfig
    findings: list[Finding] = Field(default_factory=list)
    outcomes: list[CheckOutcome] = Field(default_factory=list)
    posture: int | None = None           # None: nothing assessable
    stats: dict[str, Any] = Field(default_factory=dict)
    timings: dict[str, float] = Field(default_factory=dict)


def _pick(src: SourceText, vendor: str | None) -> tuple[Any, list[Detection]]:
    found = detect(src)
    if vendor:
        return get_parser(vendor), found
    if not found:
        raise ParseError("unknown_format")
    best = found[0]
    if not best.supported:
        raise ParseError("unsupported_vendor", best.product)
    return get_parser(best.vendor), found


def inspect(raw: bytes) -> list[Detection]:
    """Detection only; used right after the upload."""
    return detect(decode(raw))


def parse(raw: bytes, vendor: str | None = None) -> tuple[FirewallConfig, SourceText, Any, list[Detection]]:
    src = decode(raw)
    parser, found = _pick(src, vendor)
    cfg = parser.parse(src)
    mine = next((d for d in found if d.vendor == parser.vendor), None)
    cfg.device.detection_confidence = mine.confidence if mine else 0
    cfg.device.detection_evidence = mine.evidence if mine else []
    return cfg, src, parser, found


def snippet(lines: list[str], e: Evidence) -> None:
    a, b = max(1, e.start), min(len(lines), max(e.start, e.end))
    part = lines[a - 1:b]
    if len(part) > SNIPPET_LINES:
        part, e.truncated = part[:SNIPPET_LINES], True
    e.snippet = "\n".join(x[:400] for x in part)


def analyse(cfg: FirewallConfig, opts: AuditOptions, progress: Progress | None = None) -> Context:
    ctx = Context(cfg, opts)
    from .custom import run_custom
    total = len(MODULES) + 1
    need_rules = {"rules", "relations", "segmentation"}
    for n, m in enumerate(MODULES):
        if progress:
            progress(f"analyse:{m.id}", 30 + int(60 * n / total))
        ctx._current = (m.id, "")
        if m.id in need_rules and "rules" not in cfg.capabilities:
            ctx.na(m.checks, "na_no_rules")
            if m.id != "segmentation":
                continue
        before = len(ctx.findings)
        try:
            m.run(ctx)
        except Exception as e:                           # one failing module must not hide the others
            del ctx.findings[before:]
            ctx.na(m.checks, "na_module_error", f"{type(e).__name__}: {e}"[:300])
            ctx.stats.setdefault("module_errors", []).append({"module": m.id, "error": f"{type(e).__name__}: {e}"[:300]})
            if opts.strict:
                raise
    ctx._current = ("custom", "")
    run_custom(ctx)
    hits = Counter(f.check_id for f in ctx.findings)
    for m in MODULES:
        for c in m.checks:
            if c in opts.risk.disabled_checks:
                ctx.outcomes[c] = CheckOutcome(check_id=c, module=m.id, status="disabled", reason="na_disabled")
            elif hits[c]:
                ctx.outcomes[c] = CheckOutcome(check_id=c, module=m.id, status="issues_found", findings=hits[c])
            elif c not in ctx.outcomes:
                ctx.outcomes[c] = CheckOutcome(check_id=c, module=m.id, status="no_issue_found")
    return ctx


def _dedupe(ctx: Context) -> None:
    """The same condition on the same element is one finding."""
    best: dict[str, Finding] = {}
    for f in ctx.findings:
        o = best.get(f.fingerprint)
        if o is None or f.score > o.score:
            if o:
                f.related = list({s.key or s.name: s for s in o.related + f.related}.values())
            best[f.fingerprint] = f
    ctx.findings = list(best.values())


def _finish(ctx: Context, lines: list[str]) -> None:
    fs = ctx.findings
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    fs.sort(key=lambda f: (rank[f.severity], -f.score, f.check_id, f.subject.scope, f.subject.position or 0, f.subject.id))
    by_subject: dict[str, list[Finding]] = {}
    for i, f in enumerate(fs, 1):
        f.id = f"F-{i:04d}"
        if f.subject.type == "rule" or f.subject.type == "nat":
            by_subject.setdefault(f.subject.key, []).append(f)
    for f in fs:
        keys = [f.subject.key] + [s.key for s in f.related if s.type in ("rule", "nat")][:5]
        f.related_findings = list(dict.fromkeys(o.id for k in keys for o in by_subject.get(k, []) if o is not f))[:12]
        for e in f.evidence:
            snippet(lines, e)
        f.remediation = build_remediation(ctx, f)


def _stats(ctx: Context) -> dict[str, Any]:
    cfg, fs = ctx.cfg, ctx.findings
    rules: Counter = Counter()
    worst: dict[str, dict] = {}
    for f in fs:
        if f.subject.type == "rule" and f.severity != "info":
            rules[f.subject.key] += f.score
            w = worst.setdefault(f.subject.key, {"id": f.subject.id, "name": f.subject.name, "scope": f.subject.scope, "findings": 0, "severity": f.severity})
            w["findings"] += 1
    ports: dict[str, dict] = {}
    from .analysis import riskdb
    for v in ctx.allow:
        if "external" not in v.src_kinds or not v.dst_kinds - {"external"} and not v.vips:
            continue
        names = {(h.name, h.lo) for h in riskdb.match(v.svc, {"admin", "database", "fileshare", "directory", "cleartext"}, True)}
        label = ctx.fmt_svc(v.svc)
        for part in label.split("; ")[:8]:
            p = ports.setdefault(part, {"service": part, "rules": [], "risky": False})
            p["rules"].append(v.r.id)
            p["risky"] |= bool(names) or part == "any"
    zones: dict[str, Counter] = {}
    for f in fs:
        for z in set(f.src_zones + f.dst_zones):
            zones.setdefault(z, Counter())[f.severity] += 1
    return {
        **ctx.stats,
        "rules": len(cfg.rules), "rules_enabled": sum(r.enabled for r in cfg.rules), "nat_rules": len(cfg.nat_rules),
        "objects": len(cfg.addresses) + len(cfg.address_groups) + len(cfg.services) + len(cfg.service_groups),
        "addresses": len(cfg.addresses), "address_groups": len(cfg.address_groups), "services": len(cfg.services), "service_groups": len(cfg.service_groups),
        "interfaces": len(cfg.interfaces), "tunnels": sum(t.phase == 1 for t in cfg.tunnels), "admins": len(cfg.admins),
        "by_severity": dict(Counter(f.severity for f in fs)), "by_category": dict(Counter(f.category for f in fs)),
        "by_zone": {z: dict(c) for z, c in sorted(zones.items(), key=lambda x: -sum(x[1].values()))[:25]},
        "top_rules": [worst[k] | {"key": k, "score": s} for k, s in rules.most_common(10)],
        "exposed_services": sorted(ports.values(), key=lambda p: (-p["risky"], -len(p["rules"])))[:15],
        "wall": [[r.key, r.id, r.name, r.enabled, r.action] for r in cfg.rules],
        "checks": dict(Counter(o.status for o in ctx.outcomes.values())),
    }


def run(raw: bytes, opts: AuditOptions | None = None, vendor: str | None = None, progress: Progress | None = None) -> AuditResult:
    opts = opts or AuditOptions()
    opts.risk.validate_order()
    say = progress or (lambda *_: None)
    t0 = time.perf_counter()
    say("detect", 3)
    cfg, src, parser, found = parse(raw, vendor)
    t1 = time.perf_counter()
    say("parsed", 25)
    ctx = analyse(cfg, opts, progress)
    say("score", 90)
    _dedupe(ctx)
    if len(ctx.findings) > MAX_FINDINGS:
        ctx.stats["findings_truncated"] = len(ctx.findings) - MAX_FINDINGS
        ctx.findings.sort(key=lambda f: -f.score)
        del ctx.findings[MAX_FINDINGS:]
    _finish(ctx, parser.redact(src.lines))
    stats = _stats(ctx)
    assessed = [o for o in ctx.outcomes.values() if o.status in ("issues_found", "no_issue_found")]
    t2 = time.perf_counter()
    say("done", 100)
    return AuditResult(
        sha256=hashlib.sha256(raw).hexdigest(), size=len(raw), encoding=src.encoding,
        detections=[d.__dict__ for d in found], config=cfg, findings=ctx.findings,
        outcomes=sorted(ctx.outcomes.values(), key=lambda o: list(CHECKS).index(o.check_id) if o.check_id in CHECKS else 999),
        posture=posture([(f.check_id, f.severity) for f in ctx.findings]) if assessed else None,
        stats=stats, timings={"parse_s": round(t1 - t0, 3), "analyse_s": round(t2 - t1, 3)})


def section_text(raw: bytes, ref: SourceRef, vendor: str | None = None) -> str:
    """Redacted source lines for a reference."""
    src = decode(raw)
    parser, _ = _pick(src, vendor)
    return "\n".join(parser.redact(src.lines)[ref.start - 1:ref.end])
