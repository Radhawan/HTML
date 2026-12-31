"""Organisation-defined audit rules: a small declarative format, no code execution.

{"id": "ORG-001", "enabled": true, "severity": "high", "title_en": "...", "title_ar": "...", "what_en": ..., "why_en": ..., "recommendation_en": ...,
 "controls": ["CIS:13.4"], "when": {"action": "allow", "src_zone_kind": ["external"], "service_overlaps": ["tcp/22"], "log": ["none"]}}
All conditions in "when" must hold (AND); a list means any of its values (OR).
"""
from __future__ import annotations

import fnmatch
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .analysis.base import Context, RuleView, short
from .model import ServiceEntry
from .sets import ServiceSet


class When(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["allow", "deny"] | None = None
    enabled: bool = True
    src_zone: list[str] = Field(default_factory=list, max_length=50)          # wildcards * and ?
    dst_zone: list[str] = Field(default_factory=list, max_length=50)
    src_zone_kind: list[Literal["external", "internal", "dmz", "mgmt", "vpn", "guest", "unknown"]] = Field(default_factory=list)
    dst_zone_kind: list[Literal["external", "internal", "dmz", "mgmt", "vpn", "guest", "unknown"]] = Field(default_factory=list)
    src_any: bool | None = None
    dst_any: bool | None = None
    service_any: bool | None = None
    src_overlaps: list[str] = Field(default_factory=list, max_length=50)      # CIDR or object name
    dst_overlaps: list[str] = Field(default_factory=list, max_length=50)
    service_overlaps: list[str] = Field(default_factory=list, max_length=50)  # tcp/22, udp/500-600
    log: list[Literal["all", "security", "none", "vendor", "unknown"]] = Field(default_factory=list)
    has_profiles: bool | None = None
    missing_profile: list[str] = Field(default_factory=list, max_length=20)   # ips, antivirus, webfilter ...
    name_matches: str = Field("", max_length=100)                             # wildcards * and ?
    comment_missing: bool | None = None

    @field_validator("service_overlaps")
    @classmethod
    def _svc(cls, v: list[str]) -> list[str]:
        for s in v:
            parse_service(s)
        return v


class CustomRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Z0-9][A-Z0-9_-]{1,31}$")
    enabled: bool = True
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    title_en: str = Field(min_length=3, max_length=200)
    title_ar: str = Field("", max_length=200)
    what_en: str = Field("", max_length=1000)
    what_ar: str = Field("", max_length=1000)
    why_en: str = Field("", max_length=1000)
    why_ar: str = Field("", max_length=1000)
    recommendation_en: str = Field("", max_length=1000)
    recommendation_ar: str = Field("", max_length=1000)
    controls: list[str] = Field(default_factory=list, max_length=20)
    when: When


_P = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132}


def parse_service(s: str) -> ServiceSet:
    from .analysis.resolve import Resolver
    proto, _, ports = s.lower().partition("/")
    if proto not in _P:
        raise ValueError(f"unknown protocol in {s!r}")
    if not ports:
        return Resolver.from_entries([ServiceEntry(proto=_P[proto])])
    lo, _, hi = ports.partition("-")
    if not lo.isdigit() or (hi and not hi.isdigit()) or int(hi or lo) > 65535 or int(lo) > int(hi or lo):
        raise ValueError(f"invalid port in {s!r}")
    return Resolver.from_entries([ServiceEntry(proto=_P[proto], dst=(int(lo), int(hi or lo)))])


def _names(pats: list[str], vals: list[str]) -> bool:
    return not pats or any(fnmatch.fnmatchcase(v.lower(), p.lower()) for p in pats for v in vals)


def matches(ctx: Context, w: When, v: RuleView) -> bool:
    r = v.r
    if r.enabled != w.enabled or (w.action and r.action != w.action):
        return False
    if not _names(w.src_zone, r.src_zones) or not _names(w.dst_zone, r.dst_zones):
        return False
    if (w.src_zone_kind and not set(w.src_zone_kind) & v.src_kinds) or (w.dst_zone_kind and not set(w.dst_zone_kind) & v.dst_kinds):
        return False
    for want, has in ((w.src_any, v.src.is_any), (w.dst_any, v.dst.is_any), (w.service_any, v.svc.is_any), (w.has_profiles, bool(r.profiles)), (w.comment_missing, not r.comment)):
        if want is not None and want != has:
            return False
    for nets, side in ((w.src_overlaps, v.src), (w.dst_overlaps, v.dst)):
        if nets and not any(side.overlaps(ctx.res.address(r.scope, n)) for n in nets):
            return False
    if w.service_overlaps and not any(v.svc.overlaps(parse_service(s)) for s in w.service_overlaps):
        return False
    if (w.log and r.log not in w.log) or (w.missing_profile and not set(w.missing_profile) - set(r.profiles)):
        return False
    return not w.name_matches or fnmatch.fnmatchcase((r.name or "").lower(), w.name_matches.lower())


_POINTS = {"critical": 92, "high": 75, "medium": 52, "low": 27, "info": 8}


def run_custom(ctx: Context) -> None:
    from .analysis.rules import base_params, why
    from .scoring import priority
    for raw in ctx.opts.custom_rules:
        cr = CustomRule.model_validate(raw)
        if not cr.enabled:
            continue
        for v in ctx.views:
            if not matches(ctx, cr.when, v):
                continue
            e, code, det = ctx.exposure(v)
            f = ctx.add("CUSTOM", ctx.rule_subject(v.r), impact=.5, exploit=.5, exposure=e, refs=[v.r.ref], view=v, params=base_params(v, ctx) | {"custom_id": cr.id},
                        reasons=why("imp_policy_failure", "xpl_chain", code, det), exposure_kind=code, confidence=95, variant=cr.id)
            if f:
                # the organisation decides the severity of its own rules; the score is the band value
                f.severity, f.score = cr.severity, _POINTS[cr.severity]
                f.business_score = min(100, round(f.score * ctx.p.criticality_factor.get(ctx.opts.criticality, 1.0)))
                f.priority = priority(f.severity, f.business_score)
                f.factors = [{"name": "organisation_rule", "value": 1, "weight": 1, "points": f.score, "reason": "cat_custom", "detail": cr.id}]
                f.custom = cr.model_dump(exclude={"when", "enabled"})


def describe(w: dict[str, Any]) -> str:
    return short(f"{k}={v}" for k, v in w.items() if v not in (None, "", []))
