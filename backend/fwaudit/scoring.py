"""Explainable risk scoring.

technical score = 100 x (wI x impact + wE x exploitability + wX x exposure) x (1 - mitigation)
business score  = technical score adjusted by asset criticality and sensitivity
Severity is derived from the technical score only, so it is always explained by the factors.
"""
from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, Field

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


class RiskPolicy(BaseModel):
    """Organisation-specific risk policy (all values configurable)."""
    w_impact: float = Field(0.45, ge=0, le=1)
    w_exploitability: float = Field(0.25, ge=0, le=1)
    w_exposure: float = Field(0.30, ge=0, le=1)
    critical_at: int = Field(85, ge=1, le=100)
    high_at: int = Field(65, ge=1, le=100)
    medium_at: int = Field(40, ge=1, le=100)
    low_at: int = Field(15, ge=1, le=100)
    broad_addresses: int = Field(4096, ge=2)          # more IPv4 addresses than this = broad object
    broad_ports: int = Field(1024, ge=2)              # more ports than this = broad service
    max_group_depth: int = Field(3, ge=1)
    max_superusers: int = Field(3, ge=1)
    idle_timeout_max: int = Field(15, ge=1)           # minutes
    phase1_lifetime_max: int = Field(86400, ge=300)
    phase2_lifetime_max: int = Field(43200, ge=300)
    log_retention_min_days: int = Field(90, ge=1)
    criticality_factor: dict[str, float] = Field(default_factory=lambda: {"low": 0.8, "medium": 1.0, "high": 1.15, "critical": 1.3})
    disabled_checks: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, str] = Field(default_factory=dict)

    def validate_order(self) -> None:
        if not self.critical_at > self.high_at > self.medium_at > self.low_at:
            raise ValueError("severity thresholds must be strictly decreasing")
        if abs(self.w_impact + self.w_exploitability + self.w_exposure - 1) > 0.001:
            raise ValueError("weights must add up to 1")


class Factor(BaseModel):
    name: str                      # impact | exploitability | exposure | mitigation
    value: float
    weight: float = 0
    points: float = 0
    reason: str = ""               # term code, translated by the catalogue
    detail: str = ""


class Score(BaseModel):
    technical: int
    business: int
    severity: str
    factors: list[Factor]
    capped: bool = False
    overridden: bool = False


def severity_of(score: float, p: RiskPolicy) -> str:
    for s, t in (("critical", p.critical_at), ("high", p.high_at), ("medium", p.medium_at), ("low", p.low_at)):
        if score >= t:
            return s
    return "info"


def compute(p: RiskPolicy, check_id: str, impact: float, exploit: float, exposure: float, *, reasons: dict[str, Any] | None = None,
            mitigation: float = 0.0, max_severity: str | None = None, criticality: str = "medium", sensitivity: float = 0.5) -> Score:
    reasons = reasons or {}
    fs, total = [], 0.0
    for name, v, w in (("impact", impact, p.w_impact), ("exploitability", exploit, p.w_exploitability), ("exposure", exposure, p.w_exposure)):
        v = max(0.0, min(1.0, v))
        pts = 100 * v * w
        total += pts
        r = reasons.get(name, ("", ""))
        fs.append(Factor(name=name, value=round(v, 2), weight=w, points=round(pts, 1), reason=r[0], detail=str(r[1])))
    if mitigation:
        r = reasons.get("mitigation", ("", ""))
        fs.append(Factor(name="mitigation", value=round(mitigation, 2), points=round(-total * mitigation, 1), reason=r[0], detail=str(r[1])))
        total *= 1 - mitigation
    capped = False
    if max_severity:
        ceil = {"critical": 100, "high": p.critical_at - 1, "medium": p.high_at - 1, "low": p.medium_at - 1, "info": p.low_at - 1}[max_severity]
        if total > ceil:
            total, capped = ceil, True
    tech = int(round(total))
    sev, over = severity_of(tech, p), False
    if check_id in p.severity_overrides and p.severity_overrides[check_id] in SEVERITIES:
        sev, over = p.severity_overrides[check_id], True
    factor = p.criticality_factor.get(criticality, 1.0) * (0.85 + 0.3 * sensitivity)
    return Score(technical=tech, business=min(100, int(round(tech * factor))), severity=sev, factors=fs, capped=capped, overridden=over)


_PENALTY = {"critical": 0.16, "high": 0.075, "medium": 0.025, "low": 0.006, "info": 0.0}


def posture(findings: list[tuple[str, str]]) -> int:
    """0-100. Repeated instances of one check count with diminishing weight:
    n instances weigh 1 + log2(n). score = 100 x product (1 - penalty)^weight."""
    groups: dict[tuple[str, str], int] = {}
    for check, sev in findings:
        groups[check, sev] = groups.get((check, sev), 0) + 1
    s = 1.0
    for (_, sev), n in groups.items():
        s *= (1 - _PENALTY.get(sev, 0)) ** (1 + math.log2(n))
    return int(round(100 * s))


def priority(sev: str, business: int) -> str:
    """Remediation priority P1..P4 combining technical severity and business risk."""
    r = _RANK[sev]
    if sev == "critical" or (sev == "high" and business >= 80):
        return "P1"
    if sev == "high" or (sev == "medium" and business >= 60):
        return "P2"
    return "P3" if r == 2 else "P4"
