"""Analysis framework: context, finding model, check registry and coverage outcomes."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from typing import Any, Callable, Iterable, Literal

from pydantic import BaseModel, Field

from ..model import FirewallConfig, NatRule, SecurityRule, SourceRef
from ..scoring import RiskPolicy, Score, compute, priority
from ..sets import NAMES_ANY, AddressSet, NameSet, ServiceSet, fmt_ports, fmt_range, iv_overlap, iv_subset, names, norm
from .resolve import Resolver
from .zones import ZoneModel


class Subject(BaseModel):
    type: str                       # rule, nat, address, service, interface, admin, tunnel, global ...
    id: str = ""
    name: str = ""
    scope: str = ""
    position: int | None = None
    key: str = ""


class Evidence(BaseModel):
    start: int
    end: int
    path: str = ""
    role: Literal["primary", "related", "context"] = "primary"
    snippet: str = ""
    truncated: bool = False


class Remediation(BaseModel):
    basis: Literal["vendor", "generic"] = "generic"
    commands: str = ""
    verify: str = ""
    rollback: str = ""
    reference: str = ""


class Finding(BaseModel):
    id: str = ""
    check_id: str
    module: str = ""
    category: str = ""
    assurance: Literal["confirmed", "potential"] = "confirmed"
    severity: str = "info"
    score: int = 0
    business_score: int = 0
    priority: str = "P4"
    confidence: int = 90
    exposure: str = ""                 # term code
    factors: list[dict[str, Any]] = Field(default_factory=list)
    subject: Subject
    related: list[Subject] = Field(default_factory=list)
    src_zones: list[str] = Field(default_factory=list)
    dst_zones: list[str] = Field(default_factory=list)
    params: dict[str, Any] = Field(default_factory=dict)
    rule: dict[str, Any] | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: Remediation = Field(default_factory=Remediation)
    related_findings: list[str] = Field(default_factory=list)
    fingerprint: str = ""
    custom: dict[str, Any] | None = None      # organisation-defined rule text


class CheckOutcome(BaseModel):
    check_id: str
    module: str
    status: Literal["issues_found", "no_issue_found", "not_assessable", "not_applicable", "disabled"]
    findings: int = 0
    reason: str = ""                    # term code
    detail: str = ""


class AuditOptions(BaseModel):
    risk: RiskPolicy = Field(default_factory=RiskPolicy)
    criticality: str = "medium"
    environment: str = ""
    zone_overrides: dict[str, str] = Field(default_factory=dict)
    sensitive_networks: list[str] = Field(default_factory=list)
    custom_rules: list[dict[str, Any]] = Field(default_factory=list)
    now: datetime | None = None
    strict: bool = False                 # tests: a failing module raises instead of being reported


def short(items: Iterable[str], n: int = 12) -> str:
    items = list(dict.fromkeys(items))
    return ", ".join(items[:n]) + (f" … (+{len(items) - n})" if len(items) > n else "")



@dataclass
class RuleView:
    """A rule with every match dimension resolved to a set."""
    r: SecurityRule
    src: AddressSet
    dst: AddressSet
    svc: ServiceSet
    src_z: NameSet
    dst_z: NameSet
    apps: NameSet
    users: NameSet
    sched: NameSet
    extra: NameSet
    vips: list[NatRule] = field(default_factory=list)
    src_kinds: set[str] = field(default_factory=set)
    dst_kinds: set[str] = field(default_factory=set)

    @property
    def box(self) -> tuple:
        return (self.src_z, self.dst_z, self.src, self.dst, self.svc, self.apps, self.users, self.sched, self.extra)

    @property
    def empty(self) -> bool:
        return any(d.empty for d in self.box)

    @property
    def inbound(self) -> bool:
        return "external" in self.src_kinds and bool(self.dst_kinds - {"external"})

    @property
    def outbound(self) -> bool:
        return "external" in self.dst_kinds and "external" not in self.src_kinds

    @property
    def internal(self) -> bool:
        return "external" not in self.src_kinds and bool(self.dst_kinds - {"external"})


ALWAYS = {"always", "ALWAYS", "any", None, ""}


class Context:
    def __init__(self, cfg: FirewallConfig, opts: AuditOptions):
        self.cfg, self.opts, self.p = cfg, opts, opts.risk
        self.res = Resolver(cfg)
        self.zones = ZoneModel(cfg, opts.zone_overrides)
        self.now = opts.now or datetime.now(timezone.utc).replace(tzinfo=None)
        self.vendor = cfg.device.vendor
        self.sched = {(s.scope, s.name): s for s in cfg.schedules}
        self.findings: list[Finding] = []
        self.outcomes: dict[str, CheckOutcome] = {}
        self.stats: dict[str, Any] = {}
        self._current: tuple[str, str] = ("", "")

    def schedule(self, r: SecurityRule):
        return self.res.find(self.sched, r.scope, r.schedule) if r.schedule else None

    def schedule_expired(self, r: SecurityRule) -> bool:
        s = self.schedule(r)
        return bool(s and s.kind == "onetime" and s.end and datetime.fromisoformat(s.end) < self.now)

    def _translated_into(self, scope: str, v4) -> frozenset:
        """FortiOS match-vip: the rule also matches traffic whose destination a VIP translated into v4.
        A partial match is a separate atom, so it never proves that the whole VIP is covered."""
        out = set()
        for (sc, name), n in self.res.vip.items():
            m = norm(n.mapped_v4)
            if sc == scope and m and iv_overlap(m, v4):
                out.add(("vip", name if iv_subset(m, v4) else f"{name}#{hash(v4)}"))
        return frozenset(out)

    @cached_property
    def views(self) -> list[RuleView]:
        out = []
        for r in self.cfg.rules:
            s = self.schedule(r)
            always = r.schedule in ALWAYS or (s is not None and s.kind == "always")
            dst = self.res.addresses(r.scope, r.dst, r.dst_negate)
            if r.extra.get("match_vip"):
                dst = AddressSet(dst.v4, dst.v6, dst.atoms | self._translated_into(r.scope, dst.v4))
            ex = [f"{k}={x}" for k, v in sorted(r.extra_match.items()) for x in v]
            out.append(RuleView(
                r, self.res.addresses(r.scope, r.src, r.src_negate), dst,
                self.res.services(r.scope, r.services, r.service_negate),
                names(r.src_zones) if r.src_zones else NameSet(), names(r.dst_zones) if r.dst_zones else NameSet(),
                names(r.applications), names(r.users),
                NAMES_ANY if always else NameSet(frozenset({r.schedule})), names(ex),
                self.res.vip_members(r.scope, r.dst) if self.vendor == "fortios" else [],
                self.zones.kinds(r.scope, r.src_zones), self.zones.kinds(r.scope, r.dst_zones)))
        return out

    @cached_property
    def rule_ids(self) -> dict[str, str]:
        return {r.key: r.id for r in self.cfg.rules}

    @cached_property
    def active(self) -> list[RuleView]:
        return [v for v in self.views if v.r.enabled]

    @cached_property
    def allow(self) -> list[RuleView]:
        return [v for v in self.active if v.r.action == "allow" and not self.schedule_expired(v.r)]

    @cached_property
    def nat_policies(self):
        from .nat import link_policies
        return link_policies(self)

    @cached_property
    def nat_links(self) -> dict[str, list[str]]:
        """rule key -> NAT keys that publish something through the rule."""
        out: dict[str, list[str]] = {}
        for k, lst in self.nat_policies.items():
            for v, _ in lst:
                out.setdefault(v.r.key, []).append(k)
        return out

    @cached_property
    def sensitive(self) -> AddressSet | None:
        out = None
        for net in self.opts.sensitive_networks:
            a = self.res.address("", net)
            out = a if out is None else out.union(a)
        return out

    # ------------------------------------------------------------- finding helpers
    def rule_subject(self, r: SecurityRule) -> Subject:
        return Subject(type="rule", id=r.id, name=r.name, scope=r.scope, position=r.position, key=r.key)

    def rule_snapshot(self, v: RuleView) -> dict[str, Any]:
        r = v.r
        return {
            "id": r.id, "name": r.name, "position": r.position, "scope": r.scope, "ruleset": r.ruleset, "action": r.action_raw or r.action,
            "allow": r.action == "allow", "enabled": r.enabled,
            "src_zones": r.src_zones, "dst_zones": r.dst_zones, "src": r.src, "dst": r.dst, "src_negate": r.src_negate, "dst_negate": r.dst_negate,
            "services": r.services, "service_ports": self.fmt_svc(v.svc), "applications": r.applications, "users": r.users,
            "schedule": r.schedule, "log": r.log, "log_origin": r.log_origin.value, "profiles": r.profiles, "ssl_inspection": r.ssl_inspection,
            "nat": r.nat, "dnat": [f"{n.external}{':' + fmt_ports(n.ext_ports) if n.ext_ports else ''} -> {n.mapped}{':' + fmt_ports(n.mapped_ports) if n.mapped_ports else ''}" for n in v.vips],
            "comment": r.comment, "src_resolved": self.fmt_addr(v.src), "dst_resolved": self.fmt_addr(v.dst),
        }

    @staticmethod
    def fmt_addr(a: AddressSet, n: int = 12) -> list[str]:
        if a.is_any:
            return ["any"]
        out = [fmt_range(*x) for x in a.v4[:n]] + [fmt_range(*x, 6) for x in a.v6[:n]] + sorted(str(x[1]) for x in a.atoms)[:n]
        more = len(a.v4) + len(a.v6) + len(a.atoms) - len(out)
        return out + ([f"+{more}"] if more > 0 else [])

    @staticmethod
    def fmt_svc(s: ServiceSet) -> str:
        if s.is_any:
            return "any"
        label = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6", 132: "sctp"}
        parts = []
        for p, rects in s.protos:
            nm = label.get(p, f"proto {p}")
            if p in (1, 58):
                ts = [r[0] for r in rects]
                parts.append(nm if (0, 65535) in ts else f"{nm} type {fmt_ports(sorted(set(ts)))}")
            else:
                d = s.dst_ports(p)
                parts.append(nm if d == ((0, 65535),) else f"{nm}/{fmt_ports(d)}")
        return "; ".join(parts + sorted(s.atoms))

    def add(self, check: str, subject: Subject, *, impact: float, exploit: float, exposure: float, refs: Iterable[SourceRef | None] = (),
            related: Iterable[tuple[Subject, SourceRef | None]] = (), context: Iterable[SourceRef | None] = (),
            params: dict[str, Any] | None = None, reasons: dict[str, Any] | None = None, confidence: int = 95,
            assurance: str = "confirmed", mitigation: float = 0.0, view: RuleView | None = None, exposure_kind: str = "",
            sensitivity: float = 0.5, src_zones: list[str] | None = None, dst_zones: list[str] | None = None, variant: str = "") -> Finding | None:
        from ..catalog import CHECKS
        spec = CHECKS[check]
        if check in self.p.disabled_checks:
            return None
        sc: Score = compute(self.p, check, impact, exploit, exposure, reasons=reasons, mitigation=mitigation,
                            max_severity=spec.max_severity, criticality=self.opts.criticality, sensitivity=sensitivity)
        ev = [Evidence(start=r.start, end=r.end, path=r.path) for r in refs if r]
        rel = []
        for s, r in related:
            rel.append(s)
            if r:
                ev.append(Evidence(start=r.start, end=r.end, path=r.path, role="related"))
        ev += [Evidence(start=r.start, end=r.end, path=r.path, role="context") for r in context if r]
        f = Finding(check_id=check, module=self._current[0], category=spec.category, assurance=assurance, severity=sc.severity,
                    score=sc.technical, business_score=sc.business, priority=priority(sc.severity, sc.business), confidence=confidence,
                    exposure=exposure_kind, factors=[x.model_dump() for x in sc.factors], subject=subject, related=rel,
                    params=(params or {}) | {"_v": self.vendor}, evidence=ev, rule=self.rule_snapshot(view) if view else None,
                    src_zones=src_zones if src_zones is not None else (view.r.src_zones if view else []),
                    dst_zones=dst_zones if dst_zones is not None else (view.r.dst_zones if view else []))
        ident = subject.key or f"{subject.scope}/{subject.type}/{subject.id or subject.name}"
        rk = ",".join(sorted(s.key or s.name for s in rel)) if spec.fingerprint_related else ""
        f.fingerprint = hashlib.sha256(f"{check}|{ident}|{rk}|{variant}".encode()).hexdigest()[:32]
        self.findings.append(f)
        return f

    def outcome(self, check: str, status: str, reason: str = "", detail: str = "") -> None:
        """Record that a check could not be assessed / does not apply."""
        self.outcomes[check] = CheckOutcome(check_id=check, module=self._current[0], status=status, reason=reason, detail=detail)

    def na(self, checks: Iterable[str], reason: str, detail: str = "", status: str = "not_assessable") -> None:
        for c in checks:
            self.outcome(c, status, reason, detail)

    # ------------------------------------------------------------- exposure
    def exposure(self, v: RuleView) -> tuple[float, str, str]:
        """(value, term code, detail) describing who can send traffic matched by the rule."""
        k = v.src_kinds
        n = v.src.size4
        if "external" in k:
            if v.src.is_any or n > 2**24:
                return 1.0, "exp_internet", "any"
            if v.src.atoms and not v.src.v4:
                return .75, "exp_internet_limited", short(str(a[1]) for a in v.src.atoms)
            return (.55, "exp_internet_restricted", str(n)) if n <= 256 else (.75, "exp_internet_limited", str(n))
        for kind, val in (("guest", .65), ("vpn", .55), ("dmz", .55), ("unknown", .5), ("internal", .4), ("mgmt", .25)):
            if kind in k:
                return val, f"exp_{kind}", short(v.r.src_zones)
        return .5, "exp_unknown", ""


@dataclass(frozen=True)
class Module:
    id: str
    checks: tuple[str, ...]
    run: Callable[[Context], None]


MODULES: list[Module] = []


def module(mid: str, *checks: str):
    def deco(fn):
        MODULES.append(Module(mid, checks, fn))
        return fn
    return deco


def group_by(items, key):
    d = defaultdict(list)
    for i in items:
        d[key(i)].append(i)
    return d
