"""Section F: segmentation between zones, plus the zone communication matrix shown in the UI."""
from __future__ import annotations

from . import riskdb
from .base import Context, Subject, module, short
from .rules import SENSITIVE, is_any_any, report, why


@module("segmentation", "SEG_INTERNAL_ANY", "SEG_DMZ_INTERNAL", "SEG_GUEST_INTERNAL", "SEG_MGMT_ACCESS", "SEG_VPN_BROAD", "SEG_INTRAZONE", "SEG_FLAT", "SEG_UNCLASSIFIED")
def segmentation(ctx: Context) -> None:
    matrix: dict[tuple[str, str], dict] = {}
    for v in ctx.allow:
        r = v.r
        if v.empty:
            continue
        for s in r.src_zones:
            for d in r.dst_zones:
                c = matrix.setdefault((s, d), {"rules": [], "any_service": False, "any_any": False})
                c["rules"].append(r.id)
                c["any_service"] |= v.svc.is_any and not r.applications
                c["any_any"] |= is_any_any(v)
        if not v.internal or is_any_any(v):
            continue                                       # any/any/any is reported by RULE_ANY_ANY
        sk, dk = v.src_kinds, v.dst_kinds - {"external"}
        limited = bool(r.applications)
        wide = v.svc.is_any and not limited or (v.dst.is_any or v.dst.size4 > ctx.p.broad_addresses) and riskdb.is_wide(v.svc, ctx.p.broad_ports)
        risky = riskdb.match(v.svc, {"admin"} | SENSITIVE)
        if "guest" in sk and dk & {"internal", "mgmt", "dmz"}:
            report(ctx, "SEG_GUEST_INTERNAL", v, .8 if wide or risky else .5, .7 if wide or risky else .4, why("imp_lateral", "xpl_direct", ""))
        elif "dmz" in sk and dk & {"internal", "mgmt"} and (wide or risky):
            report(ctx, "SEG_DMZ_INTERNAL", v, .8 if wide else .6, .6, why("imp_lateral", "xpl_chain", ""), params={"risky": short(f"{h.name} ({h.lo})" for h in risky) or "any"})
        elif "vpn" in sk and dk & {"internal", "mgmt", "dmz"} and (wide or v.dst.is_any):
            report(ctx, "SEG_VPN_BROAD", v, .65, .5, why("imp_lateral", "xpl_creds", ""))
        elif "mgmt" in dk and "mgmt" not in sk:
            if wide or riskdb.match(v.svc, {"admin"}):
                report(ctx, "SEG_MGMT_ACCESS", v, .75, .45, why("imp_mgmt_takeover", "xpl_creds", ""))
        elif wide and "internal" in sk | dk:
            report(ctx, "SEG_INTERNAL_ANY", v, .6, .45, why("imp_lateral", "xpl_position", ""))
    ctx.stats["zone_matrix"] = [{"src": s, "dst": d, "rules": c["rules"][:100], "count": len(c["rules"]), "any_service": c["any_service"], "any_any": c["any_any"]} for (s, d), c in matrix.items()]
    seen = {}
    names = [(i.scope, i.name) for i in ctx.cfg.interfaces if i.enabled] + [(z.scope, z.name) for z in ctx.cfg.zones]
    names += [(v.r.scope, z) for v in ctx.active for z in v.r.src_zones + v.r.dst_zones if z != "any"]
    for scope, n in names:
        seen[scope, n] = ctx.zones.classify(scope, n)
    ctx.stats["zones"] = [{"scope": s, "name": n, "kind": c.kind, "confidence": c.confidence, "evidence": c.evidence} for (s, n), c in seen.items()]
    in_rules = {(v.r.scope, z) for v in ctx.active for z in v.r.src_zones + v.r.dst_zones if z != "any"}
    unk = sorted({n for s, n in in_rules if seen[s, n].kind == "unknown"})
    if unk:
        ctx.add("SEG_UNCLASSIFIED", Subject(type="zones", id="zones", key="zones:unclassified"), impact=.1, exploit=0, exposure=.1, params={"zones": short(unk, 40), "count": len(unk)},
                reasons=why("imp_unknown", "xpl_none", "exp_none"), exposure_kind="exp_none", assurance="potential", confidence=100)
    for z in ctx.cfg.zones:
        if z.intrazone_allow and len(z.interfaces) > 1:
            k = ctx.zones.classify(z.scope, z.name).kind
            ctx.add("SEG_INTRAZONE", Subject(type="zone", id=z.name, name=z.name, scope=z.scope, key=f"{z.scope}/{z.name}"), impact=.5, exploit=.35, exposure=.4, refs=[z.ref],
                    params={"zone": z.name, "interfaces": short(z.interfaces), "kind": [k]}, reasons=why("imp_lateral", "xpl_position", "exp_internal"), exposure_kind="exp_internal")
    if "interfaces" in ctx.cfg.capabilities:
        by_scope: dict[str, set[str]] = {}
        for i in ctx.cfg.interfaces:
            if i.enabled and i.ips and ctx.zones.classify(i.scope, i.name).kind in ("internal", "dmz", "guest", "mgmt", "unknown"):
                by_scope.setdefault(i.scope, set()).add(i.name)
        inner = {n for s in by_scope.values() for n in s}
        if len(inner) == 1:
            n = next(iter(inner))
            i = next(x for x in ctx.cfg.interfaces if x.name == n)
            ctx.add("SEG_FLAT", Subject(type="interface", id=n, name=n, scope=i.scope, key="flat"), impact=.45, exploit=.35, exposure=.4, refs=[i.ref], params={"interface": n, "ips": short(i.ips)},
                    reasons=why("imp_lateral", "xpl_position", "exp_internal"), exposure_kind="exp_internal", assurance="potential", confidence=65)
    else:
        ctx.na(["SEG_FLAT"], "na_no_interfaces")
