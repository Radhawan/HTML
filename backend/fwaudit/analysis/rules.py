"""Section A: analysis of every rule on its own."""
from __future__ import annotations

import re

from ..sets import iv_subset
from . import riskdb
from .base import Context, RuleView, Subject, module, short

SENSITIVE = {"database", "fileshare", "directory"}
PUBLISHED = [(6, 80), (6, 443), (6, 25), (6, 465), (6, 587), (6, 53), (17, 53), (17, 443), (17, 500), (17, 4500), (50, 0)]


def why(i: str, x: str, e: str, d: str = "", m: str = "", md: str = "") -> dict:
    r = {"impact": (i, ""), "exploitability": (x, ""), "exposure": (e, d)}
    if m:
        r["mitigation"] = (m, md)
    return r


def base_params(v: RuleView, ctx: Context) -> dict:
    r = v.r
    return {"rule": r.id, "rule_name": r.name or "-", "position": r.position, "src_zone": short(r.src_zones), "dst_zone": short(r.dst_zones),
            "src": ("NOT " if r.src_negate else "") + short(r.src), "dst": ("NOT " if r.dst_negate else "") + short(r.dst),
            "service": ("NOT " if r.service_negate else "") + short(r.services), "ports": ctx.fmt_svc(v.svc),
            "src_kind": sorted(v.src_kinds), "dst_kind": sorted(v.dst_kinds)}


def zone_confidence(ctx: Context, v: RuleView) -> int:
    return min(ctx.zones.confidence(v.r.scope, v.r.src_zones), ctx.zones.confidence(v.r.scope, v.r.dst_zones))


def sensitivity(ctx: Context, v: RuleView) -> float:
    if ctx.sensitive and v.dst.overlaps(ctx.sensitive):
        return 1.0
    return .8 if "mgmt" in v.dst_kinds else .5


def report(ctx: Context, check: str, v: RuleView, impact: float, exploit: float, why_: dict, exposure: float | None = None, kind: str = "", **kw):
    e, code, det = ctx.exposure(v)
    if exposure is not None:
        e = exposure
    p = base_params(v, ctx) | kw.pop("params", {})
    conf = kw.pop("confidence", 95)
    if kw.pop("zone_based", True):
        conf = min(conf, max(50, zone_confidence(ctx, v)))
    why_ = dict(why_)
    why_["exposure"] = (kind or code, det)
    return ctx.add(check, ctx.rule_subject(v.r), impact=impact, exploit=exploit, exposure=e, refs=[v.r.ref], view=v, params=p,
                   reasons=why_, exposure_kind=kind or code, confidence=conf, sensitivity=sensitivity(ctx, v), **kw)


def icmp_only(v: RuleView) -> bool:
    return v.svc.icmp_only


def is_any_any(v: RuleView) -> bool:
    return v.src.is_any and v.dst.is_any and v.svc.is_any and not v.r.applications and not v.r.users


@module("rules", "RULE_ANY_ANY", "RULE_SVC_ANY", "RULE_SRC_ANY", "RULE_DST_ANY", "RULE_BROAD_ADDR", "RULE_BROAD_PORTS", "RULE_OUTBOUND_ANY",
        "RULE_EXT_ADMIN", "RULE_EXT_SENSITIVE", "RULE_EXT_TO_INTERNAL", "RULE_CLEARTEXT", "RULE_ICMP_INBOUND", "RULE_DENY_VIP_BYPASS")
def access(ctx: Context) -> None:
    for v in ctx.allow:
        r = v.r
        if v.empty:
            continue
        anyany = is_any_any(v)
        inbound, outbound = v.inbound, v.outbound
        limited = bool(r.applications or r.users)
        if icmp_only(v):
            # ping to many addresses is reconnaissance, not access: one finding describes it completely
            if inbound and any(s == (0, 65535) for p in (1, 58) for s, _ in v.svc.get(p) or ()):
                report(ctx, "RULE_ICMP_INBOUND", v, .25, .4, why("imp_recon", "xpl_direct", ""))
            continue
        if anyany and not (outbound and r.dst_zones != ["any"]):
            inb = inbound
            report(ctx, "RULE_ANY_ANY", v, 1.0 if inb else .85, .95 if inb else .7, why("imp_full_access", "xpl_direct", ""))
        elif v.svc.is_any and outbound:
            report(ctx, "RULE_OUTBOUND_ANY", v, .5 if not limited else .35, .45, why("imp_egress", "xpl_chain", ""))
        elif v.svc.is_any and inbound and not v.vips and not limited:
            report(ctx, "RULE_SVC_ANY", v, .9, .8, why("imp_full_access", "xpl_direct", ""))
        if not anyany and v.dst.is_any and not outbound:
            report(ctx, "RULE_DST_ANY", v, .75 if inbound else .5, .6 if inbound else .4, why("imp_lateral", "xpl_direct" if inbound else "xpl_position", ""))
        if not anyany and v.src.is_any and not inbound and not limited and v.src_kinds != {"external"}:
            report(ctx, "RULE_SRC_ANY", v, .3, .25, why("imp_policy_loose", "xpl_position", ""))
        broad = []
        lim = ctx.p.broad_addresses
        # many users of an ordinary service on a few servers is normal; administration or data ports are not ordinary
        few = not inbound and not v.dst.is_any and v.dst.size4 <= 16 and not v.svc.is_any and not riskdb.is_wide(v.svc, 16) and not riskdb.match(v.svc, {"admin", "cleartext"} | SENSITIVE)
        if not v.src.is_any and v.src.size4 > lim and not outbound and not few:
            broad.append(("src", v.src.size4))
        if not v.dst.is_any and v.dst.size4 > lim and not outbound:
            broad.append(("dst", v.dst.size4))
        if broad:
            report(ctx, "RULE_BROAD_ADDR", v, .45 if inbound else .35, .4 if inbound else .3, why("imp_lateral", "xpl_position", ""),
                   params={"sides": [b[0] for b in broad], "count": f"{max(b[1] for b in broad):,}", "limit": f"{lim:,}"})
        if not v.svc.is_any and riskdb.is_wide(v.svc, ctx.p.broad_ports):
            report(ctx, "RULE_BROAD_PORTS", v, .7 if inbound else .35, .65 if inbound else .35,
                   why("imp_attack_surface", "xpl_direct" if inbound else "xpl_position", ""),
                   params={"tcp_count": v.svc.port_count(6), "udp_count": v.svc.port_count(17), "limit": ctx.p.broad_ports})
        # NAT-published services are reported by the NAT module, once
        nat = ctx.nat_links.get(r.key)
        own = not v.vips and not (nat and v.dst.size4 <= 256)
        if inbound and own and not anyany:
            for check, cats, code in (("RULE_EXT_ADMIN", {"admin"}, "imp_remote_control"), ("RULE_EXT_SENSITIVE", SENSITIVE, "imp_data_store")):
                hits = [h for h in riskdb.match(v.svc, cats) if check == "RULE_EXT_ADMIN" or "admin" not in h.cats]
                if hits:
                    report(ctx, check, v, max(h.impact for h in hits), .85 if any("cleartext" in h.cats for h in hits) else .75,
                           why(code, "xpl_creds", ""), params={"risky": short(f"{h.name} ({h.lo})" for h in hits)})
        if inbound and v.dst_kinds & {"internal", "mgmt"} and not anyany:
            pub = [(p, a) for p, a in PUBLISHED]
            web_only = not v.svc.is_any and all(any(p == q and iv_subset(((lo, hi),), ((a, a),)) for q, a in pub)
                                                for p, rects in v.svc.protos for (_, (lo, hi)) in rects)
            report(ctx, "RULE_EXT_TO_INTERNAL", v, .6 if web_only else .75, .5 if web_only else .6, why("imp_lateral", "xpl_chain", ""),
                   params={"internal_zones": short(z for z in r.dst_zones if ctx.zones.classify(r.scope, z).kind in ("internal", "mgmt")) or "any"})
        # inside a very wide port range single services say nothing; RULE_BROAD_PORTS reports the range
        clear = [] if riskdb.is_wide(v.svc, ctx.p.broad_ports) else [h for h in riskdb.match(v.svc, {"cleartext"}, include_http=inbound) if not (inbound and (h.cats & ({"admin"} | SENSITIVE)))]
        if clear:
            imp = max(h.impact for h in clear)
            report(ctx, "RULE_CLEARTEXT", v, imp * (.8 if not inbound else 1), .35, why("imp_traffic_exposure", "xpl_position", ""),
                   params={"risky": short(f"{h.name} ({h.lo})" for h in clear)}, zone_based=False)
        if inbound and not v.svc.is_any:                       # mixed service with an ICMP part
            icmp = v.svc.get(1)
            if icmp and any(s == (0, 65535) for s, _ in icmp):
                report(ctx, "RULE_ICMP_INBOUND", v, .25, .4, why("imp_recon", "xpl_direct", ""))
    if ctx.vendor == "fortios":
        vip_allows = [v for v in ctx.allow if v.vips and "external" in v.src_kinds]
        for d in ctx.active:
            if d.r.action != "deny" or d.r.extra.get("match_vip") or not d.dst.is_any or d.empty:
                continue
            hit = [a for a in vip_allows if a.r.scope == d.r.scope and a.r.ruleset == d.r.ruleset and a.r.position > d.r.position
                   and a.src_z.overlaps(d.src_z) and a.dst_z.overlaps(d.dst_z) and a.src.may_overlap(d.src) and a.svc.overlaps(d.svc)]
            if hit:
                explicit = d.r.extra.get("match_vip_origin") == "explicit"
                known = d.r.extra.get("match_vip_origin") != "unknown"
                ctx.add("RULE_DENY_VIP_BYPASS", ctx.rule_subject(d.r), impact=.75, exploit=.7, exposure=.9 if d.src.is_any else .8, refs=[d.r.ref],
                        related=[(ctx.rule_subject(a.r), a.r.ref) for a in hit[:10]], view=d, exposure_kind="exp_internet",
                        params=base_params(d, ctx) | {"others": short(a.r.id for a in hit), "vips": short(n.name for a in hit for n in a.vips),
                                                      "origin": "explicit" if explicit else "default"},
                        reasons=why("imp_policy_failure", "xpl_direct", "exp_internet"), confidence=95 if explicit else 80 if known else 60,
                        assurance="confirmed" if known else "potential")
    else:
        ctx.na(["RULE_DENY_VIP_BYPASS"], "na_vendor", status="not_applicable")


@module("rules", "RULE_NO_LOG", "RULE_LOG_PARTIAL", "RULE_DENY_NO_LOG", "RULE_NO_INSPECTION", "RULE_PARTIAL_INSPECTION", "RULE_WEAK_PROFILE",
        "RULE_NO_TLS_INSPECTION")
def visibility(ctx: Context) -> None:
    ruleset = Subject(type="ruleset", id="rules", name="", key="ruleset")
    partial, deny_nolog = [], []
    for v in ctx.active:
        r = v.r
        if r.action == "allow" and r.log == "none":
            e, _, _ = ctx.exposure(v)
            risky = "external" in v.src_kinds | v.dst_kinds
            report(ctx, "RULE_NO_LOG", v, .6 if risky else .5, .3, why("imp_visibility", "xpl_none", ""), zone_based=False,
                   params={"origin": r.log_origin.value})
        elif r.action == "allow" and r.log == "security":
            partial.append(v)
        elif r.action == "deny" and r.log == "none":
            deny_nolog.append(v)
    for check, vs, imp in (("RULE_LOG_PARTIAL", partial, .4), ("RULE_DENY_NO_LOG", deny_nolog, .35)):
        if vs:
            ctx.add(check, ruleset, impact=imp, exploit=.1, exposure=.3, refs=[v.r.ref for v in vs[:15]], related=[(ctx.rule_subject(v.r), None) for v in vs],
                    params={"count": len(vs), "rules": short((v.r.id for v in vs), 40)}, reasons=why("imp_visibility", "xpl_none", "exp_device"),
                    exposure_kind="exp_device", confidence=90 if all(v.r.log_origin.value == "explicit" for v in vs) else 80)
    if ctx.vendor == "cisco_asa":
        ctx.na(["RULE_NO_LOG", "RULE_LOG_PARTIAL"], "na_asa_conn_log", status="not_applicable")
        ctx.na(["RULE_NO_INSPECTION", "RULE_PARTIAL_INSPECTION", "RULE_WEAK_PROFILE", "RULE_NO_TLS_INSPECTION"], "na_asa_inspection")
        return
    for v in ctx.allow:
        r = v.r
        ext = "external" in v.src_kinds or "external" in v.dst_kinds
        if not ext or v.empty:
            continue
        inb = v.inbound
        grp = "group" in r.profiles
        have = set(r.profiles)
        if not have:
            report(ctx, "RULE_NO_INSPECTION", v, .65 if inb else .5, .55 if inb else .45, why("imp_threat_pass", "xpl_direct" if inb else "xpl_chain", ""))
            continue
        if not grp:
            miss = []
            if "ips" not in have:
                miss.append("ips")
            if v.outbound and "antivirus" not in have:
                miss.append("antivirus")
            if v.outbound and not have & {"webfilter", "dnsfilter"}:
                miss.append("webfilter")
            if miss:
                report(ctx, "RULE_PARTIAL_INSPECTION", v, .45 if inb and "ips" in miss else .3, .4, why("imp_threat_pass", "xpl_chain", ""),
                       params={"missing": miss, "present": short(sorted(have))})
        weak = []
        for kind, name in r.profiles.items():
            info = ctx.cfg.profiles.get(f"{kind}:{name}")
            if info and (info.get("monitor_only") or info.get("empty")):
                weak.append((kind, name, info))
        if weak:
            from ..model import SourceRef
            report(ctx, "RULE_WEAK_PROFILE", v, .5 if inb else .4, .5, why("imp_threat_pass", "xpl_direct" if inb else "xpl_chain", ""),
                   params={"profiles": short(f"{k}: {n}" for k, n, _ in weak)},
                   context=[SourceRef(start=i["line"], end=i["end"], path=n) for _, n, i in weak])
        tls = v.svc.is_any or bool(v.svc.get(6)) and any(a <= 443 <= b for a, b in v.svc.dst_ports(6))
        if tls and ctx.vendor == "fortios" and have - {"dnsfilter"}:
            sp = r.ssl_inspection
            deep = ctx.cfg.profiles.get(f"ssl:{sp}", {}).get("deep")
            if sp in (None, "", "no-inspection", "certificate-inspection") or deep is False:
                report(ctx, "RULE_NO_TLS_INSPECTION", v, .35, .35, why("imp_threat_pass", "xpl_chain", ""),
                       params={"ssl_profile": sp or "no-inspection"}, assurance="potential")
    if ctx.vendor != "fortios":
        ctx.na(["RULE_NO_TLS_INSPECTION"], "na_decryption_policy")


_TEMP = re.compile(r"(?:^|[^a-z])(?:temp|tmp|temporary|test|testing|poc|trial|todo|remove|delete[-_ ]?me|quick[-_ ]?fix)(?:[^a-z]|$)|مؤقت|تجرب|اختبار", re.I)
_SAY_DENY = re.compile(r"(?:^|[^a-z])(?:deny|block|drop|reject|forbid)(?:[^a-z]|$)|حظر|منع", re.I)
_SAY_ALLOW = re.compile(r"(?:^|[^a-z])(?:allow|permit|accept)(?:[^a-z]|$)|سماح", re.I)


@module("rules", "RULE_SCHEDULE_EXPIRED", "RULE_TEMPORARY", "RULE_NAME_MISMATCH", "RULE_NO_NAME", "RULE_DISABLED", "RULE_REDUNDANT_MEMBERS",
        "RULE_NEGATED")
def hygiene(ctx: Context) -> None:
    ruleset = Subject(type="ruleset", id="rules", key="ruleset")
    unnamed, disabled = [], []
    for v in ctx.views:
        r = v.r
        if not r.enabled:
            disabled.append(v)
            continue
        if not r.name and not r.comment and ctx.vendor != "cisco_asa":
            unnamed.append(v)
        s = ctx.schedule(r)
        if ctx.schedule_expired(r):
            report(ctx, "RULE_SCHEDULE_EXPIRED", v, .2, .05, why("imp_hygiene", "xpl_none", ""), exposure=.1, kind="exp_none",
                   params={"schedule": r.schedule, "end": s.end}, context=[s.ref], zone_based=False)
            continue
        if r.action == "allow" and (_TEMP.search(r.name) or _TEMP.search(r.comment)):
            report(ctx, "RULE_TEMPORARY", v, .3, .25, why("imp_policy_loose", "xpl_chain", ""), assurance="potential", confidence=70, zone_based=False,
                   params={"text": r.name if _TEMP.search(r.name) else r.comment, "has_expiry": bool(s and s.kind == "onetime")})
        t = r.name
        if (r.action == "allow" and _SAY_DENY.search(t) and not _SAY_ALLOW.search(t)) or (r.action == "deny" and _SAY_ALLOW.search(t) and not _SAY_DENY.search(t)):
            report(ctx, "RULE_NAME_MISMATCH", v, .5 if r.action == "allow" else .2, .3, why("imp_policy_failure", "xpl_chain", ""), assurance="potential",
                   confidence=80, params={"action": r.action_raw or r.action}, zone_based=False)
        red, drop = [], []
        for side, items, fn in (("src", r.src, ctx.res.address), ("dst", r.dst, ctx.res.address), ("service", r.services, ctx.res.service)):
            if 1 < len(items) <= 200:
                sets = [(n, fn(r.scope, n)) for n in items]
                gone: set[int] = set()
                for i, (n, a) in enumerate(sets):
                    for j, (m, b) in enumerate(sets):
                        if i != j and j not in gone and b.covers(a) and not (a.covers(b) and i < j):
                            red.append(f"{side}: {n} ⊆ {m}")
                            drop.append([side, n])
                            gone.add(i)
                            break
        if red:
            report(ctx, "RULE_REDUNDANT_MEMBERS", v, .1, .05, why("imp_hygiene", "xpl_none", ""), exposure=.1, kind="exp_none", params={"items": short(red), "drop": drop}, zone_based=False)
        if r.action == "allow" and (r.src_negate or r.dst_negate or r.service_negate):
            sides = [n for n, x in (("src", r.src_negate), ("dst", r.dst_negate), ("service", r.service_negate)) if x]
            report(ctx, "RULE_NEGATED", v, .35, .3, why("imp_policy_loose", "xpl_position", ""), params={"sides": sides}, assurance="potential", zone_based=False)
    if ctx.vendor == "cisco_asa":
        ctx.na(["RULE_NO_NAME"], "na_vendor", status="not_applicable")
    if unnamed:
        ctx.add("RULE_NO_NAME", ruleset, impact=.1, exploit=0, exposure=.1, refs=[v.r.ref for v in unnamed[:10]], related=[(ctx.rule_subject(v.r), None) for v in unnamed],
                params={"count": len(unnamed), "rules": short((v.r.id for v in unnamed), 40)}, reasons=why("imp_hygiene", "xpl_none", "exp_none"), exposure_kind="exp_none")
    if disabled:
        ctx.add("RULE_DISABLED", ruleset, impact=.1, exploit=0, exposure=.1, refs=[v.r.ref for v in disabled[:10]], related=[(ctx.rule_subject(v.r), None) for v in disabled],
                params={"count": len(disabled), "rules": short((v.r.id for v in disabled), 40)}, reasons=why("imp_hygiene", "xpl_none", "exp_none"), exposure_kind="exp_none")

