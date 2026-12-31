"""Section C: NAT analysis correlated with the security policy, per vendor semantics.

FortiOS : DNAT happens before policy lookup; the policy names the VIP and its service is the mapped port.
ASA 8.3+: access lists use the real (untranslated) address and real port.
PAN-OS  : security rules use the pre-NAT address and the post-NAT zone.
"""
from __future__ import annotations

from ..model import NatRule
from ..sets import ServiceSet, cidr_range, fmt_ports, iv_overlap, iv_size, iv_subset, norm
from . import riskdb
from .base import Context, RuleView, Subject, module, short
from .rules import SENSITIVE, base_params, sensitivity, why

FULLP = ((0, 65535),)


def subject(n: NatRule) -> Subject:
    return Subject(type="nat", id=n.id, name=n.name, scope=n.scope, position=n.position, key=n.key)


def port_set(n: NatRule, mapped: bool) -> ServiceSet | None:
    """Ports translated by the rule; None = every port."""
    if not n.port_forward or n.proto is None:
        return None
    ports = (n.mapped_ports or n.ext_ports) if mapped else n.ext_ports
    return ServiceSet(((n.proto, tuple(((0, 65535), p) for p in norm(ports))),)) if ports else None


def link_policies(ctx: Context) -> dict[str, list[tuple[RuleView, ServiceSet]]]:
    """NAT key -> enabled allow rules that let traffic through this translation, with the real service."""
    out: dict[str, list[tuple[RuleView, ServiceSet]]] = {}
    for n in ctx.cfg.nat_rules:
        if n.kind == "snat" or not n.enabled:
            continue
        got = []
        for v in ctx.allow:
            if v.r.scope != n.scope or v.empty:
                continue
            # tables that name interfaces or zones: the rule must accept traffic from the side that uses the translation
            if not n.referenced_as_object and "any" not in n.src_zones + v.r.src_zones and not set(n.src_zones) & set(v.r.src_zones):
                continue
            if n.referenced_as_object:
                if n not in v.vips:
                    continue
                ps = port_set(n, True)
                eff = v.svc if ps is None else v.svc.intersect(ps)
            elif ctx.vendor == "panos":
                if not n.ext_v4 or not iv_overlap(v.dst.v4, norm(n.ext_v4)):
                    continue
                ps = port_set(n, False)
                hit = v.svc if ps is None else v.svc.intersect(ps)
                eff = hit
                if not hit.empty and ps is not None and n.mapped_ports:
                    eff = port_set(n, True)
            else:
                if not n.mapped_v4 or not iv_overlap(v.dst.v4, norm(n.mapped_v4)):
                    continue
                ps = port_set(n, True)
                eff = v.svc if ps is None else v.svc.intersect(ps)
            if not eff.empty and not eff.icmp_only:
                got.append((v, eff))
        out[n.key] = got
    return out


@module("nat", "NAT_FULL_HOST", "NAT_EXPOSED_ADMIN", "NAT_EXPOSED_SENSITIVE", "NAT_NO_PORT_RESTRICTION", "NAT_FIREWALL_SELF", "NAT_INBOUND_SNAT",
        "NAT_UNUSED", "NAT_OVERLAP", "NAT_SHADOWED", "NAT_WRONG_ADDRESS")
def nat(ctx: Context) -> None:
    dn = [n for n in ctx.cfg.nat_rules if n.kind in ("dnat", "static") and n.enabled]
    own_ips = {}
    for i in ctx.cfg.interfaces:
        for ip in i.ips:
            try:
                f, r = cidr_range(ip.split("/")[0])
                if f == 4:
                    own_ips[r[0]] = i
            except ValueError:
                pass
    unused = []
    for n in dn:
        pol = ctx.nat_policies.get(n.key, [])
        P = {"nat": n.name or n.id, "external": n.external or "-", "mapped": n.mapped or "-", "ext_ports": fmt_ports(n.ext_ports) or "any",
             "mapped_ports": fmt_ports(n.mapped_ports) or "any", "ext_if": short(n.src_zones)}
        if not pol:
            if n.kind == "dnat" and (n.referenced_as_object and n.name not in ctx.cfg.other_refs or not n.referenced_as_object and n.mapped_v4 and not _implicit(ctx, n)) and ctx.cfg.refs_complete:
                unused.append(n)
        for v, eff in pol:
            if "external" not in v.src_kinds:
                continue
            exp, code, det = ctx.exposure(v)
            fw = v.r
            if n.src_filter:
                exp, code, det = min(exp, .55), "exp_internet_restricted", short(n.src_filter)
            pp = base_params(v, ctx) | P | {"effective": ctx.fmt_svc(eff)}
            common = dict(refs=[n.ref], related=[(ctx.rule_subject(fw), fw.ref)], view=v, exposure_kind=code, sensitivity=sensitivity(ctx, v), exposure=exp)
            hosts = iv_size(norm(n.mapped_v4)) if n.mapped_v4 else 1
            if not n.port_forward and riskdb.is_wide(eff, ctx.p.broad_ports) and not fw.applications:
                ctx.add("NAT_FULL_HOST", subject(n), impact=.95, exploit=.85, params=pp | {"hosts": hosts}, reasons=why("imp_full_access", "xpl_direct", code, det), **common)
                continue
            moved = n.port_forward and norm(n.ext_ports) != norm(n.mapped_ports or n.ext_ports)
            for check, cats, icode in (("NAT_EXPOSED_ADMIN", {"admin"}, "imp_remote_control"), ("NAT_EXPOSED_SENSITIVE", SENSITIVE, "imp_data_store")):
                hits = [h for h in riskdb.match(eff, cats) if check == "NAT_EXPOSED_ADMIN" or "admin" not in h.cats]
                if hits:
                    ctx.add(check, subject(n), impact=max(h.impact for h in hits), exploit=.8, params=pp | {"risky": short(f"{h.name} ({h.lo})" for h in hits), "moved": moved},
                            reasons=why(icode, "xpl_creds", code, det), **common)
            if not n.port_forward:
                ctx.add("NAT_NO_PORT_RESTRICTION", subject(n), impact=.3, exploit=.2, params=pp, reasons=why("imp_policy_loose", "xpl_chain", code, det), **(common | {"exposure": .3}))
            if fw.nat.startswith("snat") and ctx.vendor == "fortios":
                ctx.add("NAT_INBOUND_SNAT", ctx.rule_subject(fw), impact=.4, exploit=.15, params=pp, reasons=why("imp_visibility", "xpl_none", code, det),
                        **(common | {"refs": [fw.ref], "related": [(subject(n), n.ref)], "exposure": .3}))
        for ip, itf in own_ips.items():
            if iv_overlap(norm(n.mapped_v4), ((ip, ip),)) and n.kind == "dnat":
                ext = any("external" in v.src_kinds for v, _ in pol)
                ctx.add("NAT_FIREWALL_SELF", subject(n), impact=.9, exploit=.7 if ext else .3, exposure=.9 if ext else .2, refs=[n.ref], context=[itf.ref],
                        related=[(ctx.rule_subject(v.r), v.r.ref) for v, _ in pol[:5]], params=P | {"interface": itf.name}, exposure_kind="exp_internet" if ext else "exp_none",
                        reasons=why("imp_mgmt_takeover", "xpl_creds" if ext else "xpl_none", "exp_internet" if ext else "exp_none"), assurance="confirmed" if ext else "potential")
    for n in unused:
        ctx.add("NAT_UNUSED", subject(n), impact=.2, exploit=.1, exposure=.15, refs=[n.ref], reasons=why("imp_hygiene", "xpl_chain", "exp_none"), exposure_kind="exp_none",
                params={"nat": n.name or n.id, "external": n.external or "-", "mapped": n.mapped or "-", "ext_ports": fmt_ports(n.ext_ports) or "any", "mapped_ports": fmt_ports(n.mapped_ports) or "any"}, confidence=92)
    if not ctx.cfg.refs_complete:
        ctx.na(["NAT_UNUSED"], "na_refs_incomplete")
    # overlapping published addresses/ports in the same scope and interface
    for x, a in enumerate(dn):
        for b in dn[x + 1:]:
            if a.scope != b.scope or a.kind != "dnat" or b.kind != "dnat" or not a.ext_v4 or not b.ext_v4 or not iv_overlap(norm(a.ext_v4), norm(b.ext_v4)):
                continue
            if "any" not in a.src_zones + b.src_zones and not set(a.src_zones) & set(b.src_zones):
                continue
            if a.port_forward and b.port_forward and (a.proto != b.proto or not iv_overlap(norm(a.ext_ports), norm(b.ext_ports))):
                continue
            if (a.src_filter or b.src_filter) and a.src_filter != b.src_filter:
                continue
            if not a.referenced_as_object and a.orig_src != b.orig_src:
                continue
            ctx.add("NAT_OVERLAP", subject(b), impact=.4, exploit=.2, exposure=.4, refs=[b.ref], related=[(subject(a), a.ref)], exposure_kind="exp_unknown",
                    params={"nat": b.name or b.id, "other": a.name or a.id, "external": b.external, "other_external": a.external, "mapped": b.mapped, "other_mapped": a.mapped,
                            "ext_ports": fmt_ports(b.ext_ports) or "any", "other_ports": fmt_ports(a.ext_ports) or "any"},
                    reasons=why("imp_policy_failure", "xpl_chain", "exp_unknown"), confidence=90)
    # ordered NAT tables
    order: dict[tuple[str, int], list[NatRule]] = {}
    for n in ctx.cfg.nat_rules:
        if n.enabled and not n.referenced_as_object and n.extra.get("ordered", n.kind == "snat"):
            order.setdefault((n.scope, n.section), []).append(n)
    for lst in order.values():
        sets = [(n, ctx.res.addresses(n.scope, n.orig_src), ctx.res.addresses(n.scope, n.orig_dst), ctx.res.services(n.scope, n.orig_service)) for n in lst]
        for j, (n, s, d, sv) in enumerate(sets):
            for a, s2, d2, sv2 in sets[:j]:
                if a.kind == n.kind == "static" and not iv_subset(norm(n.mapped_v4), norm(a.mapped_v4)):
                    continue                               # works in the other direction for its own real address
                if ("any" in a.src_zones or set(n.src_zones) <= set(a.src_zones)) and ("any" in a.dst_zones or set(n.dst_zones) <= set(a.dst_zones)) \
                        and s2.covers(s) and d2.covers(d) and sv2.covers(sv) and not s.empty:
                    ctx.add("NAT_SHADOWED", subject(n), impact=.35, exploit=.1, exposure=.3, refs=[n.ref], related=[(subject(a), a.ref)], exposure_kind="exp_unknown",
                            params={"nat": n.name or n.id, "other": a.name or a.id, "position": n.position, "other_position": a.position},
                            reasons=why("imp_policy_failure", "xpl_none", "exp_unknown"), confidence=92)
                    break
    if not ctx.cfg.nat_rules:
        ctx.na(["NAT_FULL_HOST", "NAT_EXPOSED_ADMIN", "NAT_EXPOSED_SENSITIVE", "NAT_NO_PORT_RESTRICTION", "NAT_FIREWALL_SELF", "NAT_INBOUND_SNAT", "NAT_UNUSED", "NAT_OVERLAP",
                "NAT_SHADOWED"], "na_no_nat", status="not_applicable")
    if ctx.vendor in ("cisco_asa", "panos"):
        wrong_address(ctx, dn)
    else:
        ctx.na(["NAT_WRONG_ADDRESS"], "na_vendor", status="not_applicable")


def _implicit(ctx: Context, n: NatRule) -> bool:
    """ASA: traffic towards a lower security level is allowed without any rule."""
    return any(i.extra.get("implicit_to") for i in ctx.cfg.interfaces if i.name in n.src_zones or "any" in n.src_zones)


def wrong_address(ctx: Context, dn: list[NatRule]) -> None:
    """A rule that names the side of a translation which the vendor does not use in security rules never matches.
    ASA wants the real address, PAN-OS the address before NAT."""
    asa = ctx.vendor == "cisco_asa"
    pairs = [(n, norm(n.ext_v4), norm(n.mapped_v4)) for n in dn if n.ext_v4 and n.mapped_v4]
    pairs = [(n, e, m) for n, e, m in pairs if not iv_overlap(e, m)]
    if not pairs:
        return
    right = norm([r for _, e, m in pairs for r in (m if asa else e)])
    for v in ctx.active:
        if v.empty or v.dst.atoms or v.dst.v6 or not v.dst.v4 or v.r.dst_negate or iv_overlap(v.dst.v4, right):
            continue
        for n, e, m in pairs:
            wrong = e if asa else m
            if v.r.scope != n.scope or not iv_subset(v.dst.v4, wrong):
                continue
            if "any" not in n.src_zones + v.r.src_zones and not set(v.r.src_zones) <= set(n.src_zones):
                continue
            if n.port_forward:
                ps = port_set(n, not asa)
                if ps is None or not ps.covers(v.svc):
                    continue
            if not asa and v.src_kinds != {"external"}:
                continue                                       # inside a private network the address may be reached directly
            deny = v.r.action == "deny"
            ctx.add("NAT_WRONG_ADDRESS", ctx.rule_subject(v.r), impact=.65 if deny else .35, exploit=.4 if deny else .1, exposure=.7 if deny else .3, refs=[v.r.ref], related=[(subject(n), n.ref)], view=v,
                    params=base_params(v, ctx) | {"nat": n.name or n.id, "used": n.external if asa else n.mapped, "needed": n.mapped if asa else n.external, "deny": deny},
                    reasons=why("imp_policy_failure", "xpl_direct" if deny else "xpl_none", "exp_internet" if deny and "external" in v.src_kinds else "exp_unknown"),
                    exposure_kind="exp_internet" if deny and "external" in v.src_kinds else "exp_unknown", confidence=92 if asa else 80, assurance="confirmed" if asa else "potential")
            break

