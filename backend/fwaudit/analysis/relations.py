"""Section B: relationships between rules.

Every enabled rule is a box in a 9-dimensional space (source/destination zone, source/destination
address, service, application, user, schedule, other match conditions). A rule is reported as shadowed
only when its whole box is proven to be inside earlier rules of the same evaluation table (first match
wins, per VDOM/ACL/rulebase). Opaque values (FQDN, geography, dynamic groups) never contribute a proof.
"""
from __future__ import annotations

from ..model import ParseIssue
from ..sets import covered_by_union
from .base import Context, RuleView, module, short
from .index import Masks, bits
from .rules import base_params, why

UNION_CANDIDATES = 300


def treatment(v: RuleView) -> tuple:
    r = v.r
    return (tuple(sorted(r.profiles.items())), r.ssl_inspection or "", r.log, r.nat)


def treat_diff(a: RuleView, b: RuleView) -> list[str]:
    ta, tb = treatment(a), treatment(b)
    return [n for n, x, y in zip(("profiles", "ssl_inspection", "logging", "nat"), ta, tb) if x != y]


def effective(v: RuleView, k: int, vs: list[RuleView], before: int) -> bool:
    """Is rule k the first match for some traffic of v? Not if rules before it (mask) already take the
    whole overlap; those are then judged on their own."""
    cand = [vs[x].box for x in bits(before & ((1 << k) - 1))]
    if not cand:
        return True
    overlap = tuple(a.intersect(b) for a, b in zip(v.box, vs[k].box))
    return covered_by_union(overlap, cand[:UNION_CANDIDATES]) is not True


@module("relations", "REL_DENY_SHADOWED", "REL_ALLOW_SHADOWED", "REL_DUPLICATE", "REL_REDUNDANT", "REL_REDUNDANT_LATER", "REL_INSPECTION_BYPASS",
        "REL_SHADOWED_UNION", "REL_PARTIAL_BYPASS", "REL_PARTIAL_ALLOW", "REL_OVERLAP_TREATMENT", "REL_NEVER_MATCH")
def relations(ctx: Context) -> None:
    links: dict[str, list[dict]] = {}
    pairs, gave_up = 0, []

    def link(a: RuleView, b: RuleView, kind: str) -> None:
        links.setdefault(a.r.key, []).append({"rule": b.r.id, "key": b.r.key, "kind": kind})

    def add(check, v: RuleView, others: list[RuleView], impact, exploit, reasons, *, conf=97, assurance="confirmed", params=None, use_exposure=True):
        e, code, det = ctx.exposure(v)
        if not use_exposure:
            e, code, det = .1, "exp_none", ""
        reasons = dict(reasons)
        reasons["exposure"] = (code, det)
        o = others[0]
        p = base_params(v, ctx) | {"other": short((x.r.id for x in others), 25), "other_name": o.r.name or "-", "other_position": o.r.position,
                                   "action": v.r.action_raw or v.r.action, "other_action": o.r.action_raw or o.r.action,
                                   "other_src": short(o.r.src), "other_dst": short(o.r.dst), "other_service": short(o.r.services)} | (params or {})
        ctx.add(check, ctx.rule_subject(v.r), impact=impact, exploit=exploit, exposure=e, refs=[v.r.ref], view=v, params=p,
                related=[(ctx.rule_subject(x.r), x.r.ref if k < 6 else None) for k, x in enumerate(others)], reasons=reasons,
                exposure_kind=code, confidence=conf, assurance=assurance)
        for x in others:
            link(v, x, check)
            link(x, v, check + "_BY")

    tables: dict[tuple[str, str], list[RuleView]] = {}
    for v in ctx.active:
        if ctx.schedule_expired(v.r):
            continue
        if v.empty:
            dims = [n for n, d in zip(("src_zone", "dst_zone", "src", "dst", "service", "application", "user", "schedule", "other"), v.box) if d.empty]
            ctx.add("REL_NEVER_MATCH", ctx.rule_subject(v.r), impact=.3, exploit=.05, exposure=.1, refs=[v.r.ref], view=v, params=base_params(v, ctx) | {"dims": dims},
                    reasons=why("imp_policy_failure", "xpl_none", "exp_none"), exposure_kind="exp_none", confidence=95)
            continue
        tables.setdefault((v.r.scope, v.r.ruleset), []).append(v)

    for vs in tables.values():
        if len(vs) < 2:
            continue
        m = Masks([v.box for v in vs])
        allow_mask = sum(1 << i for i, v in enumerate(vs) if v.r.action == "allow")
        treat = [treatment(v) for v in vs]
        same_t: dict = {}
        for i, v in enumerate(vs):
            same_t[v.r.action, treat[i]] = same_t.get((v.r.action, treat[i]), 0) | (1 << i)
        dead = 0
        for j, v in enumerate(vs):
            earlier = (1 << j) - 1
            pairs += j
            is_allow = v.r.action == "allow"
            cov = m.cover[j] & earlier
            over = m.over[j] & earlier
            if cov:
                i = (cov & -cov).bit_length() - 1
                a = vs[i]
                dead |= 1 << j
                same = a.r.action == v.r.action
                if not same:
                    # decided by a rule of the opposite action - unless rules before it already
                    # gave the traffic the same action as this rule
                    before = [vs[k] for k in bits(over & ((1 << i) - 1) & (allow_mask if is_allow else ~allow_mask))][:UNION_CANDIDATES]
                    if before and covered_by_union(v.box, [x.box for x in before]):
                        same, a = True, before[0]
                diff = treat_diff(a, v)
                equal = bool(m.inside[j] & (1 << i))
                if same and not is_allow and not (v.src.is_any and v.dst.is_any and v.svc.is_any):
                    # part of the traffic is allowed before the covering deny rule is reached
                    taken = [vs[k] for k in bits(over & allow_mask & ~m.inside[j]) if effective(v, k, vs, over)]
                    if taken:
                        add("REL_SHADOWED_UNION", v, taken + [a], .65, .5, why("imp_policy_failure", "xpl_direct", ""), params={"mixed": True, "opposite": short(x.r.id for x in taken)})
                        continue
                if not same and not is_allow:
                    add("REL_DENY_SHADOWED", v, [a], .8, .65, why("imp_policy_failure", "xpl_direct", ""), params={"equal": equal})
                elif not same:
                    add("REL_ALLOW_SHADOWED", v, [a], .3, .05, why("imp_availability", "xpl_none", ""), params={"equal": equal})
                elif is_allow and set(v.r.profiles) - set(a.r.profiles) and "group" not in a.r.profiles:
                    add("REL_INSPECTION_BYPASS", v, [a], .55, .45, why("imp_threat_pass", "xpl_chain", ""),
                        params={"lost": short(sorted(set(v.r.profiles) - set(a.r.profiles)))})
                elif equal and not diff:
                    add("REL_DUPLICATE", v, [a], .12, .05, why("imp_hygiene", "xpl_none", ""), use_exposure=False)
                else:
                    add("REL_REDUNDANT", v, [a], .15, .05, why("imp_hygiene", "xpl_none", ""), use_exposure=False, params={"diff": diff or ["none"]})
                continue
            cand = list(bits(over))
            wide = v.src.is_any and v.dst.is_any and v.svc.is_any
            if len(cand) >= 2 and not wide:
                if len(cand) > UNION_CANDIDATES:
                    gave_up.append(v.r.id)
                else:
                    res = covered_by_union(v.box, [vs[k].box for k in cand])
                    if res is None:
                        gave_up.append(v.r.id)
                    elif res:
                        dead |= 1 << j
                        o = [vs[k] for k in cand]
                        opp = [x for x in o if x.r.action != v.r.action]
                        bad = not is_allow and bool(opp)
                        add("REL_SHADOWED_UNION", v, o, .65 if bad else .25, .5 if bad else .05, why("imp_policy_failure" if opp else "imp_hygiene", "xpl_direct" if bad else "xpl_none", ""),
                            use_exposure=bad, params={"mixed": bool(opp), "opposite": short(x.r.id for x in opp) or "-"})
                        continue
            contains = m.inside[j]
            if not is_allow:
                cor = [vs[k] for k in bits(over & allow_mask & ~contains & ~dead) if effective(v, k, vs, over)]
                if cor and not (v.dst.is_any and v.svc.is_any and v.src.is_any):
                    add("REL_PARTIAL_BYPASS", v, cor, .55, .5, why("imp_policy_failure", "xpl_direct", ""), conf=85, assurance="potential")
            else:
                cor = [vs[k] for k in bits(over & ~allow_mask & ~contains & ~dead) if not (vs[k].dst.is_any and vs[k].svc.is_any) and not (vs[k].src.is_any and vs[k].svc.is_any)
                       and effective(v, k, vs, over)]
                if cor:
                    add("REL_PARTIAL_ALLOW", v, cor, .12, .05, why("imp_availability", "xpl_none", ""), conf=85, assurance="potential", use_exposure=False)
                weak = [vs[k] for k in bits(over & allow_mask & ~dead) if set(v.r.profiles) - set(vs[k].r.profiles) and "group" not in vs[k].r.profiles
                        and effective(v, k, vs, over)]
                if weak:
                    add("REL_OVERLAP_TREATMENT", v, weak, .35, .35, why("imp_threat_pass", "xpl_chain", ""), conf=85, assurance="potential",
                        params={"lost": short(sorted({p for w in weak for p in set(v.r.profiles) - set(w.r.profiles)}))})
        # an earlier rule fully contained in a later one with the same action and treatment
        for i, v in enumerate(vs):
            if dead & (1 << i):
                continue
            later = m.cover[i] & ~((1 << (i + 1)) - 1) & same_t[v.r.action, treat[i]] & ~dead
            if not later:
                continue
            j = (later & -later).bit_length() - 1
            between = ((1 << j) - 1) & ~((1 << (i + 1)) - 1)
            if m.may[i] & between & ~same_t[v.r.action, treat[i]]:
                continue
            add("REL_REDUNDANT_LATER", v, [vs[j]], .12, .05, why("imp_hygiene", "xpl_none", ""), use_exposure=False)
        ctx.stats["relation_pairs"] = pairs
    ctx.stats["relation_links"] = links
    if gave_up:
        ctx.stats["relation_unproven"] = len(gave_up)
        ctx.na(["REL_SHADOWED_UNION"], "na_relation_limit", short(gave_up))          # stays "issues found" when other rules have the finding
        ctx.cfg.parse.issues.append(ParseIssue(level="warning", code="relations_limited", detail=short(gave_up, 30)))
