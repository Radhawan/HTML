"""Sections D and E: address/service objects, groups and the dependency map."""
from __future__ import annotations

import re
from collections import defaultdict

from ..sets import cidr_range, fmt_ports, iv_size, iv_subset, norm
from . import riskdb
from .base import Context, Subject, module, short
from .rules import why

_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:[._-]\d{1,3}){3})(?![\d.])")
_ANYISH = re.compile(r"all|any|internet|0\.0\.0\.0|default|world|wan|public|كل|الكل|انترنت|إنترنت", re.I)
# objects created by the vendor's factory configuration
_FACTORY = {"all", "none", "any", "always", "FIREWALL_AUTH_PORTAL_ADDRESS", "FABRIC_DEVICE", "SSLVPN_TUNNEL_ADDR1", "SSLVPN_TUNNEL_IPv6_ADDR1", "wildcard.google.com",
            "wildcard.dropbox.com", "login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "gmail.com", "G Suite", "Microsoft Office 365",
            "Email Access", "Web Access", "Windows AD", "Exchange Server", "EMS_ALL_UNKNOWN_CLIENTS", "EMS_ALL_UNMANAGEABLE_CLIENTS", "default-darrp-optimize",
            "webproxy", "NONE"}


def dependencies(ctx: Context) -> dict[str, dict]:
    """Who references every object: {name: {rules, groups, nat, other}} keyed by 'scope/name'."""
    cfg, res = ctx.cfg, ctx.res
    dep: dict[str, dict] = defaultdict(lambda: {"rules": [], "groups": [], "nat": [], "other": []})

    def owner(tables, scope, name):
        for sc in (scope, "shared", "global"):
            for t in tables:
                if (sc, name) in t:
                    return f"{sc}/{name}"
        return None
    A, S = (res.addr, res.agrp, res.vip), (res.svc, res.sgrp)
    for r in cfg.rules:
        for tables, names in ((A, r.src + r.dst), (S, r.services)):
            for n in dict.fromkeys(names):
                if k := owner(tables, r.scope, n):
                    dep[("s:" if tables is S else "a:") + k]["rules"].append(r.key)
        if r.schedule and (s := ctx.schedule(r)):
            dep[f"t:{s.scope}/{s.name}"]["rules"].append(r.key)
    for g in cfg.address_groups:
        for n in g.members + g.exclude:
            if k := owner(A, g.scope, n):
                dep["a:" + k]["groups"].append(f"{g.scope}/{g.name}")
    for g in cfg.service_groups:
        for n in g.members:
            if k := owner(S, g.scope, n):
                dep["s:" + k]["groups"].append(f"{g.scope}/{g.name}")
    for x in cfg.nat_rules:
        for n in dict.fromkeys(x.orig_src + x.orig_dst + x.src_filter + ([x.mapped] if x.mapped else [])):
            if k := owner(A, x.scope, n):
                dep["a:" + k]["nat"].append(x.key)
        for n in x.orig_service:
            if k := owner(S, x.scope, n):
                dep["s:" + k]["nat"].append(x.key)
    for name, by in cfg.other_refs.items():
        for tables, pre in ((A, "a:"), (S, "s:")):
            for t in tables:
                for (sc, n) in t:
                    if n == name:
                        dep[f"{pre}{sc}/{n}"]["other"].extend(by)
    return dep


def live(ctx: Context, dep: dict) -> set[str]:
    """Objects reachable from a rule, NAT rule or another consumer (transitively through groups)."""
    used = {k for k, d in dep.items() if d["rules"] or d["nat"] or d["other"]}
    changed = True
    while changed:
        changed = False
        for k, d in dep.items():
            if k not in used and any(f"{k[:2]}{g}" in used for g in d["groups"]):
                used.add(k)
                changed = True
    return used


def agg(ctx: Context, check: str, kind: str, objs: list, impact=.1, exploit=0.0, exposure=.1, params=None, conf=92, **kw):
    ctx.add(check, Subject(type="objects", id=kind, key=f"objects:{kind}"), impact=impact, exploit=exploit, exposure=exposure, refs=[o.ref for o in objs[:12]],
            related=[(Subject(type=kind, id=o.name, name=o.name, scope=o.scope, key=f"{o.scope}/{o.name}"), None) for o in objs[:500]],
            params={"count": len(objs), "names": short((o.name for o in objs), 40), "kind": kind} | (params or {}),
            reasons=why("imp_hygiene", "xpl_none", "exp_none"), exposure_kind="exp_none", confidence=conf, **kw)


def sub(kind: str, o) -> Subject:
    return Subject(type=kind, id=o.name, name=o.name, scope=o.scope, key=f"{o.scope}/{o.name}")


@module("objects", "OBJ_UNUSED_ADDR", "OBJ_UNUSED_SVC", "OBJ_DUPLICATE", "OBJ_MISLEADING", "OBJ_BROAD", "OBJ_EMPTY_GROUP", "OBJ_NESTED", "OBJ_CYCLE", "OBJ_UNRESOLVED",
        "OBJ_INVALID", "OBJ_GROUP_REDUNDANT")
def objects(ctx: Context) -> None:
    cfg, res = ctx.cfg, ctx.res
    _ = ctx.views                                       # resolve every rule reference first
    dep = dependencies(ctx)
    used = live(ctx, dep)
    ctx.stats["dependencies"] = {k: {x: y[:200] for x, y in d.items() if y} for k, d in dep.items()}
    addr_used = lambda o: f"a:{o.scope}/{o.name}" in used  # noqa: E731
    if cfg.refs_complete:
        ua = [o for o in cfg.addresses + cfg.address_groups if not addr_used(o) and o.name not in _FACTORY and not getattr(o, "builtin", False)]
        us = [o for o in cfg.services + cfg.service_groups if f"s:{o.scope}/{o.name}" not in used and not getattr(o, "builtin", False) and o.name not in _FACTORY
              and not (ctx.vendor == "fortios" and _fortios_factory_service(o))]
        if ua:
            agg(ctx, "OBJ_UNUSED_ADDR", "address", ua)
        if us:
            agg(ctx, "OBJ_UNUSED_SVC", "service", us)
    else:
        ctx.na(["OBJ_UNUSED_ADDR", "OBJ_UNUSED_SVC"], "na_refs_incomplete")
    for kind, objs, val in (("address", [a for a in cfg.addresses if a.opaque_family is None and a.kind not in ("any", "none")], lambda a: (a.scope, tuple(a.v4), tuple(a.v6))),
                            ("service", [s for s in cfg.services if not s.opaque and s.entries and not s.builtin], lambda s: (s.scope, tuple(sorted((e.proto or -1, e.src, e.dst) for e in s.entries))))):
        by = defaultdict(list)
        for o in objs:
            by[val(o)].append(o)
        dup = [v for v in by.values() if len(v) > 1]
        if dup:
            flat = [o for v in dup for o in v]
            agg(ctx, "OBJ_DUPLICATE", kind, flat, params={"sets": len(dup), "groups": [" = ".join(o.name for o in v) for v in dup[:25]]}, conf=97)
    for a in cfg.addresses:
        if a.error:
            ctx.add("OBJ_INVALID", sub("address", a), impact=.3, exploit=.05, exposure=.2, refs=[a.ref], params={"name": a.name, "error": a.error},
                    reasons=why("imp_policy_failure", "xpl_none", "exp_none"), exposure_kind="exp_none")
            continue
        if a.opaque_family is not None or not (a.v4 or a.v6):
            continue
        size = iv_size(norm(a.v4))
        rules = dep.get(f"a:{a.scope}/{a.name}", {}).get("rules", [])
        is_used = addr_used(a)
        if a.kind == "any" and a.name not in ("all", "any") and not _ANYISH.search(a.name) and is_used:
            ctx.add("OBJ_MISLEADING", sub("address", a), impact=.6, exploit=.4, exposure=.5, refs=[a.ref], params={"name": a.name, "value": a.value, "expected": "-", "reason": "any", "rules": short(_ids(ctx, rules)) or "-"},
                    reasons=why("imp_policy_failure", "xpl_chain", "exp_unknown"), exposure_kind="exp_unknown", confidence=90)
        elif a.v4 and (m := _IP.search(a.name)):
            lit = re.sub(r"[_-]", ".", m[1])
            try:
                want = cidr_range(lit)[1]
            except ValueError:
                want = None
            if want and not iv_subset((want,), norm(a.v4)):
                ctx.add("OBJ_MISLEADING", sub("address", a), impact=.4, exploit=.2, exposure=.35 if is_used else .1, refs=[a.ref],
                        params={"name": a.name, "value": a.value, "expected": lit, "reason": "ip", "rules": short(_ids(ctx, rules)) or "-"},
                        reasons=why("imp_policy_failure", "xpl_chain", "exp_unknown" if is_used else "exp_none"), exposure_kind="exp_unknown" if is_used else "exp_none", confidence=85, assurance="potential")
        if a.kind != "any" and size > 65536 and is_used:
            ctx.add("OBJ_BROAD", sub("address", a), impact=.3, exploit=.2, exposure=.3, refs=[a.ref], params={"name": a.name, "value": a.value, "count": f"{size:,}", "rules": short(_ids(ctx, rules)) or "-"},
                    reasons=why("imp_policy_loose", "xpl_chain", "exp_unknown"), exposure_kind="exp_unknown", assurance="potential")
    empties = [g for g in cfg.address_groups + cfg.service_groups if not g.members and not getattr(g, "dynamic", False)]
    if empties:
        agg(ctx, "OBJ_EMPTY_GROUP", "group", empties, impact=.2)
    deep = [(g, res.depth.get((g.scope, g.name), 0)) for g in cfg.address_groups + cfg.service_groups]
    for g in cfg.address_groups:
        res.address(g.scope, g.name)
    for g in cfg.service_groups:
        res.service(g.scope, g.name)
    deep = [g for g in cfg.address_groups + cfg.service_groups if res.depth.get((g.scope, g.name), 0) > ctx.p.max_group_depth]
    if deep:
        agg(ctx, "OBJ_NESTED", "group", deep, params={"limit": ctx.p.max_group_depth, "depth": max(res.depth[g.scope, g.name] for g in deep)})
    if res.cycles:
        gs = [g for g in cfg.address_groups + cfg.service_groups if (g.scope, g.name) in res.cycles]
        agg(ctx, "OBJ_CYCLE", "group", gs, impact=.4, exposure=.2)
    for kind, items in sorted(res.unresolved.items()):
        for scope, name in sorted(items):
            by = [r for r in cfg.rules if r.scope == scope and name in (r.src + r.dst if kind == "address" else r.services)]
            gb = [g for g in (cfg.address_groups if kind == "address" else cfg.service_groups) if g.scope == scope and name in g.members]
            ctx.add("OBJ_UNRESOLVED", Subject(type=kind, id=name, name=name, scope=scope, key=f"{scope}/{name}"), impact=.35, exploit=.05, exposure=.3,
                    refs=[x.ref for x in (by + gb)[:6]], related=[(ctx.rule_subject(r), None) for r in by[:50]],
                    params={"name": name, "kind": kind, "rules": short(r.id for r in by) or "-", "groups": short(g.name for g in gb) or "-"},
                    reasons=why("imp_unknown", "xpl_none", "exp_unknown"), exposure_kind="exp_unknown", assurance="potential", confidence=75)
    redundant = []
    for g in cfg.address_groups:
        if 1 < len(g.members) <= 300 and not g.dynamic:
            sets = [(m, res.address(g.scope, m)) for m in g.members]
            gone: set[int] = set()
            for i, (m, a) in enumerate(sets):
                for j, (o, b) in enumerate(sets):
                    if i != j and j not in gone and not a.empty and b.covers(a) and not (a.covers(b) and i < j):
                        redundant.append((g, f"{g.name}: {m} ⊆ {o}"))
                        gone.add(i)
                        break
    if redundant:
        gs = list({id(g): g for g, _ in redundant}.values())
        agg(ctx, "OBJ_GROUP_REDUNDANT", "group", gs, params={"items": [t for _, t in redundant[:30]], "count": len(redundant)})


def _ids(ctx: Context, keys: list[str]) -> list[str]:
    ids = ctx.rule_ids
    return [ids.get(k) or k.rsplit("/", 1)[-1] for k in keys]


def _fortios_factory_service(o) -> bool:
    # factory services carry a category; user-defined ones may too, so only well-known names are skipped
    return o.name.upper() == o.name and o.name in _FGT_SERVICES


_FGT_SERVICES = set("""ALL ALL_TCP ALL_UDP ALL_ICMP ALL_ICMP6 GRE AH ESP AOL BGP DHCP DNS FINGER FTP FTP_GET FTP_PUT GOPHER H323 HTTP HTTPS IKE IMAP IMAPS INTERNET-LOCATOR-SERVICE
IRC L2TP LDAP NETMEETING NFS NNTP NTP OSPF PC-ANYWHERE PING TIMESTAMP INFO_REQUEST INFO_ADDRESS ONC-RPC DCE-RPC POP3 POP3S PPTP QUAKE RAUDIO REXEC RIP RLOGIN RSH SCCP SIP SIP-MSNMESSENGER
SAMBA SMTP SMTPS SNMP SSH SYSLOG TALK TELNET TFTP MGCP UUCP VDOLIVE WAIS WINFRAME X-WINDOWS PING6 MS-SQL MYSQL RDP VNC DHCP6 SQUID SOCKS WINS RADIUS RADIUS-OLD CVSPSERVER AFS3 TRACEROUTE RTSP MMS
KERBEROS LDAP_UDP SMB NONE WEBPROXY""".split())

_WELL = [("HTTPS", re.compile(r"(?<![a-z])https(?![a-z])", re.I), 6, {443, 8443, 4443, 9443, 10443}), ("SSH", re.compile(r"(?<![a-z])ssh(?![a-z])", re.I), 6, {22}),
         ("RDP", re.compile(r"(?<![a-z])rdp(?![a-z])", re.I), 6, {3389}), ("DNS", re.compile(r"(?<![a-z])dns(?![a-z])", re.I), None, {53, 853}),
         ("SMTP", re.compile(r"(?<![a-z])smtp(?![a-z])", re.I), 6, {25, 465, 587}), ("HTTP", re.compile(r"(?<![a-z])http(?![a-z])", re.I), 6, {80, 8080, 8000, 8008, 8888})]


@module("services", "SVC_BROAD", "SVC_MISMATCH", "SVC_PROTO_MISMATCH")
def services(ctx: Context) -> None:
    used = {n for r in ctx.cfg.rules if r.enabled for n in r.services}
    refd = used | {m for g in ctx.cfg.service_groups for m in g.members}
    for s in ctx.cfg.services:
        if s.opaque or s.builtin or not s.entries or (ctx.vendor == "fortios" and s.name in _FGT_SERVICES):
            continue
        ss = ctx.res.service(s.scope, s.name)
        rules = short(r.id for r in ctx.cfg.rules if s.name in r.services) or "-"
        P = {"name": s.name, "ports": ctx.fmt_svc(ss), "rules": rules}
        u = s.name in refd
        if not ss.is_any and riskdb.is_wide(ss, ctx.p.broad_ports) and u:
            ctx.add("SVC_BROAD", sub("service", s), impact=.35, exploit=.25, exposure=.3, refs=[s.ref], params=P | {"limit": ctx.p.broad_ports}, reasons=why("imp_attack_surface", "xpl_chain", "exp_unknown"), exposure_kind="exp_unknown")
        ports = {p for e in s.entries if e.dst[1] - e.dst[0] < 20 for p in range(e.dst[0], e.dst[1] + 1)}
        protos = {e.proto for e in s.entries}
        for label, rx, _, want in _WELL:
            if rx.search(s.name) and ports and not ports & want:
                if any(str(p) in s.name for p in ports):
                    break                       # the name itself documents the custom port
                ctx.add("SVC_MISMATCH", sub("service", s), impact=.35, exploit=.15, exposure=.3 if u else .1, refs=[s.ref], params=P | {"label": label, "actual": fmt_ports((p, p) for p in sorted(ports)[:10])},
                        reasons=why("imp_policy_failure", "xpl_chain", "exp_unknown"), exposure_kind="exp_unknown", assurance="potential", confidence=75)
                break
        for word, want, other in (("TCP", 6, 17), ("UDP", 17, 6)):
            if re.search(rf"(?<![a-z]){word}(?![a-z])", s.name, re.I) and want not in protos and other in protos:
                ctx.add("SVC_PROTO_MISMATCH", sub("service", s), impact=.35, exploit=.1, exposure=.3 if u else .1, refs=[s.ref], params=P | {"word": word}, reasons=why("imp_policy_failure", "xpl_none", "exp_unknown"),
                        exposure_kind="exp_unknown", assurance="potential", confidence=85)
