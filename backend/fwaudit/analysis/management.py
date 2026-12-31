"""Section G: management plane, administrators, SNMP and system hardening."""
from __future__ import annotations

from datetime import date

from ..model import Origin, SourceRef
from .base import Context, Subject, module, short
from .rules import why

DEVICE = Subject(type="device", id="device", key="device")

# Vendor end-of-support dates. Source: endoflife.date, checked 2026-12-31. Branches older than the
# table are reported with the oldest known date as an upper bound.
EOS: dict[str, dict[str, str]] = {
    "panos": {"9.0": "2022-03-01", "9.1": "2024-06-30", "10.0": "2022-07-16", "10.1": "2024-12-01", "10.2": "2025-08-27", "11.0": "2024-11-17", "11.1": "2027-05-03", "11.2": "2027-05-02",
              "12.1": "2028-08-28", "12.2": "2029-07-30"},
    "fortios": {"6.0": "2022-09-29", "6.2": "2023-09-28", "6.4": "2024-09-30", "7.0": "2025-09-30", "7.2": "2026-09-30", "7.4": "2028-11-11",
                "7.6": "2030-01-25", "8.0": "2030-10-21"},
}


def dflt(s) -> int:
    return 95 if s.origin is Origin.explicit else 80


def device(ctx: Context, check: str, setting, *, impact, exploit, exposure=.35, params=None, reasons=None, kind="exp_device", **kw):
    ctx.add(check, DEVICE, impact=impact, exploit=exploit, exposure=exposure, refs=[setting.ref] if setting is not None else [], params={"origin": setting.origin.value if setting is not None else ""} | (params or {}),
            reasons=reasons, exposure_kind=kind, confidence=kw.pop("confidence", dflt(setting) if setting is not None else 85), **kw)


@module("management", "MGMT_EXPOSED", "MGMT_HTTP", "MGMT_TELNET", "MGMT_PING_WAN", "MGMT_FMG_WAN")
def access(ctx: Context) -> None:
    cfg = ctx.cfg
    if "management" not in cfg.capabilities:
        ctx.na(["MGMT_EXPOSED", "MGMT_HTTP", "MGMT_TELNET", "MGMT_PING_WAN", "MGMT_FMG_WAN"], "na_no_interfaces")
        return
    up = {(i.scope, i.name) for i in cfg.interfaces if i.enabled}
    ifs = {(i.scope, i.name): i for i in cfg.interfaces}
    human = [a for a in cfg.admins if a.enabled and not a.api]
    open_admins = [a.name for a in human if not a.trusted_hosts]
    hosts_restrict = bool(human) and all(a.trusted_hosts_supported for a in human) and not open_admins
    local_in = cfg.setting("local_in_policies").value or []
    groups: dict[tuple[str, str], list] = {}
    for m in cfg.mgmt_access:
        if (m.scope, m.interface) in up or (m.scope, m.interface) not in ifs:
            groups.setdefault((m.scope, m.interface), []).append(m)
    for (scope, itf), ms in groups.items():
        kind = ctx.zones.classify(scope, itf)
        sj = Subject(type="interface", id=itf, name=itf, scope=scope, key=f"{scope}/{itf}")
        z = {"src_zones": [itf]}
        admin = [m for m in ms if m.protocol in ("https", "http", "ssh", "telnet")]
        if kind.kind == "external" and admin:
            src = [s for m in admin for s in (m.sources or [])]
            restricted = all(m.sources for m in admin) or hosts_restrict
            wide = any(s in ("0.0.0.0/0", "::/0", "any") for s in src) or (not src and not hosts_restrict)
            blocks = [p for p in local_in if p["scope"] == scope and (itf in p["intf"] or "any" in p["intf"]) and p["action"] == "deny"]
            e, code = (.55, "exp_internet_restricted") if restricted and not wide else (1.0, "exp_internet")
            mit, why_m = (.45, "mit_local_in") if blocks else (0, "")
            protos = sorted({m.protocol for m in admin})
            ctx.add("MGMT_EXPOSED", sj, impact=1.0, exploit=.9 if {"telnet", "http"} & set(protos) else .8, exposure=e, mitigation=mit, refs=[m.ref for m in admin[:3]],
                    context=[ifs[scope, itf].ref if (scope, itf) in ifs else None],
                    params={"interface": itf, "protocols": short(p + (f"/{next((m.port for m in admin if m.protocol == p), None) or ''}").rstrip("/") for p in protos), "evidence": short(x["detail"] for x in kind.evidence), "evidence_code": [x["code"] for x in kind.evidence],
                            "admins": short(open_admins) or "-", "restricted": restricted and not wide, "sources": short(src) or ("trusted hosts" if hosts_restrict else "any"), "local_in": short(p["id"] for p in blocks) or "-"},
                    reasons=why("imp_mgmt_takeover", "xpl_creds", code, itf, why_m), exposure_kind=code, confidence=min(97, max(60, kind.confidence)), assurance="confirmed" if kind.confidence >= 75 and not blocks else "potential", **z)
        for check, proto, imp in (("MGMT_TELNET", "telnet", .85), ("MGMT_HTTP", "http", .7)):
            hit = [m for m in ms if m.protocol == proto]
            if hit:
                red = cfg.setting("mgmt.http_redirect")
                redirected = proto == "http" and red.value == "enable" and cfg.device.vendor == "fortios"
                ext = kind.kind == "external"
                ctx.add(check, sj, impact=.3 if redirected else imp, exploit=.5, exposure=.95 if ext else .4, refs=[hit[0].ref], params={"interface": itf, "redirect": redirected, "kind": [kind.kind]},
                        reasons=why("imp_traffic_exposure", "xpl_position", "exp_internet" if ext else f"exp_{kind.kind}"), exposure_kind="exp_internet" if ext else f"exp_{kind.kind}", **z)
        if kind.kind == "external":
            for check, proto, imp in (("MGMT_PING_WAN", "ping", .1), ("MGMT_FMG_WAN", "fgfm", .4)):
                hit = [m for m in ms if m.protocol == proto]
                if hit:
                    ctx.add(check, sj, impact=imp, exploit=.1 if proto == "ping" else .35, exposure=.3 if proto == "ping" else 1, refs=[hit[0].ref], params={"interface": itf},
                            reasons=why("imp_recon" if proto == "ping" else "imp_attack_surface", "xpl_chain", "exp_internet"), exposure_kind="exp_internet", **z)


@module("management", "MGMT_NO_TRUSTED_HOSTS", "MGMT_NO_MFA", "MGMT_SUPERUSERS", "MGMT_DEFAULT_ADMIN", "MGMT_API_UNRESTRICTED", "MGMT_SHARED_LOGIN", "MGMT_NO_PASSWORD", "MGMT_FACTORY_PASSWORD")
def admins(ctx: Context) -> None:
    cfg = ctx.cfg
    if "admins" not in cfg.capabilities:
        ctx.na(["MGMT_NO_TRUSTED_HOSTS", "MGMT_NO_MFA", "MGMT_SUPERUSERS", "MGMT_DEFAULT_ADMIN", "MGMT_API_UNRESTRICTED", "MGMT_SHARED_LOGIN", "MGMT_NO_PASSWORD", "MGMT_FACTORY_PASSWORD"], "na_no_admins")
        return
    ext = any(ctx.zones.classify(m.scope, m.interface).kind == "external" and m.protocol in ("https", "ssh", "http", "telnet") for m in cfg.mgmt_access)
    human = [a for a in cfg.admins if a.enabled and not a.api]
    e, code = (.8, "exp_internet_limited") if ext else (.4, "exp_internal")

    def grp(check, lst, impact, exploit, reason_i, **kw):
        if lst:
            ctx.add(check, Subject(type="admins", id="admins", key=f"admins:{check}"), impact=impact, exploit=exploit, exposure=kw.pop("exposure", e), refs=[a.ref for a in lst[:12]],
                    related=[(Subject(type="admin", id=a.name, name=a.name, key=a.name), None) for a in lst], params={"admins": short((a.name for a in lst), 30), "count": len(lst)} | kw.pop("params", {}),
                    reasons=why(reason_i, "xpl_creds", code), exposure_kind=code, **kw)
    if any(a.trusted_hosts_supported for a in human):
        grp("MGMT_NO_TRUSTED_HOSTS", [a for a in human if a.trusted_hosts_supported and not a.trusted_hosts], .65, .45, "imp_mgmt_takeover")
    else:
        ctx.na(["MGMT_NO_TRUSTED_HOSTS"], "na_vendor", status="not_applicable")
    nomfa = [a for a in human if a.mfa is False]
    remote = [a.name for a in human if a.mfa is None]
    grp("MGMT_NO_MFA", nomfa, .7, .5, "imp_mgmt_takeover", params={"remote": short(remote) or "-"}, confidence=88)
    if not nomfa and remote:
        ctx.na(["MGMT_NO_MFA"], "na_mfa_remote", short(remote))
    su = [a for a in human if a.superuser]
    if len(su) > ctx.p.max_superusers:
        grp("MGMT_SUPERUSERS", su, .4, .25, "imp_mgmt_takeover", params={"limit": ctx.p.max_superusers}, assurance="potential")
    shared, nopw = cfg.setting("mgmt.shared_login"), cfg.setting("mgmt.no_password_accounts")
    if not shared.known:
        ctx.na(["MGMT_SHARED_LOGIN"], "na_vendor", status="not_applicable")
    elif shared.value:
        net = [x for x in shared.value if x in ("http", "telnet")]
        ctx.add("MGMT_SHARED_LOGIN", DEVICE, impact=.7 if net else .4, exploit=.5 if net else .2, exposure=(e if net else .2), refs=[shared.ref], params={"methods": [f"login_{x}" for x in shared.value], "origin": shared.origin.value},
                reasons=why("imp_mgmt_takeover", "xpl_creds", code if net else "exp_local"), exposure_kind=code if net else "exp_local", confidence=90)
    if not nopw.known:
        ctx.na(["MGMT_NO_PASSWORD"], "na_setting")
    elif nopw.value:
        grp("MGMT_NO_PASSWORD", [a for a in human if a.name in nopw.value] or [], 1.0, .9, "imp_mgmt_takeover", exposure=1.0 if ext else .6)
    fac = cfg.setting("mgmt.factory_password")
    if not fac.known:
        ctx.na(["MGMT_FACTORY_PASSWORD"], "na_setting")
    elif fac.value:
        inuse = set(fac.value) & {f"login_{x}" for x in shared.value or []} or "login_enable" in fac.value
        ctx.add("MGMT_FACTORY_PASSWORD", DEVICE, impact=.9, exploit=.75 if inuse else .3, exposure=(e if inuse else .2), refs=[fac.ref], params={"methods": list(fac.value)},
                reasons=why("imp_mgmt_takeover", "xpl_direct" if inuse else "xpl_chain", code), exposure_kind=code, confidence=95)
    if ctx.vendor == "cisco_asa":
        ctx.na(["MGMT_DEFAULT_ADMIN"], "na_vendor", status="not_applicable")
    else:
        grp("MGMT_DEFAULT_ADMIN", [a for a in human if a.name == "admin" and not a.remote_auth], .3, .3, "imp_mgmt_takeover")
    grp("MGMT_API_UNRESTRICTED", [a for a in cfg.admins if a.api and a.enabled and not a.trusted_hosts], .7, .45, "imp_mgmt_takeover")


@module("management", "MGMT_PASSWORD_POLICY", "MGMT_IDLE_TIMEOUT", "MGMT_LOCKOUT", "MGMT_WEAK_TLS", "MGMT_SSH_WEAK", "MGMT_WEAK_CRYPTO", "MGMT_BANNER", "MGMT_SNMP")
def hardening(ctx: Context) -> None:
    cfg = ctx.cfg
    s = cfg.setting

    def need(check, key) -> bool:
        if not s(key).known:
            ctx.na([check], "na_setting", key)
            return False
        return True
    if need("MGMT_PASSWORD_POLICY", "mgmt.password_policy"):
        on, ln = s("mgmt.password_policy"), s("mgmt.password_min_length")
        off = on.value in ("disable", False)
        if off or (ln.known and ln.value is not None and ln.value < 12):
            device(ctx, "MGMT_PASSWORD_POLICY", on if off else ln, impact=.5, exploit=.35, params={"state": "off" if off else "short", "length": ln.value if ln.known else "-"}, reasons=why("imp_mgmt_takeover", "xpl_creds", "exp_device"))
    if need("MGMT_IDLE_TIMEOUT", "mgmt.idle_timeout_min"):
        t = s("mgmt.idle_timeout_min")
        if t.value == 0 or t.value > ctx.p.idle_timeout_max:
            device(ctx, "MGMT_IDLE_TIMEOUT", t, impact=.4, exploit=.25, params={"minutes": t.value, "limit": ctx.p.idle_timeout_max}, reasons=why("imp_mgmt_takeover", "xpl_position", "exp_device"))
    if need("MGMT_LOCKOUT", "mgmt.lockout_threshold"):
        t, d = s("mgmt.lockout_threshold"), s("mgmt.lockout_seconds")
        weak_d = d.known and d.origin is Origin.explicit and d.value < 60
        if t.value == 0 or t.value > 10 or weak_d:
            device(ctx, "MGMT_LOCKOUT", t if not weak_d else d, impact=.45, exploit=.45, params={"threshold": t.value, "seconds": d.value if d.known else "-", "has_seconds": d.known}, reasons=why("imp_mgmt_takeover", "xpl_creds", "exp_device"))
    if need("MGMT_WEAK_TLS", "mgmt.tls_versions"):
        t = s("mgmt.tls_versions")
        old = [x for x in str(t.value).lower().replace("tlsv", "tls").split() if x in ("tls1-0", "tls1-1", "sslv3", "ssl3", "tls1", "tls1.0", "tls1.1", "sslv2")]
        if old:
            device(ctx, "MGMT_WEAK_TLS", t, impact=.5, exploit=.35, params={"versions": short(old)}, reasons=why("imp_crypto", "xpl_position", "exp_device"))
    if need("MGMT_SSH_WEAK", "mgmt.ssh_v1"):
        t = s("mgmt.ssh_v1")
        if t.value in ("enable", True, "1"):
            device(ctx, "MGMT_SSH_WEAK", t, impact=.65, exploit=.45, reasons=why("imp_crypto", "xpl_position", "exp_device"))
    if need("MGMT_WEAK_CRYPTO", "mgmt.strong_crypto"):
        t = s("mgmt.strong_crypto")
        if t.value in ("disable", False):
            device(ctx, "MGMT_WEAK_CRYPTO", t, impact=.6, exploit=.4, params={"value": short(s("mgmt.weak_crypto_items").value or []) or str(t.value)}, reasons=why("imp_crypto", "xpl_position", "exp_device"))
    if need("MGMT_BANNER", "mgmt.login_banner"):
        t = s("mgmt.login_banner")
        if t.value in ("disable", False, ""):
            device(ctx, "MGMT_BANNER", t, impact=.1, exploit=0, exposure=.1, reasons=why("imp_hygiene", "xpl_none", "exp_device"))
    for x in cfg.snmp:
        legacy = x.version != "v3"
        weak3 = x.version == "v3" and x.security in ("no-auth-no-priv", "auth-no-priv", "noauth", "auth")
        if not legacy and not weak3:
            continue
        imp = .55 + (.2 if x.weak_name else 0) + (.2 if x.write else 0)
        ctx.add("MGMT_SNMP", Subject(type="snmp", id=x.name, name=x.name, key=f"snmp:{x.name}"), impact=min(1, imp), exploit=.65 if x.weak_name else .4, exposure=.35 if x.hosts else .6, refs=[x.ref],
                params={"name": x.name, "version": x.version, "hosts": short(x.hosts) or "any", "weak_name": x.weak_name, "write": x.write, "level": x.security or "-", "v3": bool(x.security), "state": "v3weak" if weak3 else "legacy"},
                reasons=why("imp_recon", "xpl_direct" if x.weak_name else "xpl_position", "exp_internal" if x.hosts else "exp_unknown"), exposure_kind="exp_internal" if x.hosts else "exp_unknown")


@module("system", "SYS_EOS", "SYS_AUTOINSTALL", "SYS_ANTISPOOF", "SYS_ASYMROUTE", "SYS_NO_DOS", "SYS_NTP", "SYS_THREAT_DETECTION")
def system(ctx: Context) -> None:
    cfg = ctx.cfg
    vt = cfg.device.version_tuple
    table = EOS.get(cfg.device.vendor)
    if not table:
        ctx.na(["SYS_EOS"], "na_eos_data")
    elif len(vt) < 2:
        ctx.na(["SYS_EOS"], "na_version")
    else:
        br = f"{vt[0]}.{vt[1]}"
        eos, older = table.get(br), ""
        if eos is None and vt[:2] < min(tuple(int(x) for x in k.split(".")) for k in table):
            eos, older = min(table.values()), "≤ "
        if eos is None:
            ctx.na(["SYS_EOS"], "na_eos_data", br)
        elif date.fromisoformat(eos) < ctx.now.date():
            ctx.add("SYS_EOS", DEVICE, impact=.8, exploit=.55, exposure=.7, refs=[SourceRef(start=1, end=1, path="config-version")], params={"version": cfg.device.version, "branch": br, "date": older + eos},
                    reasons=why("imp_unpatched", "xpl_chain", "exp_device"), exposure_kind="exp_device", confidence=90)
    ai = [k for k in ("sys.autoinstall_config", "sys.autoinstall_image") if cfg.setting(k).value == "enable"]
    if ai:
        device(ctx, "SYS_AUTOINSTALL", cfg.setting(ai[0]), impact=.5, exploit=.1, exposure=.15, params={"items": [k.split("_")[1] for k in ai]}, reasons=why("imp_mgmt_takeover", "xpl_position", "exp_local"), kind="exp_local")
    elif not cfg.setting("sys.autoinstall_config").known:
        ctx.na(["SYS_AUTOINSTALL"], "na_vendor", status="not_applicable")
    if "interfaces" in cfg.capabilities:
        bad = [i for i in cfg.interfaces if i.enabled and i.extra.get("src_check") == "disable"]
        for i in bad:
            ext = ctx.zones.classify(i.scope, i.name).kind == "external"
            if ctx.vendor == "cisco_asa" and not ext:
                continue                                   # off by default everywhere; it matters most at the edge
            ctx.add("SYS_ANTISPOOF", Subject(type="interface", id=i.name, name=i.name, scope=i.scope, key=f"{i.scope}/{i.name}"), impact=.5, exploit=.4, exposure=.7 if ext else .4, refs=[i.ref], params={"interface": i.name, "origin": i.extra.get("src_check_origin", "explicit")},
                    reasons=why("imp_policy_failure", "xpl_position", "exp_internet" if ext else "exp_internal"), exposure_kind="exp_internet" if ext else "exp_internal", src_zones=[i.name], confidence=90)
    else:
        ctx.na(["SYS_ANTISPOOF"], "na_no_interfaces")
    asym = [(k, v) for k, v in cfg.settings.items() if k.startswith("sys.asymroute.") and v.value]
    for k, v in asym:
        ctx.add("SYS_ASYMROUTE", Subject(type="scope", id=k.split(".")[-1], name=k.split(".")[-1], key=k), impact=.7, exploit=.45, exposure=.55, refs=[v.ref], params={"scope": k.split(".")[-1]}, reasons=why("imp_policy_failure", "xpl_position", "exp_device"), exposure_kind="exp_device")
    if cfg.device.vendor == "fortios" and "global" in cfg.capabilities:
        have = set(cfg.setting("dos_policy_interfaces").value or [])
        wan = [i for i in cfg.interfaces if i.enabled and i.ips and ctx.zones.classify(i.scope, i.name).kind == "external"]
        miss = [i for i in wan if i.name not in have and "any" not in have and (i.zone or "") not in have]
        if miss:
            ctx.add("SYS_NO_DOS", DEVICE, impact=.3, exploit=.3, exposure=.5, refs=[i.ref for i in miss[:4]], params={"interfaces": short(i.name for i in miss)}, reasons=why("imp_availability", "xpl_direct", "exp_internet"), exposure_kind="exp_internet", confidence=85)
    elif cfg.device.vendor == "cisco_asa":
        ctx.na(["SYS_NO_DOS"], "na_asa_conn_limits")
    td = cfg.setting("sys.basic_threat_detection")
    if not td.known:
        ctx.na(["SYS_THREAT_DETECTION"], "na_vendor", status="not_applicable")
    elif not td.value:
        device(ctx, "SYS_THREAT_DETECTION", td, impact=.3, exploit=.1, reasons=why("imp_visibility", "xpl_none", "exp_device"))
    n = cfg.setting("sys.ntp")
    if n.known:
        if not n.value:
            device(ctx, "SYS_NTP", n, impact=.35, exploit=.05, reasons=why("imp_visibility", "xpl_none", "exp_device"))
    else:
        ctx.na(["SYS_NTP"], "na_setting", "ntp")
