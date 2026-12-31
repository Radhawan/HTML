"""Section H: IPsec and remote-access VPN. Settings that are not visible are never assumed weak."""
from __future__ import annotations

from ..model import Origin, VpnTunnel
from .base import Context, Subject, module, short
from .rules import why

WEAK_ENC = {"des": 1.0, "3des": .7, "null": 1.0, "rc4": 1.0}
WEAK_HASH = {"md5": .75, "sha1": .5, "sha": .5, "null": 1.0, "none": .0}
WEAK_DH = {1: .9, 2: .75, 5: .6, 22: .7}


def sj(t: VpnTunnel) -> Subject:
    return Subject(type="tunnel", id=t.name, name=t.name, scope=t.scope, key=f"{t.scope}/p{t.phase}/{t.name}")


@module("vpn", "VPN_WEAK_CRYPTO", "VPN_WEAK_DH", "VPN_IKEV1", "VPN_AGGRESSIVE", "VPN_NO_PFS", "VPN_LONG_LIFETIME", "VPN_PSK_DIALUP")
def ipsec(ctx: Context) -> None:
    checks = ["VPN_WEAK_CRYPTO", "VPN_WEAK_DH", "VPN_IKEV1", "VPN_AGGRESSIVE", "VPN_NO_PFS", "VPN_LONG_LIFETIME", "VPN_PSK_DIALUP"]
    if not ctx.cfg.tunnels:
        ctx.na(checks, "na_no_ipsec", status="not_applicable")
        return
    unk_dh, unk_prop = [], []
    for t in ctx.cfg.tunnels:
        P = {"tunnel": t.name, "phase": t.phase, "peer": t.peer or ("dial-up" if t.dialup else "-"), "interface": t.interface or t.parent or "-"}

        def add(check, impact, exploit, exposure=.6, params=None, ref=None, imp="imp_crypto", x="xpl_position", **kw):
            ctx.add(check, sj(t), impact=impact, exploit=exploit, exposure=exposure, refs=[ref or t.ref], context=[t.ref] if ref else [], params=P | (params or {}), reasons=why(imp, x, "exp_internet_limited"),
                    exposure_kind="exp_internet_limited", src_zones=[t.interface] if t.interface else [], **kw)
        if t.proposals:
            weak = sorted({(p.encryption, WEAK_ENC[p.encryption]) for p in t.proposals if p.encryption in WEAK_ENC} | {(p.hash, WEAK_HASH[p.hash]) for p in t.proposals if WEAK_HASH.get(p.hash)}, key=lambda x: -x[1])
            if weak:
                strong = any(p.encryption not in WEAK_ENC and p.hash not in WEAK_HASH for p in t.proposals)
                add("VPN_WEAK_CRYPTO", weak[0][1] * (.85 if strong else 1), .45 if weak[0][1] >= .7 else .25, params={"algorithms": short(w[0].upper() for w in weak), "strong_also": strong,
                    "proposals": short("-".join(x for x in (p.encryption, p.hash) if x) for p in t.proposals)})
        elif not t.extra.get("negotiation_only"):
            unk_prop.append(t.name)
        if t.dh_known:
            weak = [g for g in t.dh_groups if g in WEAK_DH]
            if weak and not (t.phase == 2 and t.pfs.known and not t.pfs.value):
                add("VPN_WEAK_DH", max(WEAK_DH[g] for g in weak), .35, params={"groups": short(str(g) for g in weak), "all_groups": short(str(g) for g in t.dh_groups)})
        elif not t.extra.get("negotiation_only"):
            unk_dh.append(t.name)
        if t.phase == 1:
            if t.ike_version.value == 1:
                add("VPN_IKEV1", .4, .25, ref=t.ike_version.ref if t.ike_version.origin is Origin.explicit else None, params={"origin": t.ike_version.origin.value}, confidence=95 if t.ike_version.origin is Origin.explicit else 85)
            if t.aggressive.value and t.ike_version.value != 2:
                psk = t.auth.value == "psk"
                add("VPN_AGGRESSIVE", .75 if psk else .4, .6 if psk else .3, exposure=.9 if t.dialup else .7, ref=t.aggressive.ref, params={"auth": t.auth.value or "-"}, x="xpl_direct")
            if t.dialup and t.auth.value == "psk" and not t.aggressive.value:
                add("VPN_PSK_DIALUP", .45, .35, exposure=.8, assurance="potential", confidence=80)
        else:
            if t.pfs.known and not t.pfs.value:
                add("VPN_NO_PFS", .45, .2, ref=t.pfs.ref)
        lim = ctx.p.phase1_lifetime_max if t.phase == 1 else ctx.p.phase2_lifetime_max
        if t.lifetime.known and isinstance(t.lifetime.value, int) and t.lifetime.value > lim:
            add("VPN_LONG_LIFETIME", .3, .15, ref=t.lifetime.ref, params={"seconds": t.lifetime.value, "limit": lim})
    done = {f.check_id for f in ctx.findings}
    if unk_dh and "VPN_WEAK_DH" not in done:
        ctx.na(["VPN_WEAK_DH"], "na_vpn_dh", short(unk_dh))
    if unk_prop and "VPN_WEAK_CRYPTO" not in done:
        ctx.na(["VPN_WEAK_CRYPTO"], "na_vpn_proposal", short(unk_prop))


@module("vpn", "VPN_SSL_TLS", "VPN_SSL_CERT", "VPN_SSL_SPLIT", "VPN_SSL_SOURCE", "VPN_SSL_NO_MFA", "VPN_BYPASS_ACL")
def remote(ctx: Context) -> None:
    by = ctx.cfg.setting("vpn.bypass_acl")
    free = ctx.cfg.setting("vpn.unfiltered_policies").value or []
    if not by.known:
        ctx.na(["VPN_BYPASS_ACL"], "na_vendor", status="not_applicable")
    elif by.value and free:
        first = next((t for t in ctx.cfg.tunnels if t.phase == 2), None) or next(iter(ctx.cfg.remote_access), None)
        ctx.add("VPN_BYPASS_ACL", Subject(type="device", id="device", key="device"), impact=.55, exploit=.35, exposure=.55, refs=[by.ref or (first.ref if first else None)], params={"policies": short(free, 20), "origin": by.origin.value},
                reasons=why("imp_lateral", "xpl_creds", "exp_vpn"), exposure_kind="exp_vpn", confidence=90)
    checks = ["VPN_SSL_TLS", "VPN_SSL_CERT", "VPN_SSL_SPLIT", "VPN_SSL_SOURCE", "VPN_SSL_NO_MFA"]
    if not ctx.cfg.remote_access:
        ctx.na(checks, "na_no_ra_vpn", status="not_applicable")
        return
    for v in ctx.cfg.remote_access:
        s = Subject(type="remote_access", id=v.name, name=v.name, scope=v.scope, key=f"{v.scope}/{v.name}")
        P = {"name": v.name, "interfaces": short(v.interfaces) or "-", "port": v.port or "-"}

        def add(check, impact, exploit, exposure=.8, params=None, refs=None, reasons=None, **kw):
            ctx.add(check, s, impact=impact, exploit=exploit, exposure=exposure, refs=refs or [v.ref], params=P | (params or {}), reasons=reasons or why("imp_crypto", "xpl_position", "exp_internet"), exposure_kind="exp_internet", src_zones=v.interfaces, **kw)
        if v.min_tls.known and str(v.min_tls.value).lower() in ("tls1-0", "tls1-1", "tlsv1", "tlsv1.0", "tlsv1.1", "ssl3", "sslv3", "tls1"):
            add("VPN_SSL_TLS", .5, .35, params={"version": v.min_tls.value}, refs=[v.min_tls.ref])
        elif not v.min_tls.known:
            ctx.na(["VPN_SSL_TLS"], "na_setting", "min TLS")
        cert = v.certificate
        if cert.known and str(cert.value) in ("Fortinet_Factory", "Fortinet_SSL", "self-sign", "Fortinet_CA_SSL", ""):
            add("VPN_SSL_CERT", .4, .35, params={"certificate": cert.value}, refs=[cert.ref])
        elif not cert.known:
            ctx.na(["VPN_SSL_CERT"], "na_setting", "certificate")
        from ..model import SourceRef
        sp = [x for x in v.split_tunnel if x["enabled"]]
        if sp:
            add("VPN_SSL_SPLIT", .35, .25, exposure=.5, params={"portals": short(x["name"] for x in sp)}, refs=[SourceRef(start=x["line"], end=x["end"], path=x["name"]) for x in sp[:5] if x.get("line")],
                reasons=why("imp_egress", "xpl_chain", "exp_vpn"), assurance="potential", confidence=85)
        if ctx.vendor == "cisco_asa":                                # only a control plane access list could restrict it
            ctx.na(["VPN_SSL_SOURCE"], "na_asa_control_plane" if v.extra.get("control_plane") else "na_vendor", status="not_assessable" if v.extra.get("control_plane") else "not_applicable")
        elif not v.sources or v.sources in (["all"], ["any"]):
            add("VPN_SSL_SOURCE", .15, .15, exposure=.25, reasons=why("imp_attack_surface", "xpl_creds", "exp_internet"), assurance="potential")
        nm = v.extra.get("local_users_no_mfa")
        if nm and not v.extra.get("reqclientcert"):
            add("VPN_SSL_NO_MFA", .75, .65, params={"users": short(nm), "count": len(nm)}, exposure=.95, reasons=why("imp_lateral", "xpl_creds", "exp_internet"))
        elif nm is None or not v.extra.get("local_users"):
            ctx.na(["VPN_SSL_NO_MFA"], "na_mfa_remote")
