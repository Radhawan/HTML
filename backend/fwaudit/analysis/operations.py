"""Sections I and J: logging/monitoring and high availability."""
from __future__ import annotations

from ..model import Origin
from .base import Context, Subject, module, short
from .management import DEVICE, device
from .rules import why


@module("logging", "LOG_NO_REMOTE", "LOG_PLAINTEXT", "LOG_IMPLICIT_DENY", "LOG_EVENTS_OFF", "LOG_RETENTION", "LOG_LEVEL")
def logging(ctx: Context) -> None:
    cfg, s = ctx.cfg, ctx.cfg.setting
    if "logging" not in cfg.capabilities:
        ctx.na(["LOG_NO_REMOTE", "LOG_PLAINTEXT", "LOG_IMPLICIT_DENY", "LOG_EVENTS_OFF", "LOG_RETENTION", "LOG_LEVEL"], "na_no_logging")
        return
    remote = [t for t in cfg.log_targets if t.enabled]
    if not remote:
        g = s("log.enabled")
        ctx.add("LOG_NO_REMOTE", DEVICE, impact=.65, exploit=.3, exposure=.4, refs=[g.ref] if g.ref else [], reasons=why("imp_visibility", "xpl_none", "exp_device"), exposure_kind="exp_device", confidence=88,
                params={"state": "log_off" if g.known and not g.value else "log_inactive" if cfg.log_targets else "log_none"})
        ctx.na(["LOG_PLAINTEXT"], "na_no_target", status="not_applicable")
    else:
        plain = [t for t in remote if t.kind == "syslog" and t.transport in ("udp", "tcp")]
        if plain:
            ctx.add("LOG_PLAINTEXT", DEVICE, impact=.3, exploit=.2, exposure=.3, refs=[t.ref for t in plain], params={"targets": short(f"{t.address or '-'} ({t.transport})" for t in plain)}, reasons=why("imp_traffic_exposure", "xpl_position", "exp_internal"), exposure_kind="exp_internal")
    i = s("log.implicit_deny")
    if i.known:
        if i.value in ("disable", False):
            explicit = [v for v in ctx.active if v.r.action == "deny" and v.src.is_any and v.dst.is_any and v.svc.is_any and v.r.src_zones == ["any"] and v.r.dst_zones == ["any"] and v.r.log == "all"
                        and v.apps.any and v.users.any]
            if not explicit:
                asa = ctx.vendor == "cisco_asa"                    # Cisco's guide says that the implicit deny is not logged; some releases do log it
                device(ctx, "LOG_IMPLICIT_DENY", i, impact=.45, exploit=.15, reasons=why("imp_visibility", "xpl_none", "exp_device"), params={"lists": short(s("log.implicit_deny_lists").value or []) or "-"},
                       **({"assurance": "potential", "confidence": 70} if asa else {}))
    else:
        ctx.na(["LOG_IMPLICIT_DENY"], "na_setting", "implicit deny logging")
    off = [(k, s(f"log.event.{k}")) for k in ("event", "system", "user", "vpn", "ha", "traffic", "deny", "admin") if s(f"log.event.{k}").value == "disable"]
    if off:
        device(ctx, "LOG_EVENTS_OFF", off[0][1], impact=.6, exploit=.25, params={"events": [k for k, _ in off]}, reasons=why("imp_visibility", "xpl_none", "exp_device"))
    elif not s("log.event.event").known and not s("log.event.admin").known:
        ctx.na(["LOG_EVENTS_OFF"], "na_vendor", status="not_applicable")
    d, on = s("log.disk_days"), s("log.disk")
    if remote:
        ctx.na(["LOG_RETENTION"], "na_retention_remote", short(t.address or t.kind for t in remote))
    elif on.known and on.value and d.known:
        if d.value < ctx.p.log_retention_min_days:
            device(ctx, "LOG_RETENTION", d, impact=.4, exploit=.1, params={"days": d.value, "limit": ctx.p.log_retention_min_days}, reasons=why("imp_visibility", "xpl_none", "exp_device"))
    else:
        ctx.na(["LOG_RETENTION"], "na_setting", "retention")
    lv = s("log.level")
    if lv.known:
        if lv.value < 6:
            device(ctx, "LOG_LEVEL", lv, impact=.45, exploit=.1, params={"level": lv.value}, reasons=why("imp_visibility", "xpl_none", "exp_device"))
    else:
        ctx.na(["LOG_LEVEL"], "na_vendor", status="not_applicable")


@module("ha", "HA_NONE", "HA_NO_MONITOR", "HA_SINGLE_HEARTBEAT", "HA_INSECURE", "HA_NO_SESSION_SYNC")
def ha(ctx: Context) -> None:
    h = ctx.cfg.ha
    rest = ["HA_NO_MONITOR", "HA_SINGLE_HEARTBEAT", "HA_INSECURE", "HA_NO_SESSION_SYNC"]
    if h is None:
        ctx.na(["HA_NONE", *rest], "na_no_ha_section")
        return
    sj = Subject(type="ha", id="ha", name=h.mode, key="ha")
    if not h.enabled:
        ctx.add("HA_NONE", sj, impact=.4, exploit=.02, exposure=.25, refs=[h.ref], reasons=why("imp_availability", "xpl_none", "exp_device"), exposure_kind="exp_device", assurance="potential", confidence=75)
        ctx.na(rest, "na_ha_off", status="not_applicable")
        return
    g = h.settings.get

    def add(check, st, impact, exploit, params=None, i="imp_availability", x="xpl_none"):
        ctx.add(check, sj, impact=impact, exploit=exploit, exposure=.3, refs=[st.ref or h.ref], params={"mode": h.mode, "origin": st.origin.value} | (params or {}), reasons=why(i, x, "exp_device"), exposure_kind="exp_device", confidence=95 if st.origin is Origin.explicit else 82)
    m, hb, enc, au, ss = g("monitor"), g("heartbeats"), g("encryption"), g("authentication"), g("session-pickup")
    if m and m.known and not m.value:
        add("HA_NO_MONITOR", m, .5, .02)
    elif not m or not m.known:
        ctx.na(["HA_NO_MONITOR"], "na_setting", "monitor")
    if hb and hb.known:
        if len(hb.value) == 1:
            add("HA_SINGLE_HEARTBEAT", hb, .5, .02, {"heartbeat": short(hb.value)})
    else:
        ctx.na(["HA_SINGLE_HEARTBEAT"], "na_setting", "heartbeat")
    bad = [n for n, st in (("encryption", enc), ("authentication", au)) if st and st.known and st.value in ("disable", False)]
    if bad:
        add("HA_INSECURE", enc if "encryption" in bad else au, .4, .2, {"missing": bad}, "imp_mgmt_takeover", "xpl_position")
    elif not (enc and enc.known) and not (au and au.known):
        ctx.na(["HA_INSECURE"], "na_setting", "HA encryption")
    if ss and ss.known:
        if ss.value in ("disable", False):
            add("HA_NO_SESSION_SYNC", ss, .3, .02)
    else:
        ctx.na(["HA_NO_SESSION_SYNC"], "na_setting", "session sync")
