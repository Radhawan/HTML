"""FortiOS commands. Parameters are checked by tests against fortios_params.json (7.4.4 reference)."""
from __future__ import annotations

import re

from ..analysis.base import Context, Finding
from ..model import SourceRef

REFERENCE = "https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference"
GLOBAL = {"system global", "system admin", "system api-user", "system interface", "system ha", "system password-policy", "system snmp community", "system snmp user", "system auto-install",
          "system ntp", "log syslogd setting", "log setting", "log eventfilter", "log disk setting"}
_VDOM_LOG = {"log setting", "log eventfilter", "log disk setting"}
_BAD = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def q(v: object) -> str:
    """Quote a value from the file for the FortiOS CLI."""
    s = _BAD.sub("", str(v))
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ed(v: object) -> str:
    s = str(v)
    return s if s.isdigit() else q(s)


def ql(vs) -> str:
    return " ".join(q(v) for v in vs)


def section(ctx: Context, name: str, scope: str, body: list[str]) -> str:
    lines = [f"config {name}", *("    " + b for b in body), "end"]
    if ctx.cfg.device.scopes != ["root"] or scope not in ("root", "", "global"):
        if name in GLOBAL and name not in _VDOM_LOG:
            lines = ["config global", *("    " + x for x in lines), "end"]
        else:
            lines = ["config vdom", f"edit {ed(scope or 'root')}", *("    " + x for x in lines), "end"]
    return "\n".join(lines)


def edit(ctx, name, scope, ident, sets: list[str]) -> str:
    return section(ctx, name, scope, [f"edit {ed(ident)}", *("    " + s for s in sets), "next"])


def many(ctx, name, scope, items: list[tuple[str, list[str]]]) -> str:
    body: list[str] = []
    for ident, sets in items:
        body += [f"edit {ed(ident)}", *("    " + s for s in sets), "next"]
    return section(ctx, name, scope, body)


def by_scope(items, key):
    out: dict[str, list] = {}
    for i in items:
        out.setdefault(key(i), []).append(i)
    return out


# ------------------------------------------------------------------ policies
def _rule(ctx: Context, key: str):
    return next((r for r in ctx.cfg.rules if r.key == key), None)


def _table(r) -> str:
    return "firewall policy" if r.ruleset == "policy" else "firewall policy6"


def _orig(r) -> dict[str, str]:
    return {"srcaddr": ql(r.src), "dstaddr": ql(r.dst), "service": ql(r.services)}


def narrow(*fields: str, extra: list[str] | None = None):
    """Restrict the named match fields. The operator supplies the objects."""
    ph = {"srcaddr": '"<SOURCE_OBJECT>"', "dstaddr": '"<DESTINATION_OBJECT>"', "service": '"<SERVICE_OBJECT>"'}

    def fn(ctx: Context, f: Finding):
        r = _rule(ctx, f.subject.key) or next((x for x in (_rule(ctx, s.key) for s in f.related) if x), None)
        if not r or any(x.startswith("isdb:") for x in r.src + r.dst):
            return None
        t = _table(r)
        old = _orig(r)
        v6 = r.ruleset == "policy" and any("/" in x or ":" in x for x in r.src + r.dst)
        if v6:
            return None
        return {"commands": edit(ctx, t, r.scope, r.id, [f"set {k} {ph[k]}" for k in fields] + (extra or ["set logtraffic all"])),
                "verify": f"show {t} {r.id}\ndiagnose firewall iprope lookup <SOURCE_IP> <SOURCE_PORT> <DESTINATION_IP> <DESTINATION_PORT> <PROTOCOL> <SOURCE_INTERFACE>",
                "rollback": edit(ctx, t, r.scope, r.id, [f"set {k} {old[k]}" for k in fields] + [f"set logtraffic {_lt(r)}"])}
    return fn


def _lt(r) -> str:
    return {"all": "all", "security": "utm", "none": "disable"}.get(r.log, "utm")


def _broad(ctx, f):
    side = {"src": "srcaddr", "dst": "dstaddr"}
    return narrow(*[side[s] for s in f.params.get("sides", []) if s in side])(ctx, f)


def disable_rule(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r:
        return None
    t = _table(r)
    return {"commands": edit(ctx, t, r.scope, r.id, ["set status disable"]) + "\n\n# after an observation period without complaints:\n" + section(ctx, t, r.scope, [f"delete {r.id}"]),
            "verify": f"show {t} {r.id}", "rollback": edit(ctx, t, r.scope, r.id, ["set status enable"])}


def move_before(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    others = [x for x in (_rule(ctx, s.key) for s in f.related) if x]
    if not r or not others:
        return None
    first = min(others, key=lambda x: x.position)
    table = sorted((x for x in ctx.cfg.rules if x.scope == r.scope and x.ruleset == r.ruleset), key=lambda x: x.position)
    prev = next((x for x in reversed(table) if x.position < r.position), None)
    t = _table(r)
    return {"commands": section(ctx, t, r.scope, [f"move {r.id} before {first.id}"]), "verify": f"show {t}",
            "rollback": section(ctx, t, r.scope, [f"move {r.id} after {prev.id}"]) if prev else ""}


def shadowed_union(ctx, f):
    return move_before(ctx, f) if f.params.get("mixed") else disable_rule(ctx, f)


def set_policy(sets: list[str], back: list[str], many_rules: bool = False):
    def fn(ctx: Context, f: Finding):
        rs = [x for x in (_rule(ctx, s.key) for s in (f.related if many_rules else [f.subject])) if x]
        if not rs:
            return None
        cmds, rb = [], []
        for (sc, t), lst in by_scope(rs, lambda r: (r.scope, _table(r))).items():
            cmds.append(many(ctx, t, sc, [(r.id, sets) for r in lst[:50]]))
            rb.append(many(ctx, t, sc, [(r.id, [b.format(lt=_lt(r)) for b in back]) for r in lst[:50]]))
        return {"commands": "\n".join(cmds), "verify": "show firewall policy", "rollback": "\n".join(rb)}
    return fn


def inspection(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r:
        return None
    miss = f.params.get("missing") or (["ips"] if "external" in f.params.get("src_kind", []) else ["ips", "antivirus", "webfilter"])
    key = {"ips": ("ips-sensor", '"<IPS_SENSOR>"'), "antivirus": ("av-profile", '"<ANTIVIRUS_PROFILE>"'), "webfilter": ("webfilter-profile", '"<WEB_FILTER_PROFILE>"')}
    sets = ["set utm-status enable"] + [f"set {key[m][0]} {key[m][1]}" for m in miss]
    back = [f"unset {key[m][0]}" for m in miss]
    if not r.ssl_inspection or r.ssl_inspection == "no-inspection":
        sets.append('set ssl-ssh-profile "certificate-inspection"')
        back.append("unset ssl-ssh-profile")
    if not r.profiles:
        back.append("set utm-status disable")
    t = _table(r)
    return {"commands": edit(ctx, t, r.scope, r.id, sets), "verify": f"show {t} {r.id}", "rollback": edit(ctx, t, r.scope, r.id, back)}


def weak_profile(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r or "ips" not in r.profiles:
        return None
    info = ctx.cfg.profiles.get(f"ips:{r.profiles['ips']}", {})
    if not (info.get("monitor_only") or info.get("empty")):
        return None
    body = ["config entries", "    edit 0", "        set severity medium high critical", "        set status enable", "        set action block", "    next", "end"]
    return {"commands": edit(ctx, "ips sensor", r.scope, r.profiles["ips"], body), "verify": f"show ips sensor {q(r.profiles['ips'])}",
            "rollback": "# delete the entry that was added (its number is shown by the verification command)"}


def tls_inspection(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r:
        return None
    t = _table(r)
    return {"commands": edit(ctx, t, r.scope, r.id, ['set ssl-ssh-profile "<DEEP_INSPECTION_PROFILE>"']), "verify": f"show {t} {r.id}",
            "rollback": edit(ctx, t, r.scope, r.id, [f"set ssl-ssh-profile {q(r.ssl_inspection or 'no-inspection')}"])}


def temporary(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r:
        return None
    t = _table(r)
    return {"commands": edit(ctx, "firewall schedule onetime", r.scope, f"exception-{r.id}", ["set start <HH:MM YYYY/MM/DD>", "set end <HH:MM YYYY/MM/DD>"]) + "\n"
            + edit(ctx, t, r.scope, r.id, [f"set schedule {q('exception-' + r.id)}"]), "verify": f"show {t} {r.id}",
            "rollback": edit(ctx, t, r.scope, r.id, [f"set schedule {q(r.schedule or 'always')}"])}


def rename_rules(ctx: Context, f: Finding):
    keys = [s.key for s in f.related] if f.check_id == "RULE_NO_NAME" else [f.subject.key]
    rs = [x for x in map(lambda k: _rule(ctx, k), keys) if x][:50]
    if not rs:
        return None
    cmds = [many(ctx, t, sc, [(r.id, ['set name "<UNIQUE_NAME>"']) for r in lst]) for (sc, t), lst in by_scope(rs, lambda r: (r.scope, _table(r))).items()]
    rb = [many(ctx, t, sc, [(r.id, [f"set name {q(r.name)}" if r.name else "unset name"]) for r in lst]) for (sc, t), lst in by_scope(rs, lambda r: (r.scope, _table(r))).items()]
    return {"commands": "\n".join(cmds), "verify": "show firewall policy", "rollback": "\n".join(rb)}


def delete_rules(ctx: Context, f: Finding):
    rs = [x for x in (_rule(ctx, s.key) for s in f.related) if x][:50]
    if not rs:
        return None
    return {"commands": "\n".join(section(ctx, t, sc, [f"delete {r.id}" for r in lst]) for (sc, t), lst in by_scope(rs, lambda r: (r.scope, _table(r))).items()),
            "verify": "show firewall policy", "rollback": "# paste the original rule sections from the backup"}


def redundant_members(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r:
        return None
    drop: dict[str, set[str]] = {}
    for side, n in f.params.get("drop", []):
        drop.setdefault(side, set()).add(n)
    keys = {"src": ("srcaddr", r.src), "dst": ("dstaddr", r.dst), "service": ("service", r.services)}
    sets = [f"set {keys[s][0]} {ql(x for x in keys[s][1] if x not in names)}" for s, names in drop.items()]
    back = [f"set {keys[s][0]} {ql(keys[s][1])}" for s in drop]
    t = _table(r)
    return {"commands": edit(ctx, t, r.scope, r.id, sets), "verify": f"show {t} {r.id}", "rollback": edit(ctx, t, r.scope, r.id, back)} if sets else None


# ------------------------------------------------------------------ NAT
def _nat(ctx, key):
    return next((n for n in ctx.cfg.nat_rules if n.key == key), None)


def vip_ports(ctx: Context, f: Finding):
    n = _nat(ctx, f.subject.key)
    if not n or n.extra.get("type") != "static-nat":
        return None
    return {"commands": edit(ctx, "firewall vip", n.scope, n.name, ["set portforward enable", "set protocol tcp", "set extport <PUBLISHED_PORT>", "set mappedport <SERVER_PORT>"]),
            "verify": f"show firewall vip {q(n.name)}", "rollback": edit(ctx, "firewall vip", n.scope, n.name, ["set portforward disable"])}


def vip_policy_off(ctx: Context, f: Finding):
    rs = [x for x in (_rule(ctx, s.key) for s in f.related) if x]
    if not rs:
        return None
    r = rs[0]
    t = _table(r)
    return {"commands": edit(ctx, t, r.scope, r.id, ["set status disable"]), "verify": f"show {t} {r.id}", "rollback": edit(ctx, t, r.scope, r.id, ["set status enable"])}


def delete_vip(ctx: Context, f: Finding):
    n = _nat(ctx, f.subject.key)
    return {"commands": section(ctx, "firewall vip", n.scope, [f"delete {q(n.name)}"]), "verify": "show firewall vip", "rollback": "# paste the original section from the backup"} if n else None


def nat_off(ctx: Context, f: Finding):
    return set_policy(["set nat disable"], ["set nat enable"])(ctx, f)


# ------------------------------------------------------------------ objects
def _sec(ref: SourceRef | None) -> str:
    return ref.path.split(" / ")[-2] if ref and " / " in ref.path else ""


def delete_objects(ctx: Context, f: Finding):
    names = {(s.scope, s.name) for s in f.related[:60]}
    pool = ctx.cfg.addresses + ctx.cfg.address_groups + ctx.cfg.services + ctx.cfg.service_groups
    objs = [o for o in pool if (o.scope, o.name) in names and _sec(o.ref)]
    if not objs:
        return None
    # groups first, otherwise members are still in use
    objs.sort(key=lambda o: 0 if "grp" in _sec(o.ref) or "group" in _sec(o.ref) else 1)
    return {"commands": "\n".join(section(ctx, sec, sc, [f"delete {q(o.name)}" for o in lst]) for (sec, sc), lst in by_scope(objs, lambda o: (_sec(o.ref), o.scope)).items()),
            "verify": "diagnose sys cmdb refcnt show firewall.address.name <OBJECT_NAME>" if f.check_id == "OBJ_UNUSED_ADDR" else "", "rollback": "# paste the original object sections from the backup"}


def svc_ports(ctx: Context, f: Finding):
    s = next((x for x in ctx.cfg.services if x.name == f.subject.name and x.scope == f.subject.scope), None)
    if not s:
        return None
    old = []
    for key, p in (("tcp-portrange", 6), ("udp-portrange", 17)):
        e = [f"{x.dst[0]}-{x.dst[1]}" if x.dst[0] != x.dst[1] else str(x.dst[0]) for x in s.entries if x.proto == p]
        if e:
            old.append(f"set {key} {' '.join(e)}")
    return {"commands": edit(ctx, "firewall service custom", s.scope, s.name, ["set tcp-portrange <PORTS>"]), "verify": f"show firewall service custom {q(s.name)}",
            "rollback": edit(ctx, "firewall service custom", s.scope, s.name, old)} if old else None


def intrazone(ctx: Context, f: Finding):
    return {"commands": edit(ctx, "system zone", f.subject.scope, f.subject.name, ["set intrazone deny"]), "verify": f"show system zone {q(f.subject.name)}",
            "rollback": edit(ctx, "system zone", f.subject.scope, f.subject.name, ["set intrazone allow"])}


# ------------------------------------------------------------------ management
def allowaccess(*remove: str):
    def fn(ctx: Context, f: Finding):
        have = list(dict.fromkeys(m.protocol for m in ctx.cfg.mgmt_access if m.interface == f.subject.id and m.scope == f.subject.scope))
        keep = [p for p in have if p not in remove]
        return {"commands": edit(ctx, "system interface", f.subject.scope, f.subject.id, [f"set allowaccess {' '.join(keep)}" if keep else "unset allowaccess"]),
                "verify": f"show system interface {q(f.subject.id)}", "rollback": edit(ctx, "system interface", f.subject.scope, f.subject.id, [f"set allowaccess {' '.join(have)}"])}
    return fn


def admin_set(sets: list[str], back: list[str]):
    def fn(ctx: Context, f: Finding):
        names = [s.name for s in f.related][:30]
        if not names:
            return None
        return {"commands": many(ctx, "system admin", "root", [(n, sets) for n in names]), "verify": "show system admin", "rollback": many(ctx, "system admin", "root", [(n, back) for n in names])}
    return fn


def superusers(ctx, f):
    by = {a.name: a.profile for a in ctx.cfg.admins}
    names = [s.name for s in f.related]
    return {"commands": edit(ctx, "system admin", "root", "<ADMIN_WITHOUT_NEED_FOR_FULL_RIGHTS>", ['set accprofile "<LIMITED_PROFILE>"']), "verify": "show system admin",
            "rollback": edit(ctx, "system admin", "root", "<SAME_ADMIN>", [f"set accprofile {q(by.get(names[0], 'super_admin'))}"])} if names else None


def default_admin(ctx, f):
    return {"commands": edit(ctx, "system admin", "root", "<PERSONAL_ACCOUNT>", ['set accprofile "super_admin"', "set trusthost1 <MANAGEMENT_NETWORK> <NETMASK>", "set password <STRONG_PASSWORD>"])
            + "\n\n# sign in with the new account, then:\n" + section(ctx, "system admin", "root", ['delete "admin"']), "verify": "show system admin",
            "rollback": "# create the account again from the backup"}


def api_hosts(ctx, f):
    body = ["config trusthost", "    edit 1", "        set ipv4-trusthost <AUTOMATION_HOST> 255.255.255.255", "    next", "end"]
    return {"commands": many(ctx, "system api-user", "root", [(s.name, body) for s in f.related[:30]]), "verify": "show system api-user",
            "rollback": many(ctx, "system api-user", "root", [(s.name, ["config trusthost", "    delete 1", "end"]) for s in f.related[:30]])}


def single(sec: str, sets: list[str], keys: list[str]):
    """Change values in a section without entries. Rollback restores the values from the file."""
    def fn(ctx: Context, f: Finding):
        # the original value of every key: taken from the evidence only when it was explicit
        old = []
        vals = getattr(ctx.cfg, "settings", {})
        m = {"admintimeout": "mgmt.idle_timeout_min", "admin-lockout-threshold": "mgmt.lockout_threshold", "admin-lockout-duration": "mgmt.lockout_seconds", "admin-https-ssl-versions": "mgmt.tls_versions",
             "admin-ssh-v1": "mgmt.ssh_v1", "strong-crypto": "mgmt.strong_crypto", "pre-login-banner": "mgmt.login_banner", "minimum-length": "mgmt.password_min_length",
             "fwpolicy-implicit-log": "log.implicit_deny", "maximum-log-age": "log.disk_days", "auto-install-config": "sys.autoinstall_config", "auto-install-image": "sys.autoinstall_image"}
        for k in keys:
            s = vals.get(m.get(k, ""))
            old.append(f"set {k} {s.value}" if s is not None and s.known and s.origin.value == "explicit" else f"unset {k}")
        scope = "root" if sec in GLOBAL else f.subject.scope or "root"
        return {"commands": section(ctx, sec, scope, sets), "verify": f"show full-configuration {sec}", "rollback": section(ctx, sec, scope, old)}
    return fn


def snmp(ctx, f):
    out, rb = "", ""
    if f.params.get("state") == "legacy":
        ident = f.subject.name.split("#")[-1]
        out = edit(ctx, "system snmp community", "root", ident, ["set status disable"]) + "\n"
        rb = edit(ctx, "system snmp community", "root", ident, ["set status enable"])
    user = "<MONITORING_USER>" if out else f.subject.name
    out += edit(ctx, "system snmp user", "root", user, ["set security-level auth-priv", "set auth-proto sha256", "set auth-pwd <AUTH_PASSWORD>", "set priv-proto aes256", "set priv-pwd <PRIVACY_PASSWORD>"])
    return {"commands": out, "verify": "show system snmp user", "rollback": rb or edit(ctx, "system snmp user", "root", user, [f"set security-level {f.params.get('level')}"])}


def antispoof(ctx, f):
    return {"commands": edit(ctx, "system interface", f.subject.scope, f.subject.id, ["set src-check enable"]), "verify": f"show system interface {q(f.subject.id)}",
            "rollback": edit(ctx, "system interface", f.subject.scope, f.subject.id, ["set src-check disable"])}


def asymroute(ctx, f):
    return {"commands": section(ctx, "system settings", f.subject.id, ["set asymroute disable"]), "verify": "show system settings", "rollback": section(ctx, "system settings", f.subject.id, ["set asymroute enable"])}


def dos(ctx, f):
    itf = str(f.params.get("interfaces", "")).split(", ")[0]
    sc = next((i.scope for i in ctx.cfg.interfaces if i.name == itf), "root")
    body = ["edit 0", '    set name "wan-flood-protection"', f"    set interface {q(itf)}", '    set srcaddr "all"', '    set dstaddr "all"', '    set service "ALL"', "    config anomaly",
            '        edit "tcp_syn_flood"', "            set status enable", "            set log enable", "            set action pass", "            set threshold <PACKETS_PER_SECOND>", "        next", "    end", "next"]
    return {"commands": section(ctx, "firewall DoS-policy", sc, body) + "\n# change the action to block after the threshold has been observed", "verify": "show firewall DoS-policy",
            "rollback": "# delete the DoS policy that was added"}


# ------------------------------------------------------------------ VPN
def tunnel(sets1: list[str], sets2: list[str] | None = None):
    def fn(ctx: Context, f: Finding):
        t = next((x for x in ctx.cfg.tunnels if x.name == f.subject.name and x.scope == f.subject.scope and x.phase == f.params.get("phase")), None)
        if not t:
            return None
        sec = _sec(t.ref)
        sets = sets1 if t.phase == 1 else (sets2 or sets1)
        old = []
        for s in sets:
            k = s.split()[1]
            v = {"proposal": " ".join("-".join(y for y in (p.encryption, p.hash) if y) for p in t.proposals), "dhgrp": " ".join(map(str, t.dh_groups)) if t.dh_known else "",
                 "keylife": str(t.lifetime.value) if t.lifetime.known else "", "keylifeseconds": str(t.lifetime.value) if t.lifetime.known else "",
                 "ike-version": str(t.ike_version.value or ""), "mode": "aggressive" if t.aggressive.value else "", "pfs": "disable" if t.pfs.known and not t.pfs.value else "",
                 "authmethod": "psk" if t.auth.value == "psk" else ""}.get(k, "")
            old.append(f"set {k} {v}" if v else f"unset {k}")
        return {"commands": edit(ctx, sec, t.scope, t.name, sets), "verify": f"show {sec} {q(t.name)}\ndiagnose vpn ike gateway list name {q(t.parent or t.name)}", "rollback": edit(ctx, sec, t.scope, t.name, old)}
    return fn


def ssl(sets: list[str], key: str):
    def fn(ctx: Context, f: Finding):
        old = {"ssl-min-proto-ver": f.params.get("version"), "servercert": f.params.get("certificate")}.get(key)
        return {"commands": section(ctx, "vpn ssl settings", f.subject.scope, sets), "verify": "show full-configuration vpn ssl settings",
                "rollback": section(ctx, "vpn ssl settings", f.subject.scope, [f"set {key} {q(old) if key == 'servercert' else old}" if old else f"unset {key}"])}
    return fn


def split(ctx, f):
    v = next((x for x in ctx.cfg.remote_access if x.scope == f.subject.scope), None)
    names = [x["name"] for x in v.split_tunnel if x["enabled"]] if v else []
    return {"commands": many(ctx, "vpn ssl web portal", f.subject.scope, [(n, ["set split-tunneling disable"]) for n in names]), "verify": "show full-configuration vpn ssl web portal",
            "rollback": many(ctx, "vpn ssl web portal", f.subject.scope, [(n, ["set split-tunneling enable"]) for n in names])} if names else None


def user_mfa(ctx, f):
    v = next((x for x in ctx.cfg.remote_access if x.scope == f.subject.scope), None)
    names = (v.extra.get("local_users_no_mfa") or [])[:30] if v else []
    return {"commands": many(ctx, "user local", f.subject.scope, [(n, ["set two-factor fortitoken", "set fortitoken <TOKEN_SERIAL>"]) for n in names]), "verify": "show user local",
            "rollback": many(ctx, "user local", f.subject.scope, [(n, ["set two-factor disable"]) for n in names])} if names else None


# ------------------------------------------------------------------ logging, HA
def events(ctx, f):
    ks = f.params.get("events", [])
    return {"commands": section(ctx, "log eventfilter", "root", [f"set {k} enable" for k in ks]), "verify": "show full-configuration log eventfilter", "rollback": section(ctx, "log eventfilter", "root", [f"set {k} disable" for k in ks])}


def ha(sets: list[str], back: list[str]):
    def fn(ctx, f):
        return {"commands": section(ctx, "system ha", "root", sets), "verify": "get system ha status", "rollback": section(ctx, "system ha", "root", back)}
    return fn


def ha_secure(ctx, f):
    m = f.params.get("missing", [])
    return ha([f"set {k} enable" for k in m], [f"set {k} disable" for k in m])(ctx, f)


def ha_heartbeat(ctx, f):
    hb = f.params.get("heartbeat", "")
    return ha([f'set hbdev {q(hb)} 50 "<SECOND_HEARTBEAT_INTERFACE>" 50'], [f"set hbdev {q(hb)} 50"])(ctx, f)


LOG_ALL = (["set logtraffic all"], ["set logtraffic {lt}"])
_SYSLOG = ["set status enable", "set server <LOG_SERVER>", "set mode reliable", "set enc-algorithm high"]
COMMANDS = {
    "RULE_ANY_ANY": narrow("srcaddr", "dstaddr", "service"), "RULE_SVC_ANY": narrow("service"), "RULE_SRC_ANY": narrow("srcaddr"), "RULE_DST_ANY": narrow("dstaddr"), "RULE_BROAD_ADDR": _broad,
    "RULE_BROAD_PORTS": narrow("service"), "RULE_OUTBOUND_ANY": narrow("service"), "RULE_EXT_ADMIN": narrow("srcaddr"), "RULE_EXT_SENSITIVE": narrow("srcaddr"), "RULE_EXT_TO_INTERNAL": narrow("dstaddr", "service"),
    "RULE_CLEARTEXT": narrow("service"), "RULE_ICMP_INBOUND": None, "RULE_DENY_VIP_BYPASS": set_policy(["set match-vip enable"], ["set match-vip disable"]),
    "RULE_NO_LOG": set_policy(*LOG_ALL), "RULE_LOG_PARTIAL": set_policy(*LOG_ALL, many_rules=True), "RULE_DENY_NO_LOG": set_policy(*LOG_ALL, many_rules=True),
    "RULE_NO_INSPECTION": inspection, "RULE_PARTIAL_INSPECTION": inspection, "RULE_WEAK_PROFILE": weak_profile, "RULE_NO_TLS_INSPECTION": tls_inspection,
    "RULE_SCHEDULE_EXPIRED": disable_rule, "RULE_TEMPORARY": temporary, "RULE_NAME_MISMATCH": rename_rules, "RULE_NO_NAME": rename_rules, "RULE_DISABLED": delete_rules, "RULE_REDUNDANT_MEMBERS": redundant_members,
    "REL_DENY_SHADOWED": move_before, "REL_ALLOW_SHADOWED": move_before, "REL_DUPLICATE": disable_rule, "REL_REDUNDANT": disable_rule, "REL_REDUNDANT_LATER": disable_rule, "REL_INSPECTION_BYPASS": move_before,
    "REL_SHADOWED_UNION": shadowed_union, "REL_PARTIAL_BYPASS": move_before, "REL_OVERLAP_TREATMENT": move_before, "REL_NEVER_MATCH": disable_rule,
    "NAT_FULL_HOST": vip_ports, "NAT_EXPOSED_ADMIN": vip_policy_off, "NAT_EXPOSED_SENSITIVE": vip_policy_off, "NAT_NO_PORT_RESTRICTION": vip_ports, "NAT_FIREWALL_SELF": vip_policy_off, "NAT_INBOUND_SNAT": nat_off,
    "NAT_UNUSED": delete_vip,
    "OBJ_UNUSED_ADDR": delete_objects, "OBJ_UNUSED_SVC": delete_objects, "OBJ_EMPTY_GROUP": delete_objects, "SVC_BROAD": svc_ports, "SVC_MISMATCH": svc_ports,
    "SEG_INTERNAL_ANY": narrow("dstaddr", "service"), "SEG_DMZ_INTERNAL": narrow("srcaddr", "dstaddr", "service"), "SEG_GUEST_INTERNAL": disable_rule, "SEG_MGMT_ACCESS": narrow("srcaddr", "service"),
    "SEG_VPN_BROAD": narrow("dstaddr", "service"), "SEG_INTRAZONE": intrazone,
    "MGMT_EXPOSED": allowaccess("https", "http", "ssh", "telnet"), "MGMT_HTTP": allowaccess("http"), "MGMT_TELNET": allowaccess("telnet"), "MGMT_PING_WAN": allowaccess("ping"), "MGMT_FMG_WAN": allowaccess("fgfm"),
    "MGMT_NO_TRUSTED_HOSTS": admin_set(["set trusthost1 <MANAGEMENT_NETWORK> <NETMASK>"], ["unset trusthost1"]),
    "MGMT_NO_MFA": admin_set(["set two-factor fortitoken", "set fortitoken <TOKEN_SERIAL>"], ["set two-factor disable"]), "MGMT_SUPERUSERS": superusers, "MGMT_DEFAULT_ADMIN": default_admin, "MGMT_API_UNRESTRICTED": api_hosts,
    "MGMT_PASSWORD_POLICY": single("system password-policy", ["set status enable", "set minimum-length 14"], ["minimum-length", "status"]),
    "MGMT_IDLE_TIMEOUT": single("system global", ["set admintimeout 10"], ["admintimeout"]),
    "MGMT_LOCKOUT": single("system global", ["set admin-lockout-threshold 3", "set admin-lockout-duration 300"], ["admin-lockout-threshold", "admin-lockout-duration"]),
    "MGMT_WEAK_TLS": single("system global", ["set admin-https-ssl-versions tlsv1-2 tlsv1-3"], ["admin-https-ssl-versions"]), "MGMT_SSH_WEAK": single("system global", ["set admin-ssh-v1 disable"], ["admin-ssh-v1"]),
    "MGMT_WEAK_CRYPTO": single("system global", ["set strong-crypto enable"], ["strong-crypto"]), "MGMT_BANNER": single("system global", ["set pre-login-banner enable"], ["pre-login-banner"]), "MGMT_SNMP": snmp,
    "SYS_AUTOINSTALL": single("system auto-install", ["set auto-install-config disable", "set auto-install-image disable"], ["auto-install-config", "auto-install-image"]), "SYS_ANTISPOOF": antispoof,
    "SYS_ASYMROUTE": asymroute, "SYS_NO_DOS": dos, "SYS_NTP": single("system ntp", ["set ntpsync enable"], ["ntpsync"]),
    "VPN_WEAK_CRYPTO": tunnel(["set proposal aes256gcm-prfsha384 aes256-sha256"], ["set proposal aes256gcm aes256-sha256"]), "VPN_WEAK_DH": tunnel(["set dhgrp 20 19 14"]), "VPN_IKEV1": tunnel(["set ike-version 2"]),
    "VPN_AGGRESSIVE": tunnel(["set mode main"]), "VPN_NO_PFS": tunnel(["set pfs enable"]), "VPN_LONG_LIFETIME": tunnel(["set keylife 86400"], ["set keylifeseconds 43200"]),
    "VPN_PSK_DIALUP": tunnel(["set authmethod signature", 'set certificate "<LOCAL_CERTIFICATE>"']),
    "VPN_SSL_TLS": ssl(["set ssl-min-proto-ver tls1-2"], "ssl-min-proto-ver"), "VPN_SSL_CERT": ssl(['set servercert "<TRUSTED_CERTIFICATE>"'], "servercert"), "VPN_SSL_SPLIT": split,
    "VPN_SSL_SOURCE": ssl(['set source-address "<GEOGRAPHY_OBJECT>"'], "source-address"), "VPN_SSL_NO_MFA": user_mfa,
    "LOG_NO_REMOTE": lambda c, f: {"commands": section(c, "log syslogd setting", "root", _SYSLOG), "verify": "show log syslogd setting\ndiagnose log test", "rollback": section(c, "log syslogd setting", "root", ["set status disable"])},
    "LOG_PLAINTEXT": lambda c, f: {"commands": section(c, "log syslogd setting", "root", _SYSLOG[2:]), "verify": "show log syslogd setting", "rollback": section(c, "log syslogd setting", "root", ["set enc-algorithm disable", "set mode udp"])},
    "LOG_IMPLICIT_DENY": single("log setting", ["set fwpolicy-implicit-log enable"], ["fwpolicy-implicit-log"]), "LOG_EVENTS_OFF": events, "LOG_RETENTION": single("log disk setting", ["set maximum-log-age 90"], ["maximum-log-age"]),
    "HA_NO_MONITOR": ha(['set monitor "<INTERFACE_1>" "<INTERFACE_2>"'], ["unset monitor"]), "HA_SINGLE_HEARTBEAT": ha_heartbeat, "HA_INSECURE": ha_secure, "HA_NO_SESSION_SYNC": ha(["set session-pickup enable"], ["set session-pickup disable"]),
}
COMMANDS = {k: v for k, v in COMMANDS.items() if v}
