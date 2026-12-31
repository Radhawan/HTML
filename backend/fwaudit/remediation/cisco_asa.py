"""Cisco ASA commands. Every line is checked by tests against asa_syntax.json (Cisco ASA Series Command Reference)."""
from __future__ import annotations

import re

from ..analysis.base import Context, Finding
from ..sets import cidr_range

REFERENCE = "https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/products-command-reference-list.html"
_BAD = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def w(v: object) -> str:
    """One word from the file, without control characters or spaces."""
    return _BAD.sub("", str(v)).replace(" ", "")


def raw(v: object) -> str:
    return _BAD.sub("", str(v)).strip()


def _rule(ctx: Context, key: str):
    return next((r for r in ctx.cfg.rules if r.key == key), None)


def _acl(r) -> str:
    return w(r.id.rsplit(":", 1)[0])


def _body(r) -> str:
    """The entry without its name and line number."""
    t = r.extra["raw"].split()[2:]
    return raw(" ".join(t[2:] if t[:1] == ["line"] else t))


def _strip(body: str, *opts: str) -> str:
    if "log" in opts:
        body = re.sub(r" log(?: (?:disable|default|\w+))?(?: interval \d+)?(?= time-range| inactive|$)", "", body)
    if "inactive" in opts:
        body = re.sub(r" inactive$", "", body)
    return body


def _show(r) -> str:
    return f"show access-list {_acl(r)}"


def _swap(r, new: str) -> dict:
    """Insert the new entry in front of the old one, then remove the old one: no gap in between."""
    n, a, b = r.extra["line"], _acl(r), _body(r)
    return {"commands": f"access-list {a} line {n} {new}\nno access-list {a} {b}", "verify": _show(r), "rollback": f"access-list {a} line {n} {b}\nno access-list {a} {new}"}


def narrow(*fields: str):
    def fn(ctx: Context, f: Finding):
        r = _rule(ctx, f.subject.key) or next((x for x in (_rule(ctx, s.key) for s in f.related) if x), None)
        if not r or not r.extra.get("ace"):
            return None
        act, proto, src, sport, dst, dport, tail = r.extra["ace"]
        if "src" in fields:
            src = "object-group <SOURCE_GROUP>"
        if "dst" in fields:
            dst = "object-group <DESTINATION_GROUP>"
        if "service" in fields:
            proto, sport, dport = "tcp", "", "eq <PORT>"
        out = _swap(r, raw(" ".join(x for x in ("extended", act, proto, src, sport, dst, dport, tail) if x)))
        zone = next((z for z in r.src_zones if z != "any"), "<INTERFACE>")
        out["verify"] += f"\npacket-tracer input {w(zone)} tcp <SOURCE_IP> 40000 <DESTINATION_IP> <PORT>"
        return out
    return fn


def broad(ctx, f):
    return narrow(*[s for s in f.params.get("sides", []) if s in ("src", "dst")])(ctx, f)


def disable_rule(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r or not r.extra.get("ace"):
        return None
    a, b = _acl(r), _strip(_body(r), "inactive")
    return {"commands": f"access-list {a} {b} inactive\n! after an observation period without complaints:\nno access-list {a} {b} inactive", "verify": _show(r), "rollback": f"access-list {a} line {r.extra['line']} {b}"}


def move_before(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    others = [x for x in (_rule(ctx, s.key) for s in f.related) if x and x.ruleset == (r.ruleset if r else None)]
    if not r or not others:
        return None
    first = min(others, key=lambda x: x.position)
    a, b = _acl(r), _body(r)
    return {"commands": f"no access-list {a} {b}\naccess-list {a} line {first.extra['line']} {b}", "verify": _show(r), "rollback": f"no access-list {a} {b}\naccess-list {a} line {r.extra['line']} {b}"}


def shadowed_union(ctx, f):
    return move_before(ctx, f) if f.params.get("mixed") else disable_rule(ctx, f)


def delete_rules(ctx: Context, f: Finding):
    rs = [x for x in (_rule(ctx, s.key) for s in f.related) if x][:50]
    if not rs:
        return None
    # upwards, so that the line numbers of the rollback stay valid
    rs.sort(key=lambda r: (r.ruleset, -r.position))
    return {"commands": "\n".join(f"no access-list {_acl(r)} {_body(r)}" for r in rs), "verify": "\n".join(dict.fromkeys(_show(r) for r in rs)),
            "rollback": "\n".join(f"access-list {_acl(r)} line {r.extra['line']} {_body(r)}" for r in reversed(rs))}


def delete_rule(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    return {"commands": f"no access-list {_acl(r)} {_body(r)}", "verify": _show(r), "rollback": f"access-list {_acl(r)} line {r.extra['line']} {_body(r)}"} if r else None


def log_deny(ctx: Context, f: Finding):
    rs = [x for x in (_rule(ctx, s.key) for s in f.related) if x and x.extra.get("ace")][:50]
    if not rs:
        return None
    cmds, back = [], []
    for r in rs:
        a, b = _acl(r), _body(r)
        plain = _strip(b, "log")
        cmds += [f"no access-list {a} {b}", f"access-list {a} line {r.extra['line']} {plain} log"]
        back += [f"no access-list {a} {plain} log", f"access-list {a} line {r.extra['line']} {b}"]
    return {"commands": "\n".join(cmds), "verify": "\n".join(dict.fromkeys(_show(r) for r in rs)), "rollback": "\n".join(back)}


def temporary(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    if not r or not r.extra.get("ace") or r.schedule:
        return None
    out = _swap(r, f"{_body(r)} time-range <TIME_RANGE_NAME>")
    out["commands"] = "time-range <TIME_RANGE_NAME>\n absolute end <HH:MM> <DAY> <MONTH> <YEAR>\n" + out["commands"]
    return out


def right_address(ctx: Context, f: Finding):
    r = _rule(ctx, f.subject.key)
    n = next((x for x in (_nat(ctx, s.key) for s in f.related) if x), None)
    if not r or not r.extra.get("ace") or not n:
        return None
    ace = list(r.extra["ace"])
    known = {o.name for o in ctx.cfg.addresses if not o.builtin}
    if n.mapped in known:
        ace[4] = f"object {w(n.mapped)}"
    elif n.mapped.endswith("/32"):
        ace[4] = f"host {w(n.mapped[:-3])}"
    else:
        return None
    return _swap(r, raw(" ".join(["extended", *(x for x in ace if x)])))


def implicit_allow(ctx: Context, f: Finding):
    i = w(f.subject.id)
    a = f"{i.upper()}_IN"
    if any(r.id.rsplit(":", 1)[0] == a for r in ctx.cfg.rules):
        a = "<ACL_NAME>"
    return {"commands": f"access-list {a} extended permit tcp <SOURCE_NETWORK> <MASK> object-group <DESTINATION_GROUP> eq <PORT>\naccess-list {a} extended deny ip any any log\naccess-group {a} in interface {i}",
            "verify": f"show running-config access-group\npacket-tracer input {i} tcp <SOURCE_IP> 40000 <DESTINATION_IP> <PORT>", "rollback": f"no access-group {a} in interface {i}"}


# ------------------------------------------------------------------ NAT and objects
def _nat(ctx, key):
    return next((n for n in ctx.cfg.nat_rules if n.key == key), None)


def nat_ports(ctx: Context, f: Finding):
    n = _nat(ctx, f.subject.key)
    if not n or n.section != 2 or n.port_forward:
        return None
    o, old = w(n.id), raw(n.extra["raw"])
    m = re.match(r"(nat (?:\(\S+(?: \S+)?\) )?static \S+)", old)
    if not m:
        return None
    new = f"{m[1]} service tcp <SERVER_PORT> <PUBLISHED_PORT>"
    return {"commands": f"object network {o}\n no {old}\n {new}", "verify": f"show nat object {o}", "rollback": f"object network {o}\n no {new}\n {old}"}


def nat_delete(ctx: Context, f: Finding):
    n = _nat(ctx, f.subject.key)
    if not n:
        return None
    old = raw(n.extra["raw"])
    if n.section == 2:
        return {"commands": f"object network {w(n.id)}\n no {old}", "verify": f"show nat object {w(n.id)}", "rollback": f"object network {w(n.id)}\n {old}"}
    return {"commands": f"no {old}", "verify": "show nat", "rollback": _twice(old, n.extra["line"])}


def _twice(old: str, line) -> str:
    """Twice NAT rule with an explicit line number in its section."""
    return re.sub(r"^(nat (?:\(\S+(?: \S+)?\) )?(?:after-auto )?)(?:\d+ )?source ", rf"\g<1>{line} source ", old)


def nat_move(ctx: Context, f: Finding):
    n = _nat(ctx, f.subject.key)
    o = next((x for x in (_nat(ctx, s.key) for s in f.related) if x), None)
    if not n or not o or n.section == 2 or n.section != o.section:
        return None
    old = raw(n.extra["raw"])
    return {"commands": f"no {old}\n{_twice(old, o.extra['line'])}", "verify": "show nat", "rollback": f"no {old}\n{_twice(old, n.extra['line'])}"}


def delete_objects(ctx: Context, f: Finding):
    names = {s.name for s in f.related[:60]}
    pool = ctx.cfg.address_groups + ctx.cfg.service_groups + ctx.cfg.addresses + ctx.cfg.services        # groups first
    objs = [o for o in pool if o.name in names and o.ref and o.ref.path.split()[:1] in (["object"], ["object-group"])]
    if not objs:
        return None
    return {"commands": "\n".join(f"no {' '.join(o.ref.path.split()[:2])} {w(o.name)}" for o in objs), "verify": "show running-config object\nshow running-config object-group", "rollback": "! paste the original object sections from the backup"}


# ------------------------------------------------------------------ management
def _permit(m) -> str:
    cmd = {"https": "http"}.get(m.protocol, m.protocol)
    src = m.sources[0]
    if ":" in src:
        return f"{cmd} {src} {w(m.interface)}"
    _, r = cidr_range(src)
    size = 0xFFFFFFFF ^ (r[1] - r[0])
    dot = ".".join(str(size >> s & 255) for s in (24, 16, 8, 0))
    return f"{cmd} {src.split('/')[0]} {dot} {w(m.interface)}"


def no_permit(*protos: str):
    def fn(ctx: Context, f: Finding):
        ms = [m for m in ctx.cfg.mgmt_access if m.interface == f.subject.id and m.protocol in protos and m.sources]
        if not ms:
            return None
        lines = [_permit(m) for m in ms]
        return {"commands": "\n".join("no " + x for x in lines), "verify": "show running-config ssh\nshow running-config http\nshow running-config telnet", "rollback": "\n".join(lines)}
    return fn


def ping(ctx: Context, f: Finding):
    m = next((m for m in ctx.cfg.mgmt_access if m.interface == f.subject.id and m.protocol == "ping"), None)
    i = w(f.subject.id)
    itf = next((x for x in ctx.cfg.interfaces if x.name == f.subject.id), None)
    if not m or not itf or not m.ref or m.ref.start != itf.ref.start:
        return None                                                # an icmp list exists: its order must be reviewed by hand
    return {"commands": f"icmp permit any unreachable {i}\nicmp deny any {i}", "verify": "show running-config icmp", "rollback": f"no icmp deny any {i}\nno icmp permit any unreachable {i}"}


def aaa_server(ctx: Context, f: Finding):
    return {"commands": "aaa-server <SERVER_GROUP> protocol radius\naaa-server <SERVER_GROUP> (<INTERFACE>) host <SERVER_IP>\n key <SHARED_SECRET>\naaa authentication ssh console <SERVER_GROUP> LOCAL\naaa authentication http console <SERVER_GROUP> LOCAL",
            "verify": "test aaa-server authentication <SERVER_GROUP> host <SERVER_IP> username <USER> password <PASSWORD>\nshow running-config aaa",
            "rollback": "no aaa authentication http console <SERVER_GROUP> LOCAL\nno aaa authentication ssh console <SERVER_GROUP> LOCAL"}


def shared_login(ctx: Context, f: Finding):
    ms = [m.removeprefix("login_") for m in f.params.get("methods", [])]
    head = [] if ctx.cfg.admins else ["username <ADMIN_NAME> password <STRONG_PASSWORD> privilege 15"]
    return {"commands": "\n".join(head + [f"aaa authentication {m} console LOCAL" for m in ms]), "verify": "show running-config aaa", "rollback": "\n".join(f"no aaa authentication {m} console LOCAL" for m in ms)} if ms else None


def no_password(ctx: Context, f: Finding):
    lvl = {a.name: a.profile.split()[-1] for a in ctx.cfg.admins}
    ns = [s.name for s in f.related][:30]
    return {"commands": "\n".join(f"username {w(n)} password <STRONG_PASSWORD> privilege {lvl.get(n, '2')}" for n in ns), "verify": "show running-config username", "rollback": "! an account without a password must not be restored"} if ns else None


def factory_password(ctx: Context, f: Finding):
    cmd = {"login_enable": "enable password <STRONG_PASSWORD>", "login_telnet": "passwd <STRONG_PASSWORD>"}
    return {"commands": "\n".join(cmd[m] for m in f.params["methods"]), "verify": "show running-config enable\nshow running-config passwd", "rollback": "! a factory password must not be restored"}


def single(new: list[str], old: str = "", key: str = "", verify: str = ""):
    """Global command. Rollback restores the value from the file or removes the command."""
    def fn(ctx: Context, f: Finding):
        s = ctx.cfg.settings.get(key)
        back = old.format(v=s.value) if s is not None and s.known and s.origin.value == "explicit" and old else "\n".join("no " + x for x in new if not x.startswith(" "))
        return {"commands": "\n".join(new), "verify": verify, "rollback": back}
    return fn


def password_policy(ctx: Context, f: Finding):
    n = ctx.cfg.setting("mgmt.password_min_length")
    new = ["password-policy minimum-length 12", "password-policy minimum-uppercase 1", "password-policy minimum-lowercase 1", "password-policy minimum-numeric 1", "password-policy minimum-special 1"]
    if f.params.get("state") != "off":
        new = new[:1]
    back = [f"password-policy minimum-length {n.value}"] if n.known and n.origin.value == "explicit" else ["no password-policy minimum-length 12"]
    return {"commands": "\n".join(new), "verify": "show running-config password-policy", "rollback": "\n".join(back + ["no " + x for x in new[1:]])}


def idle(ctx: Context, f: Finding):
    lim = int(f.params["limit"])
    out, back = [], []
    for name, cmd, dflt in (("SSH", "ssh timeout", 5), ("Telnet", "telnet timeout", 5), ("ASDM", "http server idle-timeout", 20)):
        if ctx.cfg.setting("mgmt.idle_timeout_service").value == name:
            out.append(f"{cmd} {lim}")
            back.append(f"{cmd} {f.params.get('minutes', dflt)}")
    return {"commands": "\n".join(out), "verify": "show running-config ssh\nshow running-config http", "rollback": "\n".join(back)} if out else None


def weak_crypto(ctx: Context, f: Finding):
    v = ctx.cfg.device.version_tuple
    items = " ".join(ctx.cfg.setting("mgmt.weak_crypto_items").value or [])
    out, back = [], []
    if "key-exchange" in items:
        g = "dh-group14-sha256" if v >= (9, 12) else "dh-group14-sha1"
        out.append(f"ssh key-exchange group {g}")
        back.append("no ssh key-exchange group")
    if "ssh cipher encryption" in items:
        out.append("ssh cipher encryption high")
        back.append("no ssh cipher encryption high")
    if "ssl cipher" in items and v >= (9, 3, 2):
        out.append("ssl cipher tlsv1.2 high")
        back.append("no ssl cipher tlsv1.2 high")
    return {"commands": "\n".join(out), "verify": "show running-config ssh\nshow running-config ssl", "rollback": "\n".join(back)} if out else None


def ssh_v1(ctx, f):
    return {"commands": "ssh version 2", "verify": "show running-config ssh", "rollback": "no ssh version 2"}


def tls(ctx: Context, f: Finding):
    if ctx.cfg.device.version_tuple < (9, 3, 2):
        return None                                                # TLS 1.2 is not available before 9.3(2)
    old = str(ctx.cfg.setting("mgmt.tls_versions").value or "").split()
    return {"commands": "ssl server-version tlsv1.2", "verify": "show running-config ssl", "rollback": f"ssl server-version {old[0]}" if old and old[0] != "sslv3" else "no ssl server-version tlsv1.2"}


def snmp(ctx: Context, f: Finding):
    v = ctx.cfg.device.version_tuple
    a = "sha256" if v >= (9, 14) else "sha"
    out = ["snmp-server group <GROUP> v3 priv", f"snmp-server user <USER> <GROUP> v3 auth {a} <AUTH_PASSWORD> priv aes 256 <PRIVACY_PASSWORD>"]
    hosts = [s for x in ctx.cfg.snmp if x.version != "v3" and x.name == f.subject.name for s in x.hosts][:10]
    out += [f"snmp-server host <INTERFACE> {w(h)} version 3 <USER>" for h in hosts]
    return {"commands": "\n".join(out) + ("\n! after the monitoring system uses version 3:\nno snmp-server community <OLD_COMMUNITY>" if hosts else ""), "verify": "show snmp-server user\nshow running-config snmp-server",
            "rollback": "no snmp-server user <USER> <GROUP> v3"}


def antispoof(ctx, f):
    i = w(f.subject.id)
    return {"commands": f"ip verify reverse-path interface {i}", "verify": "show ip verify statistics", "rollback": f"no ip verify reverse-path interface {i}"}


# ------------------------------------------------------------------ logging
def syslog(ctx: Context, f: Finding):
    st = f.params.get("state")
    out = ["logging enable"] if st == "log_off" else []
    out += ["logging timestamp", "logging trap informational"]
    if st != "log_inactive" and not ctx.cfg.log_targets:
        out.append("logging host <INTERFACE> <LOG_SERVER_IP> tcp/<PORT> secure")
    return {"commands": "\n".join(out), "verify": "show logging", "rollback": "\n".join("no " + (x if not x.startswith("logging trap") else "logging trap") for x in reversed(out))}


def syslog_tls(ctx: Context, f: Finding):
    hs = [t.address for t in ctx.cfg.log_targets if t.transport != "tls"][:10]
    return {"commands": "\n".join(f"logging host <INTERFACE> {w(h)} tcp/<PORT> secure" for h in hs), "verify": "show logging", "rollback": "\n".join(f"no logging host <INTERFACE> {w(h)} tcp/<PORT> secure" for h in hs)} if hs else None


def implicit_deny(ctx: Context, f: Finding):
    ls = [w(x) for x in (ctx.cfg.setting("log.implicit_deny_lists").value or [])][:30]
    return {"commands": "\n".join(f"access-list {a} extended deny ip any any log" for a in ls), "verify": "\n".join(f"show access-list {a}" for a in ls), "rollback": "\n".join(f"no access-list {a} extended deny ip any any log" for a in ls)} if ls else None


def messages(ctx: Context, f: Finding):
    from ..parsers.cisco_asa.facts import EVENT_MESSAGES
    ids = sorted(x for e in f.params.get("events", []) for x in EVENT_MESSAGES.get(e, ()))
    return {"commands": "\n".join(f"logging message {x}" for x in ids), "verify": "show running-config logging", "rollback": "\n".join(f"no logging message {x}" for x in ids)} if ids else None


# ------------------------------------------------------------------ VPN and failover
def _tunnel(ctx, f):
    return next((t for t in ctx.cfg.tunnels if t.name == f.subject.name and t.phase == f.params.get("phase")), None)


def crypto(ctx: Context, f: Finding):
    t = _tunnel(ctx, f)
    if not t:
        return None
    if t.phase == 1:
        if not t.extra.get("policy"):
            return None
        v, n = re.match(r"IKEv(\d) policy (\S+)", t.name).groups()
        if v == "1":                                               # IKEv1 has no hash stronger than SHA-1
            new = "crypto ikev2 policy <PRIORITY>\n encryption aes-256\n integrity sha256\n group 14\n prf sha256\n lifetime seconds 86400"
            return {"commands": f"{new}\ncrypto ikev2 enable {w(t.interface.split(', ')[0])}\n! after both sides use IKEv2:\nno crypto ikev1 policy {w(n)}", "verify": "show crypto ikev2 sa\nshow running-config crypto ikev2", "rollback": "no crypto ikev2 policy <PRIORITY>"}
        return {"commands": f"crypto ikev2 policy {w(n)}\n encryption aes-256\n integrity sha256\n group 14\n prf sha256", "verify": "show crypto ikev2 sa\nshow running-config crypto ikev2", "rollback": "! paste the original policy from the backup"}
    prop = "crypto ipsec ikev2 ipsec-proposal <PROPOSAL_NAME>\n protocol esp encryption aes-256\n protocol esp integrity sha-256"
    m = re.match(r"(\S+) (\d+)$", t.name)
    if not m or t.dialup:
        return {"commands": prop, "verify": "show running-config crypto ipsec", "rollback": "no crypto ipsec ikev2 ipsec-proposal <PROPOSAL_NAME>"}
    return {"commands": f"{prop}\ncrypto map {w(m[1])} {m[2]} set ikev2 ipsec-proposal <PROPOSAL_NAME>", "verify": "show crypto ipsec sa", "rollback": f"no crypto map {w(m[1])} {m[2]} set ikev2 ipsec-proposal <PROPOSAL_NAME>\nno crypto ipsec ikev2 ipsec-proposal <PROPOSAL_NAME>"}


def _map(new: str):
    def fn(ctx: Context, f: Finding):
        t = _tunnel(ctx, f)
        m = re.match(r"(\S+) (\d+)$", t.name) if t and t.phase == 2 else None
        if not m or not t.ref.path.startswith("crypto "):
            return None
        kind = "dynamic-map" if t.dialup else "map"
        c = f"crypto {kind} {w(m[1])} {m[2]} {new}"
        return {"commands": c, "verify": "show running-config crypto map", "rollback": f"no {c}"}
    return fn


def dh(ctx, f):
    t = _tunnel(ctx, f)
    return _map("set pfs group14")(ctx, f) if t and t.phase == 2 else crypto(ctx, f)


def aggressive(ctx, f):
    return {"commands": "crypto ikev1 am-disable", "verify": "show running-config crypto ikev1", "rollback": "no crypto ikev1 am-disable"}


def vpn_cert(ctx, f):
    i = next(iter(ctx.cfg.remote_access[0].interfaces), "<INTERFACE>")
    return {"commands": f"ssl trust-point <TRUSTPOINT_WITH_PUBLIC_CERTIFICATE> {w(i)}", "verify": "show ssl", "rollback": f"no ssl trust-point <TRUSTPOINT_WITH_PUBLIC_CERTIFICATE> {w(i)}"}


def _policies(names, line: str, back: str):
    names = [w(n) for n in names][:30]
    return {"commands": "\n".join(f"group-policy {n} attributes\n {line}" for n in names), "verify": "show running-config group-policy", "rollback": "\n".join(f"group-policy {n} attributes\n {back}" for n in names)} if names else None


def split(ctx, f):
    return _policies([x["name"] for v in ctx.cfg.remote_access for x in v.split_tunnel if x["enabled"]], "split-tunnel-policy tunnelall", "split-tunnel-policy tunnelspecified")


def bypass(ctx, f):
    names = ctx.cfg.setting("vpn.unfiltered_policies").value or []
    out = _policies(names, "vpn-filter value <VPN_FILTER>", "no vpn-filter value <VPN_FILTER>")
    if out:
        out["commands"] = "access-list <VPN_FILTER> extended permit tcp <VPN_POOL_NETWORK> <MASK> object-group <ALLOWED_SERVERS> eq <PORT>\n" + out["commands"]
        out["verify"] = "show running-config group-policy\nshow vpn-sessiondb detail anyconnect"
    return out


def ikev1(ctx, f):
    t = _tunnel(ctx, f)
    ifs = [w(i) for i in t.interface.split(", ")] if t else []
    if not ifs:
        return None
    return {"commands": "crypto ikev2 policy <PRIORITY>\n encryption aes-256\n integrity sha256\n group 14\n prf sha256\n lifetime seconds 86400\n" + "\n".join(f"crypto ikev2 enable {i}" for i in ifs)
            + "\n! after every peer uses IKEv2:\n" + "\n".join(f"no crypto ikev1 enable {i}" for i in ifs), "verify": "show crypto ikev2 sa\nshow running-config crypto ikev2", "rollback": "\n".join(f"crypto ikev1 enable {i}" for i in ifs)}


def second_factor(ctx, f):
    names = [n for v in ctx.cfg.remote_access for n in v.extra.get("groups", []) if not n.startswith("Default")][:30]
    if not names:
        return None
    return {"commands": "\n".join(f"tunnel-group {w(n)} general-attributes\n secondary-authentication-server-group <SECOND_FACTOR_SERVER_GROUP>" for n in names), "verify": "show running-config tunnel-group",
            "rollback": "\n".join(f"tunnel-group {w(n)} general-attributes\n no secondary-authentication-server-group" for n in names)}


def failover_key(ctx, f):
    new = "failover ipsec pre-shared-key <SHARED_KEY>" if ctx.cfg.device.version_tuple >= (9, 1, 2) else "failover key <SHARED_KEY>"
    return {"commands": new, "verify": "show failover", "rollback": "no " + " ".join(new.split()[:-1])}


def failover_link(ctx, f):
    return {"commands": "failover link <STATE_LINK_NAME> <PHYSICAL_INTERFACE>\nfailover interface ip <STATE_LINK_NAME> <ACTIVE_IP> <MASK> standby <STANDBY_IP>", "verify": "show failover", "rollback": "no failover link"}


def monitor(ctx, f):
    ns = [w(i.name) for i in ctx.cfg.interfaces if i.enabled][:20]
    return {"commands": "\n".join(f"monitor-interface {n}" for n in ns), "verify": "show monitor-interface", "rollback": "\n".join(f"no monitor-interface {n}" for n in ns)} if ns else None


COMMANDS = {
    "RULE_ANY_ANY": narrow("src", "dst", "service"), "RULE_SVC_ANY": narrow("service"), "RULE_SRC_ANY": narrow("src"), "RULE_DST_ANY": narrow("dst"), "RULE_BROAD_ADDR": broad, "RULE_BROAD_PORTS": narrow("service"),
    "RULE_OUTBOUND_ANY": narrow("service"), "RULE_EXT_ADMIN": narrow("src"), "RULE_EXT_SENSITIVE": narrow("src"), "RULE_DENY_NO_LOG": log_deny, "RULE_SCHEDULE_EXPIRED": delete_rule,
    "RULE_TEMPORARY": temporary, "RULE_DISABLED": delete_rules,
    "REL_DENY_SHADOWED": move_before, "REL_ALLOW_SHADOWED": move_before, "REL_DUPLICATE": disable_rule, "REL_REDUNDANT": disable_rule, "REL_REDUNDANT_LATER": disable_rule, "REL_SHADOWED_UNION": shadowed_union,
    "SEG_INTERNAL_ANY": narrow("service"), "SEG_DMZ_INTERNAL": narrow("dst", "service"), "SEG_GUEST_INTERNAL": narrow("dst", "service"), "SEG_MGMT_ACCESS": narrow("src", "service"), "SEG_IMPLICIT_ALLOW": implicit_allow,
    "NAT_WRONG_ADDRESS": right_address, "NAT_EXPOSED_ADMIN": narrow("src"), "NAT_EXPOSED_SENSITIVE": narrow("src"), "NAT_FULL_HOST": nat_ports, "NAT_NO_PORT_RESTRICTION": nat_ports, "NAT_UNUSED": nat_delete, "NAT_SHADOWED": nat_move,
    "OBJ_UNUSED_ADDR": delete_objects, "OBJ_UNUSED_SVC": delete_objects,
    "MGMT_EXPOSED": no_permit("ssh", "https", "telnet"), "MGMT_TELNET": no_permit("telnet"), "MGMT_PING_WAN": ping, "MGMT_NO_MFA": aaa_server, "MGMT_SHARED_LOGIN": shared_login, "MGMT_NO_PASSWORD": no_password, "MGMT_FACTORY_PASSWORD": factory_password,
    "MGMT_PASSWORD_POLICY": password_policy, "MGMT_IDLE_TIMEOUT": idle, "MGMT_LOCKOUT": single(["aaa local authentication attempts max-fail 5"], "aaa local authentication attempts max-fail {v}", "mgmt.lockout_threshold", "show aaa local user"),
    "MGMT_WEAK_TLS": tls, "MGMT_SSH_WEAK": ssh_v1, "MGMT_WEAK_CRYPTO": weak_crypto, "MGMT_BANNER": single(["banner login <WARNING_TEXT>"], verify="show running-config banner"), "MGMT_SNMP": snmp,
    "SYS_ANTISPOOF": antispoof, "SYS_NTP": single(["ntp server <TIME_SERVER_IP> source <INTERFACE> prefer"], verify="show ntp associations"), "SYS_THREAT_DETECTION": single(["threat-detection basic-threat"], verify="show threat-detection rate"),
    "LOG_NO_REMOTE": syslog, "LOG_PLAINTEXT": syslog_tls, "LOG_IMPLICIT_DENY": implicit_deny, "LOG_EVENTS_OFF": messages, "LOG_LEVEL": single(["logging trap informational"], "logging trap {v}", "log.level", "show logging"),
    "VPN_WEAK_CRYPTO": crypto, "VPN_WEAK_DH": dh, "VPN_IKEV1": ikev1, "VPN_AGGRESSIVE": aggressive, "VPN_NO_PFS": _map("set pfs group14"), "VPN_LONG_LIFETIME": _map("set security-association lifetime seconds 28800"),
    "VPN_SSL_TLS": tls, "VPN_SSL_CERT": vpn_cert, "VPN_SSL_SPLIT": split, "VPN_SSL_NO_MFA": second_factor, "VPN_BYPASS_ACL": bypass,
    "HA_INSECURE": failover_key, "HA_NO_SESSION_SYNC": failover_link, "HA_NO_MONITOR": monitor,
}
