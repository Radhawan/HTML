"""FortiOS parser: detection, tree mapping to the IR, and line-by-line coverage accounting."""
from __future__ import annotations

import re
from collections import defaultdict

from ...model import (ANY, AddressGroup, AddressObject, AdminAccount, DeviceInfo, FirewallConfig, HaConfig,
                      Interface, LogTarget, MgmtAccess, NatRule, Origin, ParseIssue, ParseReport, Proposal,
                      RemoteAccessVpn, Route, Schedule, SectionCoverage, SecurityRule, ServiceEntry,
                      ServiceGroup, ServiceObject, Setting, SnmpAccess, SourceRef, VpnTunnel, Zone)
from ...sets import FULL4, FULL6, cidr_range
from ..base import MASK, Detection, Parser, ParseError, SourceText, redact_lines
from . import facts
from .tree import Node, build

_HDR = re.compile(r"^#config-version=([A-Za-z0-9]+)-(\d+)\.(\d+)(?:\.(\d+))?-\S*?build(\d+)")
_SECRET = [
    (re.compile(r"\bENC\s+\S+"), f"ENC {MASK}"),
    (re.compile(r'(\bset\s+(?:password|passwd|psksecret|ppk-secret|secret\d*|passphrase|auth-pwd|priv-pwd|key|'
                r'private-key|api-key|community|authpasswd|auth-key|sso-key|group-password|ldap-password|'
                r'radius-secret|tertiary-secret|secondary-secret|secondary-key|tertiary-key|wep-?key\d*|'
                r'admin-password|token|ha-password|hbdev-password)\s+)(?!<redacted>|ENC ).+$'), rf"\1{MASK}"),
]
_WEAK_COMMUNITY = {"public", "private", "community", "snmp", "cisco", "fortinet", "admin", "default", "secret"}


def _mask_to_prefix(mask: str) -> int:
    v = int(cidr_range(mask + "/32")[1][0])
    inv = v ^ 0xFFFFFFFF
    if inv & (inv + 1):
        raise ValueError(f"non-contiguous mask {mask}")
    return 32 - inv.bit_length()


def to_cidr(vals: list[str]) -> str:
    """'10.0.0.0 255.0.0.0' or '10.0.0.0/8' -> CIDR text."""
    if len(vals) >= 2:
        return f"{vals[0]}/{_mask_to_prefix(vals[1])}"
    if len(vals) == 1:
        return vals[0] if "/" in vals[0] else vals[0] + "/32"
    raise ValueError("empty address")


def parse_ports(tok: str) -> tuple[tuple[int, int], tuple[int, int]]:
    """FortiOS '<dst>[:<src>]' with optional ranges -> (src, dst)."""
    d, _, s = tok.partition(":")

    def rng(x: str) -> tuple[int, int]:
        lo, _, hi = x.partition("-")
        a = int(lo)
        b = int(hi) if hi else a
        if not (0 <= a <= b <= 65535):
            raise ValueError(f"invalid port {tok}")
        return a, b
    src = rng(s) if s else (0, 65535)
    if src in ((0, 0), (1, 65535)):
        src = (0, 65535)
    return src, rng(d)


def ip_ranges(vals: list[str]) -> list[tuple[int, int]]:
    out = []
    for v in vals:
        for p in v.split(","):
            lo, _, hi = p.strip().partition("-")
            a = cidr_range(lo)[1]
            b = cidr_range(hi)[1] if hi else a
            if b[1] < a[0]:
                raise ValueError(f"inverted range {p}")
            out.append((a[0], b[1]))
    return out


class FortiOSParser(Parser):
    vendor = "fortios"
    product = "Fortinet FortiGate (FortiOS)"

    def redact(self, lines: list[str]) -> list[str]:
        out = redact_lines(lines, _SECRET)
        depth = 0                              # inside "config system snmp community" the entry name is the credential
        for i, ln in enumerate(out):
            s = ln.split(None, 2)
            if s[:1] == ["config"]:
                depth = depth + 1 if depth else int(ln.split() == ["config", "system", "snmp", "community"])
            elif s[:1] == ["end"] and depth:
                depth -= 1
            elif depth == 1 and s[:2] == ["set", "name"]:
                out[i] = ln[:ln.index("name") + 4] + f" {MASK}"
        return out

    def detect(self, src: SourceText) -> Detection | None:
        ev, score, version = [], 0, ""
        for ln in src.lines[:20]:
            if ln.startswith("#config-version="):
                ev.append(ln.split(":")[0][:100])
                score = 80
                if m := _HDR.match(ln):
                    score = 99
                    version = f"{int(m[2])}.{int(m[3])}" + (f".{m[4]}" if m[4] else "")
                break
        head = src.lines[:20000]
        pats = (("config firewall policy", 25), ("config system global", 15), ("config system interface", 15),
                ("config firewall address", 10), ("config vdom", 10))
        stripped = {x.strip() for x in head}
        for p, w in pats:
            if p in stripped:
                ev.append(p)
                score = min(99, score + w)
        if score and not ({"next", "end"} & stripped):
            score = min(score, 20)
        return Detection(self.vendor, self.product, score, ev, version) if score >= 25 else None

    # ------------------------------------------------------------------ entry point
    def parse(self, src: SourceText) -> FirewallConfig:
        root, issues, st = build(src.lines)
        if not root.children:
            raise ParseError("no_configuration", "no FortiOS 'config' section found")
        m = Mapper(src.lines, root, list(src.issues) + issues)
        cfg = m.run()
        cfg.parse = m.report(st)
        return cfg


class Mapper:
    def __init__(self, lines: list[str], root: Node, issues: list[ParseIssue]):
        self.lines, self.root, self.issues = lines, root, issues
        self.cfg = FirewallConfig()
        self.sections: list[tuple[str, Node]] = []       # (scope, section)
        self.refs: dict[str, list[str]] = defaultdict(list)

    def issue(self, code: str, ref: SourceRef | None, detail: str = "", level: str = "warning") -> None:
        if len(self.issues) < 2000:
            self.issues.append(ParseIssue(level=level, code=code, line=ref.start if ref else None, detail=detail[:200]))

    # ------------------------------------------------------------------ scopes
    def collect(self) -> None:
        vdoms: list[str] = []
        self.multi_vdom = False
        for n in self.root.children:
            if n.name == "vdom":
                self.multi_vdom = True
                n.touched = True
                for e in n.edits():
                    if e.name not in vdoms:
                        vdoms.append(e.name)
                    self.sections += [(e.name, c) for c in e.children if c.kind == "config"]
            elif n.name == "global":
                n.touched = True
                self.sections += [("global", c) for c in n.children if c.kind == "config"]
            else:
                self.sections.append(("root", n))
        self.cfg.device.scopes = vdoms or ["root"]

    def each(self, name: str):
        for scope, n in self.sections:
            if n.name == name:
                n.touched = True
                yield scope, n

    def one(self, name: str) -> Node | None:
        for _, n in self.each(name):
            return n
        return None

    def setting(self, section: str, key: str, node: Node | None = None, conv=str) -> Setting:
        node = node or self.one(section)
        if node and key in node.settings:
            v = " ".join(node.vals(key))
            try:
                return Setting(value=conv(v), origin=Origin.explicit, ref=node.sref(key))
            except ValueError:
                self.issue("invalid_value", node.sref(key), f"{key} {v}")
                return Setting()
        d = facts.DEFAULTS.get(section, {}).get(key)
        if d is None:
            return Setting()
        return Setting(value=conv(str(d)), origin=Origin.default, ref=node.ref if node else None)

    def ref_all(self, names: list[str], by: str) -> None:
        for n in names:
            self.refs[n].append(by)

    # ------------------------------------------------------------------ run
    def run(self) -> FirewallConfig:
        self.collect()
        self.device()
        self.interfaces()
        self.objects()
        self.services()
        self.schedules()
        self.vips()
        self.policies()
        self.management()
        self.vpn()
        self.logging()
        self.ha()
        self.profiles()
        self.generic_refs()
        c = self.cfg
        c.other_refs = dict(self.refs)
        has_policy = any(n.name in ("firewall policy", "firewall policy6") for _, n in self.sections)
        names = {n.name for _, n in self.sections}
        c.capabilities = ["nat", "objects", "services"]
        if has_policy:
            c.capabilities.append("rules")
        else:
            self.issue("no_policy_section", None, "firewall policy")
        if "system global" in names:
            c.capabilities.append("global")
        if "system interface" in names:
            c.capabilities += ["interfaces", "management"]
        else:
            self.issue("no_interface_section", None, "system interface")
        if "system admin" in names:
            c.capabilities.append("admins")
        c.capabilities += ["vpn", "logging", "ha"] if "system global" in names else []
        c.refs_complete = has_policy and not any(i.code in ("truncated_file", "unterminated_quote") for i in self.issues)
        return c

    def device(self) -> None:
        d = DeviceInfo(vendor="fortios", product="FortiGate", os_name="FortiOS", scopes=self.cfg.device.scopes)
        for ln in self.lines[:20]:
            if m := _HDR.match(ln):
                d.model = m[1]
                d.version = f"{int(m[2])}.{int(m[3])}" + (f".{m[4]}" if m[4] else "")
                d.build = m[5]
                break
        else:
            self.issue("version_unknown", None, "#config-version header is missing")
        if g := self.one("system global"):
            d.hostname = g.get("hostname")
        self.cfg.device = d

    # ------------------------------------------------------------------ interfaces
    def interfaces(self) -> None:
        c = self.cfg
        zone_of: dict[tuple[str, str], str] = {}
        for scope, n in self.each("system zone"):
            for e in n.edits():
                members = e.vals("interface")
                intra = e.get("intrazone", "deny")
                c.zones.append(Zone(name=e.name, scope=scope, interfaces=members, intrazone_allow=intra == "allow", ref=e.ref))
                for m in members:
                    zone_of[scope, m] = e.name
        for sec in ("system sdwan", "system virtual-wan-link"):
            for scope, n in self.each(sec):
                zones: dict[str, list[str]] = {}
                if z := n.sub("zone"):
                    for e in z.edits():
                        zones[e.name] = []
                default = "virtual-wan-link"
                enabled = n.get("status", "disable") == "enable"
                if ms := n.sub("members"):
                    for e in ms.edits():
                        zones.setdefault(e.get("zone", default), []).append(e.get("interface"))
                        e.vals("gateway")
                if enabled or any(zones.values()):
                    zones.setdefault(default, [])
                    for zn, mem in zones.items():
                        c.zones.append(Zone(name=zn, scope=scope, interfaces=mem, intrazone_allow=None, ref=n.ref, extra={"sdwan": True}))
                        for m in mem:
                            zone_of.setdefault((scope, m), zn)
        for scope, n in self.each("system interface"):
            for e in n.edits():
                vd = e.get("vdom", "root") if self.multi_vdom else scope
                ips = []
                if "ip" in e.settings:
                    try:
                        ip = e.vals("ip")
                        if ip and ip[0] != "0.0.0.0":
                            ips.append(to_cidr(ip))
                    except ValueError as x:
                        self.issue("invalid_address", e.sref("ip"), str(x))
                if v6 := e.sub("ipv6"):
                    a6 = v6.get("ip6-address")
                    if a6 and a6 != "::/0":
                        ips.append(a6)
                    if av := v6.vals("ip6-allowaccess"):
                        self.allow(e.name, vd, av, v6.sref("ip6-allowaccess"))
                itf = Interface(name=e.name, scope=vd, alias=e.get("alias"), description=e.get("description"),
                                ips=ips, enabled=e.get("status", "up") != "down", kind=e.get("type", ""),
                                role=e.get("role"), parent=e.get("interface") or None, ref=e.ref,
                                zone=zone_of.get((vd, e.name)),
                                extra={"mode": e.get("mode"), "src_check": e.get("src-check", "enable"),
                                       "dedicated_mgmt": e.get("dedicated-to") == "management",
                                       "vlanid": e.get("vlanid")})
                for m in e.vals("member"):
                    self.refs[m].append(f"interface:{e.name}")
                c.interfaces.append(itf)
                if av := e.vals("allowaccess"):
                    self.allow(e.name, vd, av, e.sref("allowaccess"))
                if s2 := e.sub("secondaryip"):
                    for x in s2.edits():
                        try:
                            itf.ips.append(to_cidr(x.vals("ip")))
                        except ValueError as ex:
                            self.issue("invalid_address", x.ref, str(ex))
                        if av := x.vals("allowaccess"):
                            self.allow(e.name, vd, av, x.sref("allowaccess"))
        for scope, n in self.each("router static"):
            for e in n.edits():
                if e.get("status") == "disable":
                    continue
                dst = "0.0.0.0/0"
                try:
                    if "dst" in e.settings:
                        dst = to_cidr(e.vals("dst"))
                except ValueError as x:
                    self.issue("invalid_address", e.sref("dst"), str(x))
                    continue
                if a := e.get("dstaddr"):
                    self.refs[a].append(f"router static:{e.name}")
                    dst = a
                if "internet-service" in e.settings:
                    e.vals("internet-service")
                    dst = "internet-service"
                devs = e.vals("device") + e.vals("sdwan-zone")
                if e.get("sdwan") == "enable" or e.get("virtual-wan-link") == "enable":
                    devs.append("virtual-wan-link")
                for dev in devs or [""]:
                    c.routes.append(Route(dst=dst, gateway=e.get("gateway"), interface=dev, scope=scope, ref=e.ref))

    def allow(self, itf: str, scope: str, services: list[str], ref: SourceRef | None) -> None:
        g = self.one("system global")
        port = {"https": "admin-sport", "http": "admin-port", "ssh": "admin-ssh-port", "telnet": "admin-telnet-port"}
        for s in services:
            p = None
            if s in port:
                p = self.setting("system global", port[s], g, int).value
            if s == "telnet" and g and g.get("admin-telnet") == "disable":
                continue                       # service is globally off
            self.cfg.mgmt_access.append(MgmtAccess(interface=itf, protocol=s, scope=scope, port=p, ref=ref))

    # ------------------------------------------------------------------ objects
    def objects(self) -> None:
        c = self.cfg
        for sec, fam in (("firewall address", 4), ("firewall address6", 6)):
            for scope, n in self.each(sec):
                for e in n.edits():
                    c.addresses.append(self.address(e, scope, fam))
        for sec in ("firewall addrgrp", "firewall addrgrp6"):
            for scope, n in self.each(sec):
                for e in n.edits():
                    c.address_groups.append(AddressGroup(
                        name=e.name, scope=scope, members=e.vals("member"),
                        exclude=e.vals("exclude-member") if e.get("exclude") == "enable" else [],
                        comment=e.get("comment"), ref=e.ref))
                    e.vals("uuid"), e.vals("category"), e.vals("allow-routing"), e.vals("color")
        for scope, n in self.each("firewall wildcard-fqdn custom"):
            for e in n.edits():
                c.addresses.append(AddressObject(name=e.name, scope=scope, kind="wildcard-fqdn", value=e.get("wildcard-fqdn"),
                                                 opaque_family=4, comment=e.get("comment"), ref=e.ref))
        for scope, n in self.each("firewall wildcard-fqdn group"):
            for e in n.edits():
                self.ref_all(e.vals("member"), f"wildcard-fqdn group:{e.name}")

    def address(self, e: Node, scope: str, fam: int) -> AddressObject:
        o = AddressObject(name=e.name, scope=scope, comment=e.get("comment"), ref=e.ref)
        for k in ("uuid", "color", "allow-routing", "associated-interface", "visibility", "cache-ttl", "obj-tag"):
            e.vals(k)
        t = e.get("type", "ipmask" if fam == 4 else "ipprefix")
        try:
            if fam == 6:
                if t == "ipprefix":
                    o.value = e.get("ip6", "::/0")
                    f, r = cidr_range(o.value)
                    if f != 6:
                        raise ValueError(o.value)
                    o.v6 = [r]
                    o.kind = "any" if (r,) == FULL6 else ("host" if r[0] == r[1] else "subnet")
                elif t == "iprange":
                    a, b = cidr_range(e.get("start-ip"))[1][0], cidr_range(e.get("end-ip"))[1][1]
                    o.kind, o.value, o.v6 = "range", f'{e.get("start-ip")}-{e.get("end-ip")}', [(a, b)]
                else:
                    o.kind, o.opaque_family, o.value = t, 6, e.get("fqdn") or e.get("country") or t
            elif t in ("ipmask", "interface-subnet"):
                if "subnet" not in e.settings and "start-ip" in e.settings:   # older syntax
                    a, b = e.get("start-ip"), e.get("end-ip")
                    o.value = to_cidr([a, b])
                else:
                    o.value = to_cidr(e.vals("subnet")) if "subnet" in e.settings else "0.0.0.0/0"
                r = cidr_range(o.value)[1]
                o.v4 = [r]
                o.kind = "any" if (r,) == FULL4 else ("host" if r[0] == r[1] else "subnet")
                e.vals("interface")
                if e.name == "none" and o.value == "0.0.0.0/32":
                    o.kind = "none"
            elif t == "iprange":
                a, b = e.get("start-ip"), e.get("end-ip")
                o.kind, o.value, o.v4 = "range", f"{a}-{b}", ip_ranges([f"{a}-{b}"])
            elif t == "wildcard":
                o.kind, o.value, o.opaque_family = "wildcard", " ".join(e.vals("wildcard")), 4
            elif t in ("fqdn", "wildcard-fqdn"):
                o.kind, o.value, o.opaque_family = t, e.get("fqdn") or e.get("wildcard-fqdn"), 4
            elif t == "geography":
                o.kind, o.value, o.opaque_family = "geo", e.get("country"), 4
            else:                                      # dynamic, mac, ems-tag ...
                o.kind, o.opaque_family = "mac" if t == "mac" else "dynamic", 4
                o.value = " ".join([t, e.get("sub-type"), e.get("sdn"), *e.vals("macaddr"), *e.vals("filter")]).strip()
        except ValueError as x:
            o.error, o.kind, o.opaque_family = str(x)[:120], "other", 0
            self.issue("invalid_address", e.ref, f"{e.name}: {x}")
        return o

    def services(self) -> None:
        c = self.cfg
        for scope, n in self.each("firewall service custom"):
            for e in n.edits():
                o = ServiceObject(name=e.name, scope=scope, comment=e.get("comment"), ref=e.ref,
                                  builtin=e.name in facts.BUILTIN_SERVICES)
                for k in ("uuid", "category", "color", "visibility", "session-ttl", "helper"):
                    e.vals(k)
                proto = e.get("protocol", "TCP/UDP/SCTP")
                try:
                    if e.name == "ALL" and proto == "IP" and e.get("protocol-number", "0") == "0":
                        o.entries = [ServiceEntry(proto=None)]
                    elif proto == "IP":
                        num = int(e.get("protocol-number", "0"))
                        o.entries = [ServiceEntry(proto=num or None)]
                    elif proto in ("ICMP", "ICMP6"):
                        p = 1 if proto == "ICMP" else 58
                        if "icmptype" in e.settings:
                            t = int(e.get("icmptype"))
                            code = int(e.get("icmpcode")) if "icmpcode" in e.settings else None
                            o.entries = [ServiceEntry(proto=p, src=(t, t), dst=(code, code) if code is not None else (0, 65535))]
                        else:
                            o.entries = [ServiceEntry(proto=p)]
                    elif proto == "ALL":
                        o.entries, o.opaque = [], True
                    else:
                        for key, p in (("tcp-portrange", 6), ("udp-portrange", 17), ("sctp-portrange", 132)):
                            for tok in e.vals(key):
                                s, d = parse_ports(tok)
                                o.entries.append(ServiceEntry(proto=p, src=s, dst=d))
                    if any(k in e.settings for k in ("fqdn", "iprange", "app-service-type")):
                        for k in ("fqdn", "iprange", "app-service-type", "application", "app-category"):
                            e.vals(k)
                        o.opaque = o.opaque or bool(e.get("fqdn")) or e.get("iprange", "0.0.0.0") != "0.0.0.0"
                except ValueError as x:
                    o.error, o.opaque = str(x)[:120], True
                    self.issue("invalid_service", e.ref, f"{e.name}: {x}")
                c.services.append(o)
        for scope, n in self.each("firewall service group"):
            for e in n.edits():
                c.service_groups.append(ServiceGroup(name=e.name, scope=scope, members=e.vals("member"),
                                                     comment=e.get("comment"), ref=e.ref))

    def schedules(self) -> None:
        c = self.cfg
        for scope, n in self.each("firewall schedule recurring"):
            for e in n.edits():
                days = e.vals("day")
                full = len(days) >= 7 and e.get("start", "00:00") == "00:00" and e.get("end", "00:00") == "00:00"
                c.schedules.append(Schedule(name=e.name, scope=scope, kind="always" if full or e.name == "always" else "recurring",
                                            value=f'{" ".join(days)} {e.get("start")}-{e.get("end")}'.strip(), ref=e.ref))
        for scope, n in self.each("firewall schedule onetime"):
            for e in n.edits():
                end, iso = e.vals("end"), None
                try:                                   # "HH:MM YYYY/MM/DD"
                    if len(end) >= 2:
                        y, mo, d = end[1].split("/")
                        hh, mm = end[0].split(":")
                        iso = f"{int(y):04d}-{int(mo):02d}-{int(d):02d}T{int(hh):02d}:{int(mm):02d}:00"
                except ValueError:
                    self.issue("invalid_value", e.ref, f"schedule end {end}")
                c.schedules.append(Schedule(name=e.name, scope=scope, kind="onetime", end=iso,
                                            value=f'{" ".join(e.vals("start"))} -> {" ".join(end)}', ref=e.ref))
        for scope, n in self.each("firewall schedule group"):
            for e in n.edits():
                self.ref_all(e.vals("member"), f"schedule group:{e.name}")
                c.schedules.append(Schedule(name=e.name, scope=scope, kind="group", value=" ".join(e.vals("member")), ref=e.ref))

    # ------------------------------------------------------------------ NAT
    def vips(self) -> None:
        c = self.cfg
        protos = {"tcp": 6, "udp": 17, "sctp": 132, "icmp": 1}
        # with central NAT a VIP applies without being named by a policy; policies use the mapped address
        central = {scope for scope, n in self.each("system settings") if n.get("central-nat") == "enable"}
        for scope, n in self.each("firewall vip"):
            for pos, e in enumerate(n.edits(), 1):
                for k in ("uuid", "color", "arp-reply", "id"):
                    e.vals(k)
                t = e.get("type", "static-nat")
                r = NatRule(key=f"{scope}/vip/{e.name}", id=e.name, name=e.name, scope=scope, position=pos,
                            kind="dnat", enabled=e.get("status", "enable") == "enable", comment=e.get("comment"),
                            external=" ".join(e.vals("extip")), src_zones=e.vals("extintf") or [ANY],
                            referenced_as_object=scope not in central, ref=e.ref, extra={"type": t, "central": scope in central})
                try:
                    if e.vals("extip"):
                        r.ext_v4 = ip_ranges(e.vals("extip"))
                    mapped = e.vals("mappedip")
                    if t in ("server-load-balance", "load-balance"):
                        if rs := e.sub("realservers"):
                            for x in rs.edits():
                                mapped.append(x.get("ip"))
                                if p := x.get("port"):
                                    r.mapped_ports.append((int(p), int(p)))
                        r.port_forward = "extport" in e.settings
                        st = e.get("server-type", "tcp")
                        r.proto = 17 if st == "udp" else 6
                    r.mapped = " ".join(mapped)
                    r.mapped_v4 = ip_ranges([m for m in mapped if m])
                    if ma := e.get("mapped-addr"):
                        self.refs[ma].append(f"vip:{e.name}")
                        r.mapped = r.mapped or ma
                    if e.get("portforward") == "enable" or r.port_forward:
                        r.port_forward = True
                        if t == "static-nat":
                            r.proto = protos.get(e.get("protocol", "tcp"), 6)
                        ep = e.get("extport") or "0"
                        r.ext_ports = [parse_ports(x)[1] for x in ep.replace(",", " ").split()]
                        if "mappedport" in e.settings:
                            r.mapped_ports = [parse_ports(x)[1] for x in e.get("mappedport").replace(",", " ").split()]
                        r.mapped_ports = r.mapped_ports or list(r.ext_ports)
                    r.src_filter = e.vals("src-filter")
                    self.ref_all(e.vals("service"), f"vip:{e.name}")
                except ValueError as x:
                    self.issue("invalid_nat", e.ref, f"{e.name}: {x}")
                    r.extra["error"] = str(x)[:120]
                c.nat_rules.append(r)
        for scope, n in self.each("firewall vipgrp"):
            for e in n.edits():
                c.address_groups.append(AddressGroup(name=e.name, scope=scope, members=e.vals("member"),
                                                     comment=e.get("comments"), ref=e.ref))
                e.vals("interface")
        for scope, n in self.each("firewall ippool"):
            for e in n.edits():
                e.vals("startip"), e.vals("endip"), e.vals("type")
        for scope, n in self.each("firewall central-snat-map"):
            for pos, e in enumerate(n.edits(), 1):
                c.nat_rules.append(NatRule(
                    key=f"{scope}/central-snat/{e.name}", id=e.name, name=f"central-snat {e.name}", scope=scope, position=pos,
                    section=1, kind="snat", enabled=e.get("status", "enable") == "enable",
                    src_zones=e.vals("srcintf") or [ANY], dst_zones=e.vals("dstintf") or [ANY],
                    orig_src=e.vals("orig-addr") or [ANY], orig_dst=e.vals("dst-addr") or [ANY],
                    mapped=" ".join(e.vals("nat-ippool")) or e.get("nat", "enable"), ref=e.ref,
                    extra={"protocol": e.get("protocol", "0")}))

    # ------------------------------------------------------------------ policies
    def policies(self) -> None:
        c = self.cfg
        new_match_vip = c.device.version_tuple >= (7, 2, 4)
        ngfw = {s: n.get("ngfw-mode") for s, n in self.each("system settings")}
        for scope, mode in ngfw.items():
            if mode == "policy-based":
                self.issue("ngfw_policy_mode", None, f"VDOM {scope}: security-policy table is not analysed")
        for sec, fam in (("firewall policy", 4), ("firewall policy6", 6)):
            for scope, n in self.each(sec):
                for pos, e in enumerate(n.edits(), 1):
                    c.rules.append(self.policy(e, scope, pos, sec, fam, new_match_vip))
        for scope, n in self.each("firewall DoS-policy"):
            for e in n.edits():
                if e.get("status", "enable") == "enable":
                    itf = e.get("interface")
                    self.refs[itf].append(f"DoS-policy:{e.name}")
                    self.cfg.settings.setdefault("dos_policy_interfaces", Setting(value=[], origin=Origin.explicit, ref=e.ref)).value.append(itf)
                self.ref_all(e.vals("srcaddr") + e.vals("dstaddr") + e.vals("service"), f"DoS-policy:{e.name}")
                e.vals("name")
                if a := e.sub("anomaly"):
                    for x in a.edits():
                        x.vals("status"), x.vals("log"), x.vals("action"), x.vals("threshold")
        for scope, n in self.each("firewall local-in-policy"):
            lst = self.cfg.settings.setdefault("local_in_policies", Setting(value=[], origin=Origin.explicit, ref=n.ref)).value
            for e in n.edits():
                self.ref_all(e.vals("srcaddr") + e.vals("dstaddr") + e.vals("service") + e.vals("schedule"), f"local-in-policy:{e.name}")
                if e.get("status", "enable") == "enable":
                    lst.append({"id": e.name, "scope": scope, "intf": e.vals("intf"), "src": e.vals("srcaddr"),
                                "dst": e.vals("dstaddr"), "service": e.vals("service"), "action": e.get("action", "deny"),
                                "src_negate": e.get("srcaddr-negate") == "enable", "line": e.start})

    _PROFILE = {"av-profile": "antivirus", "ips-sensor": "ips", "application-list": "application",
                "webfilter-profile": "webfilter", "dnsfilter-profile": "dnsfilter", "file-filter-profile": "filefilter",
                "emailfilter-profile": "emailfilter", "dlp-profile": "dlp", "dlp-sensor": "dlp", "waf-profile": "waf",
                "voip-profile": "voip", "icap-profile": "icap", "profile-group": "group"}

    def policy(self, e: Node, scope: str, pos: int, sec: str, fam: int, new_match_vip: bool) -> SecurityRule:
        act = e.get("action", "deny")
        s, d = e.vals("srcaddr"), e.vals("dstaddr")
        s6, d6 = e.vals("srcaddr6"), e.vals("dstaddr6")
        r = SecurityRule(key=f"{scope}/{'policy' if fam == 4 else 'policy6'}/{e.name}", id=e.name, name=e.get("name"), position=pos, scope=scope,
                         ruleset="policy" if fam == 4 else "policy6", enabled=e.get("status", "enable") == "enable",
                         action="allow" if act in ("accept", "ipsec", "ssl-vpn") else "deny", action_raw=act,
                         src_zones=e.vals("srcintf") or [], dst_zones=e.vals("dstintf") or [],
                         src=s + s6, dst=d + d6, services=e.vals("service"),
                         src_negate="enable" in (e.get("srcaddr-negate"), e.get("srcaddr6-negate")),
                         dst_negate="enable" in (e.get("dstaddr-negate"), e.get("dstaddr6-negate")),
                         service_negate=e.get("service-negate") == "enable",
                         users=[f"user:{x}" for x in e.vals("users")] + [f"group:{x}" for x in e.vals("groups") + e.vals("fsso-groups")],
                         schedule=e.get("schedule") or None, comment=e.get("comments"), ref=e.ref)
        r.extra = {"family": fam, "uuid": e.get("uuid"), "v6_negate": e.get("srcaddr6-negate") == "enable"}
        for k, dim in (("internet-service", "dst"), ("internet-service6", "dst"), ("internet-service-src", "src"), ("internet-service6-src", "src")):
            if e.get(k) == "enable":
                items = e.vals(k + "-name") + e.vals(k + "-group") + e.vals(k + "-custom") + e.vals(k + "-id") + e.vals(k + "-custom-group")
                atoms = [f"isdb:{x}" for x in items] or ["isdb:?"]
                if dim == "dst":
                    r.dst, r.services = r.dst + atoms, r.services or [ANY]
                    r.extra["isdb_dst"] = True
                else:
                    r.src = r.src + atoms
        for k in ("rtp-addr", "devices", "ztna-ems-tag", "ztna-geo-tag", "url-category", "src-vendor-mac", "sgt", "custom-log-fields"):
            if v := e.vals(k):
                if k != "custom-log-fields":
                    r.extra_match[k] = v
        if e.get("ztna-status") == "enable":
            r.extra_match.setdefault("ztna", ["enabled"])
        if e.get("sgt-check") == "enable":
            r.extra_match.setdefault("sgt", ["check"])
        lt = e.get("logtraffic", "")
        r.log_origin = Origin.explicit if lt else Origin.default
        r.log = {"all": "all", "utm": "security", "disable": "none", "": "security"}.get(lt, "unknown")
        if r.action == "deny":           # for deny there is no UTM event, "utm" does not log the violation
            r.log = "all" if lt == "all" else "none"
        r.profiles = {name: v for key, name in self._PROFILE.items() if (v := e.get(key))}
        r.ssl_inspection = e.get("ssl-ssh-profile") or None
        if "utm-status" in e.settings and e.get("utm-status") == "disable":
            r.profiles = {}
        r.nat = "snat" if e.get("nat") == "enable" else ""
        if e.get("ippool") == "enable":
            pools = e.vals("poolname")
            r.nat = "snat pool " + " ".join(pools)
            self.ref_all(pools, f"policy:{e.name}")
        if "match-vip" in e.settings:
            r.extra["match_vip"], r.extra["match_vip_origin"] = e.get("match-vip") == "enable", "explicit"
        else:
            # the default changed in 7.2.4; policies upgraded from older releases keep the old value,
            # but then the backup shows it explicitly
            r.extra["match_vip"] = new_match_vip and r.action == "deny"
            r.extra["match_vip_origin"] = "default" if self.cfg.device.version else "unknown"
        for k in ("inspection-mode", "internet-service", "vpntunnel", "capture-packet", "auto-asic-offload", "logtraffic-start",
                  "schedule-timeout", "traffic-shaper", "traffic-shaper-reverse", "per-ip-shaper", "policy-expiry", "policy-expiry-date"):
            v = e.get(k)
            if v and k in ("vpntunnel", "policy-expiry-date", "policy-expiry"):
                r.extra[k] = v
        if not (r.src_zones and r.dst_zones):
            self.issue("incomplete_rule", e.ref, f"policy {e.name}: source or destination interface missing")
        return r

    # ------------------------------------------------------------------ management
    def management(self) -> None:
        c = self.cfg
        g = self.one("system global")
        S = c.settings
        if g is not None:
            S["mgmt.idle_timeout_min"] = self.setting("system global", "admintimeout", g, int)
            S["mgmt.lockout_threshold"] = self.setting("system global", "admin-lockout-threshold", g, int)
            S["mgmt.lockout_seconds"] = self.setting("system global", "admin-lockout-duration", g, int)
            S["mgmt.tls_versions"] = self.setting("system global", "admin-https-ssl-versions", g)
            S["mgmt.ssh_v1"] = self.setting("system global", "admin-ssh-v1", g)
            S["mgmt.strong_crypto"] = self.setting("system global", "strong-crypto", g)
            S["mgmt.http_redirect"] = self.setting("system global", "admin-https-redirect", g)
            S["mgmt.login_banner"] = self.setting("system global", "pre-login-banner", g)
            for k in ("alias", "timezone", "gui-theme", "vdom-mode", "vdom-admin", "switch-controller", "admin-telnet"):
                g.vals(k)
            pp = self.one("system password-policy")
            S["mgmt.password_policy"] = self.setting("system password-policy", "status", pp)
            S["mgmt.password_min_length"] = self.setting("system password-policy", "minimum-length", pp, int)
            if pp:
                for k in ("apply-to", "min-lower-case-letter", "min-upper-case-letter", "min-non-alphanumeric", "min-number", "expire-status", "expire-day"):
                    pp.vals(k)
            ai = self.one("system auto-install")
            S["sys.autoinstall_config"] = self.setting("system auto-install", "auto-install-config", ai)
            S["sys.autoinstall_image"] = self.setting("system auto-install", "auto-install-image", ai)
            ntp = self.one("system ntp")
            if ntp:
                on = ntp.get("ntpsync", "enable") == "enable"
                servers = [x.get("server") for x in (ntp.sub("ntpserver").edits() if ntp.sub("ntpserver") else [])]
                S["sys.ntp"] = Setting(value=on, origin=Origin.explicit if "ntpsync" in ntp.settings else Origin.default, ref=ntp.ref)
                for k in ("type", "syncinterval", "server-mode", "interface"):
                    ntp.vals(k)
                S["sys.ntp_servers"] = Setting(value=servers, origin=Origin.explicit, ref=ntp.ref)
        for scope, n in self.each("system settings"):
            if "asymroute" in n.settings:
                S[f"sys.asymroute.{scope}"] = Setting(value=n.get("asymroute") == "enable", origin=Origin.explicit, ref=n.sref("asymroute"))
            for k in ("central-nat", "ngfw-mode", "opmode", "inspection-mode"):
                n.vals(k)
        profiles: dict[str, bool] = {"super_admin": True, "super_admin_readonly": False}
        for _, n in self.each("system accprofile"):
            for e in n.edits():
                keys = ("secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp", "fwgrp", "vpngrp", "utmgrp", "wifi")
                rw = [e.get(k) == "read-write" for k in keys]
                profiles.setdefault(e.name, all(rw))
        for _, n in self.each("system admin"):
            for e in n.edits():
                hosts = []
                for i in range(1, 11):
                    v = e.vals(f"trusthost{i}")
                    if v:
                        try:
                            cid = to_cidr(v)
                            if cid != "0.0.0.0/32":
                                hosts.append(cid)
                        except ValueError as x:
                            self.issue("invalid_address", e.sref(f"trusthost{i}"), str(x))
                hosts6 = [h for i in range(1, 11) if (h := e.get(f"ip6-trusthost{i}")) and h != "::/0"]
                if "0.0.0.0/0" in hosts:
                    hosts = hosts6 = []
                prof = e.get("accprofile")
                tf = e.get("two-factor", "disable")
                pki = e.get("peer-auth") == "enable"
                remote = e.get("remote-auth") == "enable"
                for k in ("vdom", "password", "email-to", "fortitoken", "remote-group", "wildcard", "old-password", "sms-phone", "ssh-public-key1"):
                    e.vals(k)
                c.admins.append(AdminAccount(name=e.name, profile=prof, superuser=profiles.get(prof), trusted_hosts=hosts + hosts6,
                                             mfa=True if tf != "disable" or pki else (None if remote else False),
                                             remote_auth=remote, ref=e.ref))
                if gd := e.sub("gui-dashboard"):
                    gd.touched = True
        for _, n in self.each("system api-user"):
            for e in n.edits():
                hosts = []
                if th := e.sub("trusthost"):
                    for x in th.edits():
                        try:
                            hosts.append(to_cidr(x.vals("ipv4-trusthost")))
                        except ValueError:
                            self.issue("invalid_address", x.ref, x.name)
                prof = e.get("accprofile")
                e.vals("api-key"), e.vals("vdom")
                c.admins.append(AdminAccount(name=e.name, profile=prof, superuser=profiles.get(prof), api=True,
                                             trusted_hosts=[h for h in hosts if h != "0.0.0.0/0"], ref=e.ref))
        si = self.one("system snmp sysinfo")
        agent_on = bool(si and si.get("status") == "enable")
        for _, n in self.each("system snmp community"):
            for e in n.edits():
                name = e.get("name")
                hosts = []
                if h := e.sub("hosts"):
                    for x in h.edits():
                        v = x.vals("ip")
                        try:
                            cid = to_cidr(v) if v else ""
                            if cid and not cid.endswith("/0"):
                                hosts.append(cid)
                        except ValueError:
                            self.issue("invalid_address", x.ref, " ".join(v))
                if e.get("status", "enable") != "enable" or not agent_on:
                    continue
                v1 = "enable" in (e.get("query-v1-status", "enable"), e.get("trap-v1-status", "enable"))
                v2 = "enable" in (e.get("query-v2c-status", "enable"), e.get("trap-v2c-status", "enable"))
                e.vals("events")
                if v1 or v2:
                    c.snmp.append(SnmpAccess(name=f"community #{e.name}", version="v1/v2c" if v1 and v2 else ("v1" if v1 else "v2c"),
                                             hosts=hosts, community=True, weak_name=name.lower() in _WEAK_COMMUNITY, ref=e.ref))
        for _, n in self.each("system snmp user"):
            for e in n.edits():
                e.vals("notify-hosts"), e.vals("auth-proto"), e.vals("priv-proto")
                if agent_on and e.get("status", "enable") == "enable":
                    c.snmp.append(SnmpAccess(name=e.name, version="v3", security=e.get("security-level", "no-auth-no-priv"), ref=e.ref))
        users: dict[str, bool] = {}
        for _, n in self.each("user local"):
            for e in n.edits():
                users[e.name] = e.get("two-factor", "disable") != "disable"
                e.vals("type"), e.vals("status")
                if e.get("status", "enable") == "disable":
                    users.pop(e.name, None)
        self.user_mfa = users
        self.user_groups = {}
        for _, n in self.each("user group"):
            for e in n.edits():
                self.user_groups[e.name] = e.vals("member")
                e.vals("group-type")

    # ------------------------------------------------------------------ VPN
    def vpn(self) -> None:
        c = self.cfg
        for sec in ("vpn ipsec phase1-interface", "vpn ipsec phase1"):
            for scope, n in self.each(sec):
                for e in n.edits():
                    typ = e.get("type", "static")
                    t = VpnTunnel(name=e.name, scope=scope, phase=1, interface=e.get("interface"), peer=e.get("remote-gw"),
                                  dialup=typ == "dynamic", ref=e.ref)
                    ike = e.get("ike-version")
                    t.ike_version = Setting(value=int(ike) if ike.isdigit() else 1, origin=Origin.explicit if ike else Origin.default, ref=e.sref("ike-version") or e.ref)
                    mode = e.get("mode")
                    t.aggressive = Setting(value=mode == "aggressive", origin=Origin.explicit if mode else Origin.default, ref=e.sref("mode") or e.ref)
                    am = e.get("authmethod")
                    t.auth = Setting(value="certificate" if am == "signature" else "psk", origin=Origin.explicit if am else Origin.default, ref=e.ref)
                    self.crypto(e, t, "dhgrp")
                    if "keylife" in e.settings and e.get("keylife").isdigit():
                        t.lifetime = Setting(value=int(e.get("keylife")), origin=Origin.explicit, ref=e.sref("keylife"))
                    for k in ("peertype", "net-device", "dpd", "psksecret", "nattraversal", "comments", "keylife", "xauthtype", "authusrgrp", "peerid",
                              "mode-cfg", "ipv4-start-ip", "ipv4-end-ip", "ipv4-netmask", "wizard-type", "certificate", "localid", "dpd-retryinterval"):
                        e.vals(k)
                    if sp := e.get("ipv4-split-include"):
                        t.extra["split"] = sp
                        self.refs[sp].append(f"ipsec:{e.name}")
                    c.tunnels.append(t)
        for sec in ("vpn ipsec phase2-interface", "vpn ipsec phase2"):
            for scope, n in self.each(sec):
                for e in n.edits():
                    t = VpnTunnel(name=e.name, scope=scope, phase=2, parent=e.get("phase1name"), ref=e.ref)
                    self.crypto(e, t, "dhgrp")
                    pfs = e.get("pfs")
                    t.pfs = Setting(value=pfs != "disable", origin=Origin.explicit if pfs else Origin.default, ref=e.sref("pfs") or e.ref)
                    if e.get("keylifeseconds").isdigit():
                        t.lifetime = Setting(value=int(e.get("keylifeseconds")), origin=Origin.explicit, ref=e.sref("keylifeseconds"))
                    for k in ("src-name", "dst-name"):
                        if v := e.get(k):
                            self.refs[v].append(f"ipsec phase2:{e.name}")
                    for k in ("src-subnet", "dst-subnet", "auto-negotiate", "comments", "src-addr-type", "dst-addr-type", "keepalive"):
                        e.vals(k)
                    c.tunnels.append(t)
        for scope, n in self.each("vpn ssl settings"):
            if n.get("status") == "disable" or not n.vals("source-interface"):
                continue
            r = RemoteAccessVpn(name="SSL-VPN", scope=scope, interfaces=n.vals("source-interface"), sources=n.vals("source-address"), ref=n.ref)
            r.min_tls = self.setting("vpn ssl settings", "ssl-min-proto-ver", n)
            r.certificate = Setting(value=n.get("servercert"), origin=Origin.explicit, ref=n.sref("servercert")) if "servercert" in n.settings else Setting()
            r.port = self.setting("vpn ssl settings", "port", n, int).value
            self.ref_all(n.vals("source-address") + n.vals("tunnel-ip-pools"), "ssl-vpn settings")
            r.extra["reqclientcert"] = n.get("reqclientcert") == "enable"
            for k in ("dns-server1", "dns-server2", "default-portal", "idle-timeout", "auth-timeout", "login-attempt-limit", "login-block-time"):
                n.vals(k)
            portals = {}
            for sc, p in self.each("vpn ssl web portal"):
                if sc == scope:
                    for e in p.edits():
                        self.ref_all(e.vals("ip-pools") + e.vals("split-tunneling-routing-address"), f"ssl portal:{e.name}")
                        e.vals("web-mode"), e.vals("ipv6-tunnel-mode")
                        portals[e.name] = e
            used = {n.get("default-portal")}
            groups: set[str] = set()
            if ar := n.sub("authentication-rule"):
                for e in ar.edits():
                    used.add(e.get("portal"))
                    groups |= set(e.vals("groups"))
                    r.extra.setdefault("users", []).extend(e.vals("users"))
            for pn, e in portals.items():
                if e.get("tunnel-mode") == "enable" and pn in used:
                    r.split_tunnel.append({"name": pn, "enabled": e.get("split-tunneling", "enable") == "enable",
                                           "origin": "explicit" if "split-tunneling" in e.settings else "default",
                                           "line": e.start, "end": e.end})
            local = [u for gname in groups for u in self.user_groups.get(gname, []) if u in self.user_mfa] + \
                    [u for u in r.extra.get("users", []) if u in self.user_mfa]
            r.extra["local_users"] = sorted(set(local))
            r.extra["local_users_no_mfa"] = sorted({u for u in local if not self.user_mfa[u]})
            c.remote_access.append(r)

    def crypto(self, e: Node, t: VpnTunnel, dh: str) -> None:
        for p in e.vals("proposal"):
            enc, _, h = p.rpartition("-")
            if not enc:
                enc, h = p, ""
            if p in ("aes128gcm", "aes256gcm", "chacha20poly1305") or h.startswith("prf"):
                enc, h = (p if not h.startswith("prf") else enc), h
            t.proposals.append(Proposal(encryption=enc.lower(), hash=h.lower()))
        g = [int(x) for x in e.vals(dh) if x.isdigit()]
        if g:
            t.dh_groups, t.dh_known = g, True

    # ------------------------------------------------------------------ logging
    def logging(self) -> None:
        c, S = self.cfg, self.cfg.settings
        for i in ("", "2", "3", "4"):
            for _, n in self.each(f"log syslogd{i} setting"):
                if n.get("status") == "enable":
                    mode, enc = n.get("mode", "udp"), n.get("enc-algorithm", "disable")
                    c.log_targets.append(LogTarget(kind="syslog", address=n.get("server"), ref=n.ref,
                                                   transport="tls" if enc != "disable" else ("udp" if mode == "udp" else "tcp")))
                for k in ("port", "facility", "format", "source-ip"):
                    n.vals(k)
        for i, kind in (("fortianalyzer", "fortianalyzer"), ("fortianalyzer2", "fortianalyzer"), ("fortianalyzer3", "fortianalyzer"),
                        ("fortianalyzer-cloud", "cloud"), ("fortiguard", "cloud")):
            for _, n in self.each(f"log {i} setting"):
                if n.get("status") == "enable":
                    enc = n.get("enc-algorithm", "high")
                    c.log_targets.append(LogTarget(kind=kind, address=n.get("server"), ref=n.ref, transport="tls" if enc != "disable" else "tcp"))
                for k in ("serial", "upload-option", "reliable", "certificate-verification"):
                    n.vals(k)
        if self.one("system global") is None:
            return
        ls = self.one("log setting")
        S["log.implicit_deny"] = self.setting("log setting", "fwpolicy-implicit-log", ls)
        S["log.local_in_deny"] = self.setting("log setting", "local-in-deny-unicast", ls)
        ev = self.one("log eventfilter")
        for k in ("event", "system", "user", "vpn", "ha"):
            S[f"log.event.{k}"] = self.setting("log eventfilter", k, ev)
        for _, n in self.each("log disk setting"):
            S["log.disk"] = Setting(value=n.get("status") == "enable", origin=Origin.explicit if "status" in n.settings else Origin.unknown, ref=n.ref)
            S["log.disk_days"] = self.setting("log disk setting", "maximum-log-age", n, int)

    # ------------------------------------------------------------------ HA
    def ha(self) -> None:
        n = self.one("system ha")
        if n is None:
            if self.one("system global") is not None:
                self.cfg.ha = HaConfig(enabled=False, mode="standalone")
            return
        mode = n.get("mode", "standalone")
        h = HaConfig(enabled=mode != "standalone", mode=mode, ref=n.ref)
        for k in ("session-pickup", "encryption", "authentication"):
            h.settings[k] = self.setting("system ha", k, n)
        hb = [x for x in n.vals("hbdev") if not x.isdigit()]
        h.settings["heartbeats"] = Setting(value=hb, origin=Origin.explicit if hb else Origin.unknown, ref=n.sref("hbdev"))
        mon = n.vals("monitor")
        h.settings["monitor"] = Setting(value=mon, origin=Origin.explicit if mon else Origin.default, ref=n.sref("monitor") or n.ref)
        h.settings["password"] = Setting(value="password" in n.settings, origin=Origin.explicit, ref=n.ref)
        for k in ("group-name", "group-id", "priority", "override", "password", "ha-mgmt-status", "session-pickup-connectionless"):
            n.vals(k)
        self.cfg.ha = h

    # ------------------------------------------------------------------ profiles
    def profiles(self) -> None:
        P = self.cfg.profiles
        for scope, n in self.each("ips sensor"):
            for e in n.edits():
                acts = []
                if en := e.sub("entries"):
                    for x in en.edits():
                        a = x.get("action", "default")
                        st = x.get("status", "default")
                        acts.append("disabled" if st == "disable" else a)
                        for k in ("severity", "location", "os", "protocol", "rule", "log", "application", "log-packet"):
                            x.vals(k)
                P[f"ips:{e.name}"] = {"actions": acts, "line": e.start, "end": e.end, "monitor_only": bool(acts) and all(a in ("pass", "disabled") for a in acts), "empty": not acts}
                e.vals("comment")
        for scope, n in self.each("antivirus profile"):
            for e in n.edits():
                scans = {}
                for ch in e.children:
                    if ch.kind == "config":
                        ch.touched = True
                        v = ch.get("av-scan") or ch.get("options")
                        if ch.name in ("http", "ftp", "imap", "pop3", "smtp", "cifs", "ssh", "nntp"):
                            scans[ch.name] = v
                on = [k for k, v in scans.items() if v and v not in ("disable",)]
                blk = [k for k, v in scans.items() if v and ("block" in v or "scan" in v)]
                P[f"antivirus:{e.name}"] = {"scans": scans, "line": e.start, "end": e.end, "empty": not on, "monitor_only": bool(on) and not blk}
                e.vals("comment")
        for scope, n in self.each("application list"):
            for e in n.edits():
                P[f"application:{e.name}"] = {"line": e.start, "end": e.end}
                if en := e.sub("entries"):
                    for x in en.edits():
                        x.vals("action"), x.vals("category"), x.vals("application"), x.vals("log")
                e.vals("comment")
        for scope, n in self.each("webfilter profile"):
            for e in n.edits():
                P[f"webfilter:{e.name}"] = {"line": e.start, "end": e.end}
        for scope, n in self.each("firewall ssl-ssh-profile"):
            for e in n.edits():
                deep = False
                for ch in e.children:
                    if ch.kind == "config":
                        ch.touched = True
                        if ch.get("status") == "deep-inspection" or (ch.name == "ssl" and ch.get("inspect-all") == "deep-inspection"):
                            deep = True
                        ch.vals("ports"), ch.vals("inspect-all")
                P[f"ssl:{e.name}"] = {"deep": deep, "line": e.start, "end": e.end}

    # ------------------------------------------------------------------ remaining references
    def generic_refs(self) -> None:
        """Object names mentioned in sections that are not mapped still count as references, so an
        object is never reported unused only because its consumer is not analysed."""
        known = {a.name for a in self.cfg.addresses} | {g.name for g in self.cfg.address_groups} \
            | {s.name for s in self.cfg.services} | {g.name for g in self.cfg.service_groups} \
            | {s.name for s in self.cfg.schedules} | {r.name for r in self.cfg.nat_rules}
        skip = {"firewall address", "firewall address6", "firewall addrgrp", "firewall addrgrp6", "firewall service custom",
                "firewall service group", "firewall policy", "firewall policy6", "firewall vip", "firewall vipgrp",
                "firewall schedule recurring", "firewall schedule onetime", "firewall schedule group"}

        def walk(n: Node, sec: str) -> None:
            for s in n.settings.values():
                for v in s.values:
                    if v in known:
                        self.refs[v].append(sec)
            for ch in n.children:
                if ch.kind == "edit" and ch.name in known:
                    self.refs[ch.name].append(sec)
                walk(ch, sec)
        for _, n in self.sections:
            if n.name not in skip:
                walk(n, n.name)

    # ------------------------------------------------------------------ coverage
    def report(self, st: dict[str, int]) -> ParseReport:
        rep = ParseReport(total_lines=len(self.lines), blank_or_comment=st["blank"], structural=st["structural"],
                          errors=st["errors"], truncated=bool(st.get("truncated")), issues=self.issues)

        def count(n: Node) -> tuple[int, int, set[str]]:
            a = u = 0
            keys: set[str] = set()
            for k, s in n.settings.items():
                span = s.end - s.start + 1
                if s.used:
                    a += span
                else:
                    u += span
                    keys.add(k)
            for ch in n.children:
                x, y, z = count(ch)
                a, u = a + x, u + y
                keys |= z if ch.kind == "edit" else {f"{ch.name}: {k}" for k in z}
            return a, u, keys
        for scope, n in self.sections:
            a, u, keys = count(n)
            span = (n.end or n.start) - n.start + 1
            if n.name in facts.ANALYZED:
                rep.analyzed += a
                rep.not_evaluated += u
                status = "analyzed" if not u else "partial"
            elif n.name.startswith(facts.IRRELEVANT_PREFIX):
                rep.irrelevant += a + u
                status = "irrelevant"
            else:
                rep.unsupported += a + u
                status = "not_analyzed"
            rep.sections.append(SectionCoverage(path=n.name, scope=scope if self.multi_vdom else "", start=n.start, lines=span, status=status,
                                                unread_keys=sorted(keys)[:60] if status == "partial" else []))
        return rep
