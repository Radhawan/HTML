"""Cisco ASA parser for 'show running-config' of software 8.3 and later.

Semantics that shape the mapping (Cisco ASA Firewall CLI Configuration Guide 9.20):
* access rules always use the real (untranslated) addresses;
* the access list of the ingress interface is evaluated first, then the global one, then the implicit deny;
* an interface without an access list permits traffic to interfaces with a lower security level;
* NAT is evaluated in three sections: twice NAT, network object NAT, twice NAT "after-auto".
Before 8.3 access lists used translated addresses and NAT had another syntax, so those files are refused.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime

from ...model import (ANY, AddressGroup, AddressObject, AdminAccount, DeviceInfo, FirewallConfig, HaConfig, Interface, LogTarget, MgmtAccess, NatRule, Origin,
                      ParseIssue, ParseReport, Proposal, RemoteAccessVpn, Route, Schedule, SectionCoverage, SecurityRule, ServiceEntry, ServiceGroup, ServiceObject,
                      Setting, SnmpAccess, SourceRef, VpnTunnel)
from ...sets import cidr_range, fmt_ports, iv_diff, iv_intersect, iv_size, norm
from ..base import MASK, Detection, Parser, ParseError, SourceText, redact_lines
from . import facts
from .tree import Cmd, build

_VERSION = re.compile(r"^(?::\s*)?(?:ASA|PIX) Version (\d+)\.(\d+)(?:\((\d+)\)(\d+)?)?")
_HARDWARE = re.compile(r"^:\s*Hardware:\s*([\w-]+)")
_W = r"(?!<redacted>)\S+"
_SECRET = [(re.compile(p, re.I), r"\1" + MASK) for p in (
    rf"((?<![\w-])(?:password|passwd|nt-password|key-string|shared-secret|radius-common-pw|ldap-login-password|passphrase|authentication-key|proxy-password)\s+(?:[078]\s+)?)(?!encryption\b|policy\b|storage\b|disable\b|enable\b|\d+\s+(?:md5|sha\d*|cmac)\s){_W}",
    rf"((?<![\w-])pre-shared-key\s+(?:[078]\s+)?)(?!local\b|remote\b){_W}",
    rf"(^\s*key\s+(?:[078]\s+)?)(?!config-key|chain\b){_W}(?:\s+\S+)?$", rf"(^\s*(?:cluster\s+)?key\s+config-key\s+password-encryption\s+){_W}", rf"(^\s*cluster\s+key\s+(?:[078]\s+)?){_W}",
    rf"(^\s*failover\s+key\s+(?:[08]\s+|hex\s+)?)(?!hex\b){_W}", rf"(\bcommunity\s+(?:[08]\s+)?){_W}", rf"(\bengineID\s+\S+(?:\s+encrypted)?\s+auth\s+\S+\s+){_W}",
    rf"((?<=\s)auth\s+(?:md5|sha\d*)\s+){_W}", rf"(\bpriv\s+(?:des|3des|aes\s+\d+)\s+){_W}", rf"(\b(?:message-digest-key|authentication-key)\s+\d+\s+(?:md5|sha\d*|cmac)\s+(?:[078]\s+)?){_W}",
    rf"(\bcrypto\s+isakmp\s+key\s+){_W}", rf"(^\s*isakmp\s+key\s+){_W}", rf"(\bsecret\s+(?:[078]\s+)?){_W}", rf"(\bneighbor\s+\S+\s+password\s+(?:\d\s+)?){_W}")]
_WEAK_COMMUNITY = {"public", "private", "community", "snmp", "cisco", "admin", "default", "secret"}
_OPS = {"eq", "neq", "gt", "lt", "range"}
FULLP = (0, 65535)


def mask_bits(mask: str) -> int:
    v = 0 if mask == "0" else cidr_range(mask + "/32")[1][0]
    inv = v ^ 0xFFFFFFFF
    if inv & (inv + 1):
        raise ValueError(f"non-contiguous mask {mask}")
    return 32 - inv.bit_length()


class ASAParser(Parser):
    vendor = "cisco_asa"
    product = "Cisco ASA"

    def redact(self, lines: list[str]) -> list[str]:
        out = redact_lines(lines, _SECRET)
        cert = False
        for i, ln in enumerate(out):
            s = ln.strip()
            if cert:
                cert = s != "quit"
            elif s.startswith("certificate ") and ln[:1] == " ":
                cert = True
        return out

    def detect(self, src: SourceText) -> Detection | None:
        ev, score, version = [], 0, ""
        for ln in src.lines[:60]:
            if m := _VERSION.match(ln):
                ev.append(ln.strip()[:80])
                score, version = 85, f"{m[1]}.{m[2]}" + (f"({m[3]}){m[4] or ''}" if m[3] else "")
                break
        head = "\n".join(src.lines[:40000])
        for rx, w, name in ((r"^ nameif \S+", 15, "nameif"), (r"^ security-level \d+", 20, "security-level"), (r"^access-group \S+ (?:in|out) interface ", 20, "access-group ... interface"),
                            (r"^access-list \S+ extended (?:permit|deny) ", 15, "access-list ... extended"), (r"^object(?:-group)? network \S+", 10, "object network"),
                            (r"^Cryptochecksum:", 10, "Cryptochecksum")):
            if re.search(rx, head, re.M):
                ev.append(name)
                score = min(99, score + w)
        return Detection(self.vendor, self.product, score, ev, version) if score >= 30 else None

    def parse(self, src: SourceText) -> FirewallConfig:
        top, st = build(src.lines)
        if not top:
            raise ParseError("no_configuration", "no ASA command found")
        if any(c.toks[0] == "nameif" for c in top) and not any(c.sub for c in top):
            raise ParseError("lost_indentation", "sub-commands such as 'nameif' are not indented")
        m = Mapper(src.lines, top, list(src.issues))
        cfg = m.run()
        cfg.parse = m.report(st)
        return cfg


class Mapper:
    def __init__(self, lines: list[str], top: list[Cmd], issues: list[ParseIssue]):
        self.lines, self.top, self.issues = lines, top, issues
        self.cfg = FirewallConfig()
        self.by: dict[str, list[Cmd]] = defaultdict(list)
        for c in top:
            if len(c.toks) < facts.MIN_WORDS.get(c.toks[0], 1):
                c.state = "error"
                self.issue("incomplete_command", c, c.toks[0], "error")
            else:
                self.by[c.toks[0]].append(c)
        self.refs: dict[str, list[str]] = defaultdict(list)
        self.alias: dict[str, str] = {}                    # "name" command: label -> address
        self.if_v4: dict[str, tuple[int, int]] = {}
        self.inline: dict[str, ServiceObject] = {}
        self.nets: dict[str, AddressObject] = {}
        self.netg: dict[str, AddressGroup] = {}
        self.svcs: dict[str, ServiceObject] = {}
        self.svcg: dict[str, ServiceGroup] = {}
        self.protog: dict[str, list[int | None]] = {}
        self.version: tuple[int, ...] = ()

    # ------------------------------------------------------------------ helpers
    def issue(self, code: str, c: Cmd | None, detail: str = "", level: str = "warning") -> None:
        if len(self.issues) < 2000:
            self.issues.append(ParseIssue(level=level, code=code, line=c.line if c else None, detail=detail[:200]))

    def cmds(self, *head: str) -> list[Cmd]:
        n = len(head)
        return [c for c in self.by.get(head[0], []) if tuple(c.toks[:n]) == head]

    def negated(self, *head: str) -> Cmd | None:
        n = len(head)
        return next((c.use() for c in self.by.get("no", []) if tuple(c.toks[1:n + 1]) == head), None)

    def setting(self, key: str, value, c: Cmd | None = None, origin: Origin | None = None) -> None:
        self.cfg.settings[key] = Setting(value=value, origin=origin or (Origin.explicit if c else Origin.default), ref=c.own if c else None)

    def lit(self, addr: str, mask: str | None = None) -> str:
        addr = self.alias.get(addr, addr)
        if addr == "0":
            addr = "0.0.0.0"
        if ":" in addr:
            return addr if "/" in addr else addr + "/128"
        cidr_range(addr)
        return f"{addr}/{mask_bits(mask) if mask is not None else 32}"

    def port(self, t: str) -> int:
        n = facts.PORTS.get(t)
        if n is None:
            n = int(t)
        if not 0 <= n <= 65535:
            raise ValueError(f"invalid port {t}")
        return n

    def ports(self, toks: list[str], i: int) -> tuple[list[tuple[int, int]], int]:
        op = toks[i]
        if op == "range":
            a, b = self.port(toks[i + 1]), self.port(toks[i + 2])
            if b < a:
                raise ValueError("inverted port range")
            return [(a, b)], i + 3
        p = self.port(toks[i + 1])
        return {"eq": [(p, p)], "gt": [(p + 1, 65535)] if p < 65535 else [], "lt": [(0, p - 1)] if p else [],
                "neq": ([(0, p - 1)] if p else []) + ([(p + 1, 65535)] if p < 65535 else [])}[op], i + 2

    def service(self, protos: list[int | None], label: str, src: list | None = None, dst: list | None = None) -> str:
        """Register an inline service and return its display name."""
        if None in protos:
            return ANY
        name = label
        if src:
            name += f" {fmt_ports(src)}->{fmt_ports(dst) if dst else 'any'}"
        elif dst:
            name += f"/{fmt_ports(dst)}"
        if name not in self.inline:
            self.inline[name] = ServiceObject(name=name, builtin=True, entries=[ServiceEntry(proto=p, src=s, dst=d) for p in protos for s in (src or [FULLP]) for d in (dst or [FULLP])])
        return name

    def icmp(self, fam: str, toks: list[str], i: int) -> tuple[str, int]:
        table, p = (facts.ICMP, 1) if fam == "icmp" else (facts.ICMP6, 58)
        if i >= len(toks) or toks[i] not in table and not toks[i].isdigit():
            return self.service([p], fam), i
        t = table.get(toks[i])
        t = int(toks[i]) if t is None else t
        code = int(toks[i + 1]) if i + 1 < len(toks) and toks[i + 1].isdigit() else None
        name = f"{fam}/{toks[i]}" + (f" code {code}" if code is not None else "")
        self.inline.setdefault(name, ServiceObject(name=name, builtin=True, entries=[ServiceEntry(proto=p, src=(t, t), dst=(code, code) if code is not None else FULLP)]))
        return name, i + (1 if code is None else 2)

    def opaque(self, name: str, ref: SourceRef | None = None) -> str:
        if name not in self.nets:
            self.nets[name] = AddressObject(name=name, kind="dynamic", value=name, opaque_family=0, builtin=True, ref=ref)
        return name

    def interface_address(self, itf: str) -> str:
        name = f"interface {itf}"
        if name not in self.nets:
            r = self.if_v4.get(itf)
            self.nets[name] = AddressObject(name=name, kind="host" if r else "dynamic", value=name, v4=[r] if r else [], opaque_family=None if r else 4, builtin=True)
        return name

    def v4(self, name: str, seen: tuple = ()) -> list[tuple[int, int]] | None:
        """IPv4 ranges of an object, group or literal; None when they are not statically known."""
        if name in (ANY, "any4"):
            return [(0, 2**32 - 1)]
        if o := self.nets.get(name):
            return o.v4 if o.opaque_family is None else None
        if g := self.netg.get(name):
            out: list = []
            for m in g.members if name not in seen else []:
                r = self.v4(m, (*seen, name))
                if r is None:
                    return None
                out += r
            return out
        try:
            f, r = cidr_range(name)
            return [r] if f == 4 else []
        except ValueError:
            return None

    # ------------------------------------------------------------------ run
    def run(self) -> FirewallConfig:
        self.device()
        for c in self.by.get("name", []):
            if len(c.toks) >= 3:
                self.alias[c.toks[2]] = c.toks[1]
                c.use()
        self.interfaces()
        self.routes()
        self.objects()
        self.time_ranges()
        self.access_lists()
        self.nat()
        self.management()
        self.logging()
        self.vpn()
        self.ha()
        self.generic_refs()
        c = self.cfg
        c.addresses, c.address_groups = list(self.nets.values()), list(self.netg.values())
        c.services, c.service_groups = [*self.svcs.values(), *self.inline.values()], list(self.svcg.values())
        c.other_refs = dict(self.refs)
        c.capabilities = ["nat", "objects", "services", "global", "vpn", "logging", "ha", "admins"]
        if self.bound:
            c.capabilities.append("rules")
        else:
            self.issue("no_policy_section", None, "access-group")
        if any(i.security_level is not None for i in c.interfaces):
            c.capabilities += ["interfaces", "management"]
        else:
            self.issue("no_interface_section", None, "interface")
        if not any(ln.strip() in (": end",) or ln.startswith("Cryptochecksum:") for ln in self.lines[-40:]):
            self.issue("end_marker_missing", None, "Cryptochecksum / : end", "info")
        c.refs_complete = bool(self.bound)
        return c

    def device(self) -> None:
        d = DeviceInfo(vendor="cisco_asa", product="Cisco ASA", os_name="ASA")
        for ln in self.lines[:60]:
            if m := _VERSION.match(ln):
                d.version = f"{m[1]}.{m[2]}" + (f"({m[3]}){m[4] or ''}" if m[3] else "")
            elif m := _HARDWARE.match(ln):
                d.model = m[1]
        # "ASA Version ..." is printed as a command line; it is metadata, not configuration
        for c in self.by.get("ASA", []) + self.by.get("PIX", []):
            c.use()
        old = self.cmds("global") + self.cmds("static") + [c for c in self.by.get("nat", []) if len(c.toks) > 2 and c.toks[2].isdigit() and "," not in c.toks[1]]
        self.version = d.version_tuple
        if (self.version and self.version[:2] < (8, 3)) or old:
            raise ParseError("unsupported_version", f"ASA {d.version or 'earlier than 8.3'}")
        if not d.version:
            self.issue("version_unknown", None, "ASA Version line is missing")
        for c in self.by.get("hostname", []):
            d.hostname = c.toks[1] if len(c.toks) > 1 else ""
        if ctx := [c for c in self.by.get("context", []) if any(s.toks[0] == "config-url" for s in c.sub)]:
            self.issue("multiple_contexts", ctx[0], ", ".join(c.toks[1] for c in ctx if len(c.toks) > 1))
        self.cfg.device = d

    # ------------------------------------------------------------------ interfaces and routes
    def interfaces(self) -> None:
        by_name: dict[str, Interface] = {}
        for c in self.by.get("interface", []):
            c.use()
            hw = " ".join(c.toks[1:])
            i = Interface(name=hw, alias=hw, ref=c.ref, kind="tunnel" if hw.lower().startswith("tunnel") else "vlan" if "." in hw or hw.lower().startswith("vlan") else "physical")
            named = False
            for s in c.sub:
                t = s.toks
                try:
                    if t[0] == "nameif":
                        i.name, named = t[1], True
                    elif t[0] == "security-level":
                        i.security_level = int(t[1])
                    elif t[:2] == ["ip", "address"] and t[2] in ("dhcp", "pppoe"):
                        i.extra["dynamic_ip"] = t[2]
                        if "setroute" in t:
                            i.extra["setroute"] = True
                    elif t[:2] == ["ip", "address"]:
                        i.ips.insert(0, self.lit(t[2], t[3]).replace("/32", f"/{mask_bits(t[3])}"))
                    elif t[:2] == ["ipv6", "address"] and "/" in t[2]:
                        i.ips.append(t[2])
                    elif t[0] == "shutdown":
                        i.enabled = False
                    elif t[:2] == ["no", "shutdown"] or t[0] in ("vlan", "bridge-group", "channel-group", "no") and t[-1] in ("nameif", "security-level", "address"):
                        pass
                    elif t[0] == "management-only":
                        i.extra["dedicated_mgmt"] = i.extra["no_transit"] = True
                    elif t[0] == "description":
                        i.description = s.rest(1)
                    elif t[0] in facts.QUIET["interface"]:
                        s.state = "irrelevant"
                        continue
                    elif t[0] == "vlan" or t[0] == "bridge-group" or t[0] == "channel-group" or t[:2] == ["tunnel", "protection"] or t[:2] == ["tunnel", "destination"]:
                        i.extra[t[0] if t[0] != "tunnel" else t[1]] = t[-1]
                    else:
                        continue
                    s.use()
                except (ValueError, IndexError) as e:
                    s.state = "error"
                    self.issue("invalid_value", s, f"{s.text.strip()[:80]}: {e}")
            if named:
                if i.security_level is None:                       # documented default
                    i.security_level = 100 if i.name.lower() == "inside" else 0
            else:
                i.enabled = False                                   # without nameif the interface passes no traffic
                i.extra["unnamed"] = True
            if named and i.ips and ":" not in i.ips[0]:
                a = cidr_range(i.ips[0].split("/")[0])[1]
                self.if_v4[i.name] = (a[0], a[0])
            by_name[i.name] = i
            self.cfg.interfaces.append(i)
        self.ifs = by_name
        for c in self.cmds("ip", "verify", "reverse-path", "interface"):
            if len(c.toks) > 4 and c.toks[4] in by_name:
                by_name[c.toks[4]].extra["src_check"] = "enable"
                c.use()
        for i in by_name.values():
            if i.enabled and "src_check" not in i.extra:
                i.extra["src_check"], i.extra["src_check_origin"] = "disable", "default"

    def routes(self) -> None:
        for c in self.by.get("route", []) + self.cmds("ipv6", "route"):
            t = c.toks[1:] if c.toks[0] == "route" else c.toks[2:]
            try:
                six = c.toks[0] == "ipv6"
                dst = t[1] if six else self.lit(t[1], t[2])
                cidr_range(dst)
                self.cfg.routes.append(Route(dst="0.0.0.0/0" if dst == "0.0.0.0/0" else dst, gateway=t[2 if six else 3] if len(t) > (2 if six else 3) else "", interface=t[0], ref=c.own))
                c.use()
            except (ValueError, IndexError) as e:
                c.state = "error"
                self.issue("invalid_value", c, f"{c.text.strip()[:80]}: {e}")
        for i in self.cfg.interfaces:
            if i.extra.get("setroute"):
                self.cfg.routes.append(Route(dst="0.0.0.0/0", gateway=i.extra["dynamic_ip"], interface=i.name, ref=i.ref))
        self.dynamic_routing = any(c.toks[1:2] != ["static"] for c in self.by.get("router", []))
        table: list[tuple[int, tuple[int, int], str]] = []
        for i in self.cfg.interfaces:
            if i.enabled:
                table += [(int(ip.split("/")[1]) + 1, cidr_range(ip.split("/")[0] + "/" + ip.split("/")[1])[1], i.name) for ip in i.ips if ":" not in ip]
        for r in self.cfg.routes:
            if ":" not in r.dst and r.interface in self.ifs:
                table.append((int(r.dst.split("/")[1]), cidr_range(r.dst)[1], r.interface))
        self.fib = sorted(table, key=lambda x: -x[0])
        self._rc: dict[tuple, list[str]] = {}

    def egress(self, names: list[str]) -> list[str]:
        """Interfaces towards these addresses, from connected networks and static routes. ['any'] when that is not certain."""
        key = tuple(names)
        if key in self._rc:
            return self._rc[key]
        rng: list = []
        out: list[str] = []
        for n in names:
            r = self.v4(n)
            if r is None or not r or n == ANY or n == "any4":
                out = [ANY]
                break
            rng += r
        if not out:
            left = norm(rng)
            for plen, r, itf in self.fib:
                if not left:
                    break
                if plen == 0 and self.dynamic_routing:
                    break                                          # a learned route may win over the default route
                hit = iv_intersect(left, (r,))
                if hit:
                    left = iv_diff(left, (r,))
                    if itf not in out:
                        out.append(itf)
            if not out or left and self.dynamic_routing:
                out = [ANY]
        self._rc[key] = out
        return out

    # ------------------------------------------------------------------ objects
    def objects(self) -> None:
        for c in self.by.get("object", []):
            kind, name = c.toks[1] if len(c.toks) > 1 else "", c.toks[2] if len(c.toks) > 2 else ""
            if kind == "network" and name:
                c.use()
                o = self.nets.setdefault(name, AddressObject(name=name, kind="none", ref=c.ref))
                for s in c.sub:
                    self.network_object(o, s, c)
            elif kind == "service" and name:
                c.use()
                o2 = self.svcs.setdefault(name, ServiceObject(name=name, ref=c.ref))
                for s in c.sub:
                    if s.toks[0] == "description":
                        o2.comment = s.rest(1)
                        s.use()
                    elif s.toks[0] == "service":
                        try:
                            o2.entries = self.service_spec(s.toks, 1)
                            s.use()
                        except (ValueError, IndexError, KeyError) as e:
                            o2.error, o2.opaque, s.state = str(e)[:120] or "syntax", True, "error"
                            self.issue("invalid_service", s, f"{name}: {e}")
        groups = self.by.get("object-group", [])
        for c in groups:                                           # names first: members may refer forward
            kind, name = c.toks[1] if len(c.toks) > 1 else "", c.toks[2] if len(c.toks) > 2 else ""
            if kind == "network":
                self.netg.setdefault(name, AddressGroup(name=name, ref=c.ref))
            elif kind in ("service", "icmp-type"):
                self.svcg.setdefault(name, ServiceGroup(name=name, ref=c.ref))
            elif kind == "protocol":
                self.protog.setdefault(name, [])
        for c in groups:
            self.group(c)

    def network_object(self, o: AddressObject, s: Cmd, parent: Cmd) -> None:
        t = s.toks
        try:
            if t[0] == "host":
                f, r = cidr_range(self.lit(t[1]))
                o.kind, o.value = "host", t[1]
            elif t[0] == "subnet":
                v = self.lit(t[1], t[2] if len(t) > 2 else None)
                f, r = cidr_range(v)
                o.kind, o.value = "any" if v == "0.0.0.0/0" else "subnet", v
            elif t[0] == "range":
                (f, a), (_, b) = cidr_range(self.lit(t[1])), cidr_range(self.lit(t[2]))
                if b[1] < a[0]:
                    raise ValueError("inverted range")
                r, o.kind, o.value = (a[0], b[1]), "range", f"{t[1]}-{t[2]}"
            elif t[0] == "fqdn":
                o.kind, o.value, o.opaque_family = "fqdn", t[-1], 6 if t[1] == "v6" else 4
                o.ref = parent.ref
                s.use()
                return
            elif t[0] == "description":
                o.comment = s.rest(1)
                s.use()
                return
            else:
                return                                             # "nat" is read by nat()
            (o.v4 if f == 4 else o.v6).append(r)
            o.ref = parent.ref
            s.use()
        except (ValueError, IndexError) as e:
            o.error, o.opaque_family, s.state = str(e)[:120] or "syntax", 0, "error"
            self.issue("invalid_address", s, f"{o.name}: {e}")

    def service_spec(self, t: list[str], i: int) -> list[ServiceEntry]:
        """'tcp source eq 1 destination range 2 3' -> entries."""
        p = t[i]
        i += 1
        if p in ("icmp", "icmp6"):
            name, i = self.icmp(p, t, i)
            if i < len(t):
                raise ValueError(f"unexpected {t[i]}")
            return self.inline[name].entries
        protos = [6, 17] if p == "tcp-udp" else [facts.PROTOCOLS[p] if p in facts.PROTOCOLS else int(p) or None]
        src, dst = [FULLP], [FULLP]
        while i < len(t):
            if t[i] in ("source", "destination"):
                r, j = self.ports(t, i + 1)
                src, dst = (r, dst) if t[i] == "source" else (src, r)
                i = j
            else:
                raise ValueError(f"unexpected {t[i]}")
        return [ServiceEntry(proto=x, src=a, dst=b) for x in protos for a in src for b in dst]

    def group(self, c: Cmd) -> None:
        kind, name = c.toks[1] if len(c.toks) > 1 else "", c.toks[2] if len(c.toks) > 2 else ""
        if kind not in ("network", "service", "icmp-type", "protocol") or not name:
            return
        c.use()
        proto = c.toks[3] if len(c.toks) > 3 else ""
        for s in c.sub:
            t = s.toks
            try:
                if t[0] == "description":
                    if kind == "network":
                        self.netg[name].comment = s.rest(1)
                    elif kind != "protocol":
                        self.svcg[name].comment = s.rest(1)
                elif t[0] == "group-object":
                    if kind == "protocol":
                        self.protog[name] += self.protog.get(t[1], [])
                    else:
                        (self.netg if kind == "network" else self.svcg)[name].members.append(t[1])
                elif kind == "network" and t[0] == "network-object":
                    m = t[2] if t[1] == "object" else self.lit(t[2]) if t[1] == "host" else self.lit(t[1], t[2] if len(t) > 2 else None)
                    self.netg[name].members.append(m)
                elif kind == "service" and t[0] == "service-object":
                    if t[1] == "object":
                        m = t[2]
                    elif t[1] in ("icmp", "icmp6"):
                        m, _ = self.icmp(t[1], t, 2)
                    else:
                        es = self.service_spec(t, 1)
                        src, dst = sorted({e.src for e in es}), sorted({e.dst for e in es})
                        m = self.service(list(dict.fromkeys(e.proto for e in es)), t[1], src if src != [FULLP] else None, dst if dst != [FULLP] else None)
                    self.svcg[name].members.append(m)
                elif kind == "service" and t[0] == "port-object":
                    r, _ = self.ports(t, 1)
                    self.svcg[name].members.append(self.service([6, 17] if proto == "tcp-udp" else [facts.PROTOCOLS[proto]], proto, None, r))
                elif kind == "icmp-type" and t[0] == "icmp-object":
                    self.svcg[name].members.append(self.icmp("icmp", t, 1)[0])
                elif kind == "protocol" and t[0] == "protocol-object":
                    self.protog[name].append(facts.PROTOCOLS[t[1]] if t[1] in facts.PROTOCOLS else int(t[1]) or None)
                else:
                    continue
                s.use()
            except (ValueError, IndexError, KeyError) as e:
                s.state = "error"
                bad = f"{name}: {s.text.strip()[:60]}"
                self.issue("invalid_member", s, f"{bad}: {e}")
                if kind == "network":                              # unknown content must never look like a proof
                    self.netg[name].members.append(self.opaque(f"?{bad}"))
                elif kind != "protocol":
                    self.inline[f"?{bad}"] = ServiceObject(name=f"?{bad}", builtin=True, opaque=True)
                    self.svcg[name].members.append(f"?{bad}")

    def time_ranges(self) -> None:
        for c in self.by.get("time-range", []):
            c.use()
            s = Schedule(name=c.toks[1] if len(c.toks) > 1 else "", kind="always", ref=c.ref)
            for x in c.sub:
                s.value = (s.value + "; " + x.text.strip()).strip("; ")
                if x.toks[0] == "periodic":
                    s.kind = "recurring"
                    x.use()
                elif x.toks[0] == "absolute":
                    x.use()
                    if s.kind == "always":
                        s.kind = "other"
                    if "end" in x.toks:
                        e = x.toks[x.toks.index("end") + 1:]
                        try:
                            s.end = datetime.strptime(" ".join(e[:4]), "%H:%M %d %B %Y").isoformat()
                            s.kind = "onetime"
                        except ValueError:
                            self.issue("invalid_value", x, x.text.strip()[:80])
                            x.state = "error"
            self.cfg.schedules.append(s)

    # ------------------------------------------------------------------ access lists
    def address(self, t: list[str], i: int) -> tuple[str, int]:
        w = t[i]
        if w in (ANY, "any4", "any6"):
            return w, i + 1
        if w == "host":
            return self.lit(t[i + 1]), i + 2
        if w in ("object", "object-group"):
            return t[i + 1], i + 2
        if w == "interface":
            return self.interface_address(t[i + 1]), i + 2
        if w == "object-group-network-service":
            return self.opaque(f"network-service {t[i + 1]}"), i + 2
        if ":" in w:
            return self.lit(w), i + 1
        return self.lit(w, t[i + 1]), i + 2

    def ace(self, c: Cmd, t: list[str], r: SecurityRule) -> None:
        """Fill the match conditions of an extended entry. Raises on anything not understood."""
        i = 0
        r.action = "allow" if t[i] == "permit" else "deny"
        r.action_raw = t[i]
        if t[i] not in ("permit", "deny"):
            raise ValueError(f"unknown action {t[i]}")
        i += 1
        svc: str | None = None
        protos: list[int | None] = []
        label = t[i]
        if t[i] in ("object", "object-group"):
            n = t[i + 1]
            if n in self.protog:
                protos, label = list(dict.fromkeys(self.protog[n])), n
                self.refs[n].append("access-list")
            else:
                svc = n
            i += 2
        else:
            protos = [facts.PROTOCOLS[t[i]] if t[i] in facts.PROTOCOLS else int(t[i]) or None]
            i += 1
        sport: list | None = None
        dport: list | None = None
        group = ""
        ace = [t[0], " ".join(t[1:i])]
        for side in ("src", "dst"):
            k0 = i
            while i < len(t) and (t[i] in ("user", "user-group", "object-group-user", "security-group", "object-group-security")):
                if t[i].startswith("security") or t[i].endswith("security"):
                    k = 2 if t[i] == "object-group-security" else 3
                    r.extra_match.setdefault(f"security_group_{side}", []).append(" ".join(t[i + 1:i + k]))
                else:
                    k = 2
                    if t[i + 1] != ANY:
                        r.users.append(f"{t[i]} {t[i + 1]}")
                i += k
            a, i = self.address(t, i)
            setattr(r, side, [a])
            ace.append(" ".join(t[k0:i]))
            k0 = i
            if i < len(t) and t[i] in _OPS:
                p, i = self.ports(t, i)
                sport, dport = (p, dport) if side == "src" else (sport, p)
            elif i + 1 < len(t) and t[i] == "object-group" and t[i + 1] in self.svcg and (side == "dst" or t[i + 1] not in self.netg):
                if side == "src":
                    sport = self.group_ports(t[i + 1], protos)
                else:
                    group = t[i + 1]
                self.refs[t[i + 1]].append("access-list")
                i += 2
            ace.append(" ".join(t[k0:i]))
        r.extra["ace"] = ace
        k0 = i
        if svc is None:
            if protos in ([1], [58]) and not group:
                svc, i = self.icmp(label, t, i)
            elif group and sport is None and len(protos) == 1 and self.group_protos(group) == set(protos):
                svc = group
            else:
                if group:
                    dport, label = self.group_ports(group, protos), f"{label}/{group}"
                    svc = self.service(protos, label, sport, None) if dport == [FULLP] else self.named(protos, label, sport, dport)
                else:
                    svc = self.service(protos, label, sport, dport)
        ace[-1] = f"{ace[-1]} {' '.join(t[k0:i])}".strip()          # ICMP type and code follow the destination
        ace.append(" ".join(t[i:]))
        r.services = [svc]
        r.log, r.log_origin = "vendor", Origin.default
        while i < len(t):
            w = t[i]
            i += 1
            if w == "log":
                r.log, r.log_origin = "all", Origin.explicit
                while i < len(t) and (t[i] in facts.LEVELS or t[i].isdigit() or t[i] in ("interval", "disable", "default")):
                    if t[i] == "disable":
                        # a denied packet leaves no trace; a permitted one still has its connection messages
                        r.log = "none" if r.action == "deny" else "vendor"
                    elif t[i] == "default":
                        r.log = "vendor"
                    i += 1
            elif w == "time-range":
                r.schedule = t[i]
                i += 1
            elif w == "inactive":
                r.enabled = False
            else:
                raise ValueError(f"unexpected {w}")

    def group_entries(self, name: str, seen: tuple = ()) -> list[ServiceEntry] | None:
        if o := self.svcs.get(name) or self.inline.get(name):
            return None if o.opaque else o.entries
        g = self.svcg.get(name)
        if not g or name in seen:
            return None if not g else []
        out: list[ServiceEntry] = []
        for m in g.members:
            e = self.group_entries(m, (*seen, name))
            if e is None:
                return None
            out += e
        return out

    def group_protos(self, name: str) -> set:
        return {e.proto for e in self.group_entries(name) or []}

    def group_ports(self, name: str, protos: list) -> list[tuple[int, int]]:
        e = self.group_entries(name)
        if e is None:
            raise ValueError(f"group {name} is not resolvable")
        return sorted({x.dst for x in e if x.proto in protos})

    def named(self, protos, label, sport, dport) -> str:
        self.inline.setdefault(label, ServiceObject(name=label, builtin=True, entries=[ServiceEntry(proto=p, src=s, dst=d) for p in protos for s in (sport or [FULLP]) for d in dport]))
        return label

    def access_lists(self) -> None:
        acls: dict[str, list[Cmd]] = defaultdict(list)
        for c in self.by.get("access-list", []):
            if len(c.toks) > 2:
                acls[c.toks[1]].append(c)
        self.acls = acls
        self.bound: dict[tuple[str, str], list[str]] = {}
        control = False
        for c in self.by.get("access-group", []):
            t = c.toks
            if t[-1] == "control-plane":
                control = True                                     # to-the-box filter: listed as not evaluated
                self.issue("control_plane_acl", c, t[1])
                continue
            if len(t) >= 3 and t[2] == "global":
                self.bound.setdefault((t[1], "global"), []).append(ANY)
            elif len(t) >= 5 and t[2] in ("in", "out") and t[3] == "interface":
                self.bound.setdefault((t[1], t[2]), []).append(t[4])
                if t[2] == "in" and t[4] in self.ifs:
                    self.ifs[t[4]].extra["acl_in"] = t[1]
            else:
                continue
            c.use()
            if t[1] not in acls:
                self.issue("acl_missing", c, t[1])
        self.control_plane = control
        self.implicit()
        used: set[str] = set()
        derived = False
        for (name, way), ifs in sorted(self.bound.items(), key=lambda x: x[0][1] == "global"):
            ruleset = name if way != "out" else f"{name} (out)"
            pos = 0
            remark: list[str] = []
            count: dict[str, int] = defaultdict(int)
            last_deny = False
            for line, c in enumerate(acls.get(name, []), 1):
                t = c.toks[2:]
                if t[0] == "line":
                    t = t[2:]
                if t[0] == "remark":
                    remark.append(re.split(r"\bremark\s?", c.text, maxsplit=1)[-1].strip())
                    c.use()
                    continue
                if t[0] in ("ethertype", "webtype", "standard"):
                    self.issue("acl_type", c, f"{name}: {t[0]}")
                    continue
                if t[0] == "extended":
                    t = t[1:]
                pos += 1
                r = SecurityRule(key="", id=f"{name}:{pos}", position=pos, ruleset=ruleset, comment=" ".join(remark), ref=c.own)
                remark = []
                try:
                    self.ace(c, t, r)
                    c.use()
                except (ValueError, IndexError, KeyError) as e:
                    c.state = "error"
                    r.extra.pop("ace", None)
                    self.issue("invalid_rule", c, f"{r.id}: {e if str(e) else 'incomplete'}", "error")
                    r.extra_match["unparsed"] = [c.text.strip()[:200]]            # keeps its place, proves nothing
                    r.action = "allow" if "permit" in t[:1] else "deny"
                if way == "out":
                    r.dst_zones, r.src_zones = list(ifs), self.egress(r.src)
                    derived |= r.src_zones != [ANY]
                else:
                    r.src_zones, r.dst_zones = list(ifs), self.egress(r.dst)
                    derived |= r.dst_zones != [ANY]
                # stable identity: inserting a line must not turn every later entry into a "new" rule
                core = " ".join(t).split(" log")[0].replace(" inactive", "")
                h = hashlib.sha256(core.encode()).hexdigest()[:12]
                count[h] += 1
                r.key = f"root/{ruleset}/{h}" + (f"#{count[h]}" if count[h] > 1 else "")
                last_deny = r.enabled and r.action == "deny" and r.src[0] == ANY and r.dst[0] == ANY and r.services == [ANY] and not r.extra_match and not r.users
                r.extra |= {"raw": " ".join(c.toks), "line": line}
                self.cfg.rules.append(r)
            used.add(name)
            if way != "out" and pos:
                if not last_deny:
                    self.no_final_deny.append((name, acls[name][-1]))
                elif way == "global":
                    self.no_final_deny.clear()                      # evaluated after every interface list
        if derived:
            self.issue("zones_from_routing", None, "access-list", "info")
        idle = sorted(set(acls) - used)
        text = {n: False for n in idle}
        for c in self.top:                                         # who else uses an access list
            if c.toks[0] == "access-list":
                continue
            for x in (c, *c.sub):
                for w in x.toks[1:]:
                    if w in text:
                        text[w] = True
        self.acl_other = {n for n, u in text.items() if u}
        orphan = [n for n, u in text.items() if not u]
        if orphan:
            self.issue("acl_unused", acls[orphan[0]][0], ", ".join(orphan[:20]), "info")

    def implicit(self) -> None:
        """Interfaces without an inbound access list permit traffic to lower security levels (documented default)."""
        self.no_final_deny: list[tuple[str, Cmd]] = []
        same = next(iter(self.cmds("same-security-traffic", "permit", "inter-interface")), None)
        for c in self.by.get("same-security-traffic", []):
            c.use()
        if any(k[1] == "global" for k in self.bound):
            return
        live = [i for i in self.cfg.interfaces if i.enabled and not i.extra.get("no_transit") and i.security_level is not None]
        for i in live:
            if "acl_in" not in i.extra:
                to = [o.name for o in live if o is not i and (o.security_level < i.security_level or same and o.security_level == i.security_level)]
                if to:
                    i.extra["implicit_to"] = to

    # ------------------------------------------------------------------ NAT
    def nat(self) -> None:
        rules: list[NatRule] = []
        seen: dict[str, int] = defaultdict(int)

        def key(kind: str, text: str) -> str:
            h = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()[:12]
            seen[h] += 1
            return f"root/nat-{kind}/{h}" + (f"#{seen[h]}" if seen[h] > 1 else "")

        def ifaces(t: list[str]) -> tuple[str, str, int]:
            if len(t) > 1 and t[1].startswith("("):
                j = 1
                txt = t[1]
                while not txt.endswith(")"):
                    j += 1
                    txt += t[j]
                a, b = (x.strip() for x in txt.strip("()").split(","))
                return a, b, j + 1
            return ANY, ANY, 1

        def mapped(name: str, itf: str) -> tuple[str, list]:
            n = self.interface_address(itf) if name == "interface" else name if name in self.nets or name in self.netg or name == ANY else self.lit(name)
            return n, self.v4(n) or []
        auto: list[tuple[tuple, NatRule]] = []
        for c in self.cmds("object", "network"):
            for s in c.sub:
                if s.toks[0] != "nat" or len(c.toks) < 3:
                    continue
                o = c.toks[2]
                try:
                    a, b, i = ifaces(s.toks)
                    t = s.toks
                    real = self.v4(o) or []
                    n = NatRule(key=key("auto", f"{o} {s.text}"), id=o, name=o, section=2, ref=SourceRef(start=s.line, end=s.line, path=f"object network {o}"), extra={"ordered": False})
                    if t[i] == "dynamic":
                        n.kind, n.src_zones, n.dst_zones, n.orig_src = "snat", [a], [b], [o]
                        for w in t[i + 1:]:
                            if w in self.nets or w in self.netg:
                                self.refs[w].append("nat")
                    elif t[i] == "static":
                        ext, rng = mapped(t[i + 1], b)
                        n.kind, n.src_zones, n.dst_zones, n.orig_dst, n.external, n.mapped, n.ext_v4, n.mapped_v4 = "static", [b], [a], [ext], ext, o, rng, real
                        if "service" in t:
                            j = t.index("service")
                            pr, rp, mp = facts.PROTOCOLS[t[j + 1]], self.port(t[j + 2]), self.port(t[j + 3])
                            n.kind, n.port_forward, n.proto, n.mapped_ports, n.ext_ports = "dnat", True, pr, [(rp, rp)], [(mp, mp)]
                            n.orig_service = [self.service([pr], t[j + 1], None, [(mp, mp)])]
                        if rng and norm(rng) == norm(real) and not n.port_forward:
                            n.kind, n.extra["identity"] = "snat", True
                            n.src_zones, n.dst_zones, n.orig_src, n.orig_dst = [a], [b], [o], [ANY]
                    else:
                        raise ValueError(f"unexpected {t[i]}")
                    n.extra["raw"] = " ".join(t)
                    s.use()
                    lo = min((x[0] for x in real), default=0)
                    auto.append(((t[i] == "dynamic", iv_size(norm(real)), lo, o), n))
                except (ValueError, IndexError, KeyError) as e:
                    s.state = "error"
                    self.issue("invalid_nat", s, f"{o}: {e}", "error")
        for c in self.by.get("nat", []):
            try:
                rules.append(self.twice(c, key("twice", c.text), ifaces, mapped))
                c.use()
            except (ValueError, IndexError, KeyError) as e:
                c.state = "error"
                self.issue("invalid_nat", c, f"{c.text.strip()[:80]}: {e}", "error")
        auto.sort(key=lambda x: x[0])
        rules = [n for n in rules if n.section == 1] + [n for _, n in auto] + [n for n in rules if n.section == 3]
        in_section: dict[int, int] = defaultdict(int)
        for p, n in enumerate(rules, 1):
            n.position = p
            in_section[n.section] += 1
            n.extra["line"] = in_section[n.section]
            if n.section != 2:
                n.id = f"nat:{p}"
        self.cfg.nat_rules = rules

    def twice(self, c: Cmd, key: str, ifaces, mapped) -> NatRule:
        a, b, i = ifaces(c.toks)
        t = c.toks
        n = NatRule(key=key, id="", section=1, ref=c.own, extra={"ordered": True, "raw": " ".join(t)})
        if t[i] == "after-auto":
            n.section = 3
            i += 1
        if t[i].isdigit():
            i += 1
        if t[i] != "source":
            raise ValueError(f"unexpected {t[i]}")
        dyn = t[i + 1] == "dynamic"
        real = t[i + 2]
        i += 3
        if "description" in t:
            n.name = c.text.split(" description ", 1)[1].strip()
            t = t[:t.index("description")]
        n.enabled = "inactive" not in t
        for w in t:
            if w in self.nets or w in self.netg or w in self.svcs:
                self.refs[w].append("nat")
        smap = ""
        while i < len(t) and t[i] not in ("destination", "service", "net-to-net", "dns", "unidirectional", "no-proxy-arp", "route-lookup", "inactive"):
            smap = smap or t[i]
            i += 1
        dm = dr = sm = sr = ""
        while i < len(t):
            if t[i] == "destination":
                if t[i + 1] != "static":
                    raise ValueError(f"unexpected {t[i + 1]}")
                dm, dr = t[i + 2], t[i + 3]
                i += 4
                if dr == "ipv6":
                    dr, i = t[i], i + 1
            elif t[i] == "service":
                sm, sr = t[i + 1], t[i + 2] if i + 2 < len(t) else t[i + 1]
                i += 3
            else:
                i += 1

        def dports(name: str) -> tuple[int | None, list, list]:
            e = self.group_entries(name) if name and name != ANY else []
            if e is None:
                raise ValueError(f"service {name} is not resolvable")
            pr = {x.proto for x in e}
            return (pr.pop() if len(pr) == 1 else None), [x.dst for x in e if x.dst != FULLP], [x.src for x in e if x.src != FULLP]
        translates_dst = bool(dm) and dm != dr
        if translates_dst:
            # clients on (a) reach the mapped destination, which is really dr behind (b)
            ext, rng = mapped(dm, a)
            n.kind, n.src_zones, n.dst_zones = "dnat", [a], [b]
            n.orig_src, n.orig_dst, n.external, n.mapped = [real], [ext], ext, dr
            n.ext_v4, n.mapped_v4 = rng, self.v4(dr) or []
            n.src_filter = [] if real == ANY else [real]
            if sm:
                p1, ext_d, _ = dports(sm)
                _, map_d, _ = dports(sr)
                if p1 is not None and ext_d:
                    n.port_forward, n.proto, n.ext_ports, n.mapped_ports = True, p1, ext_d, map_d or ext_d
                n.orig_service = [sm]
        elif not dyn and smap and smap != real and real != ANY:
            # static source translation works in both directions: outside clients reach the mapped address
            ext, rng = mapped(smap, b)
            n.kind, n.src_zones, n.dst_zones = "static", [b], [a]
            n.orig_src, n.orig_dst, n.external, n.mapped = [dr or ANY], [ext], ext, real
            n.ext_v4, n.mapped_v4 = rng, self.v4(real) or []
            n.src_filter = [dr] if dr and dr != ANY else []
            if sm:
                # the first service object holds the real source port, the second the mapped one
                p1, _, real_p = dports(sm)
                _, _, map_p = dports(sr)
                if p1 is not None and real_p:
                    n.port_forward, n.proto, n.mapped_ports, n.ext_ports = True, p1, real_p, map_p or real_p
                    n.orig_service = [self.service([p1], {6: "tcp", 17: "udp"}.get(p1, str(p1)), None, sorted(map_p or real_p))]
            if "unidirectional" in t:
                n.kind, n.extra["unidirectional"] = "snat", True
                n.src_zones, n.dst_zones, n.orig_src, n.orig_dst = [a], [b], [real], [dm or ANY]
        else:
            n.kind, n.src_zones, n.dst_zones, n.orig_src, n.orig_dst = "snat", [a], [b], [real], [dm or ANY]
            n.orig_service = [sm] if sm else [ANY]
            n.extra["identity"] = not dyn
        return n

    # ------------------------------------------------------------------ management plane
    def management(self) -> None:
        cfg = self.cfg
        web = next((c.use() for c in self.cmds("http", "server", "enable")), None)
        port = int(web.toks[3]) if web and len(web.toks) > 3 and web.toks[3].isdigit() else 443
        used: set[str] = set()
        for proto, cs, p in (("ssh", self.by.get("ssh", []), 22), ("telnet", self.by.get("telnet", []), 23), ("https", self.by.get("http", []), port)):
            for c in cs:
                t = c.toks
                try:
                    if len(t) == 4 and (t[1][0].isdigit() or t[1] in self.alias) and t[3] in self.ifs:
                        src, itf = self.lit(t[1], t[2]), t[3]
                    elif len(t) == 3 and ":" in t[1] and t[2] in self.ifs:
                        src, itf = t[1], t[2]
                    else:
                        continue
                    c.use()
                    if proto == "https" and not web:
                        continue
                    used.add(proto)
                    cfg.mgmt_access.append(MgmtAccess(interface=itf, protocol=proto, port=p, sources=[src], ref=c.own))
                except ValueError as e:
                    c.state = "error"
                    self.issue("invalid_value", c, f"{c.text.strip()[:80]}: {e}")
        # answers to ping: allowed unless an icmp list for the interface exists (documented default)
        lists: dict[str, list[Cmd]] = defaultdict(list)
        for c in self.by.get("icmp", []):
            if c.toks[1] in ("permit", "deny") and c.toks[-1] in self.ifs:
                lists[c.toks[-1]].append(c.use())
        for i in cfg.interfaces:
            if not i.enabled or not (i.ips or i.extra.get("dynamic_ip")):
                continue
            hit = next((c for c in lists.get(i.name, []) if len(c.toks) < 6 or "echo" in c.toks or c.toks[2] == "any"), None)
            if i.name not in lists or hit and hit.toks[1] == "permit" and (hit.toks[2] in (ANY, "any4") or hit.toks[2:4] == ["0.0.0.0", "0.0.0.0"]) and not {"unreachable", "time-exceeded", "echo-reply"} & set(hit.toks):
                cfg.mgmt_access.append(MgmtAccess(interface=i.name, protocol="ping", sources=None, ref=hit.own if hit else i.ref))
        # who signs in, and how
        aaa: dict[str, list[str]] = {}
        for c in self.cmds("aaa", "authentication"):
            if len(c.toks) >= 5 and c.toks[3] == "console":
                aaa[c.toks[2]] = c.toks[4:]
                c.use()
        self.aaa = aaa
        shared = [n for n, on in (("http", bool(web)), ("telnet", "telnet" in used), ("enable", True), ("serial", True)) if on and n not in aaa]
        w = web if "http" in shared else None
        self.setting("mgmt.shared_login", shared, w, Origin.explicit if w else Origin.default)
        local = any(v[0] == "LOCAL" for v in aaa.values()) or not aaa
        fallback = any("LOCAL" in v[1:] for v in aaa.values())
        attrs = {c.toks[1]: c for c in self.by.get("username", []) if len(c.toks) == 3 and c.toks[2] == "attributes"}
        self.users: dict[str, dict] = {}
        for c in self.by.get("username", []):
            t = c.toks
            if len(t) < 3 or t[2] == "attributes":
                continue
            c.use()
            priv = int(t[t.index("privilege") + 1]) if "privilege" in t and t[t.index("privilege") + 1].isdigit() else 2
            at = attrs.get(t[1])
            kind = ""
            key = False
            for s in at.use().sub if at else []:
                if s.toks[0] == "service-type":
                    kind = s.toks[1]
                    s.use()
                elif s.toks[:2] == ["ssh", "authentication"]:
                    key = True
                    s.use()
            self.users[t[1]] = {"type": kind, "cmd": c}
            if "nopassword" in t:
                self.nopass = getattr(self, "nopass", [])
                self.nopass.append((t[1], c))
            if kind != "remote-access":
                cfg.admins.append(AdminAccount(name=t[1], profile=f"privilege {priv}", superuser=priv == 15, trusted_hosts_supported=False, ref=c.own,
                                               mfa=None if key or fallback and not local else False, remote_auth=not local))
        np = getattr(self, "nopass", [])
        self.setting("mgmt.no_password_accounts", [n for n, _ in np], np[0][1] if np else None, Origin.explicit if np else Origin.default)
        self.factory()
        self.hardening(used, web)
        self.snmp()

    def factory(self) -> None:
        """Hashes of the empty password and of "cisco", which the appliance uses until somebody changes them."""
        hit: list[tuple[str, Cmd]] = []
        seen = False
        for head, i, name in (("enable", 2, "login_enable"), ("passwd", 1, "login_telnet")):
            for c in self.by.get(head, []):
                if len(c.toks) > i and (head == "passwd" or c.toks[1] == "password"):
                    c.use()
                    if set(c.toks[i]) != {"*"}:
                        seen = True
                        if c.toks[i] in facts.FACTORY_HASHES:
                            hit.append((name, c))
        if seen:
            self.setting("mgmt.factory_password", [n for n, _ in hit], hit[0][1] if hit else None)

    def hardening(self, used: set[str], web: Cmd | None) -> None:
        v = self.version
        pol = {c.toks[1]: c for c in self.by.get("password-policy", []) if len(c.toks) > 2}
        for c in pol.values():
            if c.toks[1].startswith("minimum") or c.toks[1] == "lifetime":
                c.use()
        ml = pol.get("minimum-length")
        if not v or v >= (9, 1, 2) or pol:
            self.setting("mgmt.password_policy", "enable" if pol else "disable", ml or next(iter(pol.values()), None))
            self.setting("mgmt.password_min_length", int(ml.toks[2]) if ml else 3, ml)
        lock = next((c.use() for c in self.cmds("aaa", "local", "authentication", "attempts", "max-fail")), None)
        self.setting("mgmt.lockout_threshold", int(lock.toks[5]) if lock else 0, lock)
        if lock and v >= (9, 17):
            self.setting("mgmt.lockout_seconds", 600)
        idle: list[tuple[int, str, Cmd | None]] = []
        for name, head, dflt, on in (("SSH", ("ssh", "timeout"), 5, "ssh" in used), ("Telnet", ("telnet", "timeout"), 5, "telnet" in used), ("ASDM", ("http", "server", "idle-timeout"), 20, bool(web))):
            c = next((x.use() for x in self.cmds(*head)), None)
            if on:
                idle.append((int(c.toks[-1]) if c and c.toks[-1].isdigit() else dflt, name, c))
        con = next((x.use() for x in self.cmds("console", "timeout")), None)
        self.setting("mgmt.console_timeout_min", int(con.toks[2]) if con else 0, con)
        if idle:
            val, name, c = max(idle, key=lambda x: x[0])
            self.setting("mgmt.idle_timeout_min", val, c)
            self.setting("mgmt.idle_timeout_service", name, c)
        # SSH protocol version: both versions were the default before 9.9(1)
        ver = next((c.use() for c in self.cmds("ssh", "version")), None)
        if ver:
            self.setting("mgmt.ssh_v1", "1" in ver.toks[2:], ver)
        elif v:
            self.setting("mgmt.ssh_v1", v < (9, 9), None)
        weak: list[tuple[str, Cmd | None]] = []
        strong: list[Cmd] = []
        for c in self.cmds("ssh", "cipher") + self.cmds("ssl", "cipher") + self.cmds("ssl", "encryption") + self.cmds("ssh", "key-exchange"):
            txt = c.text.strip().lower()
            c.use()
            if re.search(r"\b(?:low|all)\b(?!\S)", txt) and "cipher" in txt or re.search(r"(?<![a-z])(?:rc4|3?des|des-cbc3?|null|md5)(?![a-z])|3des|dh-group1-", txt):
                weak.append((c.text.strip()[:100], c))
            elif re.search(r"\b(?:fips|high)\b|dh-group14|curve25519|ecdh", txt):
                strong.append(c)
        if "ssh" in used and v and v < (9, 12) and not self.cmds("ssh", "key-exchange", "group"):
            weak.append(("ssh key-exchange group dh-group1-sha1", None))
        if weak:
            self.setting("mgmt.strong_crypto", False, weak[0][1])
            self.setting("mgmt.weak_crypto_items", [x for x, _ in weak], weak[0][1])
        elif strong:
            self.setting("mgmt.strong_crypto", True, strong[0])
        tls = next((c.use() for c in self.cmds("ssl", "server-version")), None)
        if tls:
            order = ["sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"]
            w = {"any": "sslv3", "sslv3-only": "sslv3", "tlsv1-only": "tlsv1"}.get(tls.toks[2], tls.toks[2])
            if w in order:
                self.setting("mgmt.tls_versions", " ".join(order[order.index(w):] if not tls.toks[2].endswith("-only") else [w]), tls)
        ban = [c.use() for c in self.by.get("banner", []) if len(c.toks) > 2 and c.toks[1] in ("login", "motd", "exec", "asdm")]
        self.setting("mgmt.login_banner", "enable" if ban else "disable", ban[0] if ban else None)
        ntp = [c.use() for c in self.cmds("ntp", "server")]
        self.setting("sys.ntp", bool(ntp), ntp[0] if ntp else None)
        self.setting("sys.ntp_servers", [c.toks[2] for c in ntp if len(c.toks) > 2], ntp[0] if ntp else None)
        off = self.negated("threat-detection", "basic-threat")
        for c in self.cmds("threat-detection", "basic-threat"):
            c.use()
        self.setting("sys.basic_threat_detection", not off, off or next(iter(self.cmds("threat-detection", "basic-threat")), None))

    def snmp(self) -> None:
        hosts: dict[str, list[tuple[str, Cmd]]] = defaultdict(list)
        weak = False
        for c in self.by.get("snmp-server", []):
            t = c.toks
            if t[1] == "community" and len(t) > 2:
                weak |= t[-1].lower() in _WEAK_COMMUNITY
                c.use()
            elif t[1] == "host" and len(t) > 3:
                c.use()
                v = t[t.index("version") + 1] if "version" in t else "1"
                if "community" in t:
                    weak |= t[t.index("community") + 1].lower() in _WEAK_COMMUNITY
                hosts["v" + v].append((t[3], c))
            elif t[1] in ("location", "contact"):
                c.state = "irrelevant"
        for c in self.by.get("no", []):
            if c.toks[1:2] == ["snmp-server"] and c.toks[-1] in ("location", "contact"):
                c.state = "irrelevant"
        for ver in ("v1", "v2c"):
            if hosts.get(ver):
                self.cfg.snmp.append(SnmpAccess(name=f"SNMP{ver}", version=ver, hosts=[h for h, _ in hosts[ver]], community=True, weak_name=weak, ref=hosts[ver][0][1].own))
        level = {}
        for c in self.cmds("snmp-server", "group"):
            if len(c.toks) >= 5:
                level[c.toks[2]] = c.toks[4]
                c.use()
        for c in self.cmds("snmp-server", "user"):
            if len(c.toks) >= 4:
                c.use()
                self.cfg.snmp.append(SnmpAccess(name=c.toks[2], version="v3", hosts=[h for h, _ in hosts.get("v3", [])], ref=c.own,
                                                security={"priv": "auth-priv", "auth": "auth-no-priv", "noauth": "no-auth-no-priv"}.get(level.get(c.toks[3], ""), "")))

    # ------------------------------------------------------------------ logging
    def logging(self) -> None:
        on = next((c.use() for c in self.cmds("logging", "enable")), None)
        ts = next((c.use() for c in self.cmds("logging", "timestamp")), None)
        self.setting("log.timestamp", bool(ts), ts)
        self.setting("log.enabled", bool(on), on)
        trap = next((c.use() for c in self.cmds("logging", "trap")), None)
        lvl = None
        if trap and len(trap.toks) > 2:
            lvl = facts.LEVELS.get(trap.toks[2], int(trap.toks[2]) if trap.toks[2].isdigit() else None)
        for c in self.cmds("logging", "host"):
            t = c.toks
            if len(t) < 4:
                continue
            c.use()
            p = next((x.split("/")[0] for x in t[4:] if x.split("/")[0] in ("tcp", "udp", "6", "17")), "udp")
            tr = "tls" if "secure" in t else {"6": "tcp", "17": "udp"}.get(p, p)
            self.cfg.log_targets.append(LogTarget(kind="syslog", address=t[3], enabled=bool(on and trap), transport=tr, ref=c.own))
        if trap and lvl is not None:
            self.setting("log.level", lvl, trap)
        elif trap:
            self.issue("log_list", trap, trap.toks[2] if len(trap.toks) > 2 else "", "info")
        buf = next((c.use() for c in self.cmds("logging", "buffered")), None)
        if buf and len(buf.toks) > 2 and lvl is None and buf.toks[2] in facts.LEVELS and not trap:
            self.setting("log.level", facts.LEVELS[buf.toks[2]], buf)
        muted: dict[int, Cmd] = {}
        for c in self.by.get("no", []):
            if c.toks[1:3] == ["logging", "message"] and len(c.toks) > 3 and c.toks[3].isdigit():
                muted[int(c.toks[3])] = c.use()
        for name, ids in facts.EVENT_MESSAGES.items():
            hit = [n for n in sorted(ids) if n in muted]
            self.setting(f"log.event.{name}", "disable" if hit else "enable", muted[hit[0]] if hit else None)
        gaps = self.no_final_deny
        self.setting("log.implicit_deny", not gaps, gaps[0][1] if gaps else None, Origin.default)
        self.setting("log.implicit_deny_lists", sorted({n for n, _ in gaps}), gaps[0][1] if gaps else None, Origin.default)

    # ------------------------------------------------------------------ VPN
    def vpn(self) -> None:
        cfg = self.cfg
        life = next((c.use() for c in self.cmds("crypto", "ipsec", "security-association", "lifetime", "seconds")), None)
        glife = Setting(value=int(life.toks[5]) if life else 28800, origin=Origin.explicit if life else Origin.default, ref=life.own if life else None)
        sets: dict[str, list[Proposal]] = {}
        for c in self.cmds("crypto", "ipsec", "ikev1", "transform-set") + self.cmds("crypto", "ipsec", "transform-set"):
            t = c.toks[4:] if c.toks[2] == "ikev1" else c.toks[3:]
            c.use()
            if len(t) > 1 and t[1] != "mode":
                w = [x.removeprefix("esp-").removesuffix("-hmac") for x in t[1:]]
                enc = next((x for x in w if x in facts.ENC), "")
                h = next((facts.HASH.get(x, x) for x in w if x in ("md5", "sha", "none")), "none")
                sets[t[0]] = [Proposal(encryption=facts.ENC.get(enc, enc), hash=h)]
        for c in self.cmds("crypto", "ipsec", "ikev2", "ipsec-proposal"):
            c.use()
            enc, hsh = [], []
            for s in c.sub:
                if s.toks[:2] == ["protocol", "esp"] and len(s.toks) > 3:
                    (enc if s.toks[2] == "encryption" else hsh).extend(s.toks[3:])
                    s.use()
            sets[c.toks[4]] = [Proposal(encryption=facts.ENC.get(e, e), hash="" if "gcm" in e else facts.HASH.get(h, h)) for e in enc for h in (hsh or [""])]
        ike: dict[int, list[str]] = {1: [], 2: []}
        where: dict[int, Cmd] = {}
        for ver, heads in ((1, (("crypto", "ikev1", "enable"), ("crypto", "isakmp", "enable"))), (2, (("crypto", "ikev2", "enable"),))):
            for h in heads:
                for c in self.cmds(*h):
                    ike[ver].append(c.toks[3])
                    where.setdefault(ver, c.use())
        am = next((c.use() for c in self.cmds("crypto", "ikev1", "am-disable") + self.cmds("crypto", "isakmp", "am-disable")), None)
        auth1 = "psk"
        for ver, heads in ((1, (("crypto", "ikev1", "policy"), ("crypto", "isakmp", "policy"))), (2, (("crypto", "ikev2", "policy"),))):
            for h in heads:
                for c in self.cmds(*h):
                    c.use()
                    t = VpnTunnel(name=f"IKEv{ver} policy {c.toks[3]}", phase=1, interface=", ".join(ike[ver]), ref=c.ref, extra={"policy": True})
                    enc, hsh = [], []
                    t.lifetime = Setting(value=86400, origin=Origin.default)
                    for s in c.sub:
                        k, v = s.toks[0], s.toks[1:]
                        if k == "encryption":
                            enc = v
                        elif k in ("hash", "integrity"):
                            hsh = v
                        elif k == "group":
                            t.dh_groups, t.dh_known = [int(x) for x in v if x.isdigit()], True
                        elif k == "lifetime":
                            n = next((x for x in v if x.isdigit()), None)
                            if n:
                                t.lifetime = Setting(value=int(n), origin=Origin.explicit, ref=s.own)
                        elif k == "authentication" and v:
                            t.auth = Setting(value="psk" if v[0] == "pre-share" else "certificate", origin=Origin.explicit, ref=s.own)
                            auth1 = t.auth.value if ver == 1 else auth1
                        elif k == "prf":
                            pass
                        else:
                            continue
                        s.use()
                    t.proposals = [Proposal(encryption=facts.ENC.get(e, e), hash="" if "gcm" in e else facts.HASH.get(x, x)) for e in enc for x in (hsh or [""])]
                    if ike[ver]:                                   # a policy without an enabled interface is not in use
                        cfg.tunnels.append(t)
        if ike[1]:
            c = where[1]
            cfg.tunnels.append(VpnTunnel(name="IKEv1", phase=1, interface=", ".join(ike[1]), ref=c.own, extra={"negotiation_only": True}, ike_version=Setting(value=1, origin=Origin.explicit, ref=c.own),
                                         aggressive=Setting(value=not am, origin=Origin.explicit if am else Origin.default, ref=(am or c).own), auth=Setting(value=auth1, origin=Origin.default)))
        self.crypto_maps(sets, glife)
        self.remote_access()

    def crypto_maps(self, sets: dict[str, list[Proposal]], glife: Setting) -> None:
        bound = {c.toks[2]: c.toks[4] for c in self.cmds("crypto", "map") if len(c.toks) > 4 and c.toks[3] == "interface" and c.use()}
        entries: dict[tuple[str, str, str], list[Cmd]] = defaultdict(list)
        dyn: dict[str, str] = {}
        for c in self.cmds("crypto", "map") + self.cmds("crypto", "dynamic-map"):
            t = c.toks
            if len(t) > 4 and t[3].isdigit():
                if t[4:6] == ["ipsec-isakmp", "dynamic"] and len(t) > 6:
                    dyn[t[6]] = t[2]
                    c.use()
                else:
                    entries[t[1], t[2], t[3]].append(c)
        for (kind, name, seq), cs in entries.items():
            parent = dyn.get(name, "") if kind == "dynamic-map" else name
            t = VpnTunnel(name=f"{name} {seq}", phase=2, interface=bound.get(parent, ""), dialup=kind == "dynamic-map", ref=SourceRef(start=cs[0].line, end=cs[-1].line if cs[-1].line - cs[0].line < 40 else cs[0].line, path=f"crypto {kind} {name} {seq}"),
                          pfs=Setting(value=False, origin=Origin.default), lifetime=glife, dh_known=True)
            for c in cs:
                w = c.toks[4:]
                if w[0] == "set" and len(w) > 1:
                    if w[1] == "peer":
                        t.peer = " ".join(w[2:])
                    elif w[1] == "pfs":
                        g = int(w[2].removeprefix("group")) if len(w) > 2 and w[2].removeprefix("group").isdigit() else None
                        t.pfs = Setting(value=True, origin=Origin.explicit, ref=c.own)
                        t.dh_groups, t.dh_known = ([g], True) if g else ([], False)
                    elif w[1:3] in (["ikev1", "transform-set"], ["ikev2", "ipsec-proposal"]) or w[1] == "transform-set":
                        for x in w[3:] if w[1] != "transform-set" else w[2:]:
                            if x in sets:
                                t.proposals += sets[x]
                            else:
                                self.issue("missing_reference", c, x)
                    elif w[1:4] == ["security-association", "lifetime", "seconds"] and w[4].isdigit():
                        t.lifetime = Setting(value=int(w[4]), origin=Origin.explicit, ref=c.own)
                    elif w[1:4] == ["ikev1", "phase1-mode", "aggressive"]:
                        t.extra["initiates_aggressive"] = True
                    elif w[1] in ("security-association", "reverse-route", "nat-t-disable", "trustpoint", "connection-type"):
                        continue
                elif w[:2] == ["match", "address"]:
                    t.extra["acl"] = w[2]
                else:
                    continue
                c.use()
            if t.interface:
                self.cfg.tunnels.append(t)
        for c in self.cmds("crypto", "ipsec", "profile"):
            itf = next((i for i in self.cfg.interfaces if i.enabled and i.extra.get("protection") == c.toks[3]), None)
            c.use()
            t = VpnTunnel(name=c.toks[3], phase=2, interface=itf.name if itf else "", ref=c.ref, pfs=Setting(value=False, origin=Origin.default), lifetime=glife, dh_known=True)
            for s in c.sub:
                w = s.toks
                if w[:2] == ["set", "pfs"]:
                    g = int(w[2].removeprefix("group")) if len(w) > 2 else None
                    t.pfs, t.dh_groups, t.dh_known = Setting(value=True, origin=Origin.explicit, ref=s.own), [g] if g else [], bool(g)
                elif w[0] == "set" and w[1:3] in (["ikev1", "transform-set"], ["ikev2", "ipsec-proposal"]):
                    t.proposals += [p for x in w[3:] for p in sets.get(x, [])]
                else:
                    continue
                s.use()
            if itf:
                self.cfg.tunnels.append(t)

    def remote_access(self) -> None:
        cfg = self.cfg
        gp: dict[str, dict] = {}
        for c in self.by.get("group-policy", []):
            g = gp.setdefault(c.toks[1], {"split": None, "line": c.line, "end": c.line, "filter": None, "explicit": False})
            c.use()
            if c.toks[-1] == "attributes":
                g["line"], g["end"] = c.line, c.last
                for s in c.sub:
                    if s.toks[0] == "split-tunnel-policy":
                        g["split"], g["explicit"] = s.toks[1] != "tunnelall", True
                        s.use()
                    elif s.toks[0] == "vpn-filter" and len(s.toks) > 1:
                        g["filter"] = s.toks[-1] if s.toks[1] == "value" else ""
                        s.use()
        base = gp.get("DfltGrpPolicy", {"split": None, "filter": None, "explicit": False})
        for g in gp.values():                                      # attributes that are not set are inherited
            if g["split"] is None:
                g["split"], g["explicit"] = bool(base["split"]), base["explicit"]
            if g["filter"] is None:
                g["filter"] = base["filter"]
        tg: dict[str, dict] = {}
        for c in self.by.get("tunnel-group", []):
            if len(c.toks) < 3:
                continue
            g = tg.setdefault(c.toks[1], {"type": "", "auth": "aaa", "server": "LOCAL", "second": False, "psk": None, "ref": c, "policy": "DfltGrpPolicy"})
            c.use()
            if c.toks[2] == "type":
                g["type"] = c.toks[3]
            for s in c.sub:
                w = s.toks
                if w[0] == "authentication-server-group":
                    g["server"] = next((x for x in w[1:] if not x.startswith("(")), "LOCAL")
                elif w[0] == "secondary-authentication-server-group":
                    g["second"] = True
                elif w[0] == "authentication":
                    g["auth"] = " ".join(w[1:])
                elif w[0] == "default-group-policy":
                    g["policy"] = w[1]
                elif w[:2] == ["ikev1", "pre-shared-key"] or w[0] == "pre-shared-key" or w[:2] in (["ikev2", "local-authentication"], ["ikev2", "remote-authentication"]):
                    if w[0] != "ikev2":
                        g["psk"] = s
                else:
                    continue
                s.use()
        ikev1 = any(t.name == "IKEv1" for t in cfg.tunnels)
        for n, g in tg.items():
            if g["type"] in ("remote-access", "ipsec-ra") and g["psk"] and ikev1:
                cfg.tunnels.append(VpnTunnel(name=n, phase=1, dialup=True, ref=g["ref"].own, extra={"negotiation_only": True}, auth=Setting(value="psk", origin=Origin.explicit, ref=g["psk"].own),
                                             interface=next(t.interface for t in cfg.tunnels if t.name == "IKEv1")))
        web = next((c for c in self.by.get("webvpn", [])), None)
        ifs: list[str] = []
        client = False
        port = 443
        if web:
            web.use()
            for s in web.sub:
                if s.indent > 1:
                    continue
                if s.toks[0] == "enable" and len(s.toks) > 1:
                    ifs.append(s.toks[1])
                elif s.toks[:2] in (["anyconnect", "enable"], ["svc", "enable"]):
                    client = True
                elif s.toks[0] == "port" and s.toks[1].isdigit():
                    port = int(s.toks[1])
                else:
                    continue
                s.use()
        ra = {n: g for n, g in tg.items() if g["type"] in ("remote-access", "webvpn", "ipsec-ra", "")}
        any_vpn = bool(ifs or [t for t in cfg.tunnels if t.phase == 2])
        off = self.negated("sysopt", "connection", "permit-vpn")
        for c in self.cmds("sysopt", "connection", "permit-vpn"):
            c.use()
        if any_vpn:
            self.setting("vpn.bypass_acl", not off, off)
            names = set(gp) | {g["policy"] for g in tg.values()} - {""} or {"DfltGrpPolicy"}
            self.setting("vpn.unfiltered_policies", sorted(n for n in names if not (gp.get(n) or base)["filter"]))
        if not ifs:
            return
        selfsigned = {c.toks[3] for c in self.cmds("crypto", "ca", "trustpoint") if any(s.toks[:2] == ["enrollment", "self"] and s.use() for s in c.use().sub)}
        tp = [c.use() for c in self.cmds("ssl", "trust-point")]
        cert = next((c for c in tp if len(c.toks) == 3 or c.toks[3] in ifs or c.toks[3] == "domain"), None)
        users = [n for n, u in self.users.items() if u["type"] != "admin"]
        local = {n for n, g in ra.items() if g["server"] == "LOCAL" and not g["second"] and "certificate" not in g["auth"] and "saml" not in g["auth"]}
        if not ra:
            local = {"DefaultWEBVPNGroup"}
        tls = cfg.setting("mgmt.tls_versions")
        cfg.remote_access.append(RemoteAccessVpn(
            name="AnyConnect" if client else "WebVPN", interfaces=ifs, port=port, ref=web.ref, min_tls=Setting(value=str(tls.value).split()[0], origin=tls.origin, ref=tls.ref) if tls.known else Setting(),
            certificate=Setting(value="self-sign" if not cert or cert.toks[2] in selfsigned else cert.toks[2], origin=Origin.explicit if cert else Origin.default, ref=cert.own if cert else web.own),
            split_tunnel=[{"name": n, "enabled": g["split"], "origin": "explicit" if g["explicit"] else "default", "line": g["line"], "end": g["end"]} for n, g in gp.items()],
            extra={"local_users": users, "local_users_no_mfa": users if local else None, "groups": sorted(ra), "control_plane": self.control_plane}))

    # ------------------------------------------------------------------ failover
    def ha(self) -> None:
        on = next((c.use() for c in self.by.get("failover", []) if len(c.toks) == 1), None)
        off = next((c.use() for c in self.by.get("no", []) if c.toks[1:] == ["failover"]), None)
        cl = next((c for c in self.cmds("cluster", "group") if any(s.toks[0] == "enable" for s in c.sub)), None)
        if cl:
            self.cfg.ha = HaConfig(enabled=True, mode="cluster", ref=cl.ref)
            return
        if not on:
            self.cfg.ha = HaConfig(enabled=False, ref=off.own if off else None)
            return
        groups = [c.use() for c in self.cmds("failover", "group")]
        key = next((c.use() for h in (("failover", "ipsec", "pre-shared-key"), ("failover", "key")) for c in self.cmds(*h)), None)
        link = next((c.use() for c in self.cmds("failover", "link")), None)
        lan = next((c.use() for c in self.cmds("failover", "lan", "interface")), None)
        for c in self.cmds("failover", "lan", "unit") + self.cmds("failover", "interface", "ip"):
            c.use()
        no = {c.toks[2]: c.use() for c in self.by.get("no", []) if c.toks[1:2] == ["monitor-interface"] and len(c.toks) > 2}
        yes = {c.toks[1]: c.use() for c in self.by.get("monitor-interface", []) if len(c.toks) > 1}
        # physical interfaces are monitored by default, logical ones are not (Command Reference)
        mon = sorted(i.name for i in self.cfg.interfaces if i.enabled and i.name not in no and (i.kind == "physical" or i.name in yes))
        src = next(iter({**yes, **no}.values()), None)

        def s(value, c: Cmd | None) -> Setting:
            return Setting(value=value, origin=Origin.explicit if c else Origin.default, ref=c.own if c else None)
        self.cfg.ha = HaConfig(enabled=True, mode="active-active" if groups else "active-standby", ref=on.own, settings={
            "monitor": s(mon, src), "encryption": s("enable" if key else "disable", key), "authentication": s("enable" if key else "disable", key),
            "session-pickup": s("enable" if link else "disable", link), "interface": s(lan.toks[3] if lan and len(lan.toks) > 3 else "", lan)})

    # ------------------------------------------------------------------ references and coverage
    def generic_refs(self) -> None:
        known = set(self.nets) | set(self.netg) | set(self.svcs) | set(self.svcg)
        bound = {n for n, _ in self.bound}
        for c in self.top:
            h = c.toks[0]
            if h in ("object", "object-group") or h == "access-list" and c.toks[1] in bound:
                continue
            for x in (c, *c.sub):
                for w in x.toks[1:]:
                    if w in known:
                        self.refs[w].append(f"{h} {c.toks[1]}" if h == "access-list" else h)
        # access lists that only select traffic for another feature
        for n in self.acl_other:
            for c in self.acls[n]:
                if not c.state:
                    c.state = "other"

    def family(self, c: Cmd) -> str:
        t = c.toks[1:] if c.toks[0] == "no" and len(c.toks) > 1 else c.toks
        if t[0] in ("object", "object-group", "crypto", "aaa", "access-list", "ip", "ipv6", "logging", "snmp-server") and len(t) > 1:
            return " ".join(t[:2])
        return t[0]

    def report(self, st: dict[str, int]) -> ParseReport:
        rep = ParseReport(total_lines=len(self.lines), blank_or_comment=st["blank"], irrelevant=st["certificate"], issues=self.issues)
        fam: dict[str, dict] = {}
        for c in self.top:
            f = fam.setdefault(self.family(c), {"start": c.line, "n": 0, "used": 0, "irr": 0, "open": 0, "keys": {}})
            quiet = c.toks[0].split(":")[0] in facts.IRRELEVANT or " ".join(c.toks[:2]) in facts.IRRELEVANT
            for x in (c, *c.sub):
                state = x.state or ("irrelevant" if quiet else "")
                f["n"] += 1
                if state == "used":
                    f["used"] += 1
                elif state == "irrelevant":
                    f["irr"] += 1
                elif state == "error":
                    rep.errors += 1
                    f["used"] += 0
                    f["keys"]["(error) " + x.label(2)] = 1
                else:
                    f["open"] += 1
                    label = "(used by another feature)" if state == "other" else x.label(2 if x is not c else 3)
                    f["keys"][label] = 1
        for name, f in fam.items():
            rep.analyzed += f["used"]
            rep.irrelevant += f["irr"]
            if f["used"]:
                rep.not_evaluated += f["open"]
                status = "partial" if f["keys"] else "analyzed"
            else:
                rep.unsupported += f["open"]
                status = "irrelevant" if not f["open"] and f["irr"] else "not_analyzed"
            rep.sections.append(SectionCoverage(path=name, start=f["start"], lines=f["n"], status=status, unread_keys=sorted(f["keys"])[:60] if status == "partial" else []))
        return rep
