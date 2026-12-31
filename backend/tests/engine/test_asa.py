"""Cisco ASA: parser, vendor semantics, checks that exist only for this vendor, and command syntax."""
import hashlib
import json
import re
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from fwaudit import remediation
from fwaudit.engine import parse
from fwaudit.parsers.base import ParseError, decode, detect
from fwaudit.parsers.cisco_asa import facts

from .helpers import audit, hits, sample

BASE = """ASA Version {ver}
hostname FW
{pre}
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.240
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 ip address 192.168.5.1 255.255.255.0
{obj}
{acl}
{bind}
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
{post}
: end
"""
OBJ = """object network WEB
 host 192.168.5.10
object network WEB-PUB
 host 203.0.113.10
object network LAN
 subnet 10.1.0.0 255.255.255.0
object service S-8443
 service tcp destination eq 8443
object-group service WEBTCP tcp
 port-object eq www
 port-object range 8000 8010
object-group service MIX
 service-object udp destination eq domain
 service-object object S-8443
object-group network GRP
 network-object 10.5.0.0 255.255.0.0
 network-object host 10.6.0.1
 group-object GRP2
object-group network GRP2
 network-object object LAN
object-group protocol TU
 protocol-object tcp
 protocol-object udp"""


def cfg(*acl: str, pre="", obj=OBJ, bind="access-group A in interface outside", post="", ver="9.16(4)") -> bytes:
    return BASE.format(ver=ver, pre=pre, obj=obj, acl="\n".join(f"access-list A {x}" for x in acl), bind=bind, post=post).encode()


def views(raw: bytes):
    from fwaudit.analysis.base import AuditOptions, Context
    c, *_ = parse(raw)
    return Context(c, AuditOptions()).views


def show(svc) -> str:
    from fwaudit.analysis.base import Context
    return Context.fmt_svc(svc)


def ip(s: str) -> int:
    a, b, c, d = map(int, s.split("."))
    return a << 24 | b << 16 | c << 8 | d


# ------------------------------------------------------------------ parser
@pytest.mark.parametrize("ace,src,dst,svc", [
    ("extended permit tcp any host 192.168.5.10 eq https", ["any"], ["192.168.5.10/32"], "tcp/443"),
    ("extended permit tcp any object WEB range 100 200", ["any"], ["WEB"], "tcp/100-200"),
    ("extended permit tcp any object WEB neq 80", ["any"], ["WEB"], "tcp/0-79, 81-65535"),
    ("extended permit tcp any object WEB gt 1023", ["any"], ["WEB"], "tcp/1024-65535"),
    ("extended permit udp any object WEB lt 100", ["any"], ["WEB"], "udp/0-99"),
    ("extended permit tcp any object WEB object-group WEBTCP", ["any"], ["WEB"], "tcp/80, 8000-8010"),
    ("extended permit object-group MIX any object WEB", ["any"], ["WEB"], "tcp/8443; udp/53"),
    ("extended permit object S-8443 any object WEB", ["any"], ["WEB"], "tcp/8443"),
    ("extended permit object-group TU any object WEB eq 5000", ["any"], ["WEB"], "tcp/5000; udp/5000"),
    ("extended permit ip object-group GRP 10.9.0.0 255.255.0.0", ["GRP"], ["10.9.0.0/16"], "any"),
    ("extended permit icmp any any echo", ["any"], ["any"], "icmp type 8"),
    ("extended permit icmp any any", ["any"], ["any"], "icmp"),
    ("extended permit 47 any4 host 192.168.5.10", ["any4"], ["192.168.5.10/32"], "proto 47"),
    ("extended permit tcp 2001:db8::/32 any6 eq ssh", ["2001:db8::/32"], ["any6"], "tcp/22"),
    ("line 3 extended permit tcp any object WEB eq 443 log informational interval 60 inactive", ["any"], ["WEB"], "tcp/443"),
])
def test_access_list_entries(ace, src, dst, svc):
    v = views(cfg(ace))[0]
    assert (v.r.src, v.r.dst) == (src, dst)
    assert show(v.svc) == svc
    assert v.r.enabled == ("inactive" not in ace) and v.r.ref.start > 1


def test_source_port_is_not_taken_for_a_destination_port():
    v = views(cfg("extended permit udp any eq 53 object WEB"))[0]
    assert v.svc.get(17) == (((53, 53), (0, 65535)),)


def test_time_range_users_and_security_groups_are_conditions():
    r = views(cfg("extended permit tcp user CORP\\alice security-group name staff any object WEB eq 443 time-range T", pre="time-range T\n absolute end 18:00 31 March 2024"))[0].r
    assert r.users == ["user CORP\\alice"] and r.extra_match == {"security_group_src": ["name staff"]} and r.schedule == "T"


def test_names_and_shortened_any():
    v = views(cfg("extended permit tcp 0 0 host erp eq 22", pre="name 10.1.0.15 erp description x"))[0]
    assert v.src.v4 == ((0, 2**32 - 1),) and v.dst.v4 == ((ip("10.1.0.15"),) * 2,)


def test_nested_groups_resolve():
    v = views(cfg("extended permit ip object-group GRP any"))[0]
    assert v.src.v4 == ((ip("10.1.0.0"), ip("10.1.0.255")), (ip("10.5.0.0"), ip("10.5.255.255")), (ip("10.6.0.1"),) * 2)


def test_destination_zone_follows_connected_networks_and_routes():
    raw = cfg("extended permit ip any object WEB", "extended permit ip any 10.60.0.0 255.255.0.0", "extended permit ip any host 8.8.8.8", "extended permit ip any 10.0.0.0 255.0.0.0", "extended permit ip any any",
              post="route inside 10.60.0.0 255.255.0.0 10.1.0.9 1")
    assert [r.dst_zones for r in parse(raw)[0].rules] == [["dmz"], ["inside"], ["outside"], ["inside", "outside"], ["any"]]
    dyn = parse(cfg("extended permit ip any object WEB", "extended permit ip any host 8.8.8.8", post="router ospf 1\n network 10.0.0.0 255.0.0.0 area 0"))[0]
    assert [r.dst_zones for r in dyn.rules] == [["dmz"], ["any"]]                     # a learned route may be more specific


def test_nat_order_is_twice_object_after_auto():
    raw = cfg("extended permit ip any any", post="""nat (inside,outside) after-auto source dynamic any interface
nat (inside,outside) source static LAN LAN destination static WEB WEB
object network LAN
 nat (inside,outside) dynamic interface
object network WEB
 nat (dmz,outside) static 203.0.113.10 service tcp https 8443""")
    n = parse(raw)[0].nat_rules
    assert [(x.section, x.id, x.kind) for x in n] == [(1, "nat:1", "snat"), (2, "WEB", "dnat"), (2, "LAN", "snat"), (3, "nat:4", "snat")]
    w = n[1]
    assert (w.src_zones, w.dst_zones, w.ext_ports, w.mapped_ports, w.external, w.mapped) == (["outside"], ["dmz"], [(8443, 8443)], [(443, 443)], "203.0.113.10/32", "WEB")


def test_twice_nat_with_destination_and_service():
    raw = cfg("extended permit ip any any", post="""object service PUB
 service tcp destination eq 2222
object service SSHD
 service tcp destination eq ssh
nat (outside,dmz) source static any any destination static WEB-PUB WEB service PUB SSHD""")
    n = parse(raw)[0].nat_rules[0]
    assert (n.kind, n.src_zones, n.external, n.mapped, n.ext_ports, n.mapped_ports) == ("dnat", ["outside"], "WEB-PUB", "WEB", [(2222, 2222)], [(22, 22)])


@pytest.mark.parametrize("text", [
    "ASA Version 8.2(5)\ninterface Ethernet0/0\n nameif outside\n security-level 0\n",
    "ASA Version 9.1(1)\ninterface Ethernet0/0\n nameif outside\n security-level 0\nglobal (outside) 1 interface\n",
])
def test_old_syntax_is_refused(text):
    with pytest.raises(ParseError) as e:
        parse(text.encode())
    assert e.value.code == "unsupported_version"


def test_lost_indentation_is_refused():
    with pytest.raises(ParseError) as e:
        parse(re.sub(rb"(?m)^ +", b"", cfg("extended permit ip any any")))
    assert e.value.code == "lost_indentation"


def test_detection():
    d = detect(decode(sample("cisco_asa/hq-hardened.cfg")))
    assert d[0].vendor == "cisco_asa" and d[0].version == "9.20(2)10" and d[0].confidence >= 95
    ftd = b"NGFW Version 7.2.4\nhostname x\ninterface Ethernet1/1\n nameif outside\n security-level 0\naccess-list CSM_FW_ACL_ advanced permit ip any any\n"
    assert not any(x.vendor == "cisco_asa" for x in detect(decode(ftd)))


def test_nothing_is_ignored_silently():
    for s in ("branch-vulnerable", "hq-hardened"):
        p = parse(sample(f"cisco_asa/{s}.cfg"))[0].parse
        assert p.total_lines == p.blank_or_comment + p.structural + p.analyzed + p.not_evaluated + p.unsupported + p.irrelevant + p.errors
        assert {x.path for x in p.sections if x.status == "not_analyzed"} >= {"class-map", "policy-map", "service-policy"}


def test_damaged_entries_are_reported_and_prove_nothing():
    raw = cfg("extended permit tcp any object WEB eq nonsense", "extended deny tcp any host 999.1.1.1", "extended permit", "extended permit tcp any object WEB eq 443", "extended permit banana any any", "extended permit tcp any any eq 25 strange")
    c = parse(raw)[0]
    bad = [i for i in c.parse.issues if i.code == "invalid_rule"]
    assert len(bad) == 5 and all(i.line and i.level == "error" for i in bad) and c.parse.errors == 5
    assert [r.id for r in c.rules] == [f"A:{n}" for n in range(1, 7)]
    r = audit(raw)
    for f in r.findings:                                           # an unreadable entry may not hide a readable one
        assert not (f.check_id.startswith("REL_") and f.subject.id == "A:4"), f.check_id


@settings(max_examples=60, deadline=None)
@given(st.lists(st.sampled_from(["access-list A extended permit", " nameif x", "nat (a,b) source", "object network", "object-group service X tcp", " port-object eq", "crypto map M 1 set", "interface", "username", "aaa authentication", " ip address 1",
                                 "logging host x", "ssh", "http server", "route", "snmp-server host", "icmp permit", "tunnel-group", "group-policy", "webvpn", " enable", "time-range", " absolute end", "failover", "ssl cipher", "\x1b\ufffd",
                                 "crypto ikev1 policy 1", " group", " lifetime", "access-group A in interface x", "threat-detection", "no logging message", "banner login", "passwd", "enable password", "name 1", "monitor-interface", "sysopt"]),
                min_size=1, max_size=25))
def test_malformed_lines_never_crash(lines):
    raw = ("ASA Version 9.12(1)\ninterface e0\n nameif outside\n security-level 0\n" + "\n".join(lines)).encode()
    p = parse(raw, "cisco_asa")[0].parse
    assert p.total_lines == p.blank_or_comment + p.structural + p.analyzed + p.not_evaluated + p.unsupported + p.irrelevant + p.errors


# independent reading of an entry, compared with the parsed sets packet by packet
_NETS = {"any": (0, 32), "host 10.1.0.5": (ip("10.1.0.5"), 0), "10.1.0.0 255.255.255.0": (ip("10.1.0.0"), 8), "192.168.5.0 255.255.255.128": (ip("192.168.5.0"), 7)}
_PORTS = {"": lambda p: True, "eq https": lambda p: p == 443, "neq 80": lambda p: p != 80, "gt 1023": lambda p: p > 1023, "lt 1024": lambda p: p < 1024, "range 20 25": lambda p: 20 <= p <= 25}


@settings(max_examples=150, deadline=None)
@given(st.sampled_from(["tcp", "udp"]), st.sampled_from(sorted(_NETS)), st.sampled_from(sorted(_PORTS)), st.sampled_from(sorted(_NETS)), st.sampled_from(sorted(_PORTS)),
       st.sampled_from([ip("10.1.0.5"), ip("10.1.0.77"), ip("192.168.5.10"), ip("192.168.5.200"), ip("8.8.8.8")]), st.sampled_from([22, 80, 443, 1023, 1024, 5000]),
       st.sampled_from([ip("10.1.0.5"), ip("192.168.5.10"), ip("8.8.8.8")]), st.sampled_from([20, 25, 80, 443, 1024]), st.sampled_from([6, 17]))
def test_entry_matches_exactly_the_packets_it_describes(proto, s, sp, d, dp, si, spt, di, dpt, p):
    v = views(cfg(f"extended permit {proto} {s} {sp} {d} {dp}".replace("  ", " ").strip()))[0]

    def inside(net, addr):
        return addr >> _NETS[net][1] == _NETS[net][0] >> _NETS[net][1]
    want = {"tcp": 6, "udp": 17}[proto] == p and inside(s, si) and inside(d, di) and _PORTS[sp](spt) and _PORTS[dp](dpt)
    got = any(a <= si <= b for a, b in v.src.v4) and any(a <= di <= b for a, b in v.dst.v4) and any(a <= spt <= b and x <= dpt <= y for (a, b), (x, y) in v.svc.get(p) or ())
    assert got == want


def test_secrets_never_leave_the_parser():
    raw = """ASA Version 9.12(4)
enable password SECRET01 pbkdf2
passwd SECRET02 encrypted
username u password SECRET03 encrypted privilege 15
aaa-server R (inside) host 10.0.0.1
 key SECRET04
 ldap-login-password SECRET05
 radius-common-pw SECRET06
tunnel-group T ipsec-attributes
 ikev1 pre-shared-key SECRET07
 ikev2 remote-authentication pre-shared-key SECRET08
 ikev2 local-authentication pre-shared-key 0 SECRET09
snmp-server community SECRET10
snmp-server community 0 SECRET11
snmp-server host inside 10.0.0.2 community SECRET12 version 2c
snmp-server host inside 10.0.0.2 trap community 8 SECRET13
snmp-server user n G v3 encrypted auth sha256 SECRET14 priv aes 256 SECRET15
ntp authentication-key 1 md5 SECRET16
ntp authentication-key 2 sha256 SECRET27
failover key SECRET17
failover ipsec pre-shared-key SECRET18
interface e0
 nameif inside
 security-level 100
 ospf message-digest-key 1 md5 SECRET19
 ospf authentication-key SECRET20
router bgp 1
 neighbor 1.1.1.1 password SECRET21
crypto ca trustpoint T
 password SECRET22
vpdn username v password SECRET23
cluster group C
 key SECRET24
key config-key password-encryption SECRET25
crypto map M 1 set ikev1 transform-set X
key chain K
 key 1
  key-string SECRET26
""".encode()
    c, src, parser, _ = parse(raw)
    red = "\n".join(parser.redact(src.lines))
    assert not re.findall(r"SECRET\d\d", red)
    assert "pre-shared-key <redacted>" in red and "auth sha256 <redacted> priv aes 256 <redacted>" in red
    assert not re.findall(r"SECRET\d\d", c.model_dump_json())
    r = audit(raw)
    assert not re.findall(r"SECRET\d\d", r.model_dump_json())


def test_rule_identity_survives_inserted_lines_and_log_changes():
    a = parse(cfg("extended permit tcp any object WEB eq 443", "extended permit tcp any object WEB eq 25"))[0].rules
    b = parse(cfg("remark new", "extended permit tcp any object WEB eq 22", "extended permit tcp any object WEB eq 443 log", "extended permit tcp any object WEB eq 25 inactive"))[0].rules
    assert [r.key for r in a] == [r.key for r in b[1:]] and b[0].comment == "new"
    c = parse(cfg("extended permit ip any any", "extended permit ip any any"))[0].rules
    assert len({r.key for r in c}) == 2


# ------------------------------------------------------------------ vendor semantics and checks
def test_access_list_that_nothing_applies_is_not_a_policy():
    r = audit(cfg("extended permit ip any any", "extended permit tcp any any eq 23", bind=""))
    assert r.config.rules == [] and any(i.code == "acl_unused" and i.detail == "A" for i in r.config.parse.issues)
    assert hits(r, "RULE_ANY_ANY") == []


def test_interface_without_access_list_follows_security_levels():
    r = audit(cfg("extended deny ip any any log"))
    assert sorted(hits(r, "SEG_IMPLICIT_ALLOW")) == ["dmz", "inside"]
    f = next(f for f in r.findings if f.check_id == "SEG_IMPLICIT_ALLOW" and f.subject.id == "dmz")
    assert f.params["targets"] == "outside"
    glob = audit(cfg("extended deny ip any any log", bind="access-group A global"))       # a global list ends the default
    assert hits(glob, "SEG_IMPLICIT_ALLOW") == []


def test_same_security_traffic():
    two = "interface GigabitEthernet0/3\n nameif lab\n security-level 100\n ip address 10.7.0.1 255.255.255.0"
    off, on = (audit(cfg("extended deny ip any any log", pre=p + two)) for p in ("", "same-security-traffic permit inter-interface\n"))
    get = lambda r: next(f.params["targets"] for f in r.findings if f.check_id == "SEG_IMPLICIT_ALLOW" and f.subject.id == "lab")  # noqa: E731
    assert get(off) == "outside, dmz" and get(on) == "outside, inside, dmz"


NAT_WEB = "object network WEB\n nat (dmz,outside) static 203.0.113.10"


def test_rule_with_the_translated_address_never_matches():
    r = audit(cfg("extended deny tcp any host 203.0.113.10 eq 22", "extended permit tcp any object WEB", post=NAT_WEB))
    f = next(f for f in r.findings if f.check_id == "NAT_WRONG_ADDRESS")
    assert f.subject.id == "A:1" and f.params["deny"] and "object WEB" in f.remediation.commands
    ok = audit(cfg("extended deny tcp any object WEB eq 22", "extended permit tcp any object WEB eq 443", post=NAT_WEB))
    assert hits(ok, "NAT_WRONG_ADDRESS") == []
    other = audit(cfg("extended permit tcp any host 203.0.113.11 eq 22", post=NAT_WEB))           # no translation for this address
    assert hits(other, "NAT_WRONG_ADDRESS") == []


def test_nat_is_linked_through_the_real_address():
    r = audit(cfg("extended permit tcp any object WEB eq 3389", post=NAT_WEB))
    assert hits(r, "NAT_EXPOSED_ADMIN") == ["WEB"]
    r = audit(cfg("extended permit tcp any object WEB eq 3389", post="object network WEB\n nat (dmz,inside) static 203.0.113.10"))
    assert hits(r, "NAT_EXPOSED_ADMIN") == []                                         # the translation does not face the outside
    r = audit(cfg("extended permit ip any object WEB", post=NAT_WEB))
    assert hits(r, "NAT_FULL_HOST") == ["WEB"]
    r = audit(cfg("extended permit icmp any object WEB", post=NAT_WEB))                # ICMP alone exposes no service
    assert not any(f.check_id.startswith("NAT_") for f in r.findings) and hits(r, "RULE_EXT_TO_INTERNAL") == []


def test_deny_logging_follows_the_log_option():
    r = audit(cfg("extended deny tcp any any eq 23 log disable", "extended deny ip any any"))
    assert next(f.params["rules"] for f in r.findings if f.check_id == "RULE_DENY_NO_LOG") == "A:1"
    assert hits(r, "LOG_IMPLICIT_DENY") == [] and hits(r, "RULE_NO_LOG") == []
    r = audit(cfg("extended permit tcp any object WEB eq 443"))
    f = next(f for f in r.findings if f.check_id == "LOG_IMPLICIT_DENY")
    assert f.assurance == "potential" and f.params["lists"] == "A"


@pytest.mark.parametrize("post,check,n", [
    ("http server enable\nhttp 0.0.0.0 0.0.0.0 outside", "MGMT_EXPOSED", 1), ("http 0.0.0.0 0.0.0.0 outside", "MGMT_EXPOSED", 0), ("ssh 10.1.0.0 255.255.255.0 inside", "MGMT_EXPOSED", 0),
    ("http server enable\nhttp 10.1.0.0 255.255.255.0 inside", "MGMT_SHARED_LOGIN", 1),
    ("aaa authentication serial console LOCAL\naaa authentication enable console LOCAL\naaa authentication ssh console LOCAL", "MGMT_SHARED_LOGIN", 0),
    ("username a nopassword privilege 15", "MGMT_NO_PASSWORD", 1), ("username a password X encrypted privilege 15", "MGMT_NO_PASSWORD", 0),
    ("passwd 2KFQnbNIdI.2KYOU encrypted", "MGMT_FACTORY_PASSWORD", 1), ("enable password 8Ry2YjIyt7RRXU24 encrypted", "MGMT_FACTORY_PASSWORD", 1), ("passwd AAAAAAAAAAAAAAAA encrypted", "MGMT_FACTORY_PASSWORD", 0),
    ("logging enable\nlogging trap warnings\nlogging host inside 10.1.0.9 6/6514 secure", "LOG_LEVEL", 1), ("logging enable\nlogging trap informational\nlogging host inside 10.1.0.9 6/6514 secure", "LOG_LEVEL", 0),
    ("logging enable\nlogging trap informational\nlogging host inside 10.1.0.9", "LOG_PLAINTEXT", 1), ("logging trap informational\nlogging host inside 10.1.0.9", "LOG_NO_REMOTE", 1),
    ("no logging message 106023", "LOG_EVENTS_OFF", 1), ("no threat-detection basic-threat", "SYS_THREAT_DETECTION", 1), ("", "SYS_THREAT_DETECTION", 0),
    ("ip verify reverse-path interface outside", "SYS_ANTISPOOF", 0), ("", "SYS_ANTISPOOF", 1),
    ("icmp deny any outside", "MGMT_PING_WAN", 0), ("", "MGMT_PING_WAN", 1),
    ("ssl cipher tlsv1.2 low", "MGMT_WEAK_CRYPTO", 1), ("ssl cipher tlsv1.2 high", "MGMT_WEAK_CRYPTO", 0),
    ("failover\nfailover lan interface F GigabitEthernet0/3", "HA_INSECURE", 1), ("failover\nfailover ipsec pre-shared-key *****\nfailover link F GigabitEthernet0/3", "HA_INSECURE", 0),
    ("failover\nfailover link F GigabitEthernet0/3", "HA_NO_SESSION_SYNC", 0), ("failover", "HA_NO_SESSION_SYNC", 1), ("no failover", "HA_NONE", 1),
])
def test_management_logging_and_failover(post, check, n):
    assert len(hits(audit(cfg("extended permit tcp any object WEB eq 443", post=post)), check)) == n


VPN = """crypto ipsec ikev2 ipsec-proposal P
 protocol esp encryption aes-256
 protocol esp integrity sha-256
access-list V extended permit ip object LAN 10.80.0.0 255.255.0.0
crypto map M 10 match address V
crypto map M 10 set peer 198.51.100.5
crypto map M 10 set ikev2 ipsec-proposal P
crypto map M interface outside
crypto ikev2 policy 1
 encryption aes-256
 integrity sha256
 group 14
crypto ikev2 enable outside"""


def test_vpn():
    r = audit(cfg("extended permit tcp any object WEB eq 443", post=VPN))
    assert hits(r, "VPN_NO_PFS") == ["M 10"] and hits(r, "VPN_BYPASS_ACL") == ["device"]
    assert not any(hits(r, c) for c in ("VPN_WEAK_CRYPTO", "VPN_WEAK_DH", "VPN_IKEV1", "VPN_AGGRESSIVE"))
    r = audit(cfg("extended permit tcp any object WEB eq 443", post=VPN + "\nno sysopt connection permit-vpn\ncrypto map M 10 set pfs group19"))
    assert not hits(r, "VPN_BYPASS_ACL") and not hits(r, "VPN_NO_PFS")
    r = audit(cfg("extended permit tcp any object WEB eq 443", post=VPN + "\ngroup-policy DfltGrpPolicy attributes\n vpn-filter value F\ngroup-policy G internal\ngroup-policy G attributes\n vpn-filter none"))
    assert next(f.params["policies"] for f in r.findings if f.check_id == "VPN_BYPASS_ACL") == "G"     # inherited, unless set to none
    v1 = VPN + "\ncrypto ikev1 enable outside\ncrypto ikev1 policy 5\n authentication pre-share\n encryption 3des\n hash sha\n group 2"
    r = audit(cfg("extended permit tcp any object WEB eq 443", post=v1))
    assert hits(r, "VPN_IKEV1") == hits(r, "VPN_AGGRESSIVE") == ["IKEv1"] and hits(r, "VPN_WEAK_DH") == ["IKEv1 policy 5"]
    r = audit(cfg("extended permit tcp any object WEB eq 443", post=v1 + "\ncrypto ikev1 am-disable"))
    assert hits(r, "VPN_AGGRESSIVE") == []
    r = audit(cfg("extended permit tcp any object WEB eq 443", post=v1.replace("crypto ikev1 enable outside\n", "")))
    assert hits(r, "VPN_WEAK_DH") == []                                                # the policy is not in use


def test_missing_values_are_unknown_not_weak():
    r = audit(cfg("extended permit tcp any object WEB eq 443", ver="9.20(1)"))
    out = {o.check_id: o.status for o in r.outcomes}
    assert out["MGMT_WEAK_TLS"] == "not_assessable" and out["MGMT_FACTORY_PASSWORD"] == "not_assessable" and out["SYS_EOS"] == "not_assessable"
    assert out["RULE_NO_INSPECTION"] == "not_assessable" and out["MGMT_SSH_WEAK"] == "no_issue_found"


def test_factory_hashes_are_the_published_defaults():
    abc = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

    def pix(p: str) -> str:
        d, out = hashlib.md5(p.encode().ljust(16, b"\0")).digest(), ""
        for i in range(0, 16, 4):
            v = d[i] | d[i + 1] << 8 | d[i + 2] << 16
            for _ in range(4):
                out += abc[v & 63]
                v >>= 6
        return out
    assert {pix(""), pix("cisco")} == facts.FACTORY_HASHES


# ------------------------------------------------------------------ commands
SYNTAX = [re.compile(x["re"]) for x in json.loads((Path(remediation.__file__).parent / "asa_syntax.json").read_text())["lines"]]


def test_generated_commands_exist_in_the_command_reference():
    from fwaudit.remediation.cisco_asa import COMMANDS
    extra = cfg("extended permit ip any any", "extended deny tcp any object WEB eq 23", "remark temporary test", "extended permit tcp any object WEB eq 8080", "extended deny ip any any log disable", "extended deny tcp any host 203.0.113.10 eq 22",
                "extended permit tcp any object WEB eq 9999", pre="same-security-traffic permit inter-interface",
                post=NAT_WEB + "\nfailover\nssl cipher tlsv1 low\nssh cipher encryption low\nssh 0 0 outside\nnat (inside,outside) source dynamic any interface\nnat (inside,outside) source dynamic LAN interface\nlogging enable\nlogging trap errors\nlogging host inside 10.1.0.7\n" + VPN
                + "\ncrypto map M 10 set security-association lifetime seconds 99999\ncrypto ikev2 policy 2\n encryption 3des\n integrity md5\n group 2\nno monitor-interface outside\nno monitor-interface inside\nno monitor-interface dmz", ver="9.12(4)")
    more = cfg("extended permit ip any object WEB", "extended permit tcp any object WEB eq 443", "extended permit tcp any object WEB eq 443", "extended permit tcp any 10.1.0.0 255.255.255.0 eq 22", "extended permit tcp any host 10.1.0.9 eq 1433",
               "extended permit tcp any host 10.9.9.9 eq 443", "extended permit tcp any object LAN eq 8443", "extended permit tcp any any eq 443", bind="access-group A in interface outside\naccess-group B in interface inside\naccess-group C in interface dmz",
               pre="interface Management0/0\n management-only\n nameif mgmt\n security-level 100\n ip address 10.9.9.1 255.255.255.0\ninterface GigabitEthernet0/3\n nameif admin-net\n security-level 90\n ip address 10.8.8.1 255.255.255.0",
               post=NAT_WEB + """
access-list B extended permit tcp object LAN any eq 80
access-list B extended deny ip object LAN any
access-list B extended permit tcp object LAN any eq 25
access-list B extended deny tcp any host 10.77.0.1 eq 80
access-list B extended deny tcp any host 10.77.0.1 eq 8080
access-list B extended permit tcp any host 10.77.0.1 range 80 81
access-list B extended permit ip any host 10.77.0.2
access-list B extended permit tcp 10.4.0.0 255.255.255.128 host 10.77.0.3 eq 443
access-list B extended permit tcp 10.4.0.128 255.255.255.128 host 10.77.0.3 eq 443
access-list B extended permit tcp 10.4.0.0 255.255.255.0 host 10.77.0.3 eq 443
access-list B extended permit tcp 10.4.0.0 255.255.255.0 host 10.77.0.4 eq 443
access-list B extended permit tcp 10.4.0.0 255.255.255.0 host 10.77.0.4 eq 443
access-list B extended permit tcp any 10.8.8.0 255.255.255.0 eq 22
access-list B extended permit tcp host 10.1.0.5 host 10.88.0.3 eq 443
access-list B extended permit tcp any host 10.88.0.3 eq 443
access-list C extended permit ip object WEB object LAN
access-list C extended permit tcp any host 10.1.0.20 eq 3389""")
    done, bad = set(), []
    for raw in (sample("cisco_asa/branch-vulnerable.cfg"), extra, more):
        for f in audit(raw).findings:
            m = f.remediation
            assert (m.basis == "vendor") == bool(m.commands) and (f.check_id in COMMANDS or not m.commands)
            if m.commands:
                done.add(f.check_id)
                assert m.reference.startswith("https://www.cisco.com/")
            bad += [(f.check_id, ln) for part in (m.commands, m.verify, m.rollback) for ln in part.splitlines() if ln and not ln.startswith("!") and not any(rx.fullmatch(ln) for rx in SYNTAX)]
    assert bad == []
    assert set(COMMANDS) - done == set()                              # every command generator was exercised


def test_file_content_cannot_add_command_lines():
    raw = cfg("extended permit tcp any object WEB eq 443\rusername evil password x privilege 15", obj=OBJ + "\nobject network X\u2028no\n host 10.0.0.1")
    for f in audit(raw).findings:
        assert not re.search(r"(?m)^\s*username evil", f.remediation.commands + f.remediation.rollback)
