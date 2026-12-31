"""Positive and negative case for individual checks."""
import re
from pathlib import Path

import pytest

from fwaudit.catalog import CHECKS
from fwaudit.scoring import RiskPolicy

from .helpers import ADMIN_OK, SAMPLES, audit, conf, hits, pol, sample

IPS = "set utm-status enable\nset ips-sensor \"s\"\nset ssl-ssh-profile \"deep\""
VIP = """config firewall vip
    edit "v1"
        set extip 203.0.113.5
        set mappedip "{ip}"
        set extintf "wan1"
{pf}
    next
end"""
PF = "        set portforward enable\n        set extport {e}\n        set mappedport {m}"
HA = """config system ha
    set mode a-p
    set password ENC x
{x}
end"""


def grp(name, *m):
    return f'config firewall addrgrp\n    edit "{name}"\n        set member ' + " ".join(f'"{x}"' for x in m) + "\n    next\nend\n"


# (check, positive config, expected subject, negative config)
CASES = [
    ("SEG_DMZ_INTERNAL", conf(pol(1, "dmz", "lan", "web", "h1", "SSH")), "1", conf(pol(1, "dmz", "lan", "web", "h1", "MYSQL"))),
    ("SEG_DMZ_DATA", conf(pol(1, "dmz", "lan", "web", "h1", "MYSQL")), "1", conf(pol(1, "dmz", "lan", "web", "lan-net", "MYSQL"))),
    ("RULE_BROAD_ADDR", conf(pol(1, "lan", "dmz", "big", "web", "SSH")), "1", conf(pol(1, "lan", "dmz", "big", "web", "HTTPS"))),
    ("RULE_SVC_ANY", conf(pol(1, "wan1", "dmz", "all", "web", "ALL")), "1", conf(pol(1, "wan1", "dmz", "all", "web", "HTTPS"))),
    ("RULE_SRC_ANY", conf(pol(1, "lan", "dmz", "all", "web")), "1", conf(pol(1, "lan", "dmz", "lan-net", "web"))),
    ("RULE_DST_ANY", conf(pol(1, "lan", "dmz", "lan-net", "all")), "1", conf(pol(1, "lan", "wan1", "lan-net", "all"))),
    ("RULE_EXT_ADMIN", conf(pol(1, "wan1", "dmz", "all", "web", "SSH")), "1", conf(pol(1, "lan", "dmz", "h1", "web", "SSH"))),
    ("RULE_EXT_SENSITIVE", conf(pol(1, "wan1", "dmz", "all", "web", "MYSQL")), "1", conf(pol(1, "lan", "dmz", "h1", "web", "MYSQL"))),
    ("RULE_ICMP_INBOUND", conf(pol(1, "wan1", "dmz", "all", "web", "ALL_ICMP")), "1", conf(pol(1, "wan1", "dmz", "all", "web", "PING"))),
    ("RULE_NAME_MISMATCH", conf(pol(1, name="Block social media")), "1", conf(pol(1, name="Block social media", act="deny"))),
    ("RULE_NEGATED", conf(pol(1, extra="set srcaddr-negate enable")), "1", conf(pol(1))),
    ("RULE_CLEARTEXT", conf(pol(1, "lan", "dmz", "h1", "web", "TELNET")), "1", conf(pol(1, "lan", "dmz", "h1", "web", "SSH"))),
    ("RULE_NO_LOG", conf(pol(1, log="disable")), "1", conf(pol(1, log="all"))),
    ("RULE_DENY_VIP_BYPASS", conf(pol(1, "wan1", "any", "partner", "all", "ALL", "deny", extra="set match-vip disable"), pol(2, "wan1", "dmz", "all", "v1"), pre=VIP.format(ip="172.16.0.10", pf=PF.format(e=443, m=443))), "1",
     conf(pol(1, "wan1", "any", "partner", "all", "ALL", "deny"), pol(2, "wan1", "dmz", "all", "v1"), pre=VIP.format(ip="172.16.0.10", pf=PF.format(e=443, m=443)))),
    ("REL_ALLOW_SHADOWED", conf(pol(1, act="deny", s="lan-net"), pol(2, s="h1")), "2", conf(pol(1, act="deny", s="h2"), pol(2, s="h1"))),
    ("REL_REDUNDANT", conf(pol(1, s="lan-net"), pol(2, s="h1")), "2", conf(pol(1, s="h1"), pol(2, s="h2"))),
    ("REL_REDUNDANT_LATER", conf(pol(1, s="h1"), pol(2, s="lan-net")), "1", conf(pol(1, s="h1"), pol(2, s="h1", svc="SSH"), pol(3, s="h2"))),
    ("REL_SHADOWED_UNION", conf(pol(1, s="h1"), pol(2, s="h2"), pol(3, s="h1 h2")), "3", conf(pol(1, s="h1"), pol(3, s="h1 h2"))),
    ("REL_PARTIAL_BYPASS", conf(pol(1, s="lan-net", d="web", dst="dmz"), pol(2, s="h1", dst="dmz", act="deny", svc="ALL")), "2", conf(pol(2, s="h1", dst="dmz", act="deny", svc="ALL"), pol(3, s="lan-net", d="web", dst="dmz"))),
    ("REL_PARTIAL_ALLOW", conf(pol(1, s="h1 partner", d="web", dst="dmz", act="deny"), pol(2, s="lan-net", d="web", dst="dmz")), "2", conf(pol(1, s="h1", d="web", dst="dmz", act="deny"), pol(2, s="lan-net", d="web", dst="dmz"))),
    ("REL_NEVER_MATCH", conf(pol(1, s="none"), pre='config firewall address\n    edit "none"\n        set subnet 0.0.0.0 255.255.255.255\n    next\nend'), "1", conf(pol(1))),
    ("NAT_NO_PORT_RESTRICTION", conf(pol(1, "wan1", "dmz", "all", "v1", extra=IPS), pre=VIP.format(ip="172.16.0.10", pf="")), "v1", conf(pol(1, "wan1", "dmz", "all", "v1", extra=IPS), pre=VIP.format(ip="172.16.0.10", pf=PF.format(e=443, m=443)))),
    ("NAT_FIREWALL_SELF", conf(pol(1, "wan1", "lan", "all", "v1"), pre=VIP.format(ip="10.1.0.1", pf=PF.format(e=8443, m=443))), "v1", conf(pol(1, "wan1", "lan", "all", "v1"), pre=VIP.format(ip="10.1.0.10", pf=PF.format(e=8443, m=443)))),
    ("NAT_SHADOWED", conf(pol(1), pre="""config firewall central-snat-map
    edit 1
        set srcintf "lan"
        set dstintf "wan1"
        set orig-addr "lan-net"
        set dst-addr "all"
    next
    edit 2
        set srcintf "lan"
        set dstintf "wan1"
        set orig-addr "h1"
        set dst-addr "all"
    next
end"""), "2", conf(pol(1), pre="""config firewall central-snat-map
    edit 1
        set srcintf "lan"
        set dstintf "wan1"
        set orig-addr "h1"
        set dst-addr "all"
    next
    edit 2
        set srcintf "lan"
        set dstintf "wan1"
        set orig-addr "lan-net"
        set dst-addr "all"
    next
end""")),
    ("OBJ_NESTED", conf(pol(1, s="g5"), pre=grp("g1", "h1") + grp("g2", "g1") + grp("g3", "g2") + grp("g4", "g3") + grp("g5", "g4")), None, conf(pol(1, s="g3"), pre=grp("g1", "h1") + grp("g2", "g1") + grp("g3", "g2"))),
    ("OBJ_CYCLE", conf(pol(1, s="ga"), pre=grp("ga", "gb", "h1") + grp("gb", "ga")), None, conf(pol(1, s="ga"), pre=grp("ga", "h1"))),
    ("OBJ_UNRESOLVED", conf(pol(1, s="missing-object")), "missing-object", conf(pol(1))),
    ("OBJ_INVALID", conf(pol(1), pre='config firewall address\n    edit "bad"\n        set subnet 10.0.0.300 255.255.255.0\n    next\nend'), "bad", conf(pol(1))),
    ("OBJ_UNUSED_ADDR", conf(pol(1)), "address", conf(pol(1, s="lan-net h1 h2 web partner big fq"))),
    ("SEG_INTERNAL_ANY", conf(pol(1, "lan", "dmz", "h1", "web", "ALL")), "1", conf(pol(1, "lan", "dmz", "h1", "web", "HTTPS"))),
    ("SEG_UNCLASSIFIED", conf(pol(1, "portx", "wan1")), "zones", conf(pol(1))),
    ("VPN_PSK_DIALUP", conf(pol(1), post='config vpn ipsec phase1-interface\n    edit "d"\n        set type dynamic\n        set interface "wan1"\n        set ike-version 2\n        set proposal aes256-sha256\n        set psksecret ENC x\n    next\nend'), "d",
     conf(pol(1), post='config vpn ipsec phase1-interface\n    edit "d"\n        set type dynamic\n        set interface "wan1"\n        set ike-version 2\n        set authmethod signature\n        set proposal aes256-sha256\n    next\nend')),
    ("LOG_PLAINTEXT", conf(pol(1), post='config log syslogd setting\n    set status enable\n    set server "10.9.9.9"\nend'), "device", conf(pol(1), post='config log syslogd setting\n    set status enable\n    set server "10.9.9.9"\n    set mode reliable\n    set enc-algorithm high\nend')),
    ("HA_NO_MONITOR", conf(pol(1), post=HA.format(x='    set hbdev "a" 50 "b" 50')), "ha", conf(pol(1), post=HA.format(x='    set monitor "wan1"'))),
    ("HA_SINGLE_HEARTBEAT", conf(pol(1), post=HA.format(x='    set hbdev "a" 50')), "ha", conf(pol(1), post=HA.format(x='    set hbdev "a" 50 "b" 50'))),
    ("HA_INSECURE", conf(pol(1), post=HA.format(x="")), "ha", conf(pol(1), post=HA.format(x="    set encryption enable\n    set authentication enable"))),
    ("HA_NO_SESSION_SYNC", conf(pol(1), post=HA.format(x="")), "ha", conf(pol(1), post=HA.format(x="    set session-pickup enable"))),
    ("MGMT_EXPOSED", conf(pol(1), wan="        set allowaccess https"), "wan1", conf(pol(1), lan="        set allowaccess https")),
    ("MGMT_NO_MFA", conf(pol(1), admin=ADMIN_OK.replace("        set two-factor fortitoken\n", "")), "admins", conf(pol(1))),
    ("MGMT_IDLE_TIMEOUT", conf(pol(1), glob="    set admintimeout 60"), "device", conf(pol(1), glob="    set admintimeout 15")),
]


@pytest.mark.parametrize("check,pos,subject,neg", CASES, ids=[c[0] for c in CASES])
def test_positive_and_negative(check, pos, subject, neg):
    got = hits(audit(pos), check)
    assert got, "not detected"
    if subject:
        assert subject in got
    assert not hits(audit(neg), check), "false positive"


def test_no_check_is_without_a_test():
    here = Path(__file__).parent
    seen = "".join(p.read_text("utf-8") for p in [*here.glob("test_*.py"), *SAMPLES.rglob("*.expected.yaml")])
    assert not [k for k in CHECKS if not re.search(rf"\b{k}\b", seen)]


def test_database_access_from_a_whole_dmz_is_not_called_a_normal_design():
    r = audit(conf(pol(1, "dmz", "lan", "all", "h1", "MYSQL"), pol(2, "dmz", "lan", "web", "h1", "MYSQL SSH")))
    assert hits(r, "SEG_DMZ_INTERNAL") == ["1", "2"] and not hits(r, "SEG_DMZ_DATA")
    r = audit(conf(pol(1, "dmz", "lan", "web", "h1", "MYSQL")))
    assert next(f for f in r.findings if f.check_id == "SEG_DMZ_DATA").assurance == "potential"


def test_overlap_with_weaker_inspection():
    a, b = pol(1, s="h1", svc="HTTPS SSH"), pol(2, s="lan-net", svc="HTTPS", extra=IPS)
    assert hits(audit(conf(a, b)), "REL_OVERLAP_TREATMENT") == ["2"]
    assert not hits(audit(conf(b, a)), "REL_OVERLAP_TREATMENT")


def test_flat_network():
    raw = conf(pol(1)).decode()
    one = raw.replace('    edit "dmz"\n        set ip 172.16.0.1 255.255.255.0\n        set role dmz\n    next\n', "").replace('    edit "guest"\n        set ip 192.168.9.1 255.255.255.0\n    next\n', "") \
        .replace('    edit "mgmt"\n        set ip 10.9.9.1 255.255.255.0\n        set dedicated-to management\n    next\n', "")
    assert hits(audit(one.encode()), "SEG_FLAT") == ["lan"]
    assert not hits(audit(raw.encode()), "SEG_FLAT")


def test_opaque_objects_never_prove_shadowing():
    """An FQDN object could contain anything, so nothing is claimed about it."""
    r = audit(conf(pol(1, d="fq"), pol(2, d="web", dst="wan1")))
    assert not [f for f in r.findings if f.check_id.startswith("REL_")]
    # the reverse is provable: every address is inside "all"
    r = audit(conf(pol(1, d="all"), pol(2, d="fq")))
    assert hits(r, "REL_REDUNDANT") == ["2"]


def test_disabled_and_expired_rules_do_not_shadow():
    old = 'config firewall schedule onetime\n    edit "old"\n        set start 08:00 2020/01/01\n        set end 08:00 2020/01/02\n    next\nend'
    r = audit(conf(pol(1, extra="set status disable"), pol(2, extra='set schedule "old"'), pol(3), pre=old))
    assert not hits(r, "REL_DUPLICATE")
    assert hits(r, "RULE_SCHEDULE_EXPIRED") == ["2"]


def test_policy_does_not_shadow_vip_policy():
    """FortiOS: an 'all' destination does not match translated traffic, so the VIP rule below stays reachable."""
    r = audit(conf(pol(1, "wan1", "dmz", "all", "all", "HTTPS"), pol(2, "wan1", "dmz", "all", "v1"), pre=VIP.format(ip="172.16.0.10", pf=PF.format(e=443, m=443))))
    assert not [f for f in r.findings if f.check_id.startswith("REL_") and f.subject.id == "2"]


def test_nat_published_service_uses_mapped_port():
    """Port 443 outside, RDP inside: the policy names the mapped service."""
    r = audit(conf(pol(1, "wan1", "dmz", "all", "v1", "RDP"), pre=VIP.format(ip="172.16.0.10", pf=PF.format(e=443, m=3389))))
    f = next(x for x in r.findings if x.check_id == "NAT_EXPOSED_ADMIN")
    assert "RDP" in f.params["risky"] and f.params["moved"]
    assert not hits(r, "RULE_EXT_ADMIN"), "the same exposure must be reported once"


def test_central_nat_vip_applies_without_reference():
    pre = VIP.format(ip="172.16.0.10", pf=PF.format(e=443, m=3389)) + "\nconfig system settings\n    set central-nat enable\nend"
    assert hits(audit(conf(pol(1, "wan1", "dmz", "all", "web", "RDP"), pre=pre)), "NAT_EXPOSED_ADMIN") == ["v1"]


def test_local_in_policy_reduces_management_score():
    base = audit(conf(pol(1), wan="        set allowaccess https"))
    prot = audit(conf(pol(1), wan="        set allowaccess https", post='config firewall local-in-policy\n    edit 1\n        set intf "wan1"\n        set srcaddr "all"\n        set dstaddr "all"\n        set service "HTTPS"\n        set schedule "always"\n    next\nend'))
    a, b = (next(f for f in r.findings if f.check_id == "MGMT_EXPOSED") for r in (base, prot))
    assert b.score < a.score and b.assurance == "potential" and any(x["name"] == "mitigation" for x in b.factors)


def test_missing_information_is_not_reported_as_insecure():
    """A policy-only excerpt: nothing about management, VPN, logging or HA may be claimed."""
    raw = b'config firewall policy\n    edit 1\n        set srcintf "a"\n        set dstintf "b"\n        set action accept\n        set srcaddr "x"\n        set dstaddr "y"\n        set service "HTTPS"\n        set schedule "always"\n        set logtraffic all\n    next\nend\n'
    r = audit(raw)
    assert not [f for f in r.findings if f.category in ("management", "system", "vpn", "logging", "ha")]
    st = {o.check_id: o.status for o in r.outcomes}
    for c in ("MGMT_EXPOSED", "MGMT_NO_MFA", "MGMT_PASSWORD_POLICY", "LOG_NO_REMOTE", "HA_NONE", "SYS_EOS", "SEG_FLAT"):
        assert st[c] == "not_assessable", c


def test_truncated_file_makes_no_unused_claims():
    raw = sample("fortios/branch-vulnerable.conf")
    r = audit(raw[: raw.index(b"config log syslogd")] + b"config firewall addrgrp\n    edit \"x")
    assert not hits(r, "OBJ_UNUSED_ADDR") and not hits(r, "NAT_UNUSED")
    assert {o.check_id: o.status for o in r.outcomes}["OBJ_UNUSED_ADDR"] == "not_assessable"


def test_risk_policy_is_configurable():
    raw = sample("fortios/branch-vulnerable.conf")
    base = audit(raw)
    p = RiskPolicy(disabled_checks=["RULE_NO_NAME"], severity_overrides={"MGMT_BANNER": "high"}, broad_addresses=2**20, max_superusers=9)
    r = audit(raw, risk=p)
    assert not hits(r, "RULE_NO_NAME") and {o.check_id: o.status for o in r.outcomes}["RULE_NO_NAME"] == "disabled"
    assert next(f for f in r.findings if f.check_id == "MGMT_BANNER").severity == "high"
    assert not hits(r, "MGMT_SUPERUSERS") and hits(base, "MGMT_SUPERUSERS")
    crit = audit(raw, criticality="critical")
    a, b = (next(f for f in x.findings if f.check_id == "RULE_OUTBOUND_ANY") for x in (base, crit))
    assert a.score == b.score and a.severity == b.severity and b.business_score > a.business_score, "business risk is separate from technical severity"
    with pytest.raises(ValueError):
        audit(raw, risk=RiskPolicy(high_at=90))


def test_zone_override_changes_exposure():
    raw = conf(pol(1, "guest", "dmz", "h1", "web", "SSH"))
    assert not hits(audit(raw), "RULE_EXT_ADMIN")
    assert hits(audit(raw, zone_overrides={"guest": "external"}), "RULE_EXT_ADMIN") == ["1"]


def test_custom_rules():
    rule = {"id": "ORG-1", "severity": "high", "title_en": "No SMB between zones", "title_ar": "لا يسمح ببروتوكول SMB بين المناطق", "when": {"action": "allow", "service_overlaps": ["tcp/445"]}}
    raw = conf(pol(1, "lan", "dmz", "h1", "web", "SMB"), pol(2))
    f = [x for x in audit(raw, custom_rules=[rule]).findings if x.check_id == "CUSTOM"]
    assert [x.subject.id for x in f] == ["1"] and f[0].severity == "high" and f[0].custom["id"] == "ORG-1"
    with pytest.raises(ValueError):
        audit(raw, custom_rules=[rule | {"when": {"exec": "x"}}])


def test_same_input_gives_same_result():
    raw = sample("fortios/branch-vulnerable.conf")
    a, b = audit(raw), audit(raw)
    assert [f.model_dump() for f in a.findings] == [f.model_dump() for f in b.findings]
    assert len({f.fingerprint for f in a.findings}) == len(a.findings)


def test_only_an_unrestricted_deny_rule_replaces_the_final_deny_log():
    last = dict(src="any", dst="any", s="all", d="all", svc="ALL", act="deny")
    grp = 'config user group\n    edit "staff"\n        set member "u1"\n    next\nend'
    assert hits(audit(conf(pol(1), pre=grp)), "LOG_IMPLICIT_DENY")
    assert not hits(audit(conf(pol(1), pol(9, **last), pre=grp)), "LOG_IMPLICIT_DENY")
    assert hits(audit(conf(pol(1), pol(9, **last, extra='set groups "staff"'), pre=grp)), "LOG_IMPLICIT_DENY")      # logs only blocked traffic of this group
