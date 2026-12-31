import random

import pytest

from fwaudit.engine import inspect, parse
from fwaudit.parsers.base import ParseError, decode
from fwaudit.parsers.fortios.tree import build, tokenize

from .helpers import audit, conf, pol, sample


def test_identification_and_model():
    cfg, src, parser, found = parse(sample("fortios/branch-vulnerable.conf"))
    d = cfg.device
    assert (d.vendor, d.model, d.version, d.build, d.hostname) == ("fortios", "FGT60F", "7.0.12", "0523", "RUH-BR01-FW")
    assert found[0].confidence >= 95 and found[0].vendor == "fortios"
    assert len(cfg.rules) == 17 and len(cfg.nat_rules) == 5 and len(cfg.addresses) == 15
    r = next(x for x in cfg.rules if x.id == "3")
    assert (r.name, r.src_zones, r.dst, r.services, r.action, r.log, r.profiles) == ("Web-Publish", ["wan1"], ["VIP-WEB01"], ["HTTPS"], "allow", "all", {"ips": "monitor-only"})
    assert src.lines[r.ref.start - 1].strip() == "edit 3" and src.lines[r.ref.end - 1].strip() == "next"


def test_vdoms_are_separate():
    cfg, *_ = parse(sample("fortios/dc-multi-vdom.conf"))
    assert cfg.device.scopes == ["root", "CUST-A"]
    assert {r.scope for r in cfg.rules} == {"CUST-A"}
    assert {i.name: i.scope for i in cfg.interfaces}["port1"] == "CUST-A"


@pytest.mark.parametrize("text,want", [
    ('set a "x y" z', ["set", "a", "x y", "z"]), (r'set a "q\"uote"', ["set", "a", 'q"uote']), ('set a ""', ["set", "a", ""]), (r"set a b\ c", ["set", "a", "b c"]), ("set a 'x", ["set", "a", "'x"])])
def test_tokenizer(text, want):
    assert tokenize(text) == (want, True)


def test_multiline_value_and_append():
    root, issues, _ = build(['config system x', '  set text "line1', 'line2 with end', 'last"', '  set m "a"', '  append m "b"', 'end'])
    n = root.children[0]
    assert n.vals("text") == ["line1\nline2 with end\nlast"] and n.vals("m") == ["a", "b"] and not issues


def test_every_line_is_accounted_for():
    for name in ("branch-vulnerable", "hq-hardened", "dc-multi-vdom"):
        p = parse(sample(f"fortios/{name}.conf"))[0].parse
        assert p.blank_or_comment + p.structural + p.analyzed + p.not_evaluated + p.unsupported + p.irrelevant + p.errors == p.total_lines, name


def test_unknown_content_is_reported_not_ignored():
    raw = conf(pol(1), post="config firewall magic-feature\n    edit 1\n        set danger enable\n    next\nend\nthis is not a command\n")
    p = parse(raw)[0].parse
    assert next(s for s in p.sections if s.path == "firewall magic-feature").status == "not_analyzed"
    assert p.unsupported >= 1 and p.errors >= 1
    assert any(i.code == "unrecognized_line" and "this is not" in i.detail for i in p.issues)
    unread = parse(conf(pol(1, extra="set brand-new-option enable")))[0].parse
    assert any("brand-new-option" in k for s in unread.sections for k in s.unread_keys)


@pytest.mark.parametrize("raw,code", [
    (b"", "empty_file"), (b"  \n ", "empty_file"), (b"PK\x03\x04abc", "binary_file"), (b"\x7fELF" + b"\0" * 50, "binary_file"), (b"abc\x00def", "binary_file"), (b"hello world\nthis is text\n", "unknown_format"),
    (b"\xff\xfeA", "bad_encoding"), (b"x" * 300_000, "line_too_long"), (b"NGFW Version 7.2.0\ninterface GigabitEthernet0/0\n", "unsupported_vendor"), (b"set security policies from-zone a to-zone b policy x match source-address any\n", "unsupported_vendor")])
def test_unusable_files_are_refused_with_a_reason(raw, code):
    with pytest.raises(ParseError) as e:
        parse(raw)
    assert e.value.code == code


def test_recognised_but_unsupported_vendors():
    for text, vendor in ((b"# jan/01/2024 by RouterOS 7.12\n/ip firewall filter\nadd action=accept\n", "mikrotik"), (b'<Configuration APIVersion="2000.1"><FirewallRule/></Configuration>', "sophos"),
                         (b"access-list CSM_FW_ACL_ advanced permit ip any any\n: end\n", "cisco_ftd"), (b'{"rulebase": [{"type": "access-rule"}]}', "checkpoint"), (b"set version 21.4R3\nset security zones security-zone trust\n", "juniper_srx"),
                         (b'<config version="11.1.0" urldb="paloaltonetworks">\n<devices><entry name="localhost.localdomain"/></devices>\n</config>', "panos")):
        d = inspect(text)[0]
        assert d.vendor == vendor and not d.supported


def test_encoding_fallback_is_reported():
    s = decode(conf(pol(1, name="Büro")).replace("ü".encode(), b"\xfc"))
    assert s.encoding == "cp1252" and s.issues[0].code == "encoding_fallback"


def test_arabic_names_survive():
    r = audit(conf(pol(1, name="السماح للمستخدمين")))
    assert any(x.name == "السماح للمستخدمين" for x in r.config.rules)


@pytest.mark.parametrize("seed", range(8))
def test_damaged_files_never_crash(seed):
    """Truncated, shuffled and corrupted input gives a result or a ParseError, nothing else."""
    rng = random.Random(seed)
    base = sample("fortios/branch-vulnerable.conf")
    lines = base.split(b"\n")
    for _ in range(25):
        k = rng.randrange(5)
        if k == 0:
            raw = base[: rng.randrange(len(base))]
        elif k == 1:
            x = lines[:]
            for _ in range(20):
                del x[rng.randrange(len(x))]
            raw = b"\n".join(x)
        elif k == 2:
            x = lines[:]
            rng.shuffle(x)
            raw = b"\n".join(x)
        elif k == 3:
            b = bytearray(base)
            for _ in range(60):
                b[rng.randrange(len(b))] = rng.randrange(1, 256)
            raw = bytes(b)
        else:
            x = lines[:]
            for _ in range(10):
                x.insert(rng.randrange(len(x)), rng.choice([b"end", b"next", b'set a "', b"config a b", b"edit", b"edit 1", b"set", b"\\", b'"']))
            raw = b"\n".join(x)
        try:
            audit(raw)
        except ParseError:
            pass


def test_deep_nesting_is_bounded():
    raw = "config firewall policy\n  edit 1\n  next\nend\n" + "config a\n" * 5000
    cfg = parse(raw.encode())[0]
    assert any(i.code == "nesting_too_deep" for i in cfg.parse.issues)


def test_secrets_never_leave_the_engine():
    raw = sample("fortios/branch-vulnerable.conf")
    dump = audit(raw).model_dump_json()
    for secret in ("fakehashvalue", "fakepsk", "fakeencryptedvalue"):
        assert secret.encode() in raw and secret not in dump
    r = audit(conf(pol(1), post='config system snmp sysinfo\n    set status enable\nend\nconfig system snmp community\n    edit 1\n        set name "S3cretComm"\n    next\nend\nconfig vpn certificate local\n    edit "c"\n        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIabc\n-----END ENCRYPTED PRIVATE KEY-----"\n    next\nend'))
    assert "S3cretComm" not in r.model_dump_json(), "the community string is a credential"
    assert "MIIabc" not in r.model_dump_json()
