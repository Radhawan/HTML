import json
import re
from pathlib import Path

import pytest

import fwaudit.remediation as rem
from fwaudit.catalog import CHECKS, CONTROLS, LANGS, TERMS, controls, placeholders, render, term

from .helpers import SAMPLES, audit, conf, pol, sample
from .test_checks import CASES

PARAMS = json.loads((Path(rem.__file__).parent / "fortios_params.json").read_text())["sections"]
AR = re.compile(r"[\u0600-\u06ff]")


@pytest.fixture(scope="module")
def findings():
    out = []
    for raw in [sample("fortios/branch-vulnerable.conf"), sample("fortios/dc-multi-vdom.conf")] + [c[1] for c in CASES]:
        out += audit(raw).findings
    return out


def test_texts_are_complete_in_both_languages(findings):
    for f in findings:
        for lg in LANGS:
            t = render(f.check_id, f.params, lg)
            for k in ("title", "what", "why", "attack", "business_impact", "recommendation", "steps", "expected", "verification", "operational_impact", "rollback"):
                assert t[k], (f.check_id, lg, k)
                txt = " ".join(t[k]) if isinstance(t[k], list) else t[k]
                assert not re.search(r"\{\w+[:?}]", txt), (f.check_id, lg, k, txt)
                if lg == "ar":
                    assert AR.search(txt), (f.check_id, k, txt)
                else:
                    assert not AR.search(re.sub("\u2068.*?\u2069", "", txt)), (f.check_id, k, txt)


def test_every_placeholder_is_supplied(findings):
    for f in findings:
        assert placeholders(f.check_id) <= set(f.params), (f.check_id, placeholders(f.check_id) - set(f.params))


def test_every_code_has_a_translation(findings):
    codes = {f.exposure for f in findings} | {x["reason"] for f in findings for x in f.factors}
    assert {c for c in codes if c and c not in TERMS} == set()
    r = audit(b'config firewall policy\n    edit 1\n    next\nend\n')
    assert {o.reason for o in r.outcomes if o.reason and o.reason not in TERMS} == set()
    assert term("critical", "ar") == "حرجة"


def test_control_mappings_are_real_and_explained():
    assert len(CONTROLS) > 100
    for c in CHECKS:
        for m in controls(c, "ar") + controls(c, "en"):
            assert m["url"].startswith("https://") and m["title"] and m["relevance"] and m["confidence"] in ("high", "medium")


def check_commands(text: str):
    """Every 'set' key must exist in the vendor reference for the section it is used in."""
    stack: list[str] = []
    for ln in text.splitlines():
        t = ln.split()
        if not t or t[0].startswith("#"):
            continue
        if t[0] == "config":
            stack.append(" ".join(t[1:]))
        elif t[0] == "end":
            if stack:
                stack.pop()
        elif t[0] in ("set", "unset"):
            sec = next(s for s in reversed(stack) if s in PARAMS) if any(s in PARAMS for s in stack) else None
            assert sec, f"unknown section {stack}: {ln}"
            assert t[1] in PARAMS[sec], f"{t[1]} is not a documented parameter of '{sec}'"
        else:
            assert t[0] in ("edit", "next", "delete", "move"), ln


def test_no_compliance_or_absolute_claims():
    """Findings describe risk. Whether an organisation complies with a framework cannot be read from a configuration."""
    claim = re.compile(r"non-?complian|complian\w* (?:requirement|framework)|audit framework|certified|fails? (?:most|the) |guarantee|fully secure|completely safe|متطلبات (?:ال)?امتثال|أطر (?:ال)?(?:امتثال|تدقيق)|مخالفة ل", re.I)
    bad = [(k, lg, f, x) for k, s in CHECKS.items() for lg in ("en", "ar") for f, v in s.text[lg].items() for x in (v if isinstance(v, list) else [v]) if claim.search(str(x))]
    assert not bad


def test_vendor_commands_use_documented_parameters_only(findings):
    n = 0
    for f in findings:
        r = f.remediation
        if r.basis == "vendor":
            n += 1
            check_commands(r.commands)
            check_commands(r.rollback)
            assert r.reference.startswith("https://docs.fortinet.com/")
            assert r.commands.count("config ") >= 1
        else:
            assert r.commands == "" and f.check_id not in __import__("fwaudit.remediation.fortios", fromlist=["COMMANDS"]).COMMANDS or not r.commands
    assert n > 100


def test_names_from_the_file_cannot_inject_commands():
    evil = 'x\\"\nend\nconfig system admin\nedit evil\nset password a'
    raw = conf(pol(1), pre=f'config firewall address\n    edit "{evil}"\n        set subnet 10.3.3.3 255.255.255.255\n    next\nend')
    r = audit(raw)
    f = next(x for x in r.findings if x.check_id == "OBJ_UNUSED_ADDR")
    assert not re.search(r"(?m)^\s*(config system admin|edit evil|set password)", f.remediation.commands)
    line = next(x for x in f.remediation.commands.splitlines() if "evil" in x)
    assert line.strip().startswith('delete "x\\"')


def test_display_text_has_no_bidi_or_control_characters():
    t = render("RULE_NO_LOG", {"rule": "1\u202e\x07", "rule_name": "a\u2066b"}, "en")
    assert "\u202e" not in t["title"] + t["what"] and "\x07" not in t["title"] + t["what"]


def test_multi_vdom_commands_enter_the_vdom():
    r = audit(sample("fortios/dc-multi-vdom.conf"))
    f = next(x for x in r.findings if x.check_id == "REL_DENY_SHADOWED")
    assert f.remediation.commands.startswith('config vdom\nedit "CUST-A"\n') and "move 2 before 1" in f.remediation.commands
    g = next(x for x in r.findings if x.check_id == "MGMT_BANNER")
    assert g.remediation.commands.startswith("config global\n")


def test_rollback_restores_the_original_values():
    r = audit(sample("fortios/branch-vulnerable.conf"))
    f = next(x for x in r.findings if x.check_id == "MGMT_IDLE_TIMEOUT")
    assert "set admintimeout 480" in f.remediation.rollback
    f = next(x for x in r.findings if x.check_id == "MGMT_EXPOSED")
    assert "set allowaccess ping https ssh http fgfm" in f.remediation.rollback and "set allowaccess ping fgfm" in f.remediation.commands


def test_displayed_settings_and_comparison_fields_are_translated():
    from app.compare import RULE_FIELDS, TABLES
    from fwaudit.catalog import TERMS


    fields = {*RULE_FIELDS, *(f for _, l in TABLES.values() for f in l), "id", "position", "interfaces", "sources", "min_tls", "certificate", "port"}
    missing = {f"fld_{f}" for f in fields} - set(TERMS)
    for p in sorted(SAMPLES.rglob("*.*")):
        if p.suffix not in (".conf", ".cfg", ".xml"):
            continue
        for k in audit(p.read_bytes()).config.settings:
            if k not in TERMS and k.rsplit(".", 1)[0] not in TERMS:
                missing.add(k)
    assert not missing
