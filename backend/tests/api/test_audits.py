import csv
import io
import json

import pytest
from sqlalchemy import select, text

from app import models as M
from app.jobs import cleanup, run_engine
from app.main import app
from app.models import now

from .conftest import SAMPLES, Client
from .test_auth import code


def test_workflow(client, db):
    """Upload, detection, analysis, findings, handling, reports."""
    c = client("auditor")
    raw = (SAMPLES / "fortios/branch-vulnerable.conf").read_bytes()
    p = c.post("/api/audits/inspect", files={"file": ("b.conf", raw)}).json()
    assert p["device"]["vendor"] == "fortios" and p["counts"]["rules"] == 17 and 0 < p["parse"]["coverage_pct"] <= 100
    assert db.scalar(select(M.ConfigVersion)) is None                                     # a preview stores nothing
    aid = c.audit(name="First", criticality="high").json()["id"]
    a = c.get(f"/api/audits/{aid}").json()
    assert a["status"] == "completed" and a["progress"] == 100 and a["counts"]["total"] == 97 and a["options"]["criticality"] == "high"
    f = c.get("/api/findings", params={"audit_id": aid, "limit": 200}).json()
    assert f["total"] == 97 and [x["severity"] for x in f["items"][:4]] == ["critical"] * 4
    d = c.get(f"/api/findings/{f['items'][0]['id']}").json()
    assert d["text"]["ar"]["title"] and d["text"]["en"]["what"] and "set srcaddr" in d["evidence"][0]["snippet"] and d["remediation"]["basis"] == "vendor" and d["controls"]["en"]
    for part in ("rules", "nat", "objects", "network", "vpn", "management"):
        assert c.get(f"/api/audits/{aid}/model/{part}").status_code == 200
    dash = c.get("/api/dashboard").json()
    assert dash["totals"]["rules"] == 17 and dash["totals"]["critical"] == 4 and dash["posture"]["lowest"] == a["posture"] and dash["firewalls"][0]["wall"]
    assert c.get("/api/firewalls").json()[0]["hostname"] == "RUH-BR01-FW"                    # lets the interface recognise the next version


def test_stored_configuration_is_encrypted_and_masked(client, db):
    c = client("auditor")
    raw = (SAMPLES / "fortios/branch-vulnerable.conf").read_bytes()
    aid = c.audit().json()["id"]
    for t, col in (("config_versions", "blob"), ("audits", "model"), ("audits", "summary"), ("findings", "data")):
        b = bytes(db.execute(text(f"SELECT {col} FROM {t} LIMIT 1")).scalar())  # noqa: S608
        assert b[0] == 1 and b"Allow-Any" not in b and raw[:40] not in b
    src = c.get(f"/api/audits/{aid}/source", params={"start": 1, "end": 700}).json()
    txt = "\n".join(src["lines"])
    assert src["total"] == len(src["lines"]) == 662 and "ENC " not in txt.replace("ENC <redacted>", "") and "psksecret" in txt


@pytest.mark.parametrize("raw,err", [(b"", "empty_file"), (b"PK\x03\x04" + b"x" * 50, "binary_file"), (b"hello world\nnothing here\n", "unknown_format"), (b"/ip firewall filter\nadd chain=input\n# x by RouterOS 7.1\n", "unsupported_vendor"),
                                     (b"#config-version=FGT60F-7.0.12\n" + b"A" * 2_000_000, "line_too_long")])
def test_unusable_files_are_refused_with_a_reason(client, raw, err):
    c = client("auditor")
    assert code(c.post("/api/audits/inspect", files={"file": ("x.conf", raw)})) == err
    r = c.audit(raw=raw, sample="x.conf")
    a = c.get(f"/api/audits/{r.json()['id']}").json()
    assert a["status"] == "failed" and a["error_code"] == err


def test_upload_limits_and_hostile_names(client, monkeypatch, db):
    from app.config import settings
    c = client("auditor")
    monkeypatch.setattr(settings(), "max_upload_mb", 1)
    assert c.audit(raw=b"#" * (1 << 20) + b"xx").status_code == 413
    r = c.post("/api/audits", files={"file": ("../../etc/<b>pass\u202ewd.conf", (SAMPLES / "fortios/hq-hardened.conf").read_bytes())})
    assert r.status_code == 201 and db.scalar(select(M.ConfigVersion)).filename == "bpasswd.conf"


def test_large_or_unsized_bodies_need_a_session(client):
    big = {"file": ("a.conf", b"#" * (2 << 20))}
    r = Client(app).post("/api/audits", files=big)
    assert r.status_code == 401 and code(r) == "not_authenticated"
    r = client().post("/api/audits", content=(b"x" for _ in range(3)), headers={"content-type": "multipart/form-data; boundary=b"})
    assert r.status_code == 411 and code(r) == "length_required"
    assert client().post("/api/audits", files=big).status_code != 401


def test_scanner_is_used_and_required(client, monkeypatch):
    from app.config import settings
    c = client("auditor")
    monkeypatch.setattr(settings(), "clamav_host", "127.0.0.1")
    monkeypatch.setattr(settings(), "clamav_port", 9)
    assert code(c.audit()) == "scanner_unavailable"

    class Fake:
        def __init__(self, ans): self.ans, self.sent = ans, b""
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def sendall(self, b): self.sent += b
        def recv(self, n): a, self.ans = self.ans, b""; return a
    monkeypatch.setattr("app.security.socket.create_connection", lambda *a, **k: Fake(b"stream: Eicar FOUND\0"))
    assert code(c.audit()) == "malware_found"
    monkeypatch.setattr("app.security.socket.create_connection", lambda *a, **k: Fake(b"stream: OK\0"))
    assert c.audit().status_code == 201


def ids(c, aid, **q):
    return c.get("/api/findings", params={"audit_id": aid, "limit": 200, **q}).json()


def test_filters(client):
    c = client("auditor")
    aid = c.audit().json()["id"]
    assert {x["severity"] for x in ids(c, aid, severity="high")["items"]} == {"high"}
    assert all("wan1" in x["zones"] for x in ids(c, aid, zone="wan1")["items"])
    assert {x["subject"]["name"] for x in ids(c, aid, q="Allow-Any")["items"]} == {"Allow-Any"}
    assert ids(c, aid, q="100%_")["total"] == 0                                   # wildcards are escaped
    s = [x["score"] for x in ids(c, aid, sort="score")["items"]]
    assert s == sorted(s, reverse=True)
    assert ids(c, aid, category="nat")["facets"]["category"] == {"nat": ids(c, aid, category="nat")["total"]}


def test_status_changes_are_recorded_and_carried(client, db):
    c, an = client("auditor"), client("analyst")
    r = c.audit().json()
    aid = r["id"]
    items = ids(c, aid)["items"]
    a, b, e, k = (x["id"] for x in items[:4])
    up = lambda cl, **j: cl.post("/api/findings/update", json=j)  # noqa: E731
    assert code(up(an, ids=[a], status="accepted_risk", comment="x")) == "accept_needs_auditor"
    assert code(up(c, ids=[a], status="accepted_risk", comment="x")) == "accept_needs_reason_and_date"
    assert code(up(an, ids=[b], status="false_positive")) == "comment_required"
    until = f"{now().year + 1}-06-01T00:00:00"
    until = until if (now().replace(year=now().year + 1) - now()).days and until < f"{now().replace(year=now().year + 1).isoformat()}" else now().replace(microsecond=0).isoformat()[:4] + "-12-31T23:59:59"
    team = {x["name"]: x["id"] for x in c.get("/api/team").json()}
    assert up(c, ids=[a], status="accepted_risk", comment="Approved by the board", accepted_until=until).status_code == 200
    assert up(an, ids=[b], status="false_positive", comment="Lab network").status_code == 200
    assert up(an, ids=[e], status="remediated", comment="CHG-1").status_code == 200
    assert up(an, ids=[k], assignee_id=team["analyst"], due_date="2027-02-01T00:00:00", comment="Working on it").status_code == 200
    h = c.get(f"/api/findings/{a}").json()["history"]
    assert [x["kind"] for x in h] == ["status"] and h[0]["note"] == "Approved by the board" and h[0]["user"] == "auditor"
    assert [x["kind"] for x in c.get(f"/api/findings/{k}").json()["history"]] == ["assignee", "due_date", "comment"]
    assert c.get("/api/findings", params={"assignee": team["analyst"]}).json()["total"] == 1
    assert c.get("/api/dashboard").json()["totals"]["critical"] == 1                       # handled findings are not open
    new = c.audit(firewall_id=r["firewall_id"]).json()["id"]
    st = {x["subject"]["key"] + x["check_id"]: x for x in ids(c, new)["items"]}
    key = [x["subject"]["key"] + x["check_id"] for x in items[:4]]
    assert [st[x]["status"] for x in key] == ["accepted_risk", "false_positive", "open", "open"]
    assert st[key[3]]["assignee_id"] == team["analyst"]
    assert c.get(f"/api/findings/{st[key[2]]['id']}").json()["history"][0]["kind"] == "reappeared"


def test_evidence(client):
    c = client("analyst")
    au = client("auditor")
    fid = ids(au, au.audit().json()["id"])["items"][0]["id"]
    assert code(c.post(f"/api/findings/{fid}/evidence", files={"file": ("x.html", b"\x00\x01\x02\xff")})) == "evidence_type_not_allowed"
    r = c.post(f"/api/findings/{fid}/evidence", files={"file": ("proof<script>.png", b"\x89PNG\r\n\x1a\n123")}, data={"note": "after the change"})
    att = r.json()["history"][-1]["attachment"]
    assert att["media_type"] == "image/png" and "<" not in att["filename"]
    d = c.get(f"/api/evidence/{att['id']}")
    assert d.content.endswith(b"123") and d.headers["content-disposition"].startswith("attachment") and d.headers["content-type"] == "application/octet-stream"


def test_compare(client):
    c = client("auditor")
    raw = (SAMPLES / "fortios/branch-vulnerable.conf").read_text()
    a = c.audit().json()
    changed = raw.replace('set name "Allow-Any"\n', 'set name "Allow-Any"\n        set status disable\n', 1).replace("set logtraffic disable", "set logtraffic all", 1)
    assert changed != raw
    b = c.audit(raw=changed.encode(), firewall_id=a["firewall_id"]).json()["id"]
    d = c.get("/api/compare", params={"base": a["id"], "target": b}).json()
    m = d["config"]["rules"]["modified"]
    assert [x["after"]["id"] for x in m] == ["1"] and {x["field"] for x in m[0]["changes"]} == {"enabled", "log"}
    assert "RULE_ANY_ANY" in {x["check_id"] for x in d["findings"]["resolved"]} and d["score"]["after"] >= d["score"]["before"]
    same = c.get("/api/compare", params={"base": a["id"], "target": a["id"]}).json()
    assert all(sum(v.values()) == 0 for v in same["config"]["summary"].values()) and same["findings"]["new"] == same["findings"]["resolved"] == []


def test_policy_and_custom_rules(client):
    c = client("auditor")
    pol = c.get("/api/risk-policy").json()["policy"]
    assert code(c.put("/api/risk-policy", json={**pol, "high_at": 95})) == "invalid_policy"
    assert code(c.put("/api/risk-policy", json={**pol, "x": 1})) == "invalid_policy"
    assert c.put("/api/risk-policy", json={**pol, "disabled_checks": ["RULE_ANY_ANY"]}).status_code == 200
    rule = {"id": "NO-GUEST", "title_en": "Guest zone reaches internal", "title_ar": "وصول الضيوف", "what_en": "Rule {rule} is not permitted.", "severity": "high", "when": {"action": "allow", "src_zone": ["guest*"]}}
    r = c.put("/api/custom-rules", json=rule)
    assert r.status_code == 200, r.text
    assert code(c.put("/api/custom-rules", json={**rule, "exec": "id"})) == "invalid_rule"
    aid = c.audit().json()["id"]
    got = ids(c, aid)["items"]
    assert not any(x["check_id"] == "RULE_ANY_ANY" for x in got) and any(x["check_id"] == "CUSTOM" and x["title"]["ar"] == "وصول الضيوف" for x in got)


def test_reports(client):
    c = client("auditor")
    aid = c.audit("fortios/dc-multi-vdom.conf").json()["id"]
    mk = lambda **k: c.post("/api/reports", json={"audit_id": aid, "kind": "findings", "language": "en", "format": "csv", **k})  # noqa: E731
    r = mk().json()
    assert r["status"] == "completed", r
    rows = list(csv.reader(io.StringIO(c.get(f"/api/reports/{r['id']}/download").content.decode("utf-8-sig"))))
    assert len(rows) == 12 and rows[0][0] == "number"
    j = json.loads(c.get(f"/api/reports/{mk(format='json', kind='full').json()['id']}/download").content)
    assert len(j["findings"]) == 11 and len(j["sections"]) == 24
    h = c.get(f"/api/reports/{mk(format='html', kind='full', language='ar').json()['id']}/download").text
    assert 'dir="rtl"' in h and "الملخص التنفيذي" in h and "<script" not in h
    assert mk(kind="custom").status_code == 422
    j = json.loads(c.get(f"/api/reports/{mk(kind='custom', format='json', sections=['roadmap']).json()['id']}/download").content)
    assert list(j["sections"]) == ["coverage", "roadmap"]                      # the limits of the analysis cannot be left out
    assert mk(severities=["critical"]).json()["status"] == "completed"


def test_export_neutralises_formulas(client):
    c = client("auditor")
    raw = (SAMPLES / "fortios/dc-multi-vdom.conf").read_text().replace('set name "', "set name \"=HYPERLINK('x')", 1).encode()
    aid = c.audit(raw=raw).json()["id"]
    got = ids(c, aid)["items"]
    t = c.post("/api/findings/export", json={"ids": [x["id"] for x in got], "format": "csv", "language": "ar"}).content.decode("utf-8-sig")
    assert not any(cell.lstrip()[:1] in ("=", "@", "+") for row in csv.reader(io.StringIO(t)) for cell in row)


def test_deletion_removes_the_configuration(client, db):
    c = client("auditor")
    r = c.audit().json()
    c.delete(f"/api/audits/{r['id']}")
    assert db.scalar(select(M.ConfigVersion)) is None and db.scalar(select(M.FindingRow)) is None
    c.audit(firewall_id=r["firewall_id"])
    c.delete(f"/api/firewalls/{r['firewall_id']}")
    assert db.scalar(select(M.Audit)) is None


def test_ai_is_off_and_anonymised(client, monkeypatch):
    from app.config import settings
    c, ad = client("analyst"), client("admin")
    au = client("auditor")
    fid = ids(au, au.audit().json()["id"])["items"][0]["id"]
    ask = lambda: c.post(f"/api/findings/{fid}/explain", json={"language": "en"})  # noqa: E731
    assert code(ask()) == "ai_disabled" and code(ad.put("/api/ai", json={"enabled": True})) == "ai_not_configured"
    monkeypatch.setattr(settings(), "ai_url", "http://203.0.113.5/v1/chat/completions")
    monkeypatch.setattr(settings(), "ai_model", "local")
    ad.put("/api/ai", json={"enabled": True})
    assert code(ask()) == "ai_external_blocked"
    monkeypatch.setattr(settings(), "ai_url", "http://127.0.0.1:1/v1/chat/completions")
    sent = {}

    class R:
        def raise_for_status(self): pass
        def json(self): return {"choices": [{"message": {"content": "Risky.\n```\nconfig firewall policy\n```\nset action deny\nDone."}}]}
    monkeypatch.setattr("app.ai.httpx.post", lambda url, **k: sent.update(k) or R())
    r = ask().json()
    assert r["ai_generated"] and r["text"] == "Risky.\n\nDone." and r["evidence"]["lines"]
    body = json.dumps(sent["json"])
    assert not any(x in body for x in ("Allow-Any", "wan1", "internal\\\"", "BR01"))


def test_engine_process_limits():
    from app.jobs import EngineError
    from app.config import settings
    raw = b"#config-version=FGT60F-7.4.4\nconfig firewall address\n" + b"".join(b' edit "n%d"\n set subnet 10.%d.%d.0 255.255.255.0\n next\n' % (i, i // 250, i % 250) for i in range(20000)) + b"end\n"
    assert len(run_engine(raw, {})["config"]["addresses"]) == 20000
    old = settings().analysis_memory_mb
    settings().analysis_memory_mb = 60
    try:
        with pytest.raises(EngineError):
            run_engine(raw, {})
    finally:
        settings().analysis_memory_mb = old


def test_cleanup(client, db):
    client("viewer")
    db.execute(text("UPDATE sessions SET expires_at = '2020-01-01 00:00:00'"))
    db.commit()
    assert cleanup()["sessions"] == 1
