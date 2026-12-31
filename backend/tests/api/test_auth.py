import time

import pytest
from sqlalchemy import select, text

from app import models as M
from app.activity import verify
from app.main import app
from app.security import password_problem, totp

from .conftest import PW, Client, make


def code(r):
    return r.json()["detail"]["code"]


def test_login_sets_strict_cookie_and_hides_the_token(org, db):
    c = Client(app)
    r = c.login("admin@example.com")
    assert r.status_code == 200 and r.json()["role"] == "admin"
    ck = r.headers["set-cookie"].lower()
    assert "httponly" in ck and "samesite=strict" in ck
    s = db.scalar(select(M.UserSession))
    assert c.cookies["fwa"] not in (s.token_hash, s.csrf) and len(s.token_hash) == 64       # only the hash is stored
    assert c.get("/api/auth/me").json()["organization"] == "Example"


def test_wrong_password_unknown_account_and_lock_look_the_same(org, db):
    c = Client(app)
    assert code(c.login("nobody@example.com", "x" * 12)) == "invalid_login"
    for _ in range(5):
        assert code(c.login("viewer@example.com", "wrong password 1")) == "invalid_login"
    assert code(c.login("viewer@example.com")) == "invalid_login"                            # locked: correct password refused too
    acts = [x.detail for x in db.scalars(select(M.AuditLog).where(M.AuditLog.action == "login.failed"))]
    assert acts[-1]["locked"] is True


def test_state_changes_need_the_csrf_token(client):
    c = client("admin")
    del c.headers["x-csrf-token"]
    assert code(c.patch("/api/auth/me", json={"language": "en"})) == "csrf_failed"
    r = c.patch("/api/auth/me", json={"language": "en"}, headers={"x-csrf-token": c.get("/api/auth/me").json()["csrf"], "origin": "https://evil.example"})
    assert code(r) == "csrf_failed"


def test_logout_and_expiry(client, db):
    c = client("viewer")
    tok = c.cookies["fwa"]
    c.post("/api/auth/logout")
    c.cookies.set("fwa", tok)
    assert c.get("/api/auth/me").status_code == 401
    c = client("viewer")
    db.execute(text("UPDATE sessions SET last_seen_at = :t"), {"t": "2020-01-01 00:00:00"})
    db.commit()
    assert c.get("/api/auth/me").status_code == 401


def test_password_rules_and_change(client):
    assert password_problem("short") == "password_too_short"
    assert password_problem("aaaaaaaaaaaaaa") == "password_too_simple"
    assert password_problem("Password123456") == "password_too_simple"
    c, other = client("viewer"), client("viewer")
    assert code(c.post("/api/auth/password", json={"current": "nope", "new": "another long phrase 7"})) == "wrong_password"
    assert c.post("/api/auth/password", json={"current": PW, "new": "another long phrase 7"}).status_code == 200
    assert other.get("/api/auth/me").status_code == 401 and c.get("/api/auth/me").status_code == 200    # other sessions end


def test_mfa(client, db, monkeypatch):
    c = client("admin")
    assert c.post("/api/auth/mfa/start").json()["uri"].startswith("otpauth://totp/")
    u = db.scalar(select(M.User).where(M.User.email == "admin@example.com"))
    step = int(time.time()) // 30
    assert c.post("/api/auth/mfa/enable", json={"code": totp(u.totp_secret, step)}).status_code == 200
    c2 = Client(app)
    assert code(c2.login("admin@example.com")) == "code_required"
    assert code(c2.login("admin@example.com", code=totp(u.totp_secret, step))) == "invalid_code"      # replay
    monkeypatch.setattr("app.security.time.time", lambda: (step + 1) * 30 + 5)
    assert c2.login("admin@example.com", code=totp(u.totp_secret, step + 1)).status_code == 200


def test_totp_matches_rfc6238():
    assert totp(b"12345678901234567890", 59 // 30) == "287082" and totp(b"12345678901234567890", 1111111109 // 30) == "081804"


MATRIX = [("GET", "/api/users", "admin"), ("GET", "/api/activity", "admin"), ("PUT", "/api/risk-policy", "auditor"), ("PUT", "/api/custom-rules", "auditor"), ("POST", "/api/audits", "auditor"), ("POST", "/api/reports", "auditor"),
          ("POST", "/api/findings/update", "analyst"), ("GET", "/api/dashboard", "viewer"), ("PUT", "/api/ai", "admin"), ("DELETE", "/api/firewalls/x", "auditor")]


@pytest.mark.parametrize("role", ["viewer", "analyst", "auditor", "admin"])
def test_role_matrix(client, role):
    order = ["viewer", "analyst", "auditor", "admin"]
    c = client(role)
    for m, url, need in MATRIX:
        r = c.request(m, url, json={} if m in ("PUT", "POST") and "audits" not in url else None)
        assert (r.status_code == 403) == (order.index(role) < order.index(need)), (role, m, url, r.text)


def test_every_route_needs_a_session(org):
    c = Client(app)
    for r in app.openapi()["paths"].items() if app.openapi_url else []:
        for m in r[1]:
            if r[0] in ("/api/auth/login", "/api/health", "/api/public"):
                continue
            assert c.request(m.upper(), r[0].replace("{", "x").replace("}", "")).status_code == 401, r[0]


def test_user_administration(client):
    c = client("admin")
    r = c.post("/api/users", json={"email": "New@Example.com", "name": "New user", "role": "analyst"})
    assert r.status_code == 201
    n = Client(app)
    assert n.login("new@example.com", r.json()["temporary_password"]).json()["must_change_password"]
    assert code(n.get("/api/dashboard")) == "password_change_required"
    n.post("/api/auth/password", json={"current": r.json()["temporary_password"], "new": "my own long phrase 3"})
    assert n.get("/api/dashboard").status_code == 200
    c.patch(f"/api/users/{r.json()['id']}", json={"is_active": False})
    assert n.get("/api/dashboard").status_code == 401
    me = next(u for u in c.get("/api/users").json() if u["role"] == "admin")
    assert code(c.patch(f"/api/users/{me['id']}", json={"role": "viewer"})) == "last_admin"


def test_activity_log_detects_tampering(client, db):
    c = client("admin")
    assert c.get("/api/activity/verify").json()["intact"]
    org = db.scalar(select(M.Organization.id))
    e = db.scalar(select(M.AuditLog).order_by(M.AuditLog.id))
    e.actor = "someone else"
    db.commit()
    assert verify(db, org)[1] == e.id


def test_security_headers_and_hosts(org):
    c = Client(app)
    h = c.get("/api/public").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY" and h["cache-control"] == "no-store"
    assert c.get("/api/public", headers={"host": "evil.example"}).status_code == 400
    r = c.post("/api/auth/login", json={"email": "a", "password": ["secret-value"]})
    assert r.status_code == 422 and "secret-value" not in r.text


def test_organisations_are_isolated(client):
    a = client("auditor")
    aid = a.audit().json()["id"]
    fid = a.get("/api/findings", params={"audit_id": aid}).json()["items"][0]["id"]
    fw = a.get("/api/firewalls").json()[0]["id"]
    rid = a.post("/api/reports", json={"audit_id": aid, "kind": "findings", "format": "csv", "language": "en"}).json()["id"]
    make("Other", {"spy@other.example": "admin"})
    s = Client(app)
    s.login("spy@other.example")
    for m, u, body in (("GET", f"/api/audits/{aid}", None), ("GET", f"/api/audits/{aid}/source", None), ("GET", f"/api/audits/{aid}/model/rules", None), ("GET", f"/api/audits/{aid}/progress", None), ("GET", f"/api/findings/{fid}", None),
                       ("GET", f"/api/findings?audit_id={aid}", None), ("GET", f"/api/reports/{rid}", None), ("GET", f"/api/reports/{rid}/download", None), ("DELETE", f"/api/audits/{aid}", None), ("DELETE", f"/api/firewalls/{fw}", None),
                       ("POST", "/api/findings/update", {"ids": [fid], "status": "in_progress"}), ("POST", "/api/findings/export", {"ids": [fid]}), ("POST", f"/api/audits/{aid}/rerun", None), ("GET", f"/api/compare?base={aid}&target={aid}", None),
                       ("POST", "/api/reports", {"audit_id": aid, "kind": "full", "format": "json", "language": "en"})):
        assert s.request(m, u, json=body).status_code == 404, (m, u)
    assert s.get("/api/firewalls").json() == [] and s.get("/api/audits").json()["total"] == 0 and s.get("/api/dashboard").json()["empty"]
