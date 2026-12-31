"""Checks a running deployment from outside: the complete workflow through the HTTPS proxy.

SOOR_URL=https://soor.example.com SOOR_CA=root.crt SOOR_ADMIN=... SOOR_PASSWORD=... pytest tests/integration/test_deployment.py
Use an account of a test organisation: the test creates a firewall, audits and reports, and deletes them at the end.
"""
import io
import os
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

URL = os.environ.get("SOOR_URL", "").rstrip("/")
pytestmark = pytest.mark.skipif(not URL, reason="SOOR_URL is not set")
SAMPLES = Path(__file__).resolve().parents[3] / "samples"


def client() -> httpx.Client:
    return httpx.Client(base_url=URL, timeout=30, trust_env=False, verify=ssl.create_default_context(cafile=os.environ.get("SOOR_CA") or None))


@pytest.fixture(scope="module")
def api():
    with client() as c:
        r = c.post("/api/auth/login", json={"email": os.environ["SOOR_ADMIN"], "password": os.environ["SOOR_PASSWORD"]})
        assert r.status_code == 200, r.text
        ck = r.headers["set-cookie"]
        assert ck.startswith("__Host-fwa=") and "Secure" in ck and "HttpOnly" in ck
        c.headers["x-csrf-token"] = r.json()["csrf"]
        yield c


def until(fn, seconds=90):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        x = fn()
        if x["status"] in ("completed", "failed"):
            return x
        time.sleep(.3)
    raise AssertionError("timeout")


def test_transport():
    with client() as c:
        r = c.get("/")
        assert r.status_code == 200 and "<div id=" in r.text
        assert r.headers["strict-transport-security"] and "default-src 'self'" in r.headers["content-security-policy"] and "server" not in r.headers
        assert c.get("/api/health").json() == {"ok": True, "database": True, "queue": True}
        assert c.get("/api/docs").status_code == 404 and c.get("/api/openapi.json").status_code == 404          # production
        assert c.get("/api/audits").status_code == 401
        assert "BEGIN" not in c.get("/../../run/secrets/master_key").text


def test_complete_workflow(api):
    up = {}
    for name in ("branch-vulnerable", "hq-hardened", "dc-multi-vdom"):
        r = api.post("/api/audits", files={"file": (f"{name}.conf", (SAMPLES / f"fortios/{name}.conf").read_bytes())}, data={"firewall_name": f"deployment test {name} {time.time():.0f}"})
        assert r.status_code == 201, r.text
        up[name] = r.json()["id"]
    try:
        done = {n: until(lambda i=i: api.get(f"/api/audits/{i}").json()) for n, i in up.items()}
        assert all(d["status"] == "completed" and d["vendor"] == "fortios" for d in done.values()), done
        assert done["branch-vulnerable"]["counts"]["critical"] > 0 and done["hq-hardened"]["counts"]["total"] == 0
        for lang, fmt, magic in (("ar", "pdf", b"%PDF-"), ("en", "html", b"<!doctype html>"), ("ar", "json", b"{"), ("en", "csv", b"\xef\xbb\xbf")):
            r = api.post("/api/reports", json={"audit_id": up["branch-vulnerable"], "kind": "executive", "format": fmt, "language": lang})
            assert r.status_code == 201, r.text
            assert until(lambda i=r.json()["id"]: api.get(f"/api/reports/{i}").json())["status"] == "completed", fmt
            body = api.get(f"/api/reports/{r.json()['id']}/download").content
            assert body[:15].lower().startswith(magic.lower()), (fmt, body[:20])
            if fmt == "pdf":
                from pypdf import PdfReader
                fonts = {str(f.get_object()["/BaseFont"]) for p in PdfReader(io.BytesIO(body)).pages for f in p["/Resources"].get("/Font", {}).values()}
                assert fonts and all("+Soor-" in f for f in fonts), fonts                      # the bundled fonts, no system fallback
        assert api.get("/api/activity/verify").json()["intact"]
    finally:
        for fw in {d["firewall_id"] for d in (api.get(f"/api/audits/{i}").json() for i in up.values())}:
            assert api.delete(f"/api/firewalls/{fw}").status_code == 200


def test_plain_http_is_redirected():
    port = os.environ.get("SOOR_HTTP_PORT", "80")
    r = httpx.get(f"http://{urlsplit(URL).hostname}:{port}/", trust_env=False)
    assert r.status_code in (301, 308) and r.headers["location"].startswith("https://")
