"""PDF output: real files are generated and read back."""
import io
import re

import pytest
from pypdf import PdfReader

AR = re.compile(r"[\u0600-\u06ff\ufb50-\ufdff\ufe70-\ufeff]")


def make(c, aid, **k):
    r = c.post("/api/reports", json={"audit_id": aid, "format": "pdf", **k}).json()
    d = c.get(f"/api/reports/{r['id']}/download")
    assert d.status_code == 200 and d.headers["content-type"] == "application/pdf", r
    return PdfReader(io.BytesIO(d.content))


def titles(outline):
    return [t for x in outline for t in (titles(x) if isinstance(x, list) else [x["/Title"]])]


def fonts(pdf):
    out = {}
    for p in pdf.pages:
        for f in p["/Resources"].get_object().get("/Font", {}).values():
            f = f.get_object()
            desc = (f["/DescendantFonts"][0].get_object() if "/DescendantFonts" in f else f)["/FontDescriptor"].get_object()
            out[f["/BaseFont"]] = any(k in desc for k in ("/FontFile", "/FontFile2", "/FontFile3"))
    return out


@pytest.mark.parametrize("lang", ["en", "ar"])
def test_full_report(client, lang):
    c = client("auditor")
    aid = c.audit("fortios/dc-multi-vdom.conf").json()["id"]
    pdf = make(c, aid, kind="full", language=lang)
    text = "\n".join(p.extract_text() for p in pdf.pages)
    assert len(pdf.pages) > 20 and all(abs(float(p.mediabox.width) - 595.3) < 1 and abs(float(p.mediabox.height) - 841.9) < 1 for p in pdf.pages)
    assert len(titles(pdf.outline)) >= 20                                                   # bookmarks for the sections
    embedded = fonts(pdf)
    assert embedded and all(embedded.values()) and all("Soor" in n for n in embedded)
    assert "\ufffd" not in text and "{{" not in text and not re.search(r"^None$", text, re.M)
    for ident in ("F-0001", "set srcintf", "config firewall policy", "FortiGate", "7.4.3"):   # technical text stays as it is
        assert ident in text, ident
    assert bool(AR.search(text)) is (lang == "ar")
    if lang == "ar":
        assert pdf.trailer["/Root"].get("/Lang") == "ar" and any("Arabic" in n for n in embedded)
        assert len(AR.findall(text)) > 5000
    else:
        assert pdf.trailer["/Root"].get("/Lang") == "en"


def test_executive_report_of_the_worst_sample_is_short(client):
    c = client("auditor")
    pdf = make(c, c.audit().json()["id"], kind="executive", language="ar")
    assert 4 <= len(pdf.pages) <= 40


def test_hostile_names_stay_text_and_nothing_is_fetched(client):
    from .conftest import SAMPLES
    c = client("auditor")
    raw = (SAMPLES / "fortios/dc-multi-vdom.conf").read_bytes().replace(b'"web in"', b'"<img src=file:///etc/passwd><b>x"')
    assert b"etc/passwd" in raw
    pdf = make(c, c.audit(raw=raw).json()["id"], kind="findings", language="en")
    text = "\n".join(p.extract_text() for p in pdf.pages)
    assert "root:x:0" not in text and "<img" in text and not any(p.images for p in pdf.pages)
