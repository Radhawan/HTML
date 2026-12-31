"""Render reports. One template serves HTML and PDF, English and Arabic."""
from __future__ import annotations

import base64
import hashlib
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markupsafe import Markup, escape
from sqlalchemy.orm import Session

from fwaudit.catalog import FSI, LRI, PDI, clean, term

from ..config import settings
from ..models import Report
from . import data as D

HERE = Path(__file__).parent
MAX_DETAILS, MAX_ROWS = 300, 1500
MEDIA = {"pdf": "application/pdf", "html": "text/html; charset=utf-8", "json": "application/json", "csv": "text/csv; charset=utf-8"}
_ISO = re.compile(f"[{LRI}{FSI}]([^{PDI}]*){PDI}")


def rich(t: Any) -> Markup:
    """Bidi isolates from the catalogue become <bdi>, everything else is escaped."""
    out, pos, t = [], 0, str(t)
    for m in _ISO.finditer(t):
        out += [escape(t[pos:m.start()]), Markup("<bdi>"), escape(m[1]), Markup("</bdi>")]
        pos = m.end()
    out.append(escape(t[pos:]))
    return Markup("").join(out)  # noqa: S704  all parts are escaped above


def code(v: Any) -> Markup:
    """Technical value: always left to right, unchanged."""
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v)
    return Markup('<bdi class="t" dir="ltr">') + escape(clean(v)) + Markup("</bdi>") if v not in (None, "") else Markup("")


@lru_cache
def fonts() -> Markup:
    css = []
    for fam, file, weight in (("Soor Arabic", "ibm-plex-sans-arabic-arabic", 400), ("Soor Arabic", "ibm-plex-sans-arabic-arabic", 600), ("Soor Arabic", "ibm-plex-sans-arabic-arabic", 700),
                              ("Soor Latin", "ibm-plex-sans-arabic-latin", 400), ("Soor Latin", "ibm-plex-sans-arabic-latin", 600), ("Soor Latin", "ibm-plex-sans-arabic-latin", 700), ("Soor Mono", "ibm-plex-mono-latin", 400)):
        b = base64.b64encode((HERE / "fonts" / f"{file}-{weight}-normal.woff2").read_bytes()).decode()
        css.append(f'@font-face{{font-family:"{fam}";font-weight:{weight};src:url(data:font/woff2;base64,{b}) format("woff2")}}')
    return Markup("\n".join(css))  # noqa: S704  static files of this package


@lru_cache
def env() -> Environment:
    e = Environment(loader=FileSystemLoader(HERE), autoescape=select_autoescape(default=True, default_for_string=True), undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    e.filters.update(rich=rich, code=code)
    return e


def html(d: dict[str, Any], pdf: bool) -> str:
    lang = d["language"]

    def tr(key: str, **kw: Any) -> str:
        t = D.s(key, lang)
        for k, v in kw.items():
            t = t.replace("{" + k + "}", f"{LRI if lang == 'ar' else ''}{v}{PDI if lang == 'ar' else ''}")
        return t
    p = settings()
    return env().get_template("report.html").render(d=d, L=lang, S=tr, T=lambda c: term(c, lang), rtl=lang == "ar", pdf=pdf, fonts=fonts(), brand=p.product_name_ar if lang == "ar" else p.product_name,
                                                    meth=[x[0 if lang == "en" else 1] for x in D.STR["meth"]], max_details=MAX_DETAILS, max_rows=MAX_ROWS, sevs=("critical", "high", "medium", "low", "info"))


def _no_fetch(url: str, *a: Any, **k: Any):
    raise ValueError("external resources are not permitted in reports")


def to_pdf(doc: str) -> bytes:
    from weasyprint import HTML, URLFetcher

    class Fetcher(URLFetcher):
        def fetch(self, url, headers=None):
            if not url.startswith("data:"):
                _no_fetch(url)
            return super().fetch(url, headers)
    return HTML(string=doc, url_fetcher=Fetcher(allowed_protocols=["data"])).write_pdf(pdf_tags=True)


def render(d: dict[str, Any], fmt: str) -> bytes:
    if fmt == "json":
        return D.to_json(d)
    if fmt == "csv":
        return D.report_csv(d)
    doc = html(d, fmt == "pdf")
    return to_pdf(doc) if fmt == "pdf" else doc.encode()


def build_report(db: Session, r: Report) -> None:
    d = D.collect(db, r)
    out = render(d, r.format)
    slug = re.sub(r"[^\w.-]+", "-", d["firewall"]["name"], flags=re.U).strip("-")[:60] or "firewall"
    r.blob, r.size, r.sha256 = out, len(out), hashlib.sha256(out).hexdigest()
    r.filename, r.status = f"{slug}_{r.kind}_{r.language}_{r.created_at:%Y%m%d-%H%M}.{r.format}", "completed"
    db.commit()
