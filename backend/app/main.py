from __future__ import annotations

import logging
import threading
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from fwaudit import ENGINE_VERSION
from fwaudit.catalog import CATEGORIES, CHECKS, CONTROLS, FRAMEWORKS, TERMS

from . import jobs
from .api import admin, audits, auth, findings, reports
from .config import settings
from .db import maker
from .security import DB, Viewer, has_session, redis_client

log = logging.getLogger("fwaudit")
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    c = settings()
    c.keys()                                  # fail at start, not at the first upload
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stop = threading.Event()
    if c.env != "test":
        jobs.resume()
        if not c.redis_url:
            def loop():
                while not stop.wait(3600):
                    try:
                        jobs.cleanup()
                    except Exception:
                        log.exception("cleanup failed")
            threading.Thread(target=loop, daemon=True).start()
    yield
    stop.set()


def create_app() -> FastAPI:
    c = settings()
    dev = c.env != "production"
    app = FastAPI(title=f"{c.product_name} API", version=ENGINE_VERSION, lifespan=lifespan, docs_url="/api/docs" if dev else None, redoc_url=None, openapi_url="/api/openapi.json" if dev else None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=c.hosts)
    body_limit = (c.max_upload_mb << 20) + (1 << 20)

    @app.middleware("http")
    async def guard(req: Request, call_next):
        rid = uuid.uuid4().hex[:12]
        try:
            size = int(req.headers.get("content-length") or 0)
        except ValueError:
            size = body_limit + 1
        # the framework stores a form in temporary files before any other check, so the size must be known and large bodies need a session
        if size > body_limit:
            res = JSONResponse({"detail": {"code": "file_too_large", "limit_mb": c.max_upload_mb}}, 413)
        elif "transfer-encoding" in req.headers:
            res = JSONResponse({"detail": {"code": "length_required"}}, 411)
        elif size > 1 << 20 and not await run_in_threadpool(has_session, req):
            res = JSONResponse({"detail": {"code": "not_authenticated"}}, 401)
        else:
            try:
                res = await call_next(req)
            except Exception:
                log.exception("request %s failed: %s %s", rid, req.method, req.url.path)
                res = JSONResponse({"detail": {"code": "internal_error", "request_id": rid}}, 500)
        h = res.headers
        h["X-Request-ID"] = rid
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if not (dev and req.url.path.startswith("/api/docs")):
            h["Content-Security-Policy"] = CSP
        if c.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if req.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return res

    @app.exception_handler(RequestValidationError)
    async def invalid(req: Request, e: RequestValidationError):
        # never echo the submitted value: it may be a password or configuration text
        x = e.errors()[0]
        return JSONResponse({"detail": {"code": "invalid_input", "field": ".".join(str(i) for i in x["loc"][1:]), "detail": x["msg"][:200]}}, 422)

    api = APIRouter(prefix="/api")

    @api.get("/health")
    def health(db: DB) -> JSONResponse:
        out = {"database": True, "queue": True}
        try:
            db.execute(text("SELECT 1"))
        except Exception:
            out["database"] = False
        try:
            if (r := redis_client()) is not None:
                r.ping()
        except Exception:
            out["queue"] = False
        return JSONResponse({"ok": all(out.values()), **out}, 200 if all(out.values()) else 503)

    @api.get("/public")
    def public() -> dict:
        return {"name": {"en": c.product_name, "ar": c.product_name_ar}}

    @api.get("/meta")
    def meta(u: Viewer) -> dict:
        """Catalogue texts and lists the interface needs. No customer data."""
        return {"engine_version": ENGINE_VERSION, "max_upload_mb": c.max_upload_mb, "terms": TERMS, "categories": CATEGORIES,
                "checks": {k: {"category": s.category, "title": {lg: s.text[lg].get("title", "") for lg in ("en", "ar")}, "max_severity": s.max_severity, "controls": s.controls} for k, s in CHECKS.items()},
                "frameworks": {k: v["name"] for k, v in FRAMEWORKS.items()}, "controls": {k: v["title"] for k, v in CONTROLS.items()},
                "vendors": VENDORS}
    for m in (auth, admin, audits, findings, reports):
        api.include_router(m.router)
    app.include_router(api)

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def no_route(rest: str):
        return JSONResponse({"detail": {"code": "not_found"}}, 404)

    root = Path(c.static_dir).resolve() if c.static_dir else None
    if root and (root / "index.html").is_file():
        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            f = (root / path).resolve()
            if path and f.is_file() and f.is_relative_to(root):
                return FileResponse(f, headers={"Cache-Control": "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"})
            return FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"})
    return app


def _vendors() -> list[dict]:
    from fwaudit.parsers.base import KNOWN, registry
    ok = {p.vendor for p in registry()}
    return [{"id": v, "product": p, "supported": v in ok} for v, p in KNOWN.items()]


VENDORS = _vendors()
app = create_app()


def session_factory():
    return maker()
