from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select

from ..activity import record
from ..jobs import submit
from ..models import Audit, Report
from ..reporting.data import KINDS, SECTIONS
from ..security import DB, Auditor, User, Viewer, client_ip, fail, rate
from .audits import done
from .findings import download

router = APIRouter(tags=["reports"])
Sev = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["open", "under_review", "in_progress", "remediated", "accepted_risk", "false_positive"]


class NewReport(BaseModel):
    audit_id: str
    kind: Literal["executive", "technical", "full", "compliance", "findings", "custom"]
    format: Literal["pdf", "html", "json", "csv"]
    language: Literal["en", "ar"]
    sections: list[Literal[SECTIONS]] = Field(default_factory=list)          # type: ignore[valid-type]
    severities: list[Sev] = Field(default_factory=list)
    statuses: list[Status] = Field(default_factory=list)
    classification: Literal["internal", "confidential", "restricted"] = "confidential"

    @model_validator(mode="after")
    def _custom(self):
        if self.kind == "custom" and not self.sections:
            raise ValueError("a custom report needs at least one section")
        return self


def view(r: Report, a: Audit) -> dict:
    return {k: getattr(r, k) for k in ("id", "audit_id", "kind", "format", "language", "options", "status", "error", "filename", "size", "sha256", "created_by", "created_at")} | {"audit_name": a.name, "firewall_name": a.firewall.name}


def own(db, u: User, rid: str) -> Report:
    r = db.scalar(select(Report).where(Report.id == rid, Report.org_id == u.org_id))
    if not r:
        raise fail(404, "not_found")
    return r


@router.get("/report-options")
def options(u: Viewer) -> dict:
    from ..reporting.data import STR
    return {"kinds": {k: list(v) for k, v in KINDS.items()} | {"custom": []}, "sections": {x: STR["s_" + x] for x in SECTIONS}, "kind_names": {k: STR["k_" + k] for k in (*KINDS, "custom")}}


@router.get("/reports")
def reports(u: Viewer, db: DB, audit_id: str = "") -> list[dict]:
    q = select(Report, Audit).join(Audit, Audit.id == Report.audit_id).where(Report.org_id == u.org_id).order_by(Report.created_at.desc()).limit(200)
    if audit_id:
        q = q.where(Report.audit_id == audit_id)
    return [view(r, a) for r, a in db.execute(q)]


@router.post("/reports", status_code=201, dependencies=[rate("report", 20)])
def create(body: NewReport, u: Auditor, req: Request, db: DB) -> dict:
    a = done(db, u, body.audit_id)
    r = Report(org_id=u.org_id, audit_id=a.id, kind=body.kind, format=body.format, language=body.language, options=body.model_dump(include={"sections", "severities", "statuses", "classification"}), created_by=u.id)
    db.add(r)
    db.flush()
    record(db, "report.created", user=u, obj=("report", r.id), ip=client_ip(req), kind=r.kind, format=r.format, language=r.language, audit=a.id)
    submit("report", r.id)
    db.refresh(r)
    return view(r, a)


@router.get("/reports/{rid}")
def report(rid: str, u: Viewer, db: DB) -> dict:
    r = own(db, u, rid)
    return view(r, db.get(Audit, r.audit_id))


@router.get("/reports/{rid}/download")
def get(rid: str, u: Viewer, req: Request, db: DB) -> Response:
    from ..reporting.build import MEDIA
    r = own(db, u, rid)
    if r.status != "completed" or r.blob is None:
        raise fail(409, "report_not_ready")
    record(db, "report.downloaded", user=u, obj=("report", r.id), ip=client_ip(req), filename=r.filename)
    return download(r.blob, r.filename, MEDIA[r.format])


@router.delete("/reports/{rid}")
def remove(rid: str, u: Auditor, req: Request, db: DB) -> dict:
    r = own(db, u, rid)
    db.delete(r)
    record(db, "report.deleted", user=u, obj=("report", rid), ip=client_ip(req), filename=r.filename)
    return {"ok": True}
