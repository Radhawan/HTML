from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, File, Form, Query, Request, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import undefer

from .. import ai
from ..activity import record
from ..models import Attachment, Audit, FindingEvent, FindingRow, Organization, User, now
from ..present import STATUSES, brief, full
from ..security import DB, ROLES, Analyst, Viewer, client_ip, evidence_type, fail, rate, read_upload, safe_name, scan_malware
from .audits import SEV, latest, own_audit

router = APIRouter(tags=["findings"])
Status = Literal["open", "under_review", "in_progress", "remediated", "accepted_risk", "false_positive"]
SORT = {"score": (FindingRow.score.desc(),), "severity": (FindingRow.severity_rank, FindingRow.score.desc()), "business": (FindingRow.business_score.desc(),), "subject": (FindingRow.subject_type, FindingRow.subject_id),
        "status": (FindingRow.status, FindingRow.severity_rank), "updated": (FindingRow.updated_at.desc(),), "category": (FindingRow.category, FindingRow.severity_rank)}


def own(db, u: User, fid: str) -> FindingRow:
    f = db.scalar(select(FindingRow).where(FindingRow.id == fid, FindingRow.org_id == u.org_id).options(undefer(FindingRow.data)))
    if not f:
        raise fail(404, "not_found")
    return f


@router.get("/findings")
def findings(u: Viewer, db: DB, audit_id: str = "", firewall_id: str = "", vendor: str = "", severity: Annotated[list[str], Query()] = [], category: Annotated[list[str], Query()] = [],  # noqa: B006
             status: Annotated[list[str], Query()] = [], zone: str = "", assignee: str = "", check_id: str = "", control: str = "", assurance: str = "", q: str = Query("", max_length=100),  # noqa: B006
             sort: str = "severity", limit: int = 50, offset: int = 0) -> dict:
    """Without audit_id: the newest completed audit of every firewall."""
    if audit_id:
        ids = [own_audit(db, u, audit_id).id]
    else:
        ids = [a.id for a in latest(db, u.org_id).values() if (not firewall_id or a.firewall_id == firewall_id) and (not vendor or a.vendor == vendor)]
    w = [FindingRow.org_id == u.org_id, FindingRow.audit_id.in_(ids)]
    for col, vals in ((FindingRow.severity, severity), (FindingRow.category, category), (FindingRow.status, status)):
        if vals:
            w.append(col.in_(vals))
    if zone:
        w.append(FindingRow.zones.contains(f"|{zone}|", autoescape=True))
    if assignee:
        w.append(FindingRow.assignee_id.is_(None) if assignee == "none" else FindingRow.assignee_id == (u.id if assignee == "me" else assignee))
    if check_id:
        w.append(FindingRow.check_id == check_id)
    if assurance:
        w.append(FindingRow.assurance == assurance)
    if control:
        from fwaudit.catalog import CHECKS
        w.append(FindingRow.check_id.in_([c for c, s in CHECKS.items() if control in s.controls] + ["CUSTOM"]))
    if q.strip():
        s = q.strip()
        w.append(or_(FindingRow.subject_id == s, FindingRow.subject_id.icontains(s, autoescape=True), FindingRow.subject_name.icontains(s, autoescape=True), FindingRow.check_id.icontains(s, autoescape=True), FindingRow.number.icontains(s, autoescape=True)))
    total = db.scalar(select(func.count()).select_from(FindingRow).where(*w))
    facets = {n: dict(db.execute(select(c, func.count()).where(*w).group_by(c)).all()) for n, c in (("severity", FindingRow.severity), ("category", FindingRow.category), ("status", FindingRow.status))}
    rows = db.scalars(select(FindingRow).where(*w).options(undefer(FindingRow.data)).order_by(*SORT.get(sort, SORT["severity"]), FindingRow.severity_rank, FindingRow.number, FindingRow.id)
                      .limit(max(1, min(limit, 200))).offset(max(0, offset))).all()
    fw = {a.id: a for a in db.scalars(select(Audit).where(Audit.id.in_({r.audit_id for r in rows})))}
    zs = sorted({z for (x,) in db.execute(select(FindingRow.zones).where(FindingRow.audit_id.in_(ids)).distinct()) for z in x.split("|") if z})
    return {"total": total, "facets": facets, "zones": zs, "items": [brief(r) | {"firewall": fw[r.audit_id].firewall.name, "vendor": fw[r.audit_id].vendor} for r in rows]}


@router.get("/findings/{fid}")
def finding(fid: str, u: Viewer, db: DB) -> dict:
    f = own(db, u, fid)
    a = db.get(Audit, f.audit_id)
    out = full(f, a)
    rel = db.scalars(select(FindingRow).where(FindingRow.audit_id == a.id, FindingRow.number.in_(out["related_findings"])).options(undefer(FindingRow.data))).all()
    order = {n: i for i, n in enumerate(out["related_findings"])}
    out["related_findings"] = [{k: b[k] for k in ("id", "number", "severity", "title", "subject", "status")} for b in map(brief, sorted(rel, key=lambda r: order[r.number]))]
    # position in the default order, for previous/next navigation
    ids = list(db.scalars(select(FindingRow.id).where(FindingRow.audit_id == a.id).order_by(FindingRow.severity_rank, FindingRow.score.desc(), FindingRow.number)))
    i = ids.index(f.id)
    out["previous"], out["next"] = ids[i - 1] if i else None, ids[i + 1] if i + 1 < len(ids) else None
    out["history"] = history(db, f)
    return out


def history(db, f: FindingRow) -> list[dict]:
    names = {x.id: x.name for x in db.scalars(select(User).where(User.org_id == f.org_id))}
    att = {}
    for a in db.scalars(select(Attachment).where(Attachment.finding_id == f.id)):
        att[a.event_id] = {"id": a.id, "filename": a.filename, "size": a.size, "media_type": a.media_type, "sha256": a.sha256}
    out = []
    for e in db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(FindingEvent.at, FindingEvent.seq)):
        o, n = (names.get(e.old, e.old), names.get(e.new, e.new)) if e.kind == "assignee" else (e.old, e.new)
        out.append({"id": e.id, "at": e.at, "user": names.get(e.user_id) if e.user_id else None, "kind": e.kind, "old": o, "new": n, "note": e.note, "attachment": att.get(e.id)})
    return out


def event(db, f: FindingRow, u: User, kind: str, old: str = "", new: str = "", note: str | None = None) -> FindingEvent:
    n = db.scalar(select(func.count()).select_from(FindingEvent).where(FindingEvent.finding_id == f.id))
    e = FindingEvent(org_id=f.org_id, finding_id=f.id, user_id=u.id, kind=kind, old=old, new=new, note=note or None, seq=n + 1)
    db.add(e)
    f.updated_at = now()
    db.flush()
    return e


class Change(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=500)
    status: Status | None = None
    assignee_id: str | None = None              # "" removes the assignment
    due_date: datetime | None = None
    clear_due_date: bool = False
    comment: str = Field("", max_length=4000)
    accepted_until: datetime | None = None


@router.post("/findings/update")
def update(body: Change, u: Analyst, req: Request, db: DB) -> dict:
    rows = db.scalars(select(FindingRow).where(FindingRow.id.in_(body.ids), FindingRow.org_id == u.org_id)).all()
    if len(rows) != len(set(body.ids)):
        raise fail(404, "not_found")
    note = body.comment.strip()
    if body.status == "accepted_risk":
        if ROLES.index(u.role) < ROLES.index("auditor"):
            raise fail(403, "accept_needs_auditor")
        until = body.accepted_until.replace(tzinfo=None) if body.accepted_until else None
        if not note or not until or not now() < until <= now() + timedelta(days=366):
            raise fail(422, "accept_needs_reason_and_date")
    if body.status in ("false_positive", "remediated") and not note:
        raise fail(422, "comment_required")
    if body.assignee_id and not db.scalar(select(User.id).where(User.id == body.assignee_id, User.org_id == u.org_id, User.is_active.is_(True))):
        raise fail(422, "unknown_user")
    for f in rows:
        used = False
        if body.status and body.status != f.status:
            event(db, f, u, "status", f.status, body.status, note)
            used = True
            f.status = body.status
            f.accepted_until = body.accepted_until.replace(tzinfo=None) if body.status == "accepted_risk" else None
            record(db, "finding.status", user=u, obj=("finding", f.id), ip=client_ip(req), number=f.number, audit=f.audit_id, to=body.status)
        if body.assignee_id is not None and (body.assignee_id or None) != f.assignee_id:
            event(db, f, u, "assignee", f.assignee_id or "", body.assignee_id)
            f.assignee_id = body.assignee_id or None
        due = None if body.clear_due_date else body.due_date.replace(tzinfo=None) if body.due_date else f.due_date
        if due != f.due_date:
            event(db, f, u, "due_date", f.due_date.date().isoformat() if f.due_date else "", due.date().isoformat() if due else "")
            f.due_date = due
        if note and not used:
            event(db, f, u, "comment", note=note)
    db.commit()
    return {"updated": len(rows)}


@router.post("/findings/{fid}/evidence", status_code=201, dependencies=[rate("evidence", 30)])
async def add_evidence(fid: str, u: Analyst, req: Request, db: DB, file: Annotated[UploadFile, File()], note: Annotated[str, Form(max_length=4000)] = "") -> dict:
    f = own(db, u, fid)
    raw = await read_upload(file, 5 << 20)
    if not raw:
        raise fail(422, "empty_file")
    t = evidence_type(raw)
    scan_malware(raw)
    if db.scalar(select(func.count()).select_from(Attachment).where(Attachment.finding_id == fid)) >= 50:
        raise fail(409, "too_many_files")
    e = event(db, f, u, "evidence", note=note.strip())
    db.add(Attachment(org_id=f.org_id, finding_id=f.id, event_id=e.id, filename=safe_name(file.filename, "evidence"), media_type=t, size=len(raw), sha256=hashlib.sha256(raw).hexdigest(), blob=raw))
    record(db, "finding.evidence", user=u, obj=("finding", f.id), ip=client_ip(req), number=f.number)
    return {"history": history(db, f)}


@router.get("/evidence/{eid}")
def get_evidence(eid: str, u: Viewer, db: DB) -> Response:
    a = db.scalar(select(Attachment).where(Attachment.id == eid, Attachment.org_id == u.org_id))
    if not a:
        raise fail(404, "not_found")
    return download(a.blob, a.filename, "application/octet-stream")


def download(data: bytes, name: str, media: str) -> Response:
    from urllib.parse import quote
    ascii_name = "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in name) or "file"
    return Response(data, media_type=media, headers={"Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}", "Cache-Control": "no-store"})


class Export(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=5000)
    format: Literal["csv", "json"] = "csv"
    language: Literal["en", "ar"] = "en"


@router.post("/findings/export")
def export(body: Export, u: Viewer, req: Request, db: DB) -> Response:
    from ..reporting.data import findings_csv, findings_json
    rows = db.scalars(select(FindingRow).where(FindingRow.id.in_(body.ids), FindingRow.org_id == u.org_id).options(undefer(FindingRow.data)).order_by(FindingRow.severity_rank, FindingRow.score.desc())).all()
    if not rows:
        raise fail(404, "not_found")
    au = {a.id: a for a in db.scalars(select(Audit).where(Audit.id.in_({r.audit_id for r in rows})))}
    record(db, "findings.exported", user=u, ip=client_ip(req), count=len(rows), format=body.format)
    if body.format == "csv":
        return download(findings_csv(rows, au, body.language), "findings.csv", "text/csv; charset=utf-8")
    return download(findings_json(rows, au, body.language), "findings.json", "application/json")


class Explain(BaseModel):
    language: Literal["en", "ar"]
    audience: Literal["technical", "management"] = "technical"


@router.post("/findings/{fid}/explain", dependencies=[rate("ai", 10)])
def explain(fid: str, body: Explain, u: Analyst, req: Request, db: DB) -> dict:
    f = own(db, u, fid)
    out = ai.explain(db.get(Organization, u.org_id), f, body.language, body.audience)
    record(db, "ai.explained", user=u, obj=("finding", f.id), ip=client_ip(req), number=f.number)
    return out


__all__ = ["router", "SEV", "STATUSES"]
