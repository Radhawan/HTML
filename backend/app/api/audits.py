"""Firewalls, uploads, audits, comparison and dashboard."""
from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from typing import Annotated, Literal

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import undefer

from fwaudit.analysis.zones import KINDS
from fwaudit.parsers.base import get_parser

from .. import compare as cmp
from ..activity import record
from ..config import settings
from ..jobs import EngineError, run_engine, submit
from ..models import Audit, ConfigVersion, Firewall, FindingRow, User
from ..present import ACTIVE, brief, compliance
from ..reporting.data import bricks
from ..security import DB, Auditor, Viewer, client_ip, fail, rate, read_upload, safe_name, scan_malware

router = APIRouter(tags=["audits"])
SEV = ("critical", "high", "medium", "low", "info")
VENDORS = {"", "fortios", "cisco_asa", "panos"}
Crit = Literal["low", "medium", "high", "critical"]


# ------------------------------------------------------------------ firewalls
class FirewallBody(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    environment: str = Field("", max_length=60)
    criticality: Crit = "medium"
    zone_overrides: dict[str, str] = Field(default_factory=dict, max_length=200)
    sensitive_networks: list[str] = Field(default_factory=list, max_length=200)

    @field_validator("zone_overrides")
    @classmethod
    def _z(cls, v):
        if set(v.values()) - set(KINDS):
            raise ValueError("unknown zone type")
        return v

    @field_validator("sensitive_networks")
    @classmethod
    def _n(cls, v):
        return [str(ipaddress.ip_network(x.strip(), strict=False)) for x in v if x.strip()]


def fw_view(f: Firewall) -> dict:
    return {k: getattr(f, k) for k in ("id", "name", "vendor", "model", "version", "environment", "criticality", "zone_overrides", "created_at")} | {"sensitive_networks": f.sensitive_networks or []}


def own_fw(db, u: User, fid: str) -> Firewall:
    f = db.scalar(select(Firewall).where(Firewall.id == fid, Firewall.org_id == u.org_id))
    if not f:
        raise fail(404, "not_found")
    return f


@router.get("/firewalls")
def firewalls(u: Viewer, db: DB) -> list[dict]:
    last = latest(db, u.org_id)
    out = []
    for f in db.scalars(select(Firewall).where(Firewall.org_id == u.org_id).order_by(Firewall.name)):
        a = last.get(f.id)
        out.append(fw_view(f) | {"last_audit": audit_view(a) if a else None, "hostname": ((a.summary or {}).get("device") or {}).get("hostname", "") if a else "", "audits": db.scalar(select(func.count()).select_from(Audit).where(Audit.firewall_id == f.id))})
    return out


@router.put("/firewalls/{fid}")
def edit_firewall(fid: str, body: FirewallBody, u: Auditor, req: Request, db: DB) -> dict:
    f = own_fw(db, u, fid)
    if db.scalar(select(Firewall.id).where(Firewall.org_id == u.org_id, Firewall.name == body.name, Firewall.id != fid)):
        raise fail(409, "name_exists")
    for k, v in body.model_dump().items():
        setattr(f, k, v)
    record(db, "firewall.changed", user=u, obj=("firewall", f.id), ip=client_ip(req), name=f.name, criticality=f.criticality)
    return fw_view(f)


@router.delete("/firewalls/{fid}")
def delete_firewall(fid: str, u: Auditor, req: Request, db: DB) -> dict:
    """Deletes the firewall with every configuration, audit, finding and report."""
    f = own_fw(db, u, fid)
    db.delete(f)
    record(db, "firewall.deleted", user=u, obj=("firewall", fid), ip=client_ip(req), name=f.name)
    return {"ok": True}


# ------------------------------------------------------------------ uploads
def check_vendor(v: str) -> str:
    if v not in VENDORS:
        raise fail(422, "unsupported_vendor")
    return v


def engine_fail(e: EngineError):
    return fail(422, e.code, detail=e.detail)


@router.post("/audits/inspect", dependencies=[rate("upload", 20)])
async def inspect(u: Auditor, file: Annotated[UploadFile, File()], vendor: Annotated[str, Form()] = "") -> dict:
    """Detect and parse a file without storing it."""
    raw = await read_upload(file, settings().max_upload_mb << 20)
    await run_in_threadpool(scan_malware, raw)
    try:
        r = await run_in_threadpool(run_engine, raw, {}, check_vendor(vendor), None, "inspect")
    except EngineError as e:
        raise engine_fail(e)
    return r | {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "filename": safe_name(file.filename)}


@router.post("/audits", status_code=201, dependencies=[rate("upload", 20)])
async def create_audit(u: Auditor, req: Request, db: DB, file: Annotated[UploadFile, File()], name: Annotated[str, Form(max_length=160)] = "", firewall_id: Annotated[str, Form()] = "",
                       firewall_name: Annotated[str, Form(max_length=120)] = "", criticality: Annotated[Crit, Form()] = "medium", environment: Annotated[str, Form(max_length=60)] = "",
                       vendor: Annotated[str, Form()] = "") -> dict:
    raw = await read_upload(file, settings().max_upload_mb << 20)
    await run_in_threadpool(scan_malware, raw)
    check_vendor(vendor)
    if firewall_id:
        fw = own_fw(db, u, firewall_id)
    else:
        n = firewall_name.strip() or safe_name(file.filename).rsplit(".", 1)[0]
        fw = db.scalar(select(Firewall).where(Firewall.org_id == u.org_id, Firewall.name == n))
        if fw:
            raise fail(409, "name_exists")
        fw = Firewall(org_id=u.org_id, name=n[:120], criticality=criticality, environment=environment)
        db.add(fw)
        db.flush()
    sha = hashlib.sha256(raw).hexdigest()
    cv = db.scalar(select(ConfigVersion).where(ConfigVersion.firewall_id == fw.id, ConfigVersion.sha256 == sha))
    if not cv:
        cv = ConfigVersion(org_id=u.org_id, firewall_id=fw.id, sha256=sha, size=len(raw), filename=safe_name(file.filename), blob=raw, uploaded_by=u.id)
        db.add(cv)
        db.flush()
    a = start(db, u, fw, cv, name, vendor)
    record(db, "audit.created", user=u, obj=("audit", a.id), ip=client_ip(req), firewall=fw.name, sha256=sha, size=len(raw))
    await run_in_threadpool(submit, "audit", a.id)
    return {"id": a.id, "firewall_id": fw.id}


def start(db, u: User, fw: Firewall, cv: ConfigVersion, name: str, vendor: str) -> Audit:
    n = db.scalar(select(func.count()).select_from(Audit).where(Audit.firewall_id == fw.id)) + 1
    a = Audit(org_id=u.org_id, firewall_id=fw.id, config_id=cv.id, name=name.strip() or f"{fw.name} #{n}"[:160], vendor_override=vendor, created_by=u.id)
    db.add(a)
    db.flush()
    return a


@router.post("/audits/{aid}/rerun", status_code=201)
def rerun(aid: str, u: Auditor, req: Request, db: DB) -> dict:
    """Analyse the same configuration again, for example after the risk policy changed."""
    old = own_audit(db, u, aid)
    a = start(db, u, old.firewall, old.config, "", old.vendor_override)
    record(db, "audit.created", user=u, obj=("audit", a.id), ip=client_ip(req), firewall=old.firewall.name, rerun_of=aid)
    submit("audit", a.id)
    return {"id": a.id, "firewall_id": a.firewall_id}


# ------------------------------------------------------------------ audits
def own_audit(db, u: User, aid: str, *cols) -> Audit:
    a = db.scalar(select(Audit).where(Audit.id == aid, Audit.org_id == u.org_id).options(*[undefer(c) for c in cols]))
    if not a:
        raise fail(404, "not_found")
    return a


def done(db, u: User, aid: str, *cols) -> Audit:
    a = own_audit(db, u, aid, *cols)
    if a.status != "completed":
        raise fail(409, "audit_not_ready")
    return a


def latest(db, org: str) -> dict[str, Audit]:
    """Newest completed audit of every firewall."""
    out: dict[str, Audit] = {}
    for a in db.scalars(select(Audit).where(Audit.org_id == org, Audit.status == "completed").order_by(Audit.created_at, Audit.finished_at)):
        out[a.firewall_id] = a
    return out


def audit_view(a: Audit) -> dict:
    return {k: getattr(a, k) for k in ("id", "name", "firewall_id", "status", "stage", "progress", "error_code", "error_detail", "vendor", "version", "posture", "coverage", "counts", "options", "engine_version",
                                       "created_by", "created_at", "started_at", "finished_at")} | {"firewall_name": a.firewall.name, "config": {"id": a.config_id, "sha256": a.config.sha256, "size": a.config.size, "filename": a.config.filename}}


@router.get("/audits")
def audits(u: Viewer, db: DB, firewall_id: str = "", limit: int = 100, offset: int = 0) -> dict:
    q = select(Audit).where(Audit.org_id == u.org_id)
    if firewall_id:
        q = q.where(Audit.firewall_id == firewall_id)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    return {"total": total, "items": [audit_view(a) for a in db.scalars(q.order_by(Audit.created_at.desc()).limit(max(1, min(limit, 200))).offset(max(0, offset)))]}


@router.get("/audits/{aid}")
def audit(aid: str, u: Viewer, db: DB) -> dict:
    a = own_audit(db, u, aid, Audit.summary)
    s = a.summary or {}
    stats = {k: v for k, v in s.get("stats", {}).items() if k not in ("dependencies", "relation_links")}
    return audit_view(a) | {"summary": {**s, "stats": stats} if s else None, "remediation": status_counts(db, [a.id])}


@router.get("/audits/{aid}/progress")
def progress(aid: str, u: Viewer, db: DB) -> dict:
    a = own_audit(db, u, aid)
    return {k: getattr(a, k) for k in ("id", "status", "stage", "progress", "error_code", "error_detail")}


@router.delete("/audits/{aid}")
def delete_audit(aid: str, u: Auditor, req: Request, db: DB) -> dict:
    a = own_audit(db, u, aid)
    cid, name = a.config_id, a.name
    db.delete(a)
    db.flush()
    if not db.scalar(select(Audit.id).where(Audit.config_id == cid).limit(1)):
        db.delete(db.get(ConfigVersion, cid))              # no audit left: the configuration goes too
    record(db, "audit.deleted", user=u, obj=("audit", aid), ip=client_ip(req), name=name)
    return {"ok": True}


@router.get("/audits/{aid}/model/{part}")
def model(aid: str, part: Literal["rules", "nat", "objects", "network", "vpn", "management"], u: Viewer, db: DB) -> dict:
    a = done(db, u, aid, Audit.model, Audit.summary)
    m, st = a.model, a.summary["stats"]
    if part == "rules":
        per: dict[str, list] = {}
        for f in db.scalars(select(FindingRow).where(FindingRow.audit_id == aid, FindingRow.subject_type == "rule").options(undefer(FindingRow.data))):
            per.setdefault(f.data["subject"]["key"], []).append({"id": f.id, "number": f.number, "severity": f.severity, "check_id": f.check_id, "status": f.status})
        links = st.get("relation_links", {})
        return {"rules": [r | {"findings": per.get(r["key"], []), "relations": links.get(r["key"], [])} for r in m["rules"]]}
    if part == "nat":
        return {"nat": m["nat_rules"]}
    if part == "objects":
        return {k: m[k] for k in ("addresses", "address_groups", "services", "service_groups", "schedules")} | {"dependencies": st.get("dependencies", {}), "rules": {r["key"]: {"id": r["id"], "name": r["name"]} for r in m["rules"]}}
    if part == "network":
        return {"interfaces": m["interfaces"], "zones": m["zones"], "routes": m["routes"], "matrix": st.get("zone_matrix", []), "classes": st.get("zones", [])}
    if part == "vpn":
        return {"tunnels": m["tunnels"], "remote_access": m["remote_access"]}
    return {"access": m["mgmt_access"], "admins": m["admins"], "snmp": m["snmp"], "log_targets": m["log_targets"], "ha": m["ha"], "settings": m["settings"]}


@router.get("/audits/{aid}/source")
def source(aid: str, u: Viewer, db: DB, start: int = 1, end: int = 200) -> dict:
    """Original configuration with every secret masked."""
    a = done(db, u, aid)
    from fwaudit.parsers.base import decode
    lines = get_parser(a.vendor).redact(decode(a.config.blob).lines)
    start = max(1, start)
    end = min(len(lines), end, start + 999)
    return {"start": start, "total": len(lines), "lines": [x[:1000] for x in lines[start - 1:end]]}


def _active_rows(db, ids: list[str]) -> list[tuple[str, str, tuple]]:
    q = select(FindingRow).where(FindingRow.audit_id.in_(ids), FindingRow.status.in_(ACTIVE))
    out = []
    for f in db.scalars(q):
        extra = tuple(f.data["custom"].get("controls") or ()) if f.check_id == "CUSTOM" else ()
        out.append((f.check_id, f.severity, extra))
    return out


@router.get("/audits/{aid}/compliance")
def audit_compliance(aid: str, u: Viewer, db: DB) -> list[dict]:
    a = done(db, u, aid, Audit.summary)
    return compliance(_active_rows(db, [aid]), {o["check_id"]: o["status"] for o in a.summary["outcomes"]})


@router.get("/compare")
def compare(base: str, target: str, u: Viewer, db: DB) -> dict:
    a, b = done(db, u, base, Audit.model), done(db, u, target, Audit.model)

    def fs(x: Audit) -> dict[str, dict]:
        return {f.fingerprint: brief(f) for f in db.scalars(select(FindingRow).where(FindingRow.audit_id == x.id).order_by(FindingRow.severity_rank, FindingRow.score.desc()).options(undefer(FindingRow.data)))}
    return {"base": audit_view(a), "target": audit_view(b), "same_vendor": a.vendor == b.vendor, "config": cmp.configs(a.model, b.model), "findings": cmp.findings(fs(a), fs(b)),
            "score": {"before": a.posture, "after": b.posture}}


# ------------------------------------------------------------------ dashboard
def status_counts(db, ids: list[str]) -> dict[str, int]:
    return dict(db.execute(select(FindingRow.status, func.count()).where(FindingRow.audit_id.in_(ids)).group_by(FindingRow.status)).all()) if ids else {}


@router.get("/dashboard")
def dashboard(u: Viewer, db: DB, firewall_id: str = "") -> dict:
    """Aggregates the newest completed audit of every firewall (or of one firewall)."""
    last = latest(db, u.org_id)
    if firewall_id:
        own_fw(db, u, firewall_id)
        last = {k: v for k, v in last.items() if k == firewall_id}
    ids = [a.id for a in last.values()]
    if not ids:
        return {"firewalls": [], "empty": True}
    per: dict[str, Counter] = {i: Counter() for i in ids}
    active, cats, zones = Counter(), {}, {}
    for aid, sev, cat, zs, st, n in db.execute(select(FindingRow.audit_id, FindingRow.severity, FindingRow.category, FindingRow.zones, FindingRow.status, func.count())
                                               .where(FindingRow.audit_id.in_(ids)).group_by(FindingRow.audit_id, FindingRow.severity, FindingRow.category, FindingRow.zones, FindingRow.status)):
        if st not in ACTIVE:
            continue
        per[aid][sev] += n
        active[sev] += n
        cats.setdefault(cat, Counter())[sev] += n
        for z in {x for x in zs.split("|") if x}:
            zones.setdefault(z, Counter())[sev] += n
    full = {a.id: a for a in db.scalars(select(Audit).where(Audit.id.in_(ids)).options(undefer(Audit.summary)))}
    worst: dict[str, dict[str, str]] = {i: {} for i in ids}
    for f in db.scalars(select(FindingRow).where(FindingRow.audit_id.in_(ids), FindingRow.subject_type == "rule", FindingRow.status.in_(ACTIVE)).order_by(FindingRow.severity_rank).options(undefer(FindingRow.data))):
        worst[f.audit_id].setdefault(f.data["subject"]["key"], f.severity)
    walls = {a.id: bricks([{"key": k, "id": i, "name": n, "enabled": e, "action": x} for k, i, n, e, x in a.summary["stats"].get("wall", [])], worst[a.id], 120) for a in full.values()}
    top, svc, warnings, outcomes = [], [], [], {}
    for a in full.values():
        st = a.summary["stats"]
        top += [r | {"firewall": a.firewall.name, "audit_id": a.id} for r in st.get("top_rules", [])]
        svc += [s | {"firewall": a.firewall.name, "audit_id": a.id} for s in st.get("exposed_services", [])]
        p = a.summary["parse"]
        warnings.append({"firewall": a.firewall.name, "audit_id": a.id, "errors": sum(i["level"] == "error" for i in p["issues"]), "warnings": sum(i["level"] == "warning" for i in p["issues"]),
                         "unsupported_lines": p["unsupported"], "coverage": p["coverage_pct"]})
        for o in a.summary["outcomes"]:
            if outcomes.get(o["check_id"]) != "issues_found":
                outcomes[o["check_id"]] = o["status"] if o["status"] in ("issues_found", "no_issue_found") else outcomes.get(o["check_id"], o["status"])
    comp = [{k: c[k] for k in ("framework", "name", "summary")} for c in compliance(_active_rows(db, ids), outcomes)]
    trend = [{"at": a.created_at, "audit_id": a.id, "firewall": a.firewall.name, "firewall_id": a.firewall_id, "posture": a.posture, "counts": a.counts}
             for a in db.scalars(select(Audit).where(Audit.org_id == u.org_id, Audit.status == "completed", *([Audit.firewall_id == firewall_id] if firewall_id else [])).order_by(Audit.created_at.desc()).limit(60))][::-1]
    scored = [a.posture for a in full.values() if a.posture is not None]
    return {
        "empty": False, "firewalls": [audit_view(a) | {"active": {s: per[a.id][s] for s in SEV}, "wall": walls[a.id]} for a in sorted(full.values(), key=lambda x: (x.posture if x.posture is not None else 101))],
        "totals": {"rules": sum(a.counts["rules"] for a in full.values()), "objects": sum(a.counts["objects"] for a in full.values()), "findings": sum(active.values()), **{s: active[s] for s in SEV}},
        # the weakest firewall decides: an average would hide it
        "posture": {"lowest": min(scored) if scored else None, "average": round(sum(scored) / len(scored)) if scored else None},
        "categories": [{"category": c, **{s: n[s] for s in SEV}, "total": sum(n.values())} for c, n in sorted(cats.items(), key=lambda x: -sum(x[1].values()))],
        "zones": [{"zone": z, **{s: n[s] for s in SEV}, "total": sum(n.values())} for z, n in sorted(zones.items(), key=lambda x: -sum(x[1].values()))[:12]],
        "top_rules": sorted(top, key=lambda r: -r["score"])[:8], "exposed_services": sorted(svc, key=lambda s: (-s["risky"], -len(s["rules"])))[:10],
        "remediation": status_counts(db, ids), "compliance": comp, "parsing": warnings, "checks": dict(Counter(outcomes.values())), "trend": trend,
    }
