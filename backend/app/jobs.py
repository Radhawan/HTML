"""Background work: audits and reports. Celery with Redis, or threads inside a single web process."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .config import settings
from .db import maker
from .models import Attachment, Audit, CustomRuleRow, Firewall, FindingEvent, FindingRow, Organization, Report, UserSession, now

log = logging.getLogger("fwaudit.jobs")
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ROOT = str(Path(__file__).resolve().parents[1])


class EngineError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


def run_engine(raw: bytes, options: dict[str, Any], vendor: str | None = None, progress: Callable[[str, int], None] | None = None, mode: str = "audit") -> dict[str, Any]:
    """Execute the engine in a separate, limited process. The configuration goes through a pipe only."""
    c = settings()
    head = json.dumps({"options": options, "vendor": vendor or None, "mode": mode, "memory_mb": c.analysis_memory_mb, "cpu_seconds": c.analysis_timeout_s}).encode() + b"\n"
    p = subprocess.Popen([sys.executable, "-m", "fwaudit.sandbox", "--worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,  # noqa: S603
                         cwd=ROOT, env={"PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1", "LANG": "C.UTF-8", "PYTHONPATH": ROOT}, close_fds=True)
    timer = threading.Timer(c.analysis_timeout_s + 10, p.kill)
    timer.start()
    chunks: list[bytes] = []

    def feed() -> None:
        try:
            p.stdin.write(head + raw)
            p.stdin.close()
        except OSError:
            pass
    ts = [threading.Thread(target=feed, daemon=True), threading.Thread(target=lambda: chunks.append(p.stdout.read()), daemon=True)]
    for t in ts:
        t.start()
    try:
        for line in p.stderr:
            try:
                m = json.loads(line)
                if progress:
                    progress(str(m["stage"])[:60], int(m["pct"]))
            except (ValueError, KeyError, TypeError):
                log.warning("engine: %s", line.decode("utf-8", "replace").rstrip()[:200])
        for t in ts:
            t.join()
        code = p.wait()
    finally:
        timer.cancel()
        if p.poll() is None:
            p.kill()
            p.wait()
        for f in (p.stdout, p.stderr):
            f.close()
    out = chunks[0] if chunks else b""
    if code != 0 or not out:
        raise EngineError("analysis_timeout" if code in (-9, -24) else "analysis_crashed", f"exit {code}")
    res = json.loads(out)
    if not res["ok"]:
        raise EngineError(res["code"], res.get("detail", ""))
    return res["result"]


def engine_options(db: Session, org: Organization, fw: Firewall) -> dict[str, Any]:
    rules = db.scalars(select(CustomRuleRow).where(CustomRuleRow.org_id == org.id, CustomRuleRow.enabled.is_(True)).order_by(CustomRuleRow.code)).all()
    return {"risk": org.settings.get("risk_policy") or {}, "criticality": fw.criticality, "environment": fw.environment, "zone_overrides": fw.zone_overrides or {},
            "sensitive_networks": fw.sensitive_networks or [], "custom_rules": [r.definition for r in rules]}


def process_audit(audit_id: str) -> None:
    with maker()() as db:
        a = db.get(Audit, audit_id)
        if not a or a.status not in ("queued", "running"):
            return
        a.status, a.started_at, a.stage = "running", now(), "detect"
        db.commit()
        try:
            opts = engine_options(db, db.get(Organization, a.org_id), a.firewall)
            last = [0]

            def say(stage: str, pct: int) -> None:
                if pct != last[0]:
                    last[0] = pct
                    with maker()() as s:
                        s.execute(update(Audit).where(Audit.id == audit_id).values(stage=stage, progress=min(pct, 97)))
                        s.commit()
            res = run_engine(a.config.blob, opts, a.vendor_override or None, say)
            store_result(db, a, res, opts)
        except EngineError as e:
            db.rollback()
            db.execute(update(Audit).where(Audit.id == audit_id).values(status="failed", error_code=e.code, error_detail=e.detail[:300], finished_at=now()))
            db.commit()
        except Exception as e:
            log.exception("audit %s failed", audit_id)
            db.rollback()
            db.execute(update(Audit).where(Audit.id == audit_id).values(status="failed", error_code="analysis_crashed", error_detail=type(e).__name__, finished_at=now()))
            db.commit()


def store_result(db: Session, a: Audit, res: dict[str, Any], opts: dict[str, Any]) -> None:
    cfg = res["config"]
    parse = cfg.pop("parse")
    dev = cfg["device"]
    denom = parse["analyzed"] + parse["not_evaluated"] + parse["unsupported"] + parse["errors"]
    parse["coverage_pct"] = round(100 * parse["analyzed"] / denom, 1) if denom else 0.0
    prev = db.scalar(select(Audit).where(Audit.firewall_id == a.firewall_id, Audit.status == "completed", Audit.id != a.id).order_by(Audit.created_at.desc(), Audit.finished_at.desc()).limit(1))
    old = {f.fingerprint: f for f in db.scalars(select(FindingRow).where(FindingRow.audit_id == prev.id))} if prev else {}
    t = now()
    for f in res["findings"]:
        s = f["subject"]
        row = FindingRow(org_id=a.org_id, audit_id=a.id, number=f["id"], check_id=f["check_id"], category=f["category"], severity=f["severity"], severity_rank=RANK[f["severity"]], score=f["score"],
                         business_score=f["business_score"], priority=f["priority"], confidence=f["confidence"], assurance=f["assurance"], subject_type=s["type"], subject_id=s["id"][:200],
                         subject_name=s["name"][:200], zones=("|" + "|".join(dict.fromkeys(f["src_zones"] + f["dst_zones"])) + "|")[:1000], fingerprint=f["fingerprint"], data=f)
        db.add(row)
        if o := old.get(f["fingerprint"]):
            carry(db, row, o, t)
    a.vendor, a.version, a.engine_version = dev["vendor"], dev["version"], res["engine_version"]
    a.posture, a.coverage = res["posture"], parse["coverage_pct"]
    a.counts = {k: res["stats"].get("by_severity", {}).get(k, 0) for k in RANK} | {"rules": res["stats"]["rules"], "objects": res["stats"]["objects"], "total": len(res["findings"])}
    a.options = {k: opts[k] for k in ("risk", "criticality", "environment", "zone_overrides")} | {"custom_rules": [r["id"] for r in opts["custom_rules"]]}
    a.summary = {"device": dev, "parse": parse, "outcomes": res["outcomes"], "stats": res["stats"], "timings": res["timings"], "detections": res["detections"], "sha256": res["sha256"],
                 "capabilities": cfg["capabilities"], "encoding": res["encoding"]}
    a.model = cfg
    fw = a.firewall
    fw.vendor, fw.model, fw.version = dev["vendor"], dev["model"][:60], dev["version"][:30]
    a.status, a.stage, a.progress, a.finished_at = "completed", "done", 100, now()
    db.commit()


def carry(db: Session, row: FindingRow, o: FindingRow, t: datetime) -> None:
    """Take over the handling of the same finding from the previous audit of this firewall."""
    row.first_seen, row.assignee_id, row.due_date = o.first_seen, o.assignee_id, o.due_date
    status, kind = o.status, "carried"
    if o.status == "remediated":
        status, kind = "open", "reappeared"                       # the fix is not in the new configuration
    elif o.status == "accepted_risk" and (o.accepted_until is None or o.accepted_until < t):
        status, kind = "open", "acceptance_expired"
    row.status, row.accepted_until = status, o.accepted_until if status == "accepted_risk" else None
    if o.status != "open":
        db.flush()
        db.add(FindingEvent(org_id=row.org_id, finding_id=row.id, kind=kind, old=o.status, new=status))


def process_report(report_id: str) -> None:
    from .reporting.build import build_report
    with maker()() as db:
        r = db.get(Report, report_id)
        if not r or r.status != "queued":
            return
        r.status = "running"
        db.commit()
        try:
            build_report(db, r)
        except Exception as e:
            log.exception("report %s failed", report_id)
            db.rollback()
            db.execute(update(Report).where(Report.id == report_id).values(status="failed", error=type(e).__name__))
            db.commit()


def cleanup() -> dict[str, int]:
    """Remove expired sessions and reports, and fail jobs that lost their worker."""
    c, t = settings(), now()
    with maker()() as db:
        out = {"sessions": db.execute(delete(UserSession).where(UserSession.expires_at < t)).rowcount,
               "reports": db.execute(delete(Report).where(Report.created_at < t - timedelta(days=c.report_retention_days))).rowcount,
               "stale": db.execute(update(Audit).where(Audit.status == "running", Audit.started_at < t - timedelta(seconds=c.analysis_timeout_s * 3))
                                   .values(status="failed", error_code="analysis_timeout", finished_at=t)).rowcount}
        db.commit()
    return out


# ------------------------------------------------------------------ dispatch
@lru_cache
def celery():
    from celery import Celery
    app = Celery("fwaudit", broker=settings().redis_url)
    app.conf.update(task_acks_late=True, worker_prefetch_multiplier=1, task_ignore_result=True, task_serializer="json", accept_content=["json"], broker_connection_retry_on_startup=True,
                    task_time_limit=settings().analysis_timeout_s * 2 + 120, beat_schedule={"cleanup": {"task": "fwaudit.cleanup", "schedule": 3600.0}}, worker_hijack_root_logger=False)
    app.task(name="fwaudit.audit")(process_audit)
    app.task(name="fwaudit.report")(process_report)
    app.task(name="fwaudit.cleanup")(cleanup)
    return app


@lru_cache
def _pool() -> ThreadPoolExecutor:
    return ThreadPoolExecutor(settings().max_parallel_jobs, thread_name_prefix="fwa-job")


def submit(kind: str, ident: str) -> None:
    fn = {"audit": process_audit, "report": process_report}[kind]
    if settings().redis_url:
        celery().send_task(f"fwaudit.{kind}", args=[ident])
    elif settings().env == "test" and os.environ.get("FWA_SYNC_JOBS") == "1":
        fn(ident)
    else:
        _pool().submit(fn, ident)


def resume() -> None:
    """In-process mode: jobs that were interrupted by a restart run again."""
    if settings().redis_url:
        return
    with maker()() as db:
        db.execute(update(Audit).where(Audit.status == "running").values(status="queued", progress=0))
        db.execute(update(Report).where(Report.status == "running").values(status="queued"))
        db.commit()
        for kind, m in (("audit", Audit), ("report", Report)):
            for i in db.scalars(select(m.id).where(m.status == "queued").order_by(m.created_at)):
                submit(kind, i)


__all__ = ["Attachment", "submit", "resume", "cleanup", "run_engine", "EngineError", "process_audit", "process_report", "celery"]
