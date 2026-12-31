"""Tamper-evident activity log (hash chain per organisation)."""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .models import AuditLog, Organization, User, now

_LOCK = threading.Lock()
GENESIS = "0" * 64


def _digest(e: AuditLog, key: bytes) -> str:
    body = json.dumps([e.org_id, e.at.isoformat(), e.user_id, e.actor, e.action, e.object_type, e.object_id, e.ip, e.detail, e.prev_hash], ensure_ascii=False, sort_keys=True)
    # keyed with an encrypted key, so somebody with database access alone cannot recompute the chain
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def record(db: Session, action: str, *, user: User | None = None, org_id: str | None = None, obj: tuple[str, str] = ("", ""), ip: str = "", actor: str = "", **detail: Any) -> None:
    """Add an entry and commit it together with the pending changes of the session."""
    org = org_id or (user.org_id if user else "")
    with _LOCK:
        if db.get_bind().dialect.name == "postgresql":        # one writer per organisation across processes
            db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:o))"), {"o": "activity" + org})
        db.flush()
        prev = db.scalar(select(AuditLog.hash).where(AuditLog.org_id == org).order_by(AuditLog.id.desc()).limit(1)) or GENESIS
        e = AuditLog(org_id=org, at=now(), user_id=user.id if user else None, actor=(user.email if user else actor)[:254], action=action, object_type=obj[0], object_id=obj[1][:64], ip=ip[:64],
                     detail=json.loads(json.dumps(detail, default=str)), prev_hash=prev)
        e.hash = _digest(e, db.get(Organization, org).chain_key)
        db.add(e)
        db.commit()


def verify(db: Session, org_id: str) -> tuple[int, int | None]:
    """(number of entries, id of the first broken entry or None)."""
    prev, n, key = GENESIS, 0, db.get(Organization, org_id).chain_key
    for e in db.scalars(select(AuditLog).where(AuditLog.org_id == org_id).order_by(AuditLog.id)).yield_per(500):
        n += 1
        if e.prev_hash != prev or not hmac.compare_digest(e.hash, _digest(e, key)):
            return n, e.id
        prev = e.hash
    return n, None
