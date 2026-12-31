"""Users, risk policy, custom rules, activity log and the optional AI switch."""
from __future__ import annotations

import secrets
from typing import Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select

from fwaudit.catalog import CHECKS, CONTROLS
from fwaudit.custom import CustomRule
from fwaudit.scoring import RiskPolicy

from .. import ai
from ..activity import record, verify
from ..models import AuditLog, CustomRuleRow, Organization, User, UserSession, now
from ..security import DB, Admin, Auditor, Viewer, client_ip, close_sessions, fail, hash_password

router = APIRouter(tags=["administration"])


def view(u: User) -> dict:
    return {k: getattr(u, k) for k in ("id", "email", "name", "role", "is_active", "totp_enabled", "must_change_password", "last_login_at", "created_at", "locked_until")}


@router.get("/team")
def team(u: Viewer, db: DB) -> list[dict]:
    """Names for assignment lists."""
    return [{"id": x.id, "name": x.name, "role": x.role} for x in db.scalars(select(User).where(User.org_id == u.org_id, User.is_active.is_(True)).order_by(User.name))]


@router.get("/users")
def users(u: Admin, db: DB) -> list[dict]:
    return [view(x) for x in db.scalars(select(User).where(User.org_id == u.org_id).order_by(User.name))]


Role = Literal["viewer", "analyst", "auditor", "admin"]


class NewUser(BaseModel):
    email: str = Field(max_length=254, pattern=r"^[^@\s<>\"']+@[^@\s<>\"']+\.[^@\s<>\"']+$")
    name: str = Field(min_length=2, max_length=120)
    role: Role


def temp_password() -> str:
    return "-".join(secrets.token_hex(3) for _ in range(3))


@router.post("/users", status_code=201)
def add_user(body: NewUser, u: Admin, req: Request, db: DB) -> dict:
    if db.scalar(select(User.id).where(func.lower(User.email) == body.email.lower())):
        raise fail(409, "email_exists")
    pw = temp_password()
    x = User(org_id=u.org_id, email=body.email.lower(), name=body.name, role=body.role, password_hash=hash_password(pw), must_change_password=True)
    db.add(x)
    db.flush()
    record(db, "user.created", user=u, obj=("user", x.id), ip=client_ip(req), email=x.email, role=x.role)
    return view(x) | {"temporary_password": pw}


class EditUser(BaseModel):
    name: str | None = Field(None, min_length=2, max_length=120)
    role: Role | None = None
    is_active: bool | None = None
    reset_password: bool = False
    reset_mfa: bool = False


@router.patch("/users/{uid}")
def edit_user(uid: str, body: EditUser, u: Admin, req: Request, db: DB) -> dict:
    x = db.scalar(select(User).where(User.id == uid, User.org_id == u.org_id))
    if not x:
        raise fail(404, "not_found")
    loses_admin = x.role == "admin" and x.is_active and ((body.role and body.role != "admin") or body.is_active is False)
    if loses_admin and db.scalar(select(func.count()).select_from(User).where(User.org_id == u.org_id, User.role == "admin", User.is_active.is_(True))) <= 1:
        raise fail(409, "last_admin")
    out, changes = {}, body.model_dump(exclude_defaults=True)
    if body.name:
        x.name = body.name
    if body.role:
        x.role = body.role
    if body.is_active is not None:
        x.is_active = body.is_active
        x.locked_until, x.failed_logins = None, 0
    if body.reset_mfa:
        x.totp_enabled, x.totp_secret = False, None
    if body.reset_password:
        pw = temp_password()
        x.password_hash, x.must_change_password, x.locked_until, x.failed_logins = hash_password(pw), True, None, 0
        out["temporary_password"] = pw
    if body.role or body.is_active is False or body.reset_password or body.reset_mfa:
        close_sessions(db, x.id)
    record(db, "user.changed", user=u, obj=("user", x.id), ip=client_ip(req), email=x.email, changes=changes)
    return view(x) | out


# ------------------------------------------------------------------ risk policy
@router.get("/risk-policy")
def get_policy(u: Viewer, db: DB) -> dict:
    p = RiskPolicy.model_validate(db.get(Organization, u.org_id).settings.get("risk_policy") or {})
    return {"policy": p.model_dump(), "defaults": RiskPolicy().model_dump()}


@router.put("/risk-policy")
def put_policy(body: dict[str, Any], u: Auditor, req: Request, db: DB) -> dict:
    try:
        if set(body) - set(RiskPolicy.model_fields):
            raise ValueError("unknown field")
        p = RiskPolicy.model_validate(body)
        p.validate_order()
        if set(p.disabled_checks) - set(CHECKS) or set(p.severity_overrides) - set(CHECKS) or set(p.severity_overrides.values()) - {"critical", "high", "medium", "low", "info"}:
            raise ValueError("unknown check or severity")
    except (ValidationError, ValueError) as e:
        raise fail(422, "invalid_policy", detail=str(e.errors()[0]["msg"] if isinstance(e, ValidationError) else e)[:200])
    o = db.get(Organization, u.org_id)
    before = o.settings.get("risk_policy") or {}
    new = p.model_dump()
    o.settings = {**o.settings, "risk_policy": new}
    base = RiskPolicy().model_dump() | before
    record(db, "risk_policy.changed", user=u, ip=client_ip(req), changes={k: [base[k], v] for k, v in new.items() if base[k] != v})
    return {"policy": new, "defaults": RiskPolicy().model_dump()}


# ------------------------------------------------------------------ custom rules
def rule_view(r: CustomRuleRow) -> dict:
    return {"id": r.id, "enabled": r.enabled, "definition": r.definition, "updated_at": r.updated_at}


@router.get("/custom-rules")
def custom_rules(u: Viewer, db: DB) -> list[dict]:
    return [rule_view(r) for r in db.scalars(select(CustomRuleRow).where(CustomRuleRow.org_id == u.org_id).order_by(CustomRuleRow.code))]


def parse_rule(body: dict[str, Any]) -> CustomRule:
    try:
        r = CustomRule.model_validate(body)
    except ValidationError as e:
        x = e.errors()[0]
        raise fail(422, "invalid_rule", detail=f"{'.'.join(map(str, x['loc']))}: {x['msg']}"[:200])
    if set(r.controls) - set(CONTROLS):
        raise fail(422, "invalid_rule", detail="unknown control: " + ", ".join(sorted(set(r.controls) - set(CONTROLS)))[:150])
    return r


@router.put("/custom-rules")
def save_rule(body: dict[str, Any], u: Auditor, req: Request, db: DB) -> dict:
    r = parse_rule(body)
    row = db.scalar(select(CustomRuleRow).where(CustomRuleRow.org_id == u.org_id, CustomRuleRow.code == r.id))
    if not row:
        if db.scalar(select(func.count()).select_from(CustomRuleRow).where(CustomRuleRow.org_id == u.org_id)) >= 200:
            raise fail(409, "too_many_rules")
        row = CustomRuleRow(org_id=u.org_id, code=r.id)
        db.add(row)
    row.definition, row.enabled, row.updated_by, row.updated_at = r.model_dump(exclude_none=True), r.enabled, u.id, now()
    db.flush()
    record(db, "custom_rule.saved", user=u, obj=("custom_rule", r.id), ip=client_ip(req), definition=row.definition)
    return rule_view(row)


@router.delete("/custom-rules/{rid}")
def delete_rule(rid: str, u: Auditor, req: Request, db: DB) -> dict:
    row = db.scalar(select(CustomRuleRow).where(CustomRuleRow.org_id == u.org_id, CustomRuleRow.id == rid))
    if not row:
        raise fail(404, "not_found")
    db.delete(row)
    record(db, "custom_rule.deleted", user=u, obj=("custom_rule", row.code), ip=client_ip(req))
    return {"ok": True}


# ------------------------------------------------------------------ activity log
@router.get("/activity")
def activity(u: Admin, db: DB, before: int | None = None, action: str = "", limit: int = 100) -> dict:
    q = select(AuditLog).where(AuditLog.org_id == u.org_id).order_by(AuditLog.id.desc()).limit(max(1, min(limit, 200)))
    if before:
        q = q.where(AuditLog.id < before)
    if action:
        q = q.where(AuditLog.action.startswith(action, autoescape=True))
    return {"items": [{k: getattr(e, k) for k in ("id", "at", "actor", "action", "object_type", "object_id", "ip", "detail")} for e in db.scalars(q)]}


@router.get("/activity/verify")
def activity_verify(u: Admin, db: DB) -> dict:
    n, broken = verify(db, u.org_id)
    return {"entries": n, "intact": broken is None, "first_broken": broken}


@router.get("/sessions")
def sessions(u: Admin, db: DB) -> list[dict]:
    q = select(UserSession).join(User).where(User.org_id == u.org_id, UserSession.expires_at > now()).order_by(UserSession.last_seen_at.desc())
    return [{"id": s.id, "user": s.user.name, "ip": s.ip, "user_agent": s.user_agent, "created_at": s.created_at, "last_seen_at": s.last_seen_at} for s in db.scalars(q)]


@router.delete("/sessions/{sid}")
def end_session(sid: str, u: Admin, req: Request, db: DB) -> dict:
    s = db.scalar(select(UserSession).join(User).where(UserSession.id == sid, User.org_id == u.org_id))
    if not s:
        raise fail(404, "not_found")
    db.delete(s)
    record(db, "session.ended", user=u, obj=("user", s.user_id), ip=client_ip(req))
    return {"ok": True}


# ------------------------------------------------------------------ AI
@router.get("/ai")
def ai_status(u: Viewer, db: DB) -> dict:
    return ai.status(db.get(Organization, u.org_id))


class AiSwitch(BaseModel):
    enabled: bool


@router.put("/ai")
def ai_switch(body: AiSwitch, u: Admin, req: Request, db: DB) -> dict:
    o = db.get(Organization, u.org_id)
    if body.enabled and not ai.status(o)["configured"]:
        raise fail(409, "ai_not_configured")
    o.settings = {**o.settings, "ai_enabled": body.enabled}
    record(db, "ai.enabled" if body.enabled else "ai.disabled", user=u, ip=client_ip(req), endpoint=ai.status(o)["host"])
    return ai.status(o)
