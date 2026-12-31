from __future__ import annotations

import logging
from datetime import timedelta
from typing import Annotated, Literal

import segno
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ..activity import record
from ..config import settings
from ..models import Organization, User, UserSession, now
from ..security import (DB, check_password, client_ip, close_sessions, cookie_name, current_session, fail, hash_password, open_session, password_problem, rate, totp_uri, verify_totp)

router = APIRouter(prefix="/auth", tags=["auth"])
log = logging.getLogger("fwaudit.auth")
Sess = Annotated[UserSession, Depends(current_session)]


class Login(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)
    code: str = Field("", max_length=10)


def me(s: UserSession, db) -> dict:
    u, c = s.user, settings()
    return {"id": u.id, "email": u.email, "name": u.name, "role": u.role, "language": u.language, "totp_enabled": u.totp_enabled, "must_change_password": u.must_change_password,
            "mfa_required": c.require_mfa_for_admins and u.role == "admin" and not u.totp_enabled, "csrf": s.csrf, "organization": db.get(Organization, u.org_id).name}


@router.post("/login", dependencies=[rate("login", 20)])
def login(body: Login, req: Request, res: Response, db: DB) -> dict:
    c, t = settings(), now()
    u = db.scalar(select(User).where(func.lower(User.email) == body.email.strip().lower()).with_for_update())
    ok = check_password(u, body.password)
    if u is None:
        log.info("login refused: unknown account")
        raise fail(401, "invalid_login")
    ip = client_ip(req)
    if u.locked_until and u.locked_until > t:
        db.rollback()
        raise fail(401, "invalid_login")                 # same answer, so the lock is not revealed
    bad = "" if ok and u.is_active else "password"
    if not bad and u.totp_enabled:
        if not body.code:
            db.rollback()
            raise fail(401, "code_required")
        if not verify_totp(u, body.code):
            bad = "code"
    if bad:
        u.failed_logins += 1
        locked = u.failed_logins >= c.login_max_failures
        if locked:
            u.locked_until, u.failed_logins = t + timedelta(minutes=c.login_lock_minutes), 0
        record(db, "login.failed", org_id=u.org_id, actor=u.email, ip=ip, reason=bad, locked=locked)
        raise fail(401, "invalid_code" if bad == "code" else "invalid_login")
    u.failed_logins, u.locked_until, u.last_login_at = 0, None, t
    s = open_session(db, res, req, u)
    record(db, "login.ok", user=u, ip=ip)
    return me(s, db)


@router.get("/me")
def whoami(s: Sess, db: DB) -> dict:
    return me(s, db)


@router.post("/logout")
def logout(s: Sess, req: Request, res: Response, db: DB) -> dict:
    u = s.user
    db.delete(s)
    record(db, "logout", user=u, ip=client_ip(req))
    res.delete_cookie(cookie_name(), path="/", secure=settings().cookie_secure, httponly=True, samesite="strict")
    return {"ok": True}


class Prefs(BaseModel):
    language: Literal["ar", "en"]


@router.patch("/me")
def prefs(body: Prefs, s: Sess, db: DB) -> dict:
    s.user.language = body.language
    db.commit()
    return me(s, db)


class PasswordChange(BaseModel):
    current: str = Field(max_length=200)
    new: str = Field(max_length=200)


@router.post("/password", dependencies=[rate("password", 10)])
def change_password(body: PasswordChange, s: Sess, req: Request, db: DB) -> dict:
    u = s.user
    if not check_password(u, body.current):
        raise fail(400, "wrong_password")
    if p := password_problem(body.new, u.email, u.name):
        raise fail(422, p)
    if body.new == body.current:
        raise fail(422, "password_unchanged")
    u.password_hash, u.must_change_password = hash_password(body.new), False
    close_sessions(db, u.id, keep=s.id)
    record(db, "password.changed", user=u, ip=client_ip(req))
    return me(s, db)


@router.post("/mfa/start", dependencies=[rate("mfa", 10)])
def mfa_start(s: Sess, db: DB) -> dict:
    import secrets
    u = s.user
    if u.totp_enabled:
        raise fail(409, "mfa_already_enabled")
    u.totp_secret = secrets.token_bytes(20)
    db.commit()
    uri = totp_uri(u, u.totp_secret)
    return {"uri": uri, "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=2)}


class Code(BaseModel):
    code: str = Field(max_length=10)
    password: str = Field("", max_length=200)


@router.post("/mfa/enable", dependencies=[rate("mfa", 10)])
def mfa_enable(body: Code, s: Sess, req: Request, db: DB) -> dict:
    if not verify_totp(s.user, body.code):
        raise fail(400, "invalid_code")
    s.user.totp_enabled = True
    close_sessions(db, s.user_id, keep=s.id)
    record(db, "mfa.enabled", user=s.user, ip=client_ip(req))
    return me(s, db)


@router.post("/mfa/disable", dependencies=[rate("mfa", 10)])
def mfa_disable(body: Code, s: Sess, req: Request, db: DB) -> dict:
    if not check_password(s.user, body.password) or not verify_totp(s.user, body.code):
        raise fail(400, "invalid_code")
    s.user.totp_enabled, s.user.totp_secret = False, None
    record(db, "mfa.disabled", user=s.user, ip=client_ip(req))
    return me(s, db)
