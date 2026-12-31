"""Passwords, sessions, CSRF, roles, one-time codes, rate limits and upload checks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import struct
import threading
import time
from collections import deque
from datetime import timedelta
from functools import lru_cache
from typing import Annotated
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db, maker
from .models import User, UserSession, now

ROLES = ("viewer", "analyst", "auditor", "admin")
# viewer: read. analyst: work on findings. auditor: upload, reports, accept risks, risk policy, custom rules. admin: users and platform.
_PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
_DUMMY = _PH.hash("timing equaliser, not a credential")


def fail(status: int, code: str, **extra) -> HTTPException:
    """Errors carry a code; the interface translates it."""
    return HTTPException(status, {"code": code, **extra})


# --------------------------------------------------------------- passwords
def hash_password(p: str) -> str:
    return _PH.hash(p)


def check_password(user: User | None, p: str) -> bool:
    """Takes the same time whether or not the account exists."""
    try:
        return _PH.verify(user.password_hash if user else _DUMMY, p) and user is not None
    except (Argon2Error, InvalidHashError):
        return False


_COMMON = {"password", "123456", "qwerty", "admin", "firewall", "welcome", "letmein", "changeme", "p@ssw0rd", "fortinet", "cisco", "soor"}


def password_problem(p: str, email: str = "", name: str = "") -> str | None:
    if len(p) < 12:
        return "password_too_short"
    if len(p) > 200:
        return "password_too_long"
    if len(set(p)) < 6:
        return "password_too_simple"
    low = p.lower()
    core = re.sub(r"[^a-z@]", "", low)
    if any(core == c or core == c * 2 for c in _COMMON) or (email and email.split("@")[0].lower() in low and len(email.split("@")[0]) > 3):
        return "password_too_simple"
    return None


# --------------------------------------------------------------- TOTP (RFC 6238)
def totp(secret: bytes, step: int) -> str:
    h = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def verify_totp(user: User, code: str) -> bool:
    code = re.sub(r"\s", "", code or "")
    if not user.totp_secret or not re.fullmatch(r"[0-9]{6}", code):
        return False
    cur = int(time.time()) // 30
    for step in (cur - 1, cur, cur + 1):
        if step > user.totp_last_step and hmac.compare_digest(totp(user.totp_secret, step), code):
            user.totp_last_step = step            # replay protection
            return True
    return False


def totp_uri(user: User, secret: bytes) -> str:
    from urllib.parse import quote
    b32 = base64.b32encode(secret).decode().rstrip("=")
    iss = quote(settings().product_name)
    return f"otpauth://totp/{iss}:{quote(user.email)}?secret={b32}&issuer={iss}"


# --------------------------------------------------------------- client address, rate limits
def client_ip(req: Request) -> str:
    n = settings().trusted_proxies
    if n:
        chain = [x.strip() for x in req.headers.get("x-forwarded-for", "").split(",") if x.strip()]
        if len(chain) >= n:                       # the entry added by the outermost trusted proxy
            return chain[-n][:64]
    return (req.client.host if req.client else "")[:64]


@lru_cache
def redis_client():
    if not settings().redis_url:
        return None
    import redis
    return redis.Redis.from_url(settings().redis(), socket_timeout=3)


class Limiter:
    """Sliding window. Shared through Redis when configured, else per process."""

    def __init__(self):
        self.mem: dict[str, deque] = {}
        self.lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int) -> bool:
        r = redis_client()
        if r is not None:
            k = f"fwa:rl:{key}:{int(time.time()) // window}"
            p = r.pipeline()
            p.incr(k)
            p.expire(k, window)
            return int(p.execute()[0]) <= limit
        t = time.monotonic()
        with self.lock:
            q = self.mem.setdefault(key, deque())
            while q and q[0] < t - window:
                q.popleft()
            if len(self.mem) > 50_000:
                self.mem = {k: v for k, v in self.mem.items() if v and v[-1] > t - window}
            if len(q) >= limit:
                return False
            q.append(t)
            return True


limiter = Limiter()


def rate(name: str, limit: int, window: int = 60):
    def dep(req: Request) -> None:
        who = getattr(req.state, "user_id", "") or client_ip(req)
        if settings().env != "test" and not limiter.hit(f"{name}:{who}", limit, window):
            raise fail(429, "rate_limited")
    return Depends(dep)


# --------------------------------------------------------------- sessions
def cookie_name() -> str:
    return "__Host-fwa" if settings().cookie_secure else "fwa"


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def open_session(db: Session, res: Response, req: Request, user: User) -> UserSession:
    token = secrets.token_urlsafe(32)
    s = UserSession(token_hash=_h(token), csrf=secrets.token_urlsafe(24), user_id=user.id, expires_at=now() + timedelta(hours=settings().session_hours),
                    ip=client_ip(req), user_agent=req.headers.get("user-agent", "")[:200])
    db.add(s)
    db.execute(delete(UserSession).where(UserSession.expires_at < now()))
    db.commit()
    res.set_cookie(cookie_name(), token, max_age=settings().session_hours * 3600, httponly=True, secure=settings().cookie_secure, samesite="strict", path="/")
    return s


def close_sessions(db: Session, user_id: str, keep: str | None = None) -> None:
    q = delete(UserSession).where(UserSession.user_id == user_id)
    db.execute(q.where(UserSession.id != keep) if keep else q)


DB = Annotated[Session, Depends(get_db)]


def has_session(req: Request) -> bool:
    """Used before a large body is accepted. The full checks follow in current_session."""
    token = req.cookies.get(cookie_name())
    if not token:
        return False
    with maker()() as db:
        return db.scalar(select(UserSession.id).where(UserSession.token_hash == _h(token), UserSession.expires_at > now())) is not None


def current_session(req: Request, db: DB) -> UserSession:
    tok = req.cookies.get(cookie_name())
    s = db.scalar(select(UserSession).where(UserSession.token_hash == _h(tok))) if tok else None
    t = now()
    if not s or s.expires_at < t or s.last_seen_at < t - timedelta(minutes=settings().session_idle_minutes) or not s.user.is_active:
        if s:
            db.delete(s)
            db.commit()
        raise fail(401, "not_authenticated")
    if req.method not in ("GET", "HEAD", "OPTIONS"):
        if not hmac.compare_digest(req.headers.get("x-csrf-token", "").encode(), s.csrf.encode()):
            raise fail(403, "csrf_failed")
        origin = req.headers.get("origin")
        if origin and urlsplit(origin).netloc != req.headers.get("host", ""):
            raise fail(403, "csrf_failed")
    if s.last_seen_at < t - timedelta(seconds=60):
        db.execute(update(UserSession).where(UserSession.id == s.id).values(last_seen_at=t))
        db.commit()
    req.state.user_id = s.user_id
    return s


def current_user(s: Annotated[UserSession, Depends(current_session)]) -> User:
    if s.user.must_change_password:
        raise fail(403, "password_change_required")
    if settings().require_mfa_for_admins and s.user.role == "admin" and not s.user.totp_enabled:
        raise fail(403, "mfa_required")
    return s.user


def need(role: str):
    def dep(u: Annotated[User, Depends(current_user)]) -> User:
        if ROLES.index(u.role) < ROLES.index(role):
            raise fail(403, "forbidden")
        return u
    return dep


Viewer = Annotated[User, Depends(need("viewer"))]
Analyst = Annotated[User, Depends(need("analyst"))]
Auditor = Annotated[User, Depends(need("auditor"))]
Admin = Annotated[User, Depends(need("admin"))]


# --------------------------------------------------------------- uploads
def safe_name(name: str | None, default: str = "configuration.txt") -> str:
    """Display name only. It is never used as a path."""
    n = re.split(r"[\\/]", name or "")[-1]
    n = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069<>:\"|?*]", "", n).strip(". ")
    return n[-150:] or default


async def read_upload(f, limit: int) -> bytes:
    out = bytearray()
    while chunk := await f.read(1 << 16):
        out += chunk
        if len(out) > limit:
            raise fail(413, "file_too_large", limit_mb=limit >> 20)
    return bytes(out)


def scan_malware(data: bytes) -> None:
    """ClamAV INSTREAM. The file is sent to the configured scanner only and never written to disk."""
    c = settings()
    if not c.clamav_host:
        return
    try:
        with socket.create_connection((c.clamav_host, c.clamav_port), timeout=20) as s:
            s.sendall(b"zINSTREAM\0")
            for i in range(0, len(data), 1 << 16):
                part = data[i:i + (1 << 16)]
                s.sendall(struct.pack(">I", len(part)) + part)
            s.sendall(struct.pack(">I", 0))
            ans = b""
            while not ans.endswith(b"\0") and (b := s.recv(4096)):
                ans += b
    except OSError:
        if c.clamav_required:
            raise fail(503, "scanner_unavailable")
        return
    if b"FOUND" in ans:
        raise fail(422, "malware_found")
    if not ans.rstrip(b"\0").endswith(b"OK") and c.clamav_required:
        raise fail(503, "scanner_unavailable")


_MAGIC = {"image/png": (b"\x89PNG\r\n\x1a\n",), "image/jpeg": (b"\xff\xd8\xff",), "application/pdf": (b"%PDF-",)}


def evidence_type(data: bytes) -> str:
    """Type from content, not from the name or the browser."""
    for t, sigs in _MAGIC.items():
        if data.startswith(sigs):
            return t
    try:
        if b"\0" not in data:
            data.decode("utf-8")
            return "text/plain"
    except UnicodeDecodeError:
        pass
    raise fail(415, "evidence_type_not_allowed")


_LOCAL = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")]


def is_private_host(host: str) -> bool:
    """Every address the name resolves to is loopback or private. The is_private attribute of Python
    is not used because it also accepts reserved ranges that are not local networks."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
    return bool(ips) and all(any(i in n for n in _LOCAL if n.version == i.version) for i in ips)
