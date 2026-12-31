"""Administration: python -m app.cli <command>"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import secrets
import sys
from pathlib import Path

from sqlalchemy import func, select

from . import crypto, models
from .activity import record, verify
from .config import settings
from .db import maker
from .models import Organization, User
from .security import close_sessions, hash_password, password_problem


def migrate(_: argparse.Namespace) -> int:
    from alembic import command
    from alembic.config import Config
    command.upgrade(Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), "head")
    print("database schema is up to date")
    return 0


def genkey(_: argparse.Namespace) -> int:
    print(base64.b64encode(secrets.token_bytes(32)).decode())
    return 0


def _password(a: argparse.Namespace) -> str:
    if a.password_file:
        return Path(a.password_file).read_text().strip()
    if v := os.environ.get("FWA_ADMIN_PASSWORD"):
        return v
    return getpass.getpass("Password: ")


def create_admin(a: argparse.Namespace) -> int:
    """Create the organisation (if needed) and an administrator."""
    pw = _password(a)
    if p := password_problem(pw, a.email, a.name):
        print(f"error: {p}", file=sys.stderr)
        return 1
    with maker()() as db:
        org = db.scalar(select(Organization).where(Organization.name == a.organization))
        if not org:
            org = Organization(name=a.organization)
            db.add(org)
            db.flush()
        if db.scalar(select(User.id).where(func.lower(User.email) == a.email.lower())):
            print("error: this e-mail address already has an account", file=sys.stderr)
            return 1
        u = User(org_id=org.id, email=a.email.lower(), name=a.name, role="admin", password_hash=hash_password(pw), must_change_password=a.temporary)
        db.add(u)
        db.flush()
        record(db, "user.created", org_id=org.id, actor="command line", obj=("user", u.id), email=u.email, role="admin")
    print(f"administrator {a.email} created in {a.organization}")
    return 0


def reset_password(a: argparse.Namespace) -> int:
    pw = _password(a)
    with maker()() as db:
        u = db.scalar(select(User).where(func.lower(User.email) == a.email.lower()))
        if not u:
            print("error: unknown account", file=sys.stderr)
            return 1
        if p := password_problem(pw, u.email, u.name):
            print(f"error: {p}", file=sys.stderr)
            return 1
        u.password_hash, u.must_change_password, u.locked_until, u.failed_logins, u.is_active = hash_password(pw), True, None, 0, True
        if a.reset_mfa:
            u.totp_enabled, u.totp_secret = False, None
        close_sessions(db, u.id)
        record(db, "user.changed", org_id=u.org_id, actor="command line", obj=("user", u.id), email=u.email, changes={"reset_password": True, "reset_mfa": a.reset_mfa})
    print("password changed; a new one must be chosen at the next login")
    return 0


def verify_log(_: argparse.Namespace) -> int:
    bad = 0
    with maker()() as db:
        for o in db.scalars(select(Organization)):
            n, broken = verify(db, o.id)
            print(f"{o.name}: {n} entries, {'intact' if broken is None else f'BROKEN at entry {broken}'}")
            bad |= broken is not None
    return int(bad)


def rotate_keys(_: argparse.Namespace) -> int:
    """Encrypt every value again with the current key. Old keys stay in FWA_OLD_MASTER_KEYS until this has finished."""
    n = 0
    with maker()() as db:
        for m in models.Base.registry.mappers:
            cols = [c for c in m.local_table.columns if isinstance(c.type, crypto.EncryptedBytes)]
            pk = m.local_table.c.get("id")
            for col in cols:
                for ident in list(db.scalars(select(pk).where(col.is_not(None)))):
                    val = db.scalar(select(col).where(pk == ident).with_for_update())
                    db.execute(m.local_table.update().where(pk == ident).values({col.name: val}))
                    n += 1
                db.commit()
    print(f"{n} values encrypted with key {crypto.current_key_id().hex()}")
    return 0


def cleanup(_: argparse.Namespace) -> int:
    from .jobs import cleanup as run
    print(run())
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("migrate", migrate), ("generate-key", genkey), ("verify-log", verify_log), ("rotate-keys", rotate_keys), ("cleanup", cleanup)):
        sub.add_parser(name, help=(fn.__doc__ or "").split("\n")[0] or None).set_defaults(fn=fn)
    p = sub.add_parser("create-admin", help=create_admin.__doc__)
    p.add_argument("--email", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--organization", required=True)
    p.add_argument("--password-file", help="otherwise FWA_ADMIN_PASSWORD or a prompt")
    p.add_argument("--temporary", action="store_true", help="must be changed at the first login")
    p.set_defaults(fn=create_admin)
    p = sub.add_parser("reset-password")
    p.add_argument("--email", required=True)
    p.add_argument("--password-file")
    p.add_argument("--reset-mfa", action="store_true")
    p.set_defaults(fn=reset_password)
    a = ap.parse_args()
    if a.cmd != "generate-key":
        settings().keys()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
