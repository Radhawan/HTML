from __future__ import annotations

import os
import tempfile
from pathlib import Path

os.environ.update(FWA_ENV="test", FWA_SYNC_JOBS="1", FWA_COOKIE_SECURE="false", FWA_ALLOWED_HOSTS="testserver", FWA_DATA_DIR=tempfile.mkdtemp(prefix="fwa-test-"))
os.environ["FWA_DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{os.environ['FWA_DATA_DIR']}/t.sqlite3"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import delete  # noqa: E402

from app import models as M  # noqa: E402
from app.db import engine, maker  # noqa: E402
from app.main import app  # noqa: E402
from app.security import hash_password  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[3] / "samples"
PW = "correct horse battery 9"
_HASH = hash_password(PW)


@pytest.fixture(scope="session", autouse=True)
def schema():
    if not os.environ["FWA_DATABASE_URL"].startswith("sqlite"):
        M.Base.metadata.drop_all(engine())
    M.Base.metadata.create_all(engine())
    yield


@pytest.fixture(autouse=True)
def clean(schema):
    yield
    with maker()() as db:
        for t in reversed(M.Base.metadata.sorted_tables):
            db.execute(delete(t))
        db.commit()


class Client(TestClient):
    """Sends the CSRF token like the interface does."""

    def login(self, email: str, password: str = PW, **kw):
        r = self.post("/api/auth/login", json={"email": email, "password": password, **kw})
        if r.status_code == 200:
            self.headers["x-csrf-token"] = r.json()["csrf"]
        return r

    def audit(self, sample: str = "fortios/branch-vulnerable.conf", raw: bytes | None = None, **form):
        data = raw if raw is not None else (SAMPLES / sample).read_bytes()
        return self.post("/api/audits", files={"file": (Path(sample).name, data)}, data=form)


def make(org: str, users: dict[str, str]) -> None:
    with maker()() as db:
        o = M.Organization(name=org)
        db.add(o)
        db.flush()
        for email, role in users.items():
            db.add(M.User(org_id=o.id, email=email, name=email.split("@")[0], role=role, password_hash=_HASH))
        db.commit()


@pytest.fixture
def org():
    make("Example", {f"{r}@example.com": r for r in ("viewer", "analyst", "auditor", "admin")})


@pytest.fixture
def client(org):
    def get(role: str = "auditor") -> Client:
        c = Client(app)
        assert c.login(f"{role}@example.com").status_code == 200
        return c
    return get


@pytest.fixture
def db():
    with maker()() as s:
        yield s
