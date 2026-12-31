"""Operation of the platform: key rotation, mandatory second factor, command line."""
import base64
import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest
from sqlalchemy import select, text

from app import crypto
from app import models as M
from app.config import Settings, settings
from app.main import app
from app.security import totp

from .conftest import PW, Client

BACKEND = Path(__file__).resolve().parents[2]


@pytest.fixture
def keys(monkeypatch):
    """Use other master keys; everything returns to the normal key afterwards."""
    def use(current: str, old: str = "") -> None:
        monkeypatch.setattr(settings(), "master_key", current)
        monkeypatch.setattr(settings(), "old_master_keys", old)
        crypto._ring.cache_clear()
    yield use
    monkeypatch.undo()
    crypto._ring.cache_clear()


def new_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def test_key_rotation(client, db, keys):
    from app.cli import rotate_keys
    first, second = base64.b64encode(settings().keys()[0]).decode(), new_key()
    c = client("auditor")
    audit = c.audit().json()["id"]
    config = db.scalar(select(M.ConfigVersion.id))
    before = db.scalar(select(M.ConfigVersion).where(M.ConfigVersion.id == config)).blob
    db.expire_all()

    keys(second, first)                                      # both keys: old values stay readable, new values use the new key
    assert c.get(f"/api/audits/{audit}").status_code == 200
    assert rotate_keys(None) == 0
    for table, col in (("config_versions", "blob"), ("findings", "data"), ("audits", "model"), ("organizations", "chain_key")):
        for (raw,) in db.execute(text(f"SELECT {col} FROM {table} WHERE {col} IS NOT NULL")):
            assert bytes(raw)[1:5] == crypto.current_key_id(), table

    keys(second)                                             # the old key is gone
    db.expire_all()
    assert db.scalar(select(M.ConfigVersion).where(M.ConfigVersion.id == config)).blob == before
    assert c.get(f"/api/audits/{audit}").status_code == 200

    keys(first)                                              # and useless
    db.expire_all()
    with pytest.raises(crypto.DecryptError):
        db.scalar(select(M.ConfigVersion).where(M.ConfigVersion.id == config)).blob  # noqa: B018


def test_key_file_with_several_lines(tmp_path):
    a, b = new_key(), new_key()
    (tmp_path / "k").write_text(f"{a}\n{b}\n")
    assert Settings(master_key_file=str(tmp_path / "k")).keys() == [base64.b64decode(a), base64.b64decode(b)]
    (tmp_path / "k").write_text(base64.b64encode(b"too short").decode())
    with pytest.raises(RuntimeError):
        Settings(master_key_file=str(tmp_path / "k")).keys()


def test_redis_password_file(tmp_path):
    (tmp_path / "p").write_text("a/b@c\n")
    assert Settings(redis_url="redis://redis:6379/0", redis_password_file=str(tmp_path / "p")).redis() == "redis://:a%2Fb%40c@redis:6379/0"
    assert Settings(redis_url="redis://redis:6379/0").redis() == "redis://redis:6379/0"


def test_ciphertext_cannot_be_moved_or_changed():
    blob = crypto.encrypt(b"set password ENC x", "config.blob")
    assert crypto.decrypt(blob, "config.blob") == b"set password ENC x"
    for bad, label in ((blob, "finding.data"), (blob[:-1] + bytes([blob[-1] ^ 1]), "config.blob"), (b"\x02" + blob[1:], "config.blob"), (blob[:10], "config.blob")):
        with pytest.raises(crypto.DecryptError):
            crypto.decrypt(bad, label)


def test_required_second_factor_blocks_administrators_until_it_is_set_up(client, db, monkeypatch):
    monkeypatch.setattr(settings(), "require_mfa_for_admins", True)
    c = client("admin")
    assert c.get("/api/auth/me").json()["mfa_required"] is True
    for url in ("/api/dashboard", "/api/users", "/api/audits"):
        r = c.get(url)
        assert r.status_code == 403 and r.json()["detail"]["code"] == "mfa_required", url
    assert c.post("/api/auth/mfa/start").status_code == 200
    u = db.scalar(select(M.User).where(M.User.email == "admin@example.com"))
    assert c.post("/api/auth/mfa/enable", json={"code": totp(u.totp_secret, int(time.time()) // 30)}).status_code == 200
    assert c.get("/api/dashboard").status_code == 200
    assert client("auditor").get("/api/dashboard").status_code == 200          # other roles are not affected


def test_command_line(tmp_path):
    """The commands of the installation guide on a new database."""
    pw = tmp_path / "pw"
    pw.write_text("granite under the gate 4\n")
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(BACKEND), "FWA_ENV": "production", "FWA_MASTER_KEY": new_key(), "FWA_DATA_DIR": str(tmp_path), "FWA_DATABASE_URL": f"sqlite:///{tmp_path}/cli.sqlite3"}

    def cli(*args, **more):
        return subprocess.run([sys.executable, "-m", "app.cli", *args], cwd=BACKEND, env=env | more, capture_output=True, text=True, timeout=60)
    assert "up to date" in cli("migrate").stdout
    new = ("create-admin", "--email", "Root@example.com", "--name", "Root", "--organization", "Example", "--password-file", str(pw))
    assert cli(*new).returncode == 0
    assert "already has an account" in cli(*new).stderr
    (tmp_path / "weak").write_text("short")
    assert cli(*new[:-1], str(tmp_path / "weak")).returncode == 1
    assert cli("reset-password", "--email", "root@example.com", "--password-file", str(pw), "--reset-mfa").returncode == 0
    assert "2 entries, intact" in cli("verify-log").stdout
    assert cli("rotate-keys").returncode == 0
    assert cli("cleanup").returncode == 0
    assert len(base64.b64decode(cli("generate-key").stdout)) == 32
    assert "FWA_MASTER_KEY" in cli("migrate", FWA_MASTER_KEY="").stderr                  # production never invents a key
    assert "granite" not in "".join(cli(*new).stdout + cli(*new).stderr)


def test_password_never_appears_in_validation_errors(org):
    r = Client(app).post("/api/auth/login", json={"email": "x@example.com", "password": {"value": PW}})
    assert r.status_code == 422 and PW not in r.text
