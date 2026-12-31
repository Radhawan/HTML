"""Queue mode as in the container deployment: web process, Redis and a separate worker."""
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

BACKEND = Path(__file__).resolve().parents[2]
SAMPLE = BACKEND.parent / "samples/fortios/branch-vulnerable.conf"
pytestmark = [pytest.mark.slow, pytest.mark.skipif(not shutil.which("redis-server"), reason="redis-server is not installed")]
PW = "granite under the gate 4"


def port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(fn, seconds: float, what: str):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if r := fn():
                return r
        except httpx.HTTPError:
            pass
        time.sleep(.2)
    raise AssertionError(f"timeout: {what}")


@pytest.fixture
def stack(tmp_path):
    rp, wp = port(), port()
    env = os.environ | {"FWA_ENV": "development", "FWA_REDIS_URL": f"redis://127.0.0.1:{rp}/0", "FWA_DATA_DIR": str(tmp_path), "FWA_DATABASE_URL": f"sqlite:///{tmp_path}/q.sqlite3", "FWA_COOKIE_SECURE": "false", "FWA_ADMIN_PASSWORD": PW, "FWA_ALLOWED_HOSTS": "127.0.0.1"}
    env.pop("FWA_SYNC_JOBS", None)
    procs = {}

    def start(name: str, *cmd: str) -> None:
        with open(tmp_path / f"{name}.log", "ab") as log:
            procs[name] = subprocess.Popen(cmd, cwd=BACKEND, env=env, stdout=log, stderr=log)
    py = sys.executable
    for cmd in (("migrate",), ("create-admin", "--email", "a@example.com", "--name", "A", "--organization", "Example")):
        subprocess.run([py, "-m", "app.cli", *cmd], cwd=BACKEND, env=env, check=True, capture_output=True, timeout=60)
    start("redis", "redis-server", "--port", str(rp), "--save", "", "--bind", "127.0.0.1", "--dir", str(tmp_path))
    start("web", py, "-m", "uvicorn", "app.main:app", "--port", str(wp), "--log-level", "warning")
    c = httpx.Client(base_url=f"http://127.0.0.1:{wp}", timeout=20)

    def worker() -> None:
        start("worker", py, "-m", "celery", "-A", "app.worker", "worker", "--beat", "-s", str(tmp_path / "beat"), "-c", "1", "-l", "warning")
    yield c, worker, procs, tmp_path
    c.close()
    for p in procs.values():
        p.terminate()
    for p in procs.values():
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()


def test_audit_and_report_through_the_queue(stack):
    c, worker, procs, tmp = stack
    wait(lambda: c.get("/api/health").status_code == 200, 40, "web and redis")
    c.headers["x-csrf-token"] = c.post("/api/auth/login", json={"email": "a@example.com", "password": PW}).json()["csrf"]
    a = c.post("/api/audits", files={"file": ("fw.conf", SAMPLE.read_bytes())}).json()["id"]
    time.sleep(1)
    assert c.get(f"/api/audits/{a}").json()["status"] == "queued"                     # nothing runs in the web process
    worker()                                                                          # the job waited for the worker
    done = wait(lambda: (x := c.get(f"/api/audits/{a}").json())["status"] in ("completed", "failed") and x, 60, "audit")
    assert done["status"] == "completed" and done["counts"]["total"] > 50
    r = c.post("/api/reports", json={"audit_id": a, "kind": "executive", "language": "ar", "format": "json"}).json()["id"]
    wait(lambda: next(x for x in c.get("/api/reports").json() if x["id"] == r)["status"] == "completed", 60, "report")
    assert c.get(f"/api/reports/{r}/download").status_code == 200
    assert b"SYNTH" not in (tmp / "worker.log").read_bytes() + (tmp / "web.log").read_bytes()      # no configuration text in logs
    procs["redis"].terminate()
    procs["redis"].wait(15)
    h = c.get("/api/health")
    assert h.status_code == 503 and h.json() == {"ok": False, "database": True, "queue": False}
