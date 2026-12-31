import json
import subprocess
import sys
from pathlib import Path

from .helpers import SAMPLES, sample

BACKEND = Path(__file__).resolve().parents[2]


def call(raw: bytes, code: str | None = None, **opts):
    cmd = [sys.executable, "-c", code] if code else [sys.executable, "-m", "fwaudit.sandbox", "--worker"]
    return subprocess.run(cmd, input=json.dumps(opts).encode() + b"\n" + raw, capture_output=True, cwd=BACKEND, env={}, timeout=60)


def test_worker_protocol():
    p = call(sample("fortios/hq-hardened.conf"))
    out = json.loads(p.stdout)
    assert out["ok"] and out["result"]["config"]["device"]["hostname"] == "HQ-FW01"
    prog = [json.loads(x) for x in p.stderr.decode().splitlines()]
    assert prog[0]["stage"] == "detect" and prog[-1] == {"stage": "done", "pct": 100} and [x["pct"] for x in prog] == sorted(x["pct"] for x in prog)


def test_worker_refuses_bad_input():
    assert json.loads(call(b"PK\x03\x04").stdout) == {"ok": False, "code": "binary_file", "detail": "archive or binary signature"}


def test_sandbox_blocks_side_effects(tmp_path):
    f = tmp_path / "x"
    code = f"""
import sys; sys.path.insert(0, {str(BACKEND)!r})
from fwaudit.sandbox import limit, deny_side_effects
import socket, subprocess, os
limit(512, 5); deny_side_effects()
n = 0
for fn in (lambda: socket.create_connection(('127.0.0.1', 1)), lambda: subprocess.run(['id']), lambda: os.system('id'), lambda: open({str(f)!r}, 'w')):
    try: fn()
    except PermissionError: n += 1
print(n)
"""
    p = call(b"", code)
    assert p.stdout.strip() == b"4", p.stderr
    assert not f.exists()


def test_command_line():
    p = subprocess.run([sys.executable, "-m", "fwaudit.sandbox", str(SAMPLES / "fortios/branch-vulnerable.conf"), "--lang", "ar", "--fail-on", "high"], capture_output=True, cwd=BACKEND, timeout=60)
    assert p.returncode == 2 and "حرجة" in p.stdout.decode()
