"""Run one audit in an isolated process, or use the engine from the command line.

Worker protocol (used by the platform): options as one JSON line and then the raw configuration on
stdin; progress as JSON lines on stderr; the result as JSON on stdout. The worker gets an empty
environment, no arguments with customer data, hard CPU/memory/file limits and never opens a socket.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def limit(mem_mb: int, cpu_s: int) -> None:
    try:
        import resource
    except ImportError:                       # not available on Windows
        return
    resource.setrlimit(resource.RLIMIT_AS, (mem_mb << 20, mem_mb << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))          # no file can be written
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))           # no core dump with configuration data
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))          # no child process


def deny_side_effects() -> None:
    """Defence in depth: an audit hook refuses network, process and write access."""
    def hook(event: str, args: tuple) -> None:
        if event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "ftplib.", "urllib.", "ctypes.")):
            raise PermissionError(f"blocked in sandbox: {event}")
        if event == "open" and isinstance(args[1], str) and set(args[1]) & set("wax+"):
            raise PermissionError("blocked in sandbox: write")
    sys.addaudithook(hook)


def preview(raw: bytes, vendor: str | None) -> dict:
    """Detection and parsing result without analysis, shown before the audit starts."""
    from .engine import parse
    cfg, src, _, found = parse(raw, vendor)
    names = ("rules", "nat_rules", "addresses", "address_groups", "services", "service_groups", "interfaces", "zones", "tunnels", "admins")
    return {"device": cfg.device.model_dump(), "parse": cfg.parse.model_dump(mode="json") | {"coverage_pct": cfg.parse.coverage_pct}, "encoding": src.encoding,
            "detections": [d.__dict__ for d in found], "counts": {n: len(getattr(cfg, n)) for n in names}, "capabilities": cfg.capabilities,
            "zones": [{"name": i.name, "scope": i.scope} for i in cfg.interfaces] + [{"name": z.name, "scope": z.scope} for z in cfg.zones]}


def worker() -> int:
    head = sys.stdin.buffer.readline()
    o = json.loads(head)
    raw = sys.stdin.buffer.read()
    from .analysis.base import AuditOptions
    from .engine import run
    from .parsers.base import ParseError
    limit(o.get("memory_mb", 1536), o.get("cpu_seconds", 300))
    deny_side_effects()

    def say(stage: str, pct: int) -> None:
        sys.stderr.write(json.dumps({"stage": stage, "pct": pct}) + "\n")
        sys.stderr.flush()
    try:
        if o.get("mode") == "inspect":
            out = {"ok": True, "result": preview(raw, o.get("vendor"))}
        else:
            res = run(raw, AuditOptions.model_validate(o.get("options", {})), o.get("vendor"), say)
            out = {"ok": True, "result": res.model_dump(mode="json")}
    except ParseError as e:
        out = {"ok": False, "code": e.code, "detail": e.detail[:300]}
    except MemoryError:
        out = {"ok": False, "code": "analysis_timeout", "detail": "memory limit"}
    except Exception as e:                    # the message never contains configuration text
        out = {"ok": False, "code": "analysis_crashed", "detail": type(e).__name__}
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    return 0


def main() -> int:
    if sys.argv[1:] == ["--worker"]:
        return worker()
    from .analysis.base import AuditOptions
    from .catalog import LANGS, controls, render, term
    from .engine import run
    from .parsers.base import ParseError
    ap = argparse.ArgumentParser(prog="python -m fwaudit.sandbox", description="Audit one firewall configuration offline.")
    ap.add_argument("file", type=Path)
    ap.add_argument("--vendor", help="fortios, cisco_asa or panos; detected automatically when omitted")
    ap.add_argument("--lang", choices=LANGS, default="en")
    ap.add_argument("--json", action="store_true", help="full result as JSON")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit code 2 when a finding of this severity or higher exists")
    a = ap.parse_args()
    try:
        r = run(a.file.read_bytes(), AuditOptions(), a.vendor)
    except (ParseError, OSError) as e:
        print(f"error: {term(getattr(e, 'code', str(e)), a.lang)} {getattr(e, 'detail', '')}", file=sys.stderr)
        return 1
    if a.json:
        print(r.model_dump_json(indent=1))
    else:
        d = r.config.device
        print(f"{d.product} {d.version} {d.hostname}: {len(r.findings)} findings, posture {r.posture}/100, {r.config.parse.coverage_pct}% of relevant lines analysed")
        for f in r.findings:
            t = render(f.check_id, f.params, a.lang, f.custom)
            ref = f.evidence[0].start if f.evidence else "-"
            print(f"{f.id} [{term(f.severity, a.lang)} {f.score}] line {ref}: {t['title']} ({', '.join(c['framework'] + ' ' + c['control_id'] for c in controls(f.check_id)[:2])})")
        print("No finding for a topic does not prove that it is secure. See the check outcomes in the JSON output.")
    order = ["critical", "high", "medium", "low"]
    return 2 if a.fail_on and any(f.severity in order[: order.index(a.fail_on) + 1] for f in r.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
