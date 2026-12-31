"""Small helpers to build FortiOS fragments and run single checks."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fwaudit.analysis.base import AuditOptions
from fwaudit.engine import AuditResult, run

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = ROOT / "samples"
NOW = datetime(2026, 12, 31)

BASE = """#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin
config system global
    set hostname "FW"
{glob}
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.248
        set role wan
{wan}
    next
    edit "lan"
        set ip 10.1.0.1 255.255.255.0
        set role lan
{lan}
    next
    edit "dmz"
        set ip 172.16.0.1 255.255.255.0
        set role dmz
    next
    edit "guest"
        set ip 192.168.9.1 255.255.255.0
    next
    edit "mgmt"
        set ip 10.9.9.1 255.255.255.0
        set dedicated-to management
    next
    edit "vpn1"
        set type tunnel
    next
end
config system admin
{admin}
end
config firewall address
    edit "lan-net"
        set subnet 10.1.0.0 255.255.255.0
    next
    edit "h1"
        set subnet 10.1.0.10 255.255.255.255
    next
    edit "h2"
        set subnet 10.1.0.11 255.255.255.255
    next
    edit "web"
        set subnet 172.16.0.10 255.255.255.255
    next
    edit "partner"
        set subnet 198.51.100.0 255.255.255.0
    next
    edit "big"
        set subnet 10.0.0.0 255.0.0.0
    next
    edit "fq"
        set type fqdn
        set fqdn "example.com"
    next
end
{pre}
config firewall policy
{policies}
end
{post}
"""
ADMIN_OK = '    edit "ops"\n        set trusthost1 10.9.9.0 255.255.255.0\n        set accprofile "super_admin"\n        set two-factor fortitoken\n    next'


def pol(n: int, src="lan", dst="wan1", s="lan-net", d="all", svc="HTTPS", act="accept", log="all", extra="", name=None) -> str:
    q = lambda v: " ".join(f'"{x}"' for x in v.split())  # noqa: E731
    out = [f"    edit {n}"]
    if name != "":
        out.append(f'        set name "{name or f"rule {n}"}"')
    out += [f"        set srcintf {q(src)}", f"        set dstintf {q(dst)}"]
    if act == "accept":
        out.append("        set action accept")
    out += [f"        set srcaddr {q(s)}", f"        set dstaddr {q(d)}", '        set schedule "always"', f"        set service {q(svc)}"]
    if log:
        out.append(f"        set logtraffic {log}")
    out += ["        " + x for x in extra.splitlines() if x]
    return "\n".join(out + ["    next"])


def conf(*policies: str, glob="", wan="", lan="", admin=ADMIN_OK, pre="", post="") -> bytes:
    return BASE.format(policies="\n".join(policies), glob=glob, wan=wan, lan=lan, admin=admin, pre=pre, post=post).encode()


def audit(raw: bytes, **opts) -> AuditResult:
    return run(raw, AuditOptions(environment="test", now=NOW, **opts))


def hits(res: AuditResult, check: str) -> list[str]:
    return [f.subject.id for f in res.findings if f.check_id == check]


def sample(rel: str) -> bytes:
    return (SAMPLES / rel).read_bytes()
