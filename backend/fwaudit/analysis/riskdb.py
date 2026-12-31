"""Service risk reference: which well-known ports matter and why. Static data, no guessing."""
from __future__ import annotations

from dataclasses import dataclass

from ..sets import ServiceSet, iv_intersect


@dataclass(frozen=True)
class RiskyService:
    name: str
    proto: int
    lo: int
    hi: int
    cats: frozenset          # admin, cleartext, database, fileshare, directory, legacy, infra
    impact: float            # 0..1 if an attacker reaches it


def _r(name, proto, lo, hi, cats, impact):
    return RiskyService(name, proto, lo, hi or lo, frozenset(cats.split()), impact)


SERVICES: list[RiskyService] = [
    _r("SSH", 6, 22, 0, "admin", .85), _r("Telnet", 6, 23, 0, "admin cleartext legacy", .95),
    _r("RDP", 6, 3389, 0, "admin", .95), _r("RDP (UDP)", 17, 3389, 0, "admin", .9),
    _r("VNC", 6, 5900, 5910, "admin", .9), _r("WinRM", 6, 5985, 5986, "admin", .9),
    _r("MS-RPC", 6, 135, 0, "admin", .85), _r("rlogin/rsh/rexec", 6, 512, 514, "admin cleartext legacy", .95),
    _r("Kubernetes API", 6, 6443, 0, "admin", .9), _r("Docker API (unencrypted)", 6, 2375, 0, "admin cleartext", 1),
    _r("X11", 6, 6000, 6063, "admin cleartext legacy", .8), _r("IPMI", 17, 623, 0, "admin", .9),
    _r("SMB", 6, 445, 0, "fileshare", .95), _r("NetBIOS", 6, 139, 0, "fileshare legacy", .9),
    _r("NetBIOS (UDP)", 17, 137, 138, "fileshare legacy", .7), _r("NFS", 6, 2049, 0, "fileshare", .8),
    _r("rsync", 6, 873, 0, "fileshare cleartext", .7),
    _r("FTP", 6, 21, 0, "cleartext legacy", .6), _r("TFTP", 17, 69, 0, "cleartext legacy", .6),
    _r("POP3", 6, 110, 0, "cleartext", .45), _r("IMAP", 6, 143, 0, "cleartext", .45),
    _r("LDAP", 6, 389, 0, "directory cleartext", .75), _r("LDAP (UDP)", 17, 389, 0, "directory cleartext", .7),
    _r("LDAPS", 6, 636, 0, "directory", .6), _r("Global Catalog", 6, 3268, 3269, "directory", .7),
    _r("Kerberos", 6, 88, 0, "directory", .6),
    _r("SNMP", 17, 161, 162, "admin cleartext", .7), _r("Syslog", 17, 514, 0, "infra cleartext", .3),
    _r("MS-SQL", 6, 1433, 1434, "database", .95), _r("MySQL", 6, 3306, 0, "database", .95),
    _r("PostgreSQL", 6, 5432, 0, "database", .95), _r("Oracle", 6, 1521, 1526, "database", .95),
    _r("MongoDB", 6, 27017, 27019, "database", .95), _r("Redis", 6, 6379, 0, "database cleartext", .95),
    _r("Elasticsearch", 6, 9200, 9300, "database", .9), _r("Memcached", 6, 11211, 0, "database cleartext", .85),
    _r("Cassandra", 6, 9042, 0, "database", .9),
]
HTTP = _r("HTTP", 6, 80, 0, "cleartext", .35)


def match(svc: ServiceSet, cats: set[str], include_http: bool = False) -> list[RiskyService]:
    """Risky services *explicitly* reachable; empty for 'any' (reported by its own check)."""
    if svc.is_any:
        return []
    out = []
    for s in SERVICES + ([HTTP] if include_http else []):
        if s.cats & cats and iv_intersect(svc.dst_ports(s.proto), ((s.lo, s.hi),)):
            out.append(s)
    return out


def is_wide(svc: ServiceSet, limit: int) -> bool:
    return svc.is_any or svc.rest or svc.port_count(6) > limit or svc.port_count(17) > limit
