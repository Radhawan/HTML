"""Vendor-neutral intermediate representation (IR) of a firewall configuration.

Principles:
* every element keeps a SourceRef back to the original lines;
* a value that is not present in the file is never presented as if it were: ``Origin``
  records whether it was explicit, a documented vendor default, or unknown;
* names of zones/objects/services are kept verbatim.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ANY = "any"


class Origin(str, Enum):
    explicit = "explicit"
    default = "default"   # absent from the file; documented vendor default applies
    unknown = "unknown"   # absent and no reliable default is known


class SourceRef(BaseModel):
    model_config = ConfigDict(frozen=True)
    start: int
    end: int
    path: str = ""


class Setting(BaseModel):
    value: Any = None
    origin: Origin = Origin.unknown
    ref: SourceRef | None = None

    @property
    def known(self) -> bool:
        return self.origin is not Origin.unknown


class Interface(BaseModel):
    name: str
    scope: str = "root"
    alias: str = ""
    description: str = ""
    ips: list[str] = Field(default_factory=list)          # CIDR notation
    enabled: bool = True
    kind: str = ""                                         # physical, vlan, tunnel, loopback...
    role: str = ""                                         # explicit vendor role/security level
    security_level: int | None = None
    zone: str | None = None
    parent: str | None = None
    ref: SourceRef | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class Zone(BaseModel):
    name: str
    scope: str = "root"
    interfaces: list[str] = Field(default_factory=list)
    intrazone_allow: bool | None = None
    ref: SourceRef | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


Range = tuple[int, int]


class AddressObject(BaseModel):
    name: str
    scope: str = "root"
    kind: str = "subnet"        # host, subnet, range, fqdn, geo, dynamic, wildcard, mac, any, none, other
    value: str = ""
    v4: list[Range] = Field(default_factory=list)
    v6: list[Range] = Field(default_factory=list)
    opaque_family: int | None = None   # 4, 6 or 0 (both) when content is not statically resolvable
    comment: str = ""
    builtin: bool = False
    error: str | None = None
    ref: SourceRef | None = None


class AddressGroup(BaseModel):
    name: str
    scope: str = "root"
    members: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    comment: str = ""
    dynamic: bool = False
    ref: SourceRef | None = None


class ServiceEntry(BaseModel):
    proto: int | None                    # None = any protocol
    src: Range = (0, 65535)
    dst: Range = (0, 65535)


class ServiceObject(BaseModel):
    name: str
    scope: str = "root"
    entries: list[ServiceEntry] = Field(default_factory=list)
    comment: str = ""
    builtin: bool = False
    opaque: bool = False
    error: str | None = None
    ref: SourceRef | None = None


class ServiceGroup(BaseModel):
    name: str
    scope: str = "root"
    members: list[str] = Field(default_factory=list)
    comment: str = ""
    ref: SourceRef | None = None


class Schedule(BaseModel):
    name: str
    scope: str = "root"
    kind: Literal["always", "recurring", "onetime", "group", "other"] = "recurring"
    end: str | None = None               # ISO timestamp for one-time schedules
    value: str = ""
    ref: SourceRef | None = None


LogLevel = Literal["all", "security", "none", "vendor", "unknown"]


class SecurityRule(BaseModel):
    key: str
    id: str
    name: str = ""
    position: int = 0
    scope: str = "root"
    ruleset: str = "policy"
    enabled: bool = True
    action: Literal["allow", "deny"] = "deny"
    action_raw: str = ""
    src_zones: list[str] = Field(default_factory=lambda: [ANY])
    dst_zones: list[str] = Field(default_factory=lambda: [ANY])
    src: list[str] = Field(default_factory=lambda: [ANY])
    dst: list[str] = Field(default_factory=lambda: [ANY])
    src_negate: bool = False
    dst_negate: bool = False
    services: list[str] = Field(default_factory=lambda: [ANY])
    service_negate: bool = False
    applications: list[str] = Field(default_factory=list)   # match condition; [] = any
    users: list[str] = Field(default_factory=list)          # match condition; [] = any
    schedule: str | None = None
    extra_match: dict[str, list[str]] = Field(default_factory=dict)
    log: LogLevel = "unknown"
    log_origin: Origin = Origin.unknown
    profiles: dict[str, str] = Field(default_factory=dict)
    ssl_inspection: str | None = None
    nat: str = ""
    comment: str = ""
    ref: SourceRef | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class NatRule(BaseModel):
    key: str
    id: str
    name: str = ""
    scope: str = "root"
    position: int = 0
    section: int = 0                       # vendor evaluation section (lower first)
    kind: Literal["dnat", "static", "snat"] = "dnat"
    enabled: bool = True
    src_zones: list[str] = Field(default_factory=lambda: [ANY])
    dst_zones: list[str] = Field(default_factory=lambda: [ANY])
    orig_src: list[str] = Field(default_factory=lambda: [ANY])
    orig_dst: list[str] = Field(default_factory=lambda: [ANY])
    orig_service: list[str] = Field(default_factory=lambda: [ANY])
    ext_v4: list[Range] = Field(default_factory=list)
    mapped_v4: list[Range] = Field(default_factory=list)
    mapped: str = ""
    external: str = ""
    port_forward: bool = False
    proto: int | None = None
    ext_ports: list[Range] = Field(default_factory=list)
    mapped_ports: list[Range] = Field(default_factory=list)
    src_filter: list[str] = Field(default_factory=list)
    comment: str = ""
    referenced_as_object: bool = False     # rules reference this translation by name (FortiOS VIP)
    ref: SourceRef | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class Route(BaseModel):
    dst: str
    gateway: str = ""
    interface: str = ""
    scope: str = "root"
    ref: SourceRef | None = None


class MgmtAccess(BaseModel):
    """A management service reachable on an interface."""
    interface: str
    protocol: str                          # https, http, ssh, telnet, snmp, ping, fgfm ...
    scope: str = "root"
    port: int | None = None
    sources: list[str] | None = None       # CIDRs; None = no restriction seen at this layer
    ref: SourceRef | None = None


class AdminAccount(BaseModel):
    name: str
    scope: str = "root"
    profile: str = ""
    superuser: bool | None = None
    trusted_hosts: list[str] = Field(default_factory=list)   # empty = unrestricted
    trusted_hosts_supported: bool = True
    mfa: bool | None = None
    remote_auth: bool = False
    enabled: bool = True
    api: bool = False
    ref: SourceRef | None = None


class Proposal(BaseModel):
    encryption: str = ""
    hash: str = ""


class VpnTunnel(BaseModel):
    name: str
    scope: str = "root"
    phase: Literal[1, 2] = 1
    interface: str = ""
    peer: str = ""
    dialup: bool = False
    ike_version: Setting = Field(default_factory=Setting)
    aggressive: Setting = Field(default_factory=Setting)
    auth: Setting = Field(default_factory=Setting)           # psk | certificate
    proposals: list[Proposal] = Field(default_factory=list)
    dh_groups: list[int] = Field(default_factory=list)
    dh_known: bool = False
    pfs: Setting = Field(default_factory=Setting)
    lifetime: Setting = Field(default_factory=Setting)
    parent: str = ""
    ref: SourceRef | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class RemoteAccessVpn(BaseModel):
    name: str
    scope: str = "root"
    interfaces: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    min_tls: Setting = Field(default_factory=Setting)
    certificate: Setting = Field(default_factory=Setting)
    split_tunnel: list[dict[str, Any]] = Field(default_factory=list)   # {name, enabled, origin, ref}
    port: int | None = None
    ref: SourceRef | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class LogTarget(BaseModel):
    kind: str                             # syslog, fortianalyzer, cloud, snmp-trap...
    address: str = ""
    enabled: bool = True
    transport: str = "unknown"            # udp, tcp, tls, unknown
    ref: SourceRef | None = None


class SnmpAccess(BaseModel):
    name: str
    version: str                          # v1, v2c, v3
    scope: str = "root"
    hosts: list[str] = Field(default_factory=list)
    security: str = ""                    # v3 level
    community: bool = False
    weak_name: bool = False
    write: bool = False
    ref: SourceRef | None = None


class HaConfig(BaseModel):
    enabled: bool = False
    mode: str = ""
    settings: dict[str, Setting] = Field(default_factory=dict)
    ref: SourceRef | None = None


class ParseIssue(BaseModel):
    level: Literal["error", "warning", "info"]
    code: str
    line: int | None = None
    detail: str = ""


class SectionCoverage(BaseModel):
    path: str
    scope: str = ""
    start: int
    lines: int
    status: Literal["analyzed", "partial", "not_analyzed", "irrelevant", "unknown"]
    unread_keys: list[str] = Field(default_factory=list)


class ParseReport(BaseModel):
    total_lines: int = 0
    blank_or_comment: int = 0
    structural: int = 0
    analyzed: int = 0
    not_evaluated: int = 0      # inside a supported section, key not used by any check
    unsupported: int = 0        # known or unknown section with no analyzer
    irrelevant: int = 0         # section with no security relevance
    errors: int = 0
    truncated: bool = False
    issues: list[ParseIssue] = Field(default_factory=list)
    sections: list[SectionCoverage] = Field(default_factory=list)

    @property
    def coverage_pct(self) -> float:
        denom = self.analyzed + self.not_evaluated + self.unsupported + self.errors
        return round(100 * self.analyzed / denom, 1) if denom else 0.0


class DeviceInfo(BaseModel):
    vendor: str = ""
    product: str = ""
    model: str = ""
    os_name: str = ""
    version: str = ""
    build: str = ""
    hostname: str = ""
    scopes: list[str] = Field(default_factory=lambda: ["root"])
    detection_confidence: int = 0
    detection_evidence: list[str] = Field(default_factory=list)

    @property
    def version_tuple(self) -> tuple[int, ...]:
        import re
        return tuple(int(x) for x in re.findall(r"\d+", self.version)[:3])


class FirewallConfig(BaseModel):
    device: DeviceInfo = Field(default_factory=DeviceInfo)
    interfaces: list[Interface] = Field(default_factory=list)
    zones: list[Zone] = Field(default_factory=list)
    addresses: list[AddressObject] = Field(default_factory=list)
    address_groups: list[AddressGroup] = Field(default_factory=list)
    services: list[ServiceObject] = Field(default_factory=list)
    service_groups: list[ServiceGroup] = Field(default_factory=list)
    schedules: list[Schedule] = Field(default_factory=list)
    rules: list[SecurityRule] = Field(default_factory=list)
    nat_rules: list[NatRule] = Field(default_factory=list)
    routes: list[Route] = Field(default_factory=list)
    mgmt_access: list[MgmtAccess] = Field(default_factory=list)
    admins: list[AdminAccount] = Field(default_factory=list)
    tunnels: list[VpnTunnel] = Field(default_factory=list)
    remote_access: list[RemoteAccessVpn] = Field(default_factory=list)
    log_targets: list[LogTarget] = Field(default_factory=list)
    snmp: list[SnmpAccess] = Field(default_factory=list)
    ha: HaConfig | None = None
    settings: dict[str, Setting] = Field(default_factory=dict)     # normalised global settings
    profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # names referenced outside rules/groups/NAT, so "unused" is never claimed wrongly:
    other_refs: dict[str, list[str]] = Field(default_factory=dict)
    # reference scan was complete? (False => unused-object checks are not assessable)
    refs_complete: bool = True
    # capabilities the parser really delivered; analysis marks the rest "not assessable"
    capabilities: list[str] = Field(default_factory=list)
    parse: ParseReport = Field(default_factory=ParseReport)

    def setting(self, key: str) -> Setting:
        return self.settings.get(key) or Setting()
