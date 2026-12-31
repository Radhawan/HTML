"""Parser interface, registry, vendor detection and input decoding."""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..model import FirewallConfig, ParseIssue


class ParseError(Exception):
    """The file cannot be analysed. ``code`` is translated by the UI."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code, self.detail = code, detail


@dataclass
class Detection:
    vendor: str
    product: str
    confidence: int                       # 0-100
    evidence: list[str] = field(default_factory=list)
    version: str = ""
    supported: bool = True


@dataclass
class SourceText:
    lines: list[str]
    encoding: str
    issues: list[ParseIssue] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


class Parser(ABC):
    """One implementation per vendor configuration format."""
    vendor: str
    product: str
    support: str = "supported"            # see docs/vendor-matrix.md

    @abstractmethod
    def detect(self, src: SourceText) -> Detection | None: ...

    @abstractmethod
    def parse(self, src: SourceText) -> FirewallConfig: ...

    @abstractmethod
    def redact(self, lines: list[str]) -> list[str]:
        """Return a same-length copy of lines with every secret masked."""


MASK = "<redacted>"
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]+-----")


def redact_lines(lines: list[str], patterns: list[tuple[re.Pattern, str]]) -> list[str]:
    out, pem = [], False
    for ln in lines:
        if pem:
            if _PEM_END.search(ln):
                pem = False
            out.append(MASK)
            continue
        if _PEM_BEGIN.search(ln):
            pem = not _PEM_END.search(ln)
            out.append(_PEM_BEGIN.split(ln)[0] + MASK)
            continue
        for rx, rep in patterns:
            ln = rx.sub(rep, ln)
        out.append(ln)
    return out


MAX_LINE = 200_000


def decode(raw: bytes) -> SourceText:
    """Decode untrusted bytes. Binary content is rejected, never guessed."""
    if not raw.strip():
        raise ParseError("empty_file")
    if raw[:2] in (b"PK", b"\x1f\x8b", b"BZ") or raw[:4] in (b"%PDF", b"\x7fELF", b"Rar!", b"\xfd7zX"):
        raise ParseError("binary_file", "archive or binary signature")
    issues: list[ParseIssue] = []
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            text, enc = raw.decode("utf-16"), "utf-16"
        except UnicodeDecodeError as e:
            raise ParseError("bad_encoding", str(e)) from None
    else:
        if b"\x00" in raw:
            raise ParseError("binary_file", "NUL byte")
        try:
            text, enc = raw.decode("utf-8-sig"), "utf-8"
        except UnicodeDecodeError as e:
            text, enc = raw.decode("cp1252", errors="replace"), "cp1252"
            issues.append(ParseIssue(level="warning", code="encoding_fallback", detail=f"byte {e.start}"))
    ctrl = sum(1 for c in text[:200_000] if ord(c) < 32 and c not in "\r\n\t\f\x1b")
    if ctrl > 20:
        raise ParseError("binary_file", "control characters")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if any(len(x) > MAX_LINE for x in lines):
        raise ParseError("line_too_long", str(max(len(x) for x in lines)))
    return SourceText(lines, enc, issues)


def registry() -> list[Parser]:
    """Add a vendor here; nothing else in the engine has to change."""
    from .cisco_asa.parser import ASAParser
    from .fortios.parser import FortiOSParser
    return [FortiOSParser(), ASAParser()]


def get_parser(vendor: str) -> Parser:
    for p in registry():
        if p.vendor == vendor:
            return p
    raise ParseError("unsupported_vendor", vendor)


# Vendors that are recognised so the user gets a precise answer, but that have no parser.
_UNSUPPORTED: list[tuple[str, str, list[re.Pattern]]] = [
    ("cisco_ftd", "Cisco Firepower Threat Defense", [
        re.compile(r"^NGFW Version \d", re.M), re.compile(r"^access-list CSM_FW_ACL_ ", re.M),
        re.compile(r"Firepower Threat Defense")]),
    ("panos", "Palo Alto Networks PAN-OS", [
        re.compile(r"<config\s[^>]*\burldb=\"paloaltonetworks\""), re.compile(r'<entry name="localhost\.localdomain"'),
        re.compile(r"^set (?:deviceconfig system|rulebase security rules|mgt-config users) ", re.M)]),
    ("checkpoint", "Check Point", [
        re.compile(r'"type"\s*:\s*"access-(?:rule|section)"'), re.compile(r"^:rule \(", re.M),
        re.compile(r"^\(\s*\n?\s*:\w+ \(", re.M), re.compile(r"^set (?:clienv|installer policy) ", re.M),
        re.compile(r'"rulebase"\s*:')]),
    ("sophos", "Sophos Firewall", [
        re.compile(r"<Configuration[^>]+APIVersion="), re.compile(r"<FirewallRule[ >]"),
        re.compile(r"<SecurityPolicy>|<NetworkPolicy>")]),
    ("juniper_srx", "Juniper SRX (Junos)", [
        re.compile(r"^set security (?:policies|zones|nat) ", re.M), re.compile(r"^set version \S+", re.M),
        re.compile(r"^security \{", re.M), re.compile(r"^version [\d.RXSD-]+;", re.M)]),
    ("mikrotik", "MikroTik RouterOS", [
        re.compile(r"^# .*by RouterOS [\d.]+", re.M), re.compile(r"^/ip firewall (?:filter|nat|address-list)", re.M),
        re.compile(r"^/interface (?:ethernet|bridge|list)", re.M)]),
]


KNOWN: dict[str, str] = {"fortios": "Fortinet FortiGate (FortiOS)", "cisco_asa": "Cisco ASA", **{v: p for v, p, _ in _UNSUPPORTED}}


def detect(src: SourceText) -> list[Detection]:
    """All plausible vendors, best first."""
    found = [d for p in registry() if (d := p.detect(src))]
    head = "\n".join(src.lines[:20000])
    for vendor, product, pats in _UNSUPPORTED:
        hits = [m.group(0).strip()[:80] for rx in pats if (m := rx.search(head))]
        if hits:
            found.append(Detection(vendor, product, min(95, 60 + 20 * (len(hits) - 1)), hits, supported=False))
    # an FTD "show running-config" also looks like ASA: the FTD marker wins
    if any(d.vendor == "cisco_ftd" for d in found):
        found = [d for d in found if d.vendor != "cisco_asa"]
    return sorted(found, key=lambda d: -d.confidence)
