"""Line reader for 'show running-config': commands with their indented sub-commands."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ...model import SourceRef

_NOISE = re.compile(r"^(?:<--- More --->|\S{1,64}(?:/\S+)?(?:\([\w-]+\))?[#>]\s*(?:sh|show|more|terminal|exit|write|enable)\b.*)\s*$")


# the word after one of these is a secret and must not appear in a path
_SECRET_WORD = {"password", "passwd", "key", "community", "pre-shared-key", "nt-password", "secret", "key-string", "encryption", "auth", "priv"}


class Words(list):
    """Words of a command. A missing word reads as an empty string, so a truncated line cannot stop the parser."""

    def __getitem__(self, i):
        if isinstance(i, int) and not -len(self) <= i < len(self):
            return ""
        return super().__getitem__(i)


@dataclass(slots=True)
class Cmd:
    line: int
    text: str
    toks: list[str]
    indent: int = 0
    sub: list["Cmd"] = field(default_factory=list)
    state: str = ""                       # "" not read, used, irrelevant, error

    @property
    def last(self) -> int:
        return self.sub[-1].line if self.sub else self.line

    @property
    def ref(self) -> SourceRef:
        return SourceRef(start=self.line, end=self.last, path=self.label(3))

    @property
    def own(self) -> SourceRef:
        return SourceRef(start=self.line, end=self.line, path=self.label(4))

    def label(self, n: int) -> str:
        """The first n words, without a secret."""
        out: list[str] = []
        for t in self.toks[:n]:
            out.append(t)
            if t in _SECRET_WORD:
                break
        return " ".join(out)[:120]

    def use(self) -> "Cmd":
        if not self.state:
            self.state = "used"
        return self

    def rest(self, n: int) -> str:
        """Free text after the first n words, unchanged."""
        p = self.text.strip().split(None, n)
        return p[n] if len(p) > n else ""


def build(lines: list[str]) -> tuple[list[Cmd], dict[str, int]]:
    top: list[Cmd] = []
    st = {"blank": 0, "certificate": 0}
    cur: Cmd | None = None
    cert = False
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if cert:                              # hexadecimal certificate body up to "quit"
            st["certificate"] += 1
            if s == "quit":
                cert = False
            continue
        if not s or s[0] in "!:" or _NOISE.match(raw):
            st["blank"] += 1
            continue
        c = Cmd(n, raw, Words(s.split()), len(raw) - len(raw.lstrip(" \t")))
        if c.indent and cur is not None:
            cur.sub.append(c)
            if c.toks[0] == "certificate" and cur.toks[:3] == ["crypto", "ca", "certificate"]:
                cert = True
        else:
            c.indent = 0
            top.append(c)
            cur = c
    return top, st
