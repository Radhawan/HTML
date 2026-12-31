"""FortiOS CLI configuration -> syntax tree with line numbers. No semantics here."""
from __future__ import annotations

from dataclasses import dataclass, field

from ...model import ParseIssue, SourceRef


@dataclass
class CfgSetting:
    values: list[str]
    start: int
    end: int
    used: bool = False


@dataclass
class Node:
    kind: str                              # root | config | edit
    name: str
    start: int
    end: int = 0
    parent: "Node | None" = None
    settings: dict[str, CfgSetting] = field(default_factory=dict)
    children: list["Node"] = field(default_factory=list)
    touched: bool = False                  # a mapper visited this node

    @property
    def path(self) -> str:
        parts, n = [], self
        while n and n.kind != "root":
            parts.append(n.name if n.kind == "config" else f'edit "{n.name}"')
            n = n.parent
        return " / ".join(reversed(parts))

    @property
    def ref(self) -> SourceRef:
        return SourceRef(start=self.start, end=self.end or self.start, path=self.path)

    def vals(self, key: str) -> list[str]:
        s = self.settings.get(key)
        if s is None:
            return []
        s.used = True
        return s.values

    def get(self, key: str, default: str = "") -> str:
        v = self.vals(key)
        return v[0] if v else default

    def sref(self, key: str) -> SourceRef | None:
        s = self.settings.get(key)
        return SourceRef(start=s.start, end=s.end, path=f"{self.path} / {key}") if s else None

    def sub(self, name: str) -> "Node | None":
        for c in self.children:
            if c.kind == "config" and c.name == name:
                c.touched = True
                return c
        return None

    def edits(self) -> list["Node"]:
        self.touched = True
        out = [c for c in self.children if c.kind == "edit"]
        for c in out:
            c.touched = True
        return out


def tokenize(text: str) -> tuple[list[str], bool]:
    """Split a CLI line. Returns (tokens, complete); complete is False inside an open quote."""
    toks: list[str] = []
    cur: list[str] = []
    in_q = has = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if in_q:
            if c == "\\" and i + 1 < n:
                cur.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_q = False
            else:
                cur.append(c)
        elif c == '"':
            in_q = has = True
        elif c in " \t\n":
            if has or cur:
                toks.append("".join(cur))
                cur, has = [], False
        elif c == "\\" and i + 1 < n:
            cur.append(text[i + 1])
            i += 2
            continue
        else:
            cur.append(c)
        i += 1
    if has or cur:
        toks.append("".join(cur))
    return toks, not in_q


MAX_DEPTH = 32


def build(lines: list[str]) -> tuple[Node, list[ParseIssue], dict[str, int]]:
    root = Node("root", "", 1, len(lines))
    cur = root
    issues: list[ParseIssue] = []
    st = {"blank": 0, "structural": 0, "errors": 0}
    i, n = 0, len(lines)

    def err(code: str, ln: int, detail: str = "") -> None:
        st["errors"] += 1
        if len(issues) < 500:
            issues.append(ParseIssue(level="error", code=code, line=ln, detail=detail[:160]))

    while i < n:
        raw = lines[i]
        s = raw.strip()
        ln = i + 1
        i += 1
        if not s or s.startswith("#"):
            st["blank"] += 1
            continue
        if '"' in s or "\\" in s:
            toks, ok = tokenize(raw)
            buf = [raw]
            while not ok and i < n:
                buf.append(lines[i])
                i += 1
                if '"' in buf[-1]:
                    toks, ok = tokenize("\n".join(buf))
            if not ok:
                err("unterminated_quote", ln, s)
                st["errors"] += i - ln
                break
        else:
            toks = s.split()
        if not toks:
            st["blank"] += 1
            continue
        end, op = i, toks[0]
        if op == "config" and len(toks) > 1:
            depth, p = 0, cur
            while p:
                depth, p = depth + 1, p.parent
            if depth > MAX_DEPTH:
                err("nesting_too_deep", ln)
                break
            node = Node("config", " ".join(toks[1:]), ln, parent=cur)
            cur.children.append(node)
            cur = node
            st["structural"] += 1
        elif op == "edit" and len(toks) > 1:
            if cur.kind != "config":
                err("edit_outside_config", ln, s)
                continue
            node = Node("edit", toks[1], ln, parent=cur)
            cur.children.append(node)
            cur = node
            st["structural"] += 1
        elif op == "next":
            if cur.kind != "edit":
                err("unexpected_next", ln, s)
                continue
            cur.end = ln
            cur = cur.parent
            st["structural"] += 1
        elif op == "end":
            if cur.kind == "edit":          # "end" also leaves an open edit
                cur.end = ln
                cur = cur.parent
            if cur.kind != "config":
                err("unexpected_end", ln, s)
                continue
            cur.end = ln
            cur = cur.parent
            st["structural"] += 1
        elif op in ("set", "append", "unset", "unselect", "select") and len(toks) > 1 and cur.kind != "root":
            key = toks[1]
            if op == "set":
                cur.settings[key] = CfgSetting(toks[2:], ln, end)
            elif op in ("append", "select"):
                old = cur.settings.get(key)
                cur.settings[key] = CfgSetting((old.values if old else []) + toks[2:], old.start if old else ln, end)
            else:
                cur.settings.pop(key, None)
                st["structural"] += end - ln + 1
        else:
            err("unrecognized_line", ln, s)
    if cur is not root:
        path = cur.path
        while cur is not root:
            cur.end = cur.end or n
            cur = cur.parent
        issues.append(ParseIssue(level="error", code="truncated_file", line=n, detail=path))
        st["truncated"] = 1
    return root, issues, st
