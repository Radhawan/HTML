"""Bilingual check catalogue: loading, validation and rendering.

Findings are stored without language. Text is produced here from the check id and its
parameters, so switching the language never changes or loses data.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

LANGS = ("en", "ar")
_DIR = Path(__file__).parent
_KEYS = {"t": "title", "w": "what", "y": "why", "a": "attack", "b": "business_impact", "f": "recommendation", "s": "steps", "e": "expected",
         "v": "verification", "o": "operational_impact", "r": "rollback"}
_PREFIX = {"RULE": "rules", "REL": "relations", "NAT": "nat", "OBJ": "objects", "SVC": "services", "SEG": "segmentation", "MGMT": "management", "SYS": "system",
           "VPN": "vpn", "LOG": "logging", "HA": "ha"}
CATEGORIES = list(_PREFIX.values()) + ["custom"]


@dataclass(frozen=True)
class CheckSpec:
    id: str
    category: str
    max_severity: str | None = None
    fingerprint_related: bool = False
    controls: tuple[str, ...] = ()
    text: dict[str, dict[str, Any]] = field(default_factory=dict, hash=False)


def _load() -> dict[str, CheckSpec]:
    dfl = yaml.safe_load((_DIR / "_defaults.yaml").read_text("utf-8"))
    out: dict[str, CheckSpec] = {}
    for f in sorted(_DIR.glob("[a-z]*.yaml")):
        for cid, d in yaml.safe_load(f.read_text("utf-8")).items():
            cat = _PREFIX[cid.split("_")[0]]
            text = {}
            for lg in LANGS:
                base = {"segmentation": "rules"}.get(cat, cat)
                merged = {**dfl["all"][lg], **dfl.get(base, {}).get(lg, {}), **d[lg]}
                if "a" not in d[lg]:
                    merged["a"] = dfl["all"][lg]["a"]
                text[lg] = {_KEYS[k]: v for k, v in merged.items()}
            out[cid] = CheckSpec(cid, cat, d.get("max"), bool(d.get("rel")), tuple(d.get("map", ())), text)
    out["CUSTOM"] = CheckSpec("CUSTOM", "custom", None, False, (), {lg: {_KEYS[k]: v for k, v in dfl["all"][lg].items()} for lg in LANGS})
    return out


CHECKS: dict[str, CheckSpec] = _load()
TERMS: dict[str, list[str]] = {str(k): v for k, v in yaml.safe_load((_DIR / "_terms.yaml").read_text("utf-8")).items()}
_FW = yaml.safe_load((_DIR / "_frameworks.yaml").read_text("utf-8"))
FRAMEWORKS: dict[str, dict] = _FW["frameworks"]
CONTROLS: dict[str, dict] = _FW["controls"]


def term(code: str, lang: str) -> str:
    v = TERMS.get(str(code))
    return v[LANGS.index(lang)] if v else str(code)


_PH = re.compile(r"\{(\w+)(?::(t)|\?([^{}|]*)\|([^{}|]*))?\}")
_RTL = re.compile(r"[\u0590-\u08ff\ufb1d-\ufefc]")
LRI, FSI, PDI = "\u2066", "\u2068", "\u2069"
_CTRL = re.compile(r"[\u202a-\u202e\u2066-\u2069\x00-\x08\x0b\x0c\x0e-\x1f]")


def clean(v: Any) -> str:
    """Untrusted value -> display text without control or bidi-override characters."""
    return _CTRL.sub("", str(v))


def fill(template: str, params: dict[str, Any], lang: str) -> str:
    def sub(m: re.Match) -> str:
        k, conv, yes, no = m.groups()
        if yes is not None:
            return yes if params.get(k) else no
        v = params.get(k, "")
        items = v if isinstance(v, (list, tuple, set)) else [v]
        if conv == "t":
            return ("، " if lang == "ar" else ", ").join(term(x, lang) for x in items)
        s = clean(", ".join(str(x) for x in items))
        if lang == "ar":
            return f"{FSI if _RTL.search(s) else LRI}{s}{PDI}"
        return f"{FSI}{s}{PDI}" if _RTL.search(s) else s
    out = _PH.sub(sub, template)
    return re.sub(r"  +", " ", out).strip()


@lru_cache(maxsize=512)
def placeholders(check_id: str) -> frozenset[str]:
    out: set[str] = set()
    for lg in LANGS:
        for v in CHECKS[check_id].text[lg].values():
            for t in v if isinstance(v, list) else [v]:
                out |= {m[1] for m in _PH.finditer(t)}
    return frozenset(out)


def render(check_id: str, params: dict[str, Any], lang: str, custom: dict[str, Any] | None = None) -> dict[str, Any]:
    text = dict(CHECKS[check_id].text[lang])
    if custom:
        for k in ("title", "what", "why", "recommendation"):
            text[k] = custom.get(f"{k}_{lang}") or custom.get(f"{k}_en") or text.get(k, "")
        text.setdefault("business_impact", "")
        text.setdefault("steps", [])
        esc = {k: clean(v) if isinstance(v, str) else v for k, v in params.items()}
        return {k: [fill(x, esc, lang) for x in v] if isinstance(v, list) else fill(str(v), esc, lang) for k, v in text.items()}
    return {k: [fill(x, params, lang) for x in v] if isinstance(v, list) else fill(v, params, lang) for k, v in text.items()}


def controls(check_id: str, lang: str = "en", extra: tuple[str, ...] = ()) -> list[dict[str, str]]:
    """Framework references. Confidence: 'high' when the control demands this very condition,
    'medium' when it is related. ATT&CK techniques describe a scenario and are always medium."""
    seen: set[str] = set()
    out = []
    for ref in CHECKS[check_id].controls + tuple(x for x in extra if x in CONTROLS):
        fw, cid = ref.split(":", 1)
        c = CONTROLS[ref]
        first = fw not in seen
        seen.add(fw)
        conf = "high" if (c.get("direct") or (first and fw in ("800-53", "CSF", "800-41"))) and fw != "ATT" else "medium"
        out.append({"framework": fw, "framework_name": FRAMEWORKS[fw]["name"], "control_id": cid, "title": c["title"], "relevance": c[lang], "url": c["url"], "confidence": conf})
    return out
