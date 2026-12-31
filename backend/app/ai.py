"""Optional AI explanations. Off by default, and the platform is complete without it.

Two switches are needed: the operator configures an endpoint (FWA_AI_URL) and an administrator enables it.
The endpoint must be local or private unless FWA_AI_ALLOW_EXTERNAL=true. The model only gets a finding the
deterministic engine already produced: no raw configuration, and no names or addresses from it. It cannot
create findings, change severities or add commands. Its answer is labelled and not stored.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from fwaudit.catalog import render

from .config import settings
from .models import FindingRow, Organization
from .security import fail, is_private_host

_ID = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b|\b[0-9a-fA-F:]{6,}(?:/\d+)?\b")
_CLI = re.compile(r"^\s*(?:config |edit |set |unset |next$|end$|delete |access-list |no |object |nat |request |commit|execute |diagnose |show |[$#>] )", re.I)
LANG = {"en": "English", "ar": "Arabic"}


def status(o: Organization) -> dict[str, Any]:
    c = settings()
    host = urlsplit(c.ai_url).hostname or ""
    return {"configured": bool(c.ai_url and c.ai_model), "enabled": bool(c.ai_url and c.ai_model and o.settings.get("ai_enabled")), "host": host, "model": c.ai_model, "external_allowed": c.ai_allow_external}


def anonymised(d: dict[str, Any], lang: str) -> dict[str, Any]:
    """Replace every value that comes from the configuration with a neutral placeholder."""
    keep = {"count", "limit", "seconds", "minutes", "days", "threshold", "length", "level", "origin", "state", "missing", "kind", "src_kind", "dst_kind", "sides", "dims", "phase", "groups_weak", "date", "branch",
            "tcp_count", "udp_count", "position", "other_position", "has_expiry", "mixed", "moved", "restricted", "redirect", "weak_name", "write", "strong_also", "equal", "algorithms", "groups", "protocols", "risky"}
    params = {k: v if k in keep or isinstance(v, bool) else f"<{k}>" for k, v in d["params"].items()}
    t = render(d["check_id"], params, lang)
    return {"check": d["check_id"], "severity": d["severity"], "score": d["score"], "assurance": d["assurance"], "title": t["title"], "what": t["what"], "why": t["why"], "recommendation": t["recommendation"],
            "evidence_lines": [f"{e['start']}-{e['end']}" for e in d["evidence"][:5]]}


def clean_answer(text: str) -> str:
    """Remove anything that looks like a device command: commands come from the verified catalogue only."""
    text = re.sub(r"```.*?(?:```|\Z)", "", text, flags=re.S)
    return "\n".join(ln for ln in text.splitlines() if not _CLI.match(ln)).strip()[:4000]


def explain(o: Organization, f: FindingRow, lang: str, audience: str) -> dict[str, Any]:
    st, c = status(o), settings()
    if not st["enabled"]:
        raise fail(409, "ai_disabled")
    if not c.ai_allow_external and not is_private_host(st["host"]):
        raise fail(409, "ai_external_blocked")
    facts = anonymised(f.data, lang)
    system = (f"You explain one firewall audit finding to {'a manager without technical background' if audience == 'management' else 'a network engineer'}. Write in {LANG[lang]}, at most 150 words. "
              "Use only the facts in the JSON. Do not add new findings, vulnerabilities, compliance claims or numbers. Do not say that the firewall is secure or insecure as a whole. Do not write device commands.")
    head = {"Authorization": f"Bearer {Path(c.ai_key_file).read_text().strip()}"} if c.ai_key_file else {}
    try:
        r = httpx.post(c.ai_url, headers=head, timeout=60, follow_redirects=False, trust_env=False,
                       json={"model": c.ai_model, "temperature": 0.2, "messages": [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(facts, ensure_ascii=False)}]})
        r.raise_for_status()
        answer = clean_answer(str(r.json()["choices"][0]["message"]["content"]))
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError):
        raise fail(502, "ai_unavailable")
    if not answer:
        raise fail(502, "ai_unavailable")
    return {"text": answer, "generated_by": c.ai_model, "ai_generated": True, "evidence": {"finding": f.number, "lines": facts["evidence_lines"]}}
