"""Language-neutral findings -> bilingual API objects."""
from __future__ import annotations

from typing import Any

from fwaudit.catalog import CHECKS, CONTROLS, FRAMEWORKS, LANGS, controls, render, term

from .models import Audit, FindingRow

ACTIVE = ("open", "under_review", "in_progress")
STATUSES = ("open", "under_review", "in_progress", "remediated", "accepted_risk", "false_positive")


COLLECTIVE = {"device", "admins", "objects", "zones", "ruleset", "ha"}


def element(x: dict[str, Any]) -> str:
    """Identifier of the affected element, empty when the finding concerns a whole group."""
    return "" if x["type"] == "objects" or (x["id"] in COLLECTIVE and x["id"] == x["type"]) else x["id"]


def _controls(d: dict, lang: str) -> list[dict]:
    extra = tuple((d.get("custom") or {}).get("controls") or ())
    return controls(d["check_id"], lang, extra)


def brief(f: FindingRow) -> dict[str, Any]:
    d = f.data
    return {"id": f.id, "number": f.number, "audit_id": f.audit_id, "check_id": f.check_id, "category": f.category, "severity": f.severity, "score": f.score, "business_score": f.business_score,
            "priority": f.priority, "confidence": f.confidence, "assurance": f.assurance, "status": f.status, "assignee_id": f.assignee_id, "due_date": f.due_date, "accepted_until": f.accepted_until,
            "first_seen": f.first_seen, "updated_at": f.updated_at,
            "subject": {k: d["subject"][k] for k in ("type", "name", "scope", "position", "key")} | {"id": element(d["subject"])}, "line": d["evidence"][0]["start"] if d["evidence"] else None,
            "zones": [z for z in f.zones.split("|") if z], "title": {lg: render(f.check_id, d["params"], lg, d.get("custom"))["title"] for lg in LANGS}}


def full(f: FindingRow, audit: Audit) -> dict[str, Any]:
    d = f.data
    out = brief(f)
    out.update({
        "text": {lg: render(f.check_id, d["params"], lg, d.get("custom")) for lg in LANGS}, "controls": {lg: _controls(d, lg) for lg in LANGS},
        "factors": [x | {"label": {lg: term(x["reason"], lg) for lg in LANGS}} for x in d["factors"]], "exposure": {lg: term(d["exposure"], lg) for lg in LANGS} if d["exposure"] else None,
        "evidence": d["evidence"], "related": d["related"], "related_findings": d["related_findings"], "rule": d["rule"], "remediation": d["remediation"], "fingerprint": f.fingerprint,
        "custom_id": (d.get("custom") or {}).get("id"),
        "firewall": {"id": audit.firewall_id, "name": audit.firewall.name, "vendor": audit.vendor, "version": audit.version}, "audit": {"id": audit.id, "name": audit.name, "created_at": audit.created_at}})
    return out


def compliance(rows: list[tuple[str, str, tuple[str, ...]]], outcomes: dict[str, str]) -> list[dict[str, Any]]:
    """Per control: which findings touch it. rows: (check_id, severity, extra controls) of active findings.

    'no_issue' only means the mapped checks ran and found nothing. It is not a statement of compliance.
    """
    by_control: dict[str, dict[str, Any]] = {}
    for cid, spec in CHECKS.items():
        for ref in spec.controls:
            c = by_control.setdefault(ref, {"checks": set(), "findings": 0, "severities": {}})
            c["checks"].add(cid)
    for check, sev, extra in rows:
        for ref in dict.fromkeys(CHECKS[check].controls + tuple(x for x in extra if x in CONTROLS)):
            c = by_control.setdefault(ref, {"checks": {check}, "findings": 0, "severities": {}})
            c["findings"] += 1
            c["severities"][sev] = c["severities"].get(sev, 0) + 1
    out = []
    for fw, meta in FRAMEWORKS.items():
        items = []
        for ref, c in by_control.items():
            if ref.split(":", 1)[0] != fw:
                continue
            ran = [x for x in c["checks"] if outcomes.get(x) in ("issues_found", "no_issue_found")]
            status = "findings" if c["findings"] else "no_issue" if ran else "not_assessed"
            info = CONTROLS[ref]
            items.append({"ref": ref, "id": ref.split(":", 1)[1], "title": info["title"], "url": info["url"], "relevance": {lg: info[lg] for lg in LANGS}, "status": status, "findings": c["findings"],
                          "severities": c["severities"], "checks": sorted(c["checks"]), "checks_run": len(ran), "checks_total": len(c["checks"])})
        items.sort(key=lambda x: ({"findings": 0, "not_assessed": 1, "no_issue": 2}[x["status"]], -x["findings"], x["id"]))
        out.append({"framework": fw, "name": meta["name"], "url": meta.get("url", ""), "controls": items,
                    "summary": {s: sum(i["status"] == s for i in items) for s in ("findings", "no_issue", "not_assessed")}})
    return out
