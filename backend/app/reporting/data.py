"""Collect report content. The result is plain data, which is also the JSON report."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, undefer

from fwaudit.catalog import CATEGORIES, CHECKS, LANGS, controls, render, term
from fwaudit.scoring import SEVERITIES, RiskPolicy, posture

from ..models import Audit, FindingRow, Organization, Report, User
from ..present import ACTIVE, STATUSES, compliance, element

SECTIONS = ("executive_summary", "scope", "identification", "metadata", "methodology", "coverage", "posture", "distribution", "critical", "high", "medium", "low", "info", "details", "rules", "nat",
            "objects", "management", "vpn", "logging", "compliance", "roadmap", "recommendations", "appendix")
KINDS: dict[str, tuple[str, ...]] = {
    "full": SECTIONS,
    "executive": ("executive_summary", "scope", "identification", "coverage", "posture", "distribution", "critical", "roadmap", "recommendations"),
    "technical": ("executive_summary", "scope", "identification", "metadata", "methodology", "coverage", "distribution", "critical", "high", "medium", "low", "info", "details", "rules", "nat", "objects", "management", "vpn",
                  "logging", "appendix"),
    "compliance": ("executive_summary", "scope", "identification", "methodology", "coverage", "distribution", "compliance", "roadmap", "recommendations"),
    "findings": ("coverage", "critical", "high", "medium", "low", "info", "details"),
}
STR: dict[str, Any] = yaml.safe_load((Path(__file__).parent / "strings.yaml").read_text("utf-8"))


def s(key: str, lang: str) -> str:
    return STR[key][LANGS.index(lang)]


def finding(f: FindingRow) -> dict[str, Any]:
    """Complete bilingual record of one finding."""
    d = f.data
    extra = tuple((d.get("custom") or {}).get("controls") or ())
    return {"number": f.number, "check_id": f.check_id, "category": f.category, "severity": f.severity, "score": f.score, "business_score": f.business_score, "priority": f.priority, "confidence": f.confidence,
            "assurance": f.assurance, "status": f.status, "first_seen": f.first_seen, "due_date": f.due_date, "accepted_until": f.accepted_until, "exposure": d["exposure"], "factors": d["factors"],
            "subject": d["subject"] | {"id": element(d["subject"])}, "related": d["related"], "src_zones": d["src_zones"], "dst_zones": d["dst_zones"], "rule": d["rule"], "evidence": d["evidence"], "remediation": d["remediation"],
            "related_findings": d["related_findings"], "fingerprint": f.fingerprint, "text": {lg: render(f.check_id, d["params"], lg, d.get("custom")) for lg in LANGS},
            "controls": {lg: controls(f.check_id, lg, extra) for lg in LANGS}}


def bricks(rules: list[dict], worst: dict[str, str], limit: int = 160) -> list[dict[str, Any]]:
    """The rulebase as an ordered strip. Long rulebases are grouped into equal runs of neighbours."""
    n = len(rules)
    size = max(1, -(-n // limit))
    rank = {x: i for i, x in enumerate(SEVERITIES)}
    out = []
    for i in range(0, n, size):
        part = rules[i:i + size]
        sev = min((worst[r["key"]] for r in part if r["key"] in worst), key=rank.get, default=None)
        out.append({"from": part[0]["id"], "to": part[-1]["id"], "name": part[0]["name"] if size == 1 else "", "key": part[0]["key"], "count": len(part), "severity": sev,
                    "disabled": all(not r["enabled"] for r in part), "allow": any(r["action"] == "allow" for r in part)})
    return out


def worst_by_rule(rows: list[FindingRow]) -> dict[str, str]:
    rank = {x: i for i, x in enumerate(SEVERITIES)}
    out: dict[str, str] = {}
    for f in rows:
        if f.subject_type == "rule" and f.status in ACTIVE:
            k = f.data["subject"]["key"]
            if k not in out or rank[f.severity] < rank[out[k]]:
                out[k] = f.severity
    return out


def collect(db: Session, r: Report) -> dict[str, Any]:
    a = db.scalar(select(Audit).where(Audit.id == r.audit_id).options(undefer(Audit.summary), undefer(Audit.model)))
    org = db.get(Organization, a.org_id)
    o = r.options or {}
    sevs = tuple(x for x in SEVERITIES if x in (o.get("severities") or SEVERITIES))
    stats_in = tuple(x for x in STATUSES if x in (o.get("statuses") or [x for x in STATUSES if x != "false_positive"]))
    rows = list(db.scalars(select(FindingRow).where(FindingRow.audit_id == a.id).options(undefer(FindingRow.data)).order_by(FindingRow.severity_rank, FindingRow.score.desc(), FindingRow.number)))
    shown = [f for f in rows if f.severity in sevs and f.status in stats_in]
    active = [f for f in rows if f.status in ACTIVE]
    m, summ = a.model, a.summary
    st = summ["stats"]
    kind = r.kind
    # coverage and limits are part of every report, also when the sections are chosen by hand
    chosen = tuple(x for x in SECTIONS if x == "coverage" or x in (o.get("sections") or [])) if kind == "custom" else KINDS[kind]
    outcomes = {x["check_id"]: x for x in summ["outcomes"]}
    by_cat: dict[str, Counter] = {}
    by_zone: dict[str, Counter] = {}
    for f in active:
        by_cat.setdefault(f.category, Counter())[f.severity] += 1
        for z in {x for x in f.zones.split("|") if x}:
            by_zone.setdefault(z, Counter())[f.severity] += 1
    counts = Counter(f.severity for f in active)
    comp = compliance([(f.check_id, f.severity, tuple((f.data.get("custom") or {}).get("controls") or ())) for f in active], {k: v["status"] for k, v in outcomes.items()})
    creator = db.get(User, r.created_by) if r.created_by else None
    per_rule: dict[str, list] = {}
    for f in shown:
        if f.subject_type == "rule":
            per_rule.setdefault(f.data["subject"]["key"], []).append({"number": f.number, "severity": f.severity})
    return {
        "format": "soor-report/1", "kind": kind, "language": r.language, "sections": list(chosen), "created_at": r.created_at, "organization": org.name, "prepared_by": creator.name if creator else "",
        "classification": o.get("classification") or "confidential", "filters": {"severities": sevs, "statuses": stats_in},
        "audit": {"id": a.id, "name": a.name, "at": a.finished_at, "engine_version": a.engine_version}, "firewall": {"name": a.firewall.name, "environment": a.firewall.environment, "criticality": a.options.get("criticality", "medium")},
        "device": summ["device"], "config": {"filename": a.config.filename, "sha256": a.config.sha256, "size": a.config.size, "encoding": summ["encoding"], "uploaded_at": a.config.created_at},
        "timings": summ["timings"], "forced_vendor": a.vendor_override, "parse": summ["parse"], "outcomes": summ["outcomes"], "risk_policy": RiskPolicy.model_validate(a.options.get("risk") or {}).model_dump(),
        # recalculated from what is still open, so accepted and fixed findings do not lower the score
        "posture": posture([(f.check_id, f.severity) for f in active]) if a.posture is not None else None,
        "counts": {x: counts[x] for x in SEVERITIES} | {"total": len(active), "handled": len(rows) - len(active), "rules": a.counts["rules"], "objects": a.counts["objects"], "nat": len(m["nat_rules"])},
        "by_category": [{"category": c, **{x: by_cat[c][x] for x in SEVERITIES}, "total": sum(by_cat[c].values())} for c in CATEGORIES if c in by_cat],
        "by_zone": [{"zone": z, **{x: c[x] for x in SEVERITIES}, "total": sum(c.values())} for z, c in sorted(by_zone.items(), key=lambda x: -sum(x[1].values()))[:12]],
        "wall": bricks(m["rules"], worst_by_rule(rows)), "top_rules": st.get("top_rules", []), "exposed_services": st.get("exposed_services", []),
        "findings": [finding(f) for f in shown], "rule_findings": per_rule, "stats": {k: v for k, v in st.items() if k not in ("dependencies", "relation_links")},
        "dependencies": st.get("dependencies", {}), "top_objects": top_objects(st.get("dependencies", {}), {x["key"]: x["id"] for x in m["rules"]}), "compliance": comp, "roadmap": roadmap([f for f in shown if f.status in ACTIVE]),
        "model": {k: m[k] for k in ("rules", "nat_rules", "interfaces", "zones", "mgmt_access", "admins", "tunnels", "remote_access", "log_targets", "ha", "snmp", "settings")},
    }


def top_objects(deps: dict[str, dict], ids: dict[str, str], n: int = 15) -> list[dict[str, Any]]:
    used = sorted(((k, v["rules"]) for k, v in deps.items() if v.get("rules") and k[0] in "as"), key=lambda x: -len(x[1]))[:n]
    return [{"name": k.split("/", 1)[1], "rules": [ids.get(r, r) for r in rs]} for k, rs in used]


def roadmap(rows: list[FindingRow]) -> list[dict[str, Any]]:
    """One task per check and priority, because the same fix usually applies to all elements."""
    groups: dict[tuple, dict] = {}
    for f in rows:
        key = (f.priority, f.check_id, (f.data.get("custom") or {}).get("id"))
        g = groups.setdefault(key, {"priority": f.priority, "check_id": f.check_id, "severity": f.severity, "score": f.score, "elements": [], "numbers": [],
                                    "text": {lg: {k: v for k, v in render(f.check_id, f.data["params"], lg, f.data.get("custom")).items() if k in ("title", "recommendation")} for lg in LANGS}})
        sub = f.data["subject"]
        g["elements"].append(" ".join(x for x in (element(sub), sub["name"] if sub["name"] != sub["id"] else "") if x))
        g["numbers"].append(f.number)
        g["score"] = max(g["score"], f.score)
    return sorted(groups.values(), key=lambda g: (g["priority"], -g["score"]))


# ------------------------------------------------------------------ exports
def safe_cell(v: Any) -> str:
    """Neutralise spreadsheet formulas in untrusted text."""
    t = "" if v is None else str(v)
    return "'" + t if t.lstrip()[:1] in ("=", "+", "-", "@") or t[:1] in ("\t", "\r", "\n") else t


COLS = ("number", "severity", "score", "business_score", "priority", "assurance", "confidence", "status", "category", "check_id", "title", "firewall", "element_type", "element_id", "element_name", "position", "source_zones",
        "destination_zones", "line", "what", "recommendation", "controls", "commands")
_HEAD_AR = ("الرقم", "الخطورة", "الدرجة", "الخطر على الأعمال", "الأولوية", "درجة اليقين", "الثقة", "الحالة", "الفئة", "رمز الفحص", "العنوان", "الجدار الناري", "نوع العنصر", "معرف العنصر", "اسم العنصر", "الترتيب",
            "مناطق المصدر", "مناطق الوجهة", "السطر", "المشكلة", "التوصية", "الضوابط", "الأوامر")


def _csv(items: list[tuple[dict, str]], lang: str) -> bytes:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(_HEAD_AR if lang == "ar" else COLS)
    for f, fw in items:
        t, x = f["text"][lang], f["subject"]
        w.writerow([safe_cell(v) for v in (f["number"], term(f["severity"], lang), f["score"], f["business_score"], f["priority"], term(f["assurance"], lang), f["confidence"], term(f["status"], lang), term("cat_" + f["category"], lang),
                                           f["check_id"], t["title"], fw, term("st_" + x["type"], lang), x["id"], x["name"], x["position"], ", ".join(f["src_zones"]), ", ".join(f["dst_zones"]), f["evidence"][0]["start"] if f["evidence"] else "",
                                           t["what"], t["recommendation"], "; ".join(f"{c['framework_name']} {c['control_id']}" for c in f["controls"][lang]), f["remediation"]["commands"])])
    return b"\xef\xbb\xbf" + out.getvalue().encode()          # BOM: spreadsheet programs then read Arabic correctly


def _default(o: Any) -> Any:
    return o.isoformat() + "Z" if isinstance(o, datetime) else str(o)


def to_json(x: Any) -> bytes:
    return json.dumps(x, ensure_ascii=False, indent=1, default=_default).encode()


def findings_csv(rows: list[FindingRow], audits: dict[str, Audit], lang: str) -> bytes:
    return _csv([(finding(f), audits[f.audit_id].firewall.name) for f in rows], lang)


def findings_json(rows: list[FindingRow], audits: dict[str, Audit], lang: str) -> bytes:
    return to_json({"format": "soor-findings/1", "findings": [finding(f) | {"firewall": audits[f.audit_id].firewall.name, "audit": audits[f.audit_id].name} for f in rows]})


def report_csv(d: dict[str, Any]) -> bytes:
    return _csv([(f, d["firewall"]["name"]) for f in d["findings"]], d["language"])


assert set(CHECKS)  # catalogue is loaded with the worker, not with the first report  # noqa: S101
