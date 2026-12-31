"""Compare two normalised configurations and their findings. Pure functions."""
from __future__ import annotations

from bisect import bisect_left
from typing import Any

RULE_FIELDS = ["enabled", "action_raw", "src_zones", "dst_zones", "src", "dst", "src_negate", "dst_negate", "services", "service_negate", "applications", "users", "schedule", "log", "profiles", "ssl_inspection", "nat", "name", "comment", "extra_match"]
TABLES: dict[str, tuple[str, list[str]]] = {
    "nat": ("nat_rules", ["enabled", "kind", "src_zones", "dst_zones", "orig_src", "orig_dst", "orig_service", "external", "mapped", "port_forward", "proto", "ext_ports", "mapped_ports", "src_filter", "comment"]),
    "addresses": ("addresses", ["kind", "value"]), "address_groups": ("address_groups", ["members", "exclude", "dynamic"]),
    "services": ("services", ["entries"]), "service_groups": ("service_groups", ["members"]),
    "interfaces": ("interfaces", ["ips", "enabled", "zone", "role", "security_level"]), "zones": ("zones", ["interfaces", "intrazone_allow"]),
    "admins": ("admins", ["profile", "trusted_hosts", "mfa", "enabled", "remote_auth"]), "tunnels": ("tunnels", ["peer", "proposals", "dh_groups", "ike_version", "aggressive", "pfs", "lifetime"]),
}


def _v(x: Any) -> Any:
    if isinstance(x, dict) and set(x) == {"value", "origin", "ref"}:
        return x["value"]
    return x


def _fields(a: dict, b: dict, names: list[str]) -> list[dict[str, Any]]:
    return [{"field": n, "before": _v(a.get(n)), "after": _v(b.get(n))} for n in names if _v(a.get(n)) != _v(b.get(n))]


def _sig(r: dict) -> str:
    return repr([r.get(n) for n in RULE_FIELDS if n not in ("name", "comment")] + [r["scope"], r["ruleset"]])


def _brief_rule(r: dict) -> dict[str, Any]:
    return {"key": r["key"], "id": r["id"], "name": r["name"], "scope": r["scope"], "position": r["position"], "action": r["action"], "enabled": r["enabled"],
            "src_zones": r["src_zones"], "dst_zones": r["dst_zones"], "src": r["src"], "dst": r["dst"], "services": r["services"], "line": (r.get("ref") or {}).get("start")}


def _moved(pairs: list[tuple[int, int]]) -> set[int]:
    """Indices (in the new order) outside the longest common order."""
    seq = [b for _, b in sorted(pairs)]
    tails: list[int] = []
    idx: list[int] = []
    back: list[int] = []
    for i, x in enumerate(seq):
        k = bisect_left(tails, x)
        if k == len(tails):
            tails.append(x)
            idx.append(i)
        else:
            tails[k], idx[k] = x, i
        back.append(idx[k - 1] if k else -1)
    keep, i = set(), idx[-1] if idx else -1
    while i >= 0:
        keep.add(seq[i])
        i = back[i]
    return {x for x in seq if x not in keep}


def rules(a: list[dict], b: list[dict]) -> dict[str, list]:
    A, B = {r["key"]: r for r in a}, {r["key"]: r for r in b}
    match = {k: k for k in A if k in B}
    # rules that only got a new number: same content, unique on both sides
    left, right = [r for k, r in A.items() if k not in B], [r for k, r in B.items() if k not in A]
    sig: dict[str, list[dict]] = {}
    for r in right:
        sig.setdefault(_sig(r), []).append(r)
    for r in left:
        if (c := sig.get(_sig(r))) and len(c) == 1:
            match[r["key"]] = c.pop()["key"]
    taken = set(match.values())
    modified = []
    order: dict[tuple, list] = {}
    for k, m in match.items():
        order.setdefault((A[k]["scope"], A[k]["ruleset"]), []).append((A[k]["position"], B[m]["position"], m))
    moved = {m for lst in order.values() for mv in [_moved([(x, y) for x, y, _ in lst])] for _, y, m in lst if y in mv}
    for k, m in match.items():
        d = _fields(A[k], B[m], RULE_FIELDS)
        if A[k]["id"] != B[m]["id"]:
            d.append({"field": "id", "before": A[k]["id"], "after": B[m]["id"]})
        if m in moved:
            d.append({"field": "position", "before": A[k]["position"], "after": B[m]["position"]})
        if d:
            modified.append({"before": _brief_rule(A[k]), "after": _brief_rule(B[m]), "changes": d})
    return {"added": [_brief_rule(r) for r in b if r["key"] not in taken], "removed": [_brief_rule(r) for r in a if r["key"] not in match], "modified": modified}


def table(a: list[dict], b: list[dict], fields: list[str]) -> dict[str, list]:
    def key(o: dict) -> str:
        return o.get("key") or f"{o.get('scope', '')}/{o.get('phase', '')}/{o['name']}"
    A, B = {key(o): o for o in a}, {key(o): o for o in b}

    def short(o: dict) -> dict:
        return {"name": o.get("name") or o.get("id"), "scope": o.get("scope", ""), "value": {f: _v(o.get(f)) for f in fields if _v(o.get(f)) not in (None, "", [], False)}, "line": (o.get("ref") or {}).get("start")}
    return {"added": [short(o) for k, o in B.items() if k not in A], "removed": [short(o) for k, o in A.items() if k not in B],
            "modified": [short(B[k]) | {"changes": d} for k in A if k in B and (d := _fields(A[k], B[k], fields))]}


def mapping(a: dict, b: dict) -> dict[str, list]:
    drop = {"line", "end"}

    def norm(x: Any) -> Any:
        x = _v(x)
        return {k: v for k, v in x.items() if k not in drop} if isinstance(x, dict) else x
    return {"added": [{"name": k, "value": norm(b[k])} for k in sorted(set(b) - set(a))], "removed": [{"name": k, "value": norm(a[k])} for k in sorted(set(a) - set(b))],
            "modified": [{"name": k, "changes": [{"field": k, "before": norm(a[k]), "after": norm(b[k])}]} for k in sorted(set(a) & set(b)) if norm(a[k]) != norm(b[k])]}


def configs(a: dict, b: dict) -> dict[str, Any]:
    out: dict[str, Any] = {"rules": rules(a["rules"], b["rules"])}
    for name, (attr, fields) in TABLES.items():
        out[name] = table(a[attr], b[attr], fields)
    out["profiles"] = mapping(a["profiles"], b["profiles"])
    out["settings"] = mapping(a["settings"], b["settings"])
    ra, rb = a.get("remote_access", []), b.get("remote_access", [])
    out["remote_access"] = table(ra, rb, ["interfaces", "sources", "min_tls", "certificate", "port"])
    out["summary"] = {k: {x: len(v[x]) for x in ("added", "removed", "modified")} for k, v in out.items()}
    return out


def findings(a: dict[str, dict], b: dict[str, dict]) -> dict[str, list]:
    """fingerprint -> brief finding."""
    return {"new": [f for k, f in b.items() if k not in a], "resolved": [f for k, f in a.items() if k not in b],
            "changed": [{"before": a[k], "after": b[k]} for k in a if k in b and (a[k]["severity"], a[k]["score"]) != (b[k]["severity"], b[k]["score"])],
            "unchanged": sum(1 for k in a if k in b)}
