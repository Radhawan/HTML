"""Vendor-specific remediation commands.

Rules for this package:
* a command is only produced when its syntax was checked against the vendor's public CLI reference;
* values the operator must decide are written as <UPPER_CASE_PLACEHOLDER>, never guessed;
* names taken from the uploaded file are quoted and stripped of control characters, because the
  text is meant to be pasted into a firewall;
* everything else keeps ``basis="generic"`` and the interface says so.
"""
from __future__ import annotations

from ..analysis.base import Context, Finding, Remediation


def build(ctx: Context, f: Finding) -> Remediation:
    if ctx.vendor == "fortios":
        from . import fortios as mod
    elif ctx.vendor == "cisco_asa":
        from . import cisco_asa as mod
    elif ctx.vendor == "panos":
        from . import panos as mod
    else:
        return Remediation()
    fn = mod.COMMANDS.get(f.check_id)
    out = fn(ctx, f) if fn else None
    if not out or not out.get("commands"):
        return Remediation()
    return Remediation(basis="vendor", commands=out["commands"], verify=out.get("verify", ""), rollback=out.get("rollback", ""),
                       reference=out.get("reference", mod.REFERENCE))
