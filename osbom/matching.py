from __future__ import annotations

import fnmatch
from typing import Any, Dict, List, Optional

from .advisories import AdvisoryDB
from .pkgmodel import norm_name
from .severity import SEVERITIES, _SEV_RANK, norm_sev, sev_at_least
from .version_match import match_range

# ═══════════════════════════════════════════════════════════════
# MATCHING & POLICY
# ═══════════════════════════════════════════════════════════════

def match_packages(pkgs: List[Dict[str, Any]], db: AdvisoryDB) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for p in pkgs:
        ver = p.get("version", "")
        if not ver:
            continue
        for adv in db.candidates(p):
            try:
                hit = match_range(ver, adv["affected"])
            except Exception:
                hit = False
            if hit:
                hits.append({
                    "package": p["name"], "version": ver, "ecosystem": p.get("ecosystem", ""),
                    "purl": p.get("purl", ""), "scope": p.get("scope", ""),
                    "source": p.get("source", ""),
                    "id": adv["id"], "aliases": adv.get("aliases", []),
                    "severity": norm_sev(adv.get("severity")), "cvss": adv.get("cvss", 0.0),
                    "affected": adv["affected"], "fixed": adv.get("fixed", ""),
                    "title": adv.get("title", ""), "origin": adv.get("origin", "built-in"),
                    "demo": bool(adv.get("demo")),
                })
    hits.sort(key=lambda h: (-_SEV_RANK[h["severity"]], h["package"].lower(), h["id"]))
    return hits

def apply_policy(hits: List[Dict[str, Any]], fail_on: str = "", allowlist: Optional[List[str]] = None,
                 ignore_ids: Optional[List[str]] = None, include_dev: bool = True) -> Dict[str, Any]:
    allow = [a.lower() for a in (allowlist or [])]
    ign = {i.upper() for i in (ignore_ids or [])}
    active, suppressed = [], []
    for h in hits:
        reason = ""
        name = h["package"].lower()
        if any(fnmatch.fnmatch(name, a) or norm_name(name) == norm_name(a) for a in allow):
            reason = "allowlisted package"
        elif h["id"].upper() in ign or any(str(a).upper() in ign for a in h.get("aliases", [])):
            reason = "ignored advisory id"
        elif not include_dev and h.get("scope") == "dev":
            reason = "dev dependency excluded"
        if reason:
            suppressed.append(dict(h, suppressed=reason))
        else:
            active.append(h)
    counts = {s: 0 for s in SEVERITIES}
    for h in active:
        counts[h["severity"]] += 1
    fo = (fail_on or "").strip().lower()
    failing = [h for h in active if fo and fo != "none" and sev_at_least(h["severity"], fo)]
    return {"fail_on": fo or "none", "active": active, "suppressed": suppressed,
            "counts": counts, "failing": len(failing),
            "passed": not failing, "exit_code": 2 if failing else 0}
