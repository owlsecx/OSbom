from __future__ import annotations

from typing import Any, Dict, List

from .colours import C, color

# ═══════════════════════════════════════════════════════════════
# SEVERITY MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

def norm_sev(s: Any) -> str:
    v = str(s or "").strip().lower()
    aliases = {"crit": "critical", "moderate": "medium", "med": "medium",
               "important": "high", "none": "info", "unknown": "info", "negligible": "low"}
    v = aliases.get(v, v)
    return v if v in _SEV_RANK else "medium"

def sev_from_cvss(score: Any) -> str:
    try:
        f = float(score)
    except (TypeError, ValueError):
        return "medium"
    if f >= 9.0:
        return "critical"
    if f >= 7.0:
        return "high"
    if f >= 4.0:
        return "medium"
    if f > 0:
        return "low"
    return "info"

def sev_label(sev: str) -> str:
    s = norm_sev(sev)
    return color(f"{_SEV_ICON[s]} {s.upper():<8}", _SEV_COLOR[s])

def sev_at_least(sev: str, threshold: str) -> bool:
    return _SEV_RANK.get(norm_sev(sev), 0) >= _SEV_RANK.get(norm_sev(threshold), 99)
