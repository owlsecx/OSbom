from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .pkgmodel import ECOSYSTEMS, pkg_key
from .ui import stamp
from .version_match import vcmp

# ═══════════════════════════════════════════════════════════════
# SBOM LOADING & DIFF
# ═══════════════════════════════════════════════════════════════

def _eco_from_purl(purl: str) -> str:
    m = re.match(r"^pkg:([a-z]+)/", purl or "")
    if not m:
        return "generic"
    t = m.group(1)
    for k, (_, pt) in ECOSYSTEMS.items():
        if pt == t:
            return k
    return "generic"

def load_sbom(path: str) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    """Load CycloneDX / SPDX / OSbom-native JSON into a flat package list."""
    p = Path(path).expanduser()
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except OSError as e:
        return None, f"cannot read {p}: {e}"
    except ValueError as e:
        return None, f"{p.name}: invalid JSON ({e})"
    if not isinstance(data, dict):
        return None, f"{p.name}: unexpected JSON structure"
    out: List[Dict[str, Any]] = []
    if data.get("bomFormat") == "CycloneDX":
        for c in data.get("components") or []:
            if isinstance(c, dict) and c.get("name"):
                purl = c.get("purl", "")
                out.append({"name": c["name"], "version": str(c.get("version", "")),
                            "ecosystem": _eco_from_purl(purl), "purl": purl})
        return out, "CycloneDX"
    if str(data.get("spdxVersion", "")).startswith("SPDX"):
        for c in data.get("packages") or []:
            if not isinstance(c, dict) or c.get("SPDXID") == "SPDXRef-RootPackage":
                continue
            purl = ""
            for r in c.get("externalRefs") or []:
                if r.get("referenceType") == "purl":
                    purl = r.get("referenceLocator", "")
            out.append({"name": c.get("name", ""), "version": str(c.get("versionInfo", "")),
                        "ecosystem": _eco_from_purl(purl), "purl": purl})
        return out, "SPDX"
    if data.get("tool") == "OSbom" and isinstance(data.get("packages"), list):
        return [x for x in data["packages"] if isinstance(x, dict) and x.get("name")], "OSbom"
    return None, f"{p.name}: not a CycloneDX, SPDX or OSbom JSON document"

def diff_sboms(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> Dict[str, Any]:
    def index(pk: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        d: Dict[str, List[str]] = {}
        for p in pk:
            d.setdefault(pkg_key(p), []).append(str(p.get("version", "")))
        return d
    a, b = index(old), index(new)
    added, removed, updated, unchanged = [], [], [], 0
    for k in sorted(set(a) | set(b)):
        eco, name = k.split(":", 1)
        if k not in a:
            for v in sorted(b[k]):
                added.append({"ecosystem": eco, "name": name, "version": v})
        elif k not in b:
            for v in sorted(a[k]):
                removed.append({"ecosystem": eco, "name": name, "version": v})
        else:
            va, vb = sorted(set(a[k])), sorted(set(b[k]))
            if va == vb:
                unchanged += 1
                continue
            ra, rb = [v for v in va if v not in vb], [v for v in vb if v not in va]
            direction = "changed"
            if len(ra) == 1 and len(rb) == 1:
                c = vcmp(rb[0], ra[0])
                direction = "upgrade" if c > 0 else ("downgrade" if c < 0 else "changed")
            updated.append({"ecosystem": eco, "name": name, "from": ", ".join(ra) or "—",
                            "to": ", ".join(rb) or "—", "direction": direction})
    return {"added": added, "removed": removed, "updated": updated, "unchanged": unchanged,
            "old_count": len(old), "new_count": len(new)}

def diff_to_text(d: Dict[str, Any]) -> str:
    L = [f"OSbom SBOM diff — {stamp()}",
         f"old: {d['old_count']} packages   new: {d['new_count']} packages", "",
         f"Added   ({len(d['added'])})"]
    L += [f"  + {x['ecosystem']}:{x['name']}@{x['version']}" for x in d["added"]]
    L += ["", f"Removed ({len(d['removed'])})"]
    L += [f"  - {x['ecosystem']}:{x['name']}@{x['version']}" for x in d["removed"]]
    L += ["", f"Updated ({len(d['updated'])})"]
    L += [f"  ~ {x['ecosystem']}:{x['name']}  {x['from']} → {x['to']}  [{x['direction']}]"
          for x in d["updated"]]
    L += ["", f"Unchanged: {d['unchanged']}"]
    return "\n".join(L) + "\n"
