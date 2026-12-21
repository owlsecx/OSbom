from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# PACKAGE MODEL & ECOSYSTEMS
# ═══════════════════════════════════════════════════════════════

# ecosystem key → (display name, purl type)
ECOSYSTEMS: Dict[str, Tuple[str, str]] = {
    "pypi":     ("Python / PyPI",     "pypi"),
    "npm":      ("JavaScript / npm",  "npm"),
    "go":       ("Go modules",        "golang"),
    "cargo":    ("Rust / crates.io",  "cargo"),
    "gem":      ("Ruby / RubyGems",   "gem"),
    "composer": ("PHP / Packagist",   "composer"),
    "generic":  ("Generic",           "generic"),
}

_ECO_ALIASES: Dict[str, str] = {
    "python": "pypi", "pip": "pypi", "pypi": "pypi",
    "javascript": "npm", "node": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm",
    "golang": "go", "go": "go",
    "rust": "cargo", "crates.io": "cargo", "crates": "cargo", "cargo": "cargo",
    "ruby": "gem", "rubygems": "gem", "gem": "gem", "bundler": "gem",
    "php": "composer", "packagist": "composer", "composer": "composer",
    "maven": "generic", "java": "generic", "generic": "generic", "": "",
}

def norm_eco(e: Any) -> str:
    v = str(e or "").strip().lower()
    return _ECO_ALIASES.get(v, v if v in ECOSYSTEMS else "generic")

def norm_name(name: str, eco: str = "") -> str:
    """Canonical package name used for matching (not for display)."""
    n = str(name or "").strip()
    if eco == "pypi" or not eco:
        n = re.sub(r"[-_.]+", "-", n)
    return n.lower()

def make_package(name: str, version: str, eco: str, source: str,
                 scope: str = "required", license_: str = "", direct: Optional[bool] = None,
                 integrity: str = "", extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    name = str(name or "").strip()
    version = str(version or "").strip()
    pkg: Dict[str, Any] = {
        "name": name,
        "version": version,
        "ecosystem": eco,
        "purl": make_purl(name, version, eco),
        "scope": scope,
        "license": license_.strip() if isinstance(license_, str) else "",
        "direct": direct,
        "source": source,
        "integrity": integrity,
    }
    if extra:
        pkg["extra"] = extra
    return pkg

def _purl_enc(s: str) -> str:
    return urllib.parse.quote(s, safe="")

def make_purl(name: str, version: str, eco: str) -> str:
    ptype = ECOSYSTEMS.get(eco, ("", "generic"))[1]
    if not name:
        return ""
    if ptype == "npm" and name.startswith("@") and "/" in name:
        scope, nm = name.split("/", 1)
        path = f"{_purl_enc(scope)}/{_purl_enc(nm)}"
    elif ptype in ("golang", "composer"):
        path = "/".join(_purl_enc(p) for p in name.split("/"))
    elif ptype == "pypi":
        path = _purl_enc(norm_name(name, "pypi"))
    else:
        path = _purl_enc(name)
    ver = f"@{_purl_enc(version)}" if version else ""
    return f"pkg:{ptype}/{path}{ver}"

def pkg_key(p: Dict[str, Any]) -> str:
    return f"{p.get('ecosystem','')}:{norm_name(p.get('name',''), p.get('ecosystem',''))}"

def dedupe_packages(pkgs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge identical (eco, name, version) entries, keeping all sources."""
    seen: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    out: List[Dict[str, Any]] = []
    for p in pkgs:
        k = (p.get("ecosystem", ""), norm_name(p.get("name", ""), p.get("ecosystem", "")),
             p.get("version", ""))
        if k in seen:
            cur = seen[k]
            srcs = cur.setdefault("sources", [cur.get("source", "")])
            if p.get("source") and p["source"] not in srcs:
                srcs.append(p["source"])
            if not cur.get("license") and p.get("license"):
                cur["license"] = p["license"]
            if cur.get("scope") != "required" and p.get("scope") == "required":
                cur["scope"] = "required"
            if p.get("direct"):
                cur["direct"] = True
            if not cur.get("integrity") and p.get("integrity"):
                cur["integrity"] = p["integrity"]
            continue
        q = dict(p)
        q["sources"] = [p.get("source", "")]
        seen[k] = q
        out.append(q)
    out.sort(key=lambda x: (x.get("ecosystem", ""), x.get("name", "").lower(), x.get("version", "")))
    return out
