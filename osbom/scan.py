from __future__ import annotations

import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .advisories import AdvisoryDB
from .config import CONFIG
from .discovery import discover, select_lockfiles
from .hashes import hash_inventory
from .identity import __version__
from .licenses import attach_license_hints, scan_licenses
from .lockfiles import lockfile_kind, parse_lockfile
from .matching import match_packages
from .pkgmodel import dedupe_packages
from .ui import iso_now, progress_bar

# ═══════════════════════════════════════════════════════════════
# SCAN ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def scan_project(path: str, db: Optional[AdvisoryDB] = None, include_dev: Optional[bool] = None,
                 hash_artifacts: Optional[bool] = None, all_files: bool = False,
                 live: bool = False) -> Dict[str, Any]:
    """Full pipeline: discover → parse → dedupe → licences → hashes → match."""
    t0 = time.time()
    root = Path(path).expanduser()
    report: Dict[str, Any] = {
        "tool": "OSbom", "version": __version__, "generated": iso_now(),
        "root": str(root.resolve()) if root.exists() else str(root),
        "serial": f"urn:uuid:{uuid.uuid4()}",
        "lockfiles": [], "errors": [], "skipped": [], "packages": [],
        "licenses": [], "hashes": [], "vulnerabilities": [], "db": {},
    }
    if not root.exists():
        report["errors"].append({"file": str(root), "error": "path does not exist"})
        return report
    found = discover(root)
    lockfiles, skipped = select_lockfiles(found["lockfiles"], prefer_locks=not all_files)
    report["skipped"] = [str(_rel(p, root)) for p in skipped]
    pkgs: List[Dict[str, Any]] = []
    total = len(lockfiles)
    for i, lf in enumerate(lockfiles, 1):
        rel = _rel(lf, root)
        if live:
            sys.stdout.write("\r" + progress_bar(i, total, label=rel[:40]) + " " * 4)
            sys.stdout.flush()
        got, e = parse_lockfile(lf, rel)
        kind = lockfile_kind(lf)
        report["lockfiles"].append({"file": rel, "type": kind[3] if kind else "?",
                                    "ecosystem": kind[2] if kind else "?",
                                    "packages": len(got), "error": e or ""})
        if e:
            report["errors"].append({"file": rel, "error": e})
        pkgs.extend(got)
    if live and total:
        print()
    inc_dev = CONFIG.get("include_dev", True) if include_dev is None else include_dev
    if not inc_dev:
        pkgs = [p for p in pkgs if p.get("scope") != "dev"]
    pkgs = dedupe_packages(pkgs)
    report["licenses"] = scan_licenses(found["licenses"], root)
    attach_license_hints(pkgs, report["licenses"], root)
    report["packages"] = pkgs
    hashes = hash_inventory(found["lockfiles"], root, "lockfile")
    if CONFIG.get("hash_artifacts", True) if hash_artifacts is None else hash_artifacts:
        hashes += hash_inventory(found["artifacts"], root, "artifact")
    hashes += hash_inventory(found["licenses"], root, "license")
    report["hashes"] = hashes
    if db is not None:
        report["vulnerabilities"] = match_packages(pkgs, db)
        report["db"] = {"rows": len(db), "sources": [{"name": n, "rows": c} for n, c in db.sources],
                        "problems": db.problems[:50]}
    report["elapsed"] = round(time.time() - t0, 3)
    return report

def _rel(p: Path, root: Path) -> str:
    try:
        r = str(p.relative_to(root))
        return r if r != "." else p.name
    except ValueError:
        return str(p)

def eco_counts(pkgs: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for p in pkgs:
        out[p.get("ecosystem", "?")] = out.get(p.get("ecosystem", "?"), 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))

def license_counts(pkgs: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for p in pkgs:
        k = p.get("license") or "unknown"
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))
