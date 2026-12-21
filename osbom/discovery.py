from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .config import CONFIG, _csv_list
from .lockfiles import lockfile_kind
from .ui import warn

# ═══════════════════════════════════════════════════════════════
# PROJECT DISCOVERY
# ═══════════════════════════════════════════════════════════════

_LICENSE_NAMES = re.compile(r"^(licen[cs]e|copying|unlicense|notice)(\.[a-z0-9]+)?$|^licen[cs]e[-_.]",
                            re.I)
_ARTIFACT_GLOBS = ("*.whl", "*.tar.gz", "*.tgz", "*.jar", "*.war", "*.gem", "*.crate",
                   "*.zip", "*.egg", "*.nupkg", "*.so", "*.dll", "*.exe", "*.apk", "*.deb", "*.rpm")

def discover(root: Path, max_depth: Optional[int] = None,
             excludes: Optional[List[str]] = None) -> Dict[str, List[Path]]:
    """Walk a tree and return lockfiles, license files and artifacts."""
    depth_limit = int(CONFIG.get("max_depth", 8) if max_depth is None else max_depth)
    ex = set(excludes if excludes is not None else _csv_list(CONFIG.get("exclude_dirs", "")))
    found: Dict[str, List[Path]] = {"lockfiles": [], "licenses": [], "artifacts": []}
    if root.is_file():
        if lockfile_kind(root):
            found["lockfiles"].append(root)
        return found
    root_depth = len(root.resolve().parts)
    try:
        for cur, dirs, files in os.walk(root, followlinks=False):
            cur_p = Path(cur)
            depth = len(cur_p.resolve().parts) - root_depth
            dirs[:] = sorted(d for d in dirs if d not in ex and not any(fnmatch.fnmatch(d, e) for e in ex))
            if depth >= depth_limit:
                dirs[:] = []
            for fn in sorted(files):
                p = cur_p / fn
                if lockfile_kind(p):
                    found["lockfiles"].append(p)
                elif _LICENSE_NAMES.match(fn):
                    found["licenses"].append(p)
                elif any(fnmatch.fnmatch(fn, g) for g in _ARTIFACT_GLOBS):
                    found["artifacts"].append(p)
    except OSError as e:
        warn(f"Walk error: {e}")
    return found

def select_lockfiles(paths: List[Path], prefer_locks: bool = True) -> Tuple[List[Path], List[Path]]:
    """Per directory+ecosystem keep the best source; manifests are skipped if a lock exists."""
    if not prefer_locks:
        return list(paths), []
    best: Dict[Tuple[str, str], int] = {}
    for p in paths:
        k = lockfile_kind(p)
        if k:
            key = (str(p.parent), k[2])
            best[key] = max(best.get(key, 0), k[4])
    keep, skipped = [], []
    for p in paths:
        k = lockfile_kind(p)
        if not k:
            continue
        top = best.get((str(p.parent), k[2]), 0)
        # keep everything with priority >= 5 (real locks / pinned reqs); manifests only if alone
        if k[4] >= 5 or k[4] >= top:
            # go.sum duplicates go.mod — keep go.sum only if no go.mod
            if p.name == "go.sum" and (p.parent / "go.mod").exists():
                skipped.append(p); continue
            keep.append(p)
        else:
            skipped.append(p)
    return keep, skipped
