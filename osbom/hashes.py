from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# HASH INVENTORY
# ═══════════════════════════════════════════════════════════════

def sha256_file(p: Path, max_mb: Optional[int] = None) -> Optional[str]:
    limit = int(CONFIG.get("max_hash_mb", 64) if max_mb is None else max_mb) * 1024 * 1024
    try:
        if p.stat().st_size > limit:
            return None
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None

def hash_inventory(files: List[Path], root: Path, kind: str) -> List[Dict[str, Any]]:
    rows = []
    for p in files:
        try:
            size = p.stat().st_size
        except OSError:
            continue
        digest = sha256_file(p)
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = str(p)
        rows.append({"file": rel, "kind": kind, "size": size,
                     "sha256": digest or "(skipped: too large)"})
    return rows
