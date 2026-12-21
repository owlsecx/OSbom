from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# LICENSE HINTS
# ═══════════════════════════════════════════════════════════════

# SPDX id → list of regexes (all must match) — ordered most-specific first
_LICENSE_SIGS: List[Tuple[str, List[str]]] = [
    ("AGPL-3.0",     [r"GNU AFFERO GENERAL PUBLIC LICENSE", r"Version 3"]),
    ("LGPL-3.0",     [r"GNU LESSER GENERAL PUBLIC LICENSE", r"Version 3"]),
    ("LGPL-2.1",     [r"GNU LESSER GENERAL PUBLIC LICENSE", r"Version 2\.1"]),
    ("LGPL-2.0",     [r"GNU LIBRARY GENERAL PUBLIC LICENSE"]),
    ("GPL-3.0",      [r"GNU GENERAL PUBLIC LICENSE", r"Version 3"]),
    ("GPL-2.0",      [r"GNU GENERAL PUBLIC LICENSE", r"Version 2"]),
    ("Apache-2.0",   [r"Apache License", r"Version 2\.0"]),
    ("MPL-2.0",      [r"Mozilla Public License,? (Version|v\.?) ?2\.0"]),
    ("EPL-2.0",      [r"Eclipse Public License", r"2\.0"]),
    ("EPL-1.0",      [r"Eclipse Public License", r"1\.0"]),
    ("BSL-1.0",      [r"Boost Software License"]),
    ("Unlicense",    [r"This is free and unencumbered software released into the public domain"]),
    ("CC0-1.0",      [r"CC0 1\.0 Universal"]),
    ("WTFPL",        [r"DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE"]),
    ("Zlib",         [r"This software is provided 'as-is'", r"altered source versions must be plainly marked"]),
    ("ISC",          [r"Permission to use, copy, modify, and/or distribute this software for any purpose"]),
    ("BSD-3-Clause", [r"Redistribution and use in source and binary forms",
                      r"(Neither the name|names of its contributors)"]),
    ("BSD-2-Clause", [r"Redistribution and use in source and binary forms",
                      r"THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS"]),
    ("MIT",          [r"Permission is hereby granted, free of charge, to any person obtaining a copy"]),
    ("PSF-2.0",      [r"PYTHON SOFTWARE FOUNDATION LICENSE"]),
]

# Licence family classification for policy hints
_COPYLEFT_STRONG = {"GPL-2.0", "GPL-3.0", "AGPL-3.0"}
_COPYLEFT_WEAK   = {"LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "MPL-2.0", "EPL-1.0", "EPL-2.0"}

def license_family(spdx: str) -> str:
    s = (spdx or "").replace("-only", "").replace("-or-later", "").replace("+", "")
    ids = re.split(r"\s+(?:OR|AND|WITH)\s+|[()/]", s)
    ids = [i.strip() for i in ids if i.strip()]
    if not ids:
        return "unknown"
    if any(i in _COPYLEFT_STRONG for i in ids):
        return "strong-copyleft"
    if any(i in _COPYLEFT_WEAK for i in ids):
        return "weak-copyleft"
    if any(i.upper() in ("UNKNOWN", "UNLICENSED", "SEE LICENSE IN LICENSE") for i in ids):
        return "unknown"
    return "permissive"

def classify_license_text(text: str) -> Tuple[str, int]:
    """Return (spdx-id, confidence 0-100) for a licence text snippet."""
    head = text[:20000]
    m = re.search(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+ ()]+)", head)
    if m:
        return m.group(1).strip(), 100
    for spdx, pats in _LICENSE_SIGS:
        if all(re.search(p, head, re.I) for p in pats):
            return spdx, 90 if len(pats) > 1 else 80
    low = head.lower()
    for word, spdx in (("mit license", "MIT"), ("apache", "Apache-2.0"), ("bsd", "BSD-3-Clause"),
                       ("gpl", "GPL-3.0"), ("public domain", "Unlicense")):
        if word in low:
            return spdx, 40
    return "NOASSERTION", 0

def scan_licenses(paths: List[Path], root: Path) -> List[Dict[str, Any]]:
    out = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        spdx, conf = classify_license_text(text)
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = str(p)
        out.append({"file": rel, "spdx": spdx, "confidence": conf,
                    "family": license_family(spdx), "dir": str(p.parent)})
    return out

def attach_license_hints(pkgs: List[Dict[str, Any]], lic_files: List[Dict[str, Any]],
                         root: Path) -> int:
    """Packages without metadata licence inherit a licence file found next to them
    (e.g. node_modules/<pkg>/LICENSE) — best-effort."""
    by_dir = {d["dir"]: d for d in lic_files if d["spdx"] != "NOASSERTION"}
    n = 0
    for p in pkgs:
        if p.get("license"):
            continue
        for cand in (root / "node_modules" / p["name"], root / "vendor" / p["name"]):
            hit = by_dir.get(str(cand))
            if hit:
                p["license"] = hit["spdx"]
                p["license_source"] = hit["file"]
                n += 1
                break
    return n
