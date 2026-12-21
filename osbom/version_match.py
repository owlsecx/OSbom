from __future__ import annotations

import fnmatch
import re
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# VERSION COMPARISON & RANGE MATCHING
# ═══════════════════════════════════════════════════════════════

_PRE_RANK: Dict[str, int] = {
    "dev": 0, "snapshot": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2,
    "pre": 3, "preview": 3, "c": 4, "rc": 4, "cr": 4, "m": 1, "milestone": 1,
}
_POST_WORDS = ("post", "rev", "r", "p", "patch", "sp", "final", "ga", "release")

def _vtokens(v: str) -> List[Tuple[Any, ...]]:
    s = str(v or "").strip().lower()
    if s.startswith("v") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    s = s.split("+", 1)[0]                     # drop build metadata
    epoch = 0
    m = re.match(r"^(\d+)!(.*)$", s)
    if m:
        epoch, s = int(m.group(1)), m.group(2)
    raw = re.findall(r"\d+|[a-z]+", s)
    toks: List[Tuple[Any, ...]] = [(2, epoch)]
    for t in raw:
        if t.isdigit():
            toks.append((2, int(t)))
        elif t in _PRE_RANK:
            toks.append((0, _PRE_RANK[t], t))
        elif t in _POST_WORDS:
            toks.append((3, t))
        else:
            toks.append((0, 2, t))
    # strip trailing zeros in the leading numeric block so 1.0 == 1.0.0
    lead = 1
    while lead < len(toks) and toks[lead][0] == 2:
        lead += 1
    block = toks[1:lead]
    while len(block) > 1 and block[-1] == (2, 0):
        block.pop()
    return [toks[0]] + block + toks[lead:]

def vcmp(a: str, b: str) -> int:
    """Compare two version strings. Returns -1, 0 or 1."""
    ta, tb = _vtokens(a), _vtokens(b)
    n = max(len(ta), len(tb))
    pad = (1,)
    for i in range(n):
        x = ta[i] if i < len(ta) else pad
        y = tb[i] if i < len(tb) else pad
        if x == y:
            continue
        try:
            return -1 if x < y else 1
        except TypeError:
            return -1 if str(x) < str(y) else 1
    return 0

def is_version_like(v: str) -> bool:
    return bool(re.match(r"^v?\d+(?:[.\-+_a-zA-Z0-9!]*)$", str(v or "").strip()))

_OP_RE = re.compile(r"^\s*(===|==|!=|<=|>=|~=|<|>|=|\^|~)?\s*(\S+)\s*$")

def _bump_caret(v: str) -> str:
    nums = [int(x) for x in re.findall(r"\d+", v)[:3]] + [0, 0, 0]
    major, minor, patch = nums[:3]
    if major > 0:
        return f"{major + 1}.0.0"
    if minor > 0:
        return f"0.{minor + 1}.0"
    return f"0.0.{patch + 1}"

def _bump_tilde(v: str, pep440: bool = False) -> str:
    nums = [int(x) for x in re.findall(r"\d+", v)]
    if pep440 and len(nums) >= 2:
        nums = nums[:-1]
        nums[-1] += 1
        return ".".join(str(x) for x in nums)
    if len(nums) >= 2:
        return f"{nums[0]}.{nums[1] + 1}.0"
    if nums:
        return f"{nums[0] + 1}.0.0"
    return v

def match_constraint(version: str, constraint: str) -> bool:
    """Single comparator like '<2.20.0', '>=1.0', '=2.6.0', '2.*', '^1.2', '~=1.4'."""
    c = constraint.strip()
    if not c or c in ("*", "x", "any", "all"):
        return True
    m = _OP_RE.match(c)
    if not m:
        return False
    op, ref = m.group(1) or "=", m.group(2)
    if "*" in ref or (op in ("=", "==") and re.search(r"\.x$", ref)):
        pat = ref.replace(".x", ".*")
        hit = fnmatch.fnmatch(version.lower().lstrip("v"), pat.lower().lstrip("v"))
        return (not hit) if op == "!=" else hit
    if op == "^":
        return vcmp(version, ref) >= 0 and vcmp(version, _bump_caret(ref)) < 0
    if op == "~":
        return vcmp(version, ref) >= 0 and vcmp(version, _bump_tilde(ref)) < 0
    if op == "~=":
        return vcmp(version, ref) >= 0 and vcmp(version, _bump_tilde(ref, True)) < 0
    if op == "===":
        return version.strip() == ref.strip()
    r = vcmp(version, ref)
    return {"=": r == 0, "==": r == 0, "!=": r != 0, "<": r < 0,
            "<=": r <= 0, ">": r > 0, ">=": r >= 0}.get(op, False)

def _split_and(clause: str) -> List[str]:
    parts: List[str] = []
    for chunk in clause.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        # allow space-separated AND: ">=1.0 <2.0" (but keep "< 2.0" together)
        toks = re.findall(r"(?:===|==|!=|<=|>=|~=|<|>|=|\^|~)?\s*[^\s,<>=!~^]+", chunk)
        parts.extend(t.strip() for t in toks if t.strip())
    return parts

def match_range(version: str, spec: str) -> bool:
    """Range expression: OR via '||', AND via ',' or whitespace."""
    if not version:
        return False
    spec = str(spec or "").strip()
    if not spec:
        return False
    for clause in spec.split("||"):
        conds = _split_and(clause)
        if conds and all(match_constraint(version, c) for c in conds):
            return True
    return False

def validate_range(spec: str) -> Optional[str]:
    """Return an error message if the range cannot be parsed, else None."""
    if not str(spec or "").strip():
        return "empty range"
    for clause in str(spec).split("||"):
        conds = _split_and(clause)
        if not conds:
            return f"empty clause in '{spec}'"
        for c in conds:
            if not _OP_RE.match(c):
                return f"bad comparator '{c}'"
    return None
