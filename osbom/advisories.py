from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .identity import __version__, __website__
from .pkgmodel import norm_eco, norm_name
from .severity import norm_sev, sev_from_cvss
from .ui import info
from .version_match import is_version_like, validate_range

# ═══════════════════════════════════════════════════════════════
# ADVISORY DATABASE
# ═══════════════════════════════════════════════════════════════
# The built-in rows are DEMO data for offline testing and training.
# They are modelled on well-known public issues (alias field) but
# ranges are simplified — always use an authoritative feed in CI.

def _adv(i: int, eco: str, name: str, rng: str, sev: str, title: str,
         alias: str = "", fixed: str = "", cvss: float = 0.0) -> Dict[str, Any]:
    return {"id": f"OSBOM-DEMO-{i:04d}", "aliases": [alias] if alias else [],
            "ecosystem": eco, "package": name, "affected": rng, "fixed": fixed,
            "severity": sev, "cvss": cvss, "title": title, "demo": True}

BUILTIN_ADVISORIES: List[Dict[str, Any]] = [
    _adv(1,  "pypi", "requests",   "<2.20.0", "medium", "Credentials leaked on HTTPS→HTTP redirect",
         "CVE-2018-18074", "2.20.0", 6.1),
    _adv(2,  "pypi", "requests",   ">=2.3.0,<2.31.0", "medium", "Proxy-Authorization header leak",
         "CVE-2023-32681", "2.31.0", 6.1),
    _adv(3,  "pypi", "urllib3",    "<1.26.5", "medium", "ReDoS in authority parsing",
         "CVE-2021-33503", "1.26.5", 5.3),
    _adv(4,  "pypi", "pyyaml",     "<5.4", "critical", "Arbitrary code execution via full_load",
         "CVE-2020-14343", "5.4", 9.8),
    _adv(5,  "pypi", "jinja2",     "<3.1.3", "medium", "XSS in xmlattr filter",
         "CVE-2024-22195", "3.1.3", 5.4),
    _adv(6,  "pypi", "flask",      "<2.2.5", "high", "Session cookie cached by proxies",
         "CVE-2023-30861", "2.2.5", 7.5),
    _adv(7,  "pypi", "django",     ">=3.2,<3.2.15 || >=4.0,<4.0.7", "high",
         "Reflected file download in FileResponse", "CVE-2022-36359", "4.0.7", 8.8),
    _adv(8,  "pypi", "pillow",     "<9.0.1", "critical", "Arbitrary expression eval in ImageMath",
         "CVE-2022-22817", "9.0.1", 9.8),
    _adv(9,  "pypi", "cryptography", "<41.0.0", "high", "Bundled OpenSSL vulnerabilities",
         "", "41.0.0", 7.5),
    _adv(10, "pypi", "werkzeug",   "<2.2.3", "high", "Multipart parser resource exhaustion",
         "CVE-2023-25577", "2.2.3", 7.5),
    _adv(11, "pypi", "setuptools", "<65.5.1", "medium", "ReDoS in package_index",
         "CVE-2022-40897", "65.5.1", 5.9),
    _adv(12, "npm",  "lodash",     "<4.17.21", "high", "Command injection via template",
         "CVE-2021-23337", "4.17.21", 7.2),
    _adv(13, "npm",  "lodash",     "<4.17.12", "critical", "Prototype pollution in defaultsDeep",
         "CVE-2019-10744", "4.17.12", 9.1),
    _adv(14, "npm",  "minimist",   "<1.2.6", "critical", "Prototype pollution",
         "CVE-2021-44906", "1.2.6", 9.8),
    _adv(15, "npm",  "axios",      ">=0.8.1,<1.6.0", "medium", "XSRF-TOKEN leaked to third-party hosts",
         "CVE-2023-45857", "1.6.0", 6.5),
    _adv(16, "npm",  "node-fetch", "<2.6.7", "high", "Cookie/Authorization forwarded cross-origin",
         "CVE-2022-0235", "2.6.7", 8.8),
    _adv(17, "npm",  "jsonwebtoken", "<9.0.0", "high", "Insecure key handling / algorithm confusion",
         "CVE-2022-23540", "9.0.0", 7.6),
    _adv(18, "npm",  "express",    "<4.19.2", "medium", "Open redirect in res.location",
         "CVE-2024-29041", "4.19.2", 6.1),
    _adv(19, "npm",  "ws",         ">=7.0.0,<7.5.10 || >=8.0.0,<8.17.1", "high",
         "DoS via many HTTP headers", "CVE-2024-37890", "8.17.1", 7.5),
    _adv(20, "npm",  "semver",     "<5.7.2 || >=6.0.0,<6.3.1 || >=7.0.0,<7.5.2", "medium",
         "ReDoS in range parsing", "CVE-2022-25883", "7.5.2", 5.3),
    _adv(21, "npm",  "event-stream", "=3.3.6", "critical", "Malicious flatmap-stream payload",
         "", "", 9.8),
    _adv(22, "go",   "golang.org/x/net", "<0.17.0", "high", "HTTP/2 rapid reset DoS",
         "CVE-2023-44487", "v0.17.0", 7.5),
    _adv(23, "go",   "golang.org/x/crypto", "<0.17.0", "medium", "SSH prefix truncation (Terrapin)",
         "CVE-2023-48795", "v0.17.0", 5.9),
    _adv(24, "go",   "github.com/dgrijalva/jwt-go", "<=3.2.0", "high",
         "aud claim bypass (unmaintained module)", "CVE-2020-26160", "", 7.5),
    _adv(25, "cargo", "openssl",   "<0.10.55", "medium", "X509VerifyParamRef::set_host truncation",
         "", "0.10.55", 5.9),
    _adv(26, "cargo", "tokio",     ">=1.7.0,<1.18.4", "medium", "Named pipe reject_remote_clients bypass",
         "", "1.18.4", 5.1),
    _adv(27, "cargo", "smallvec",  ">=0.6.10,<0.6.14 || >=1.0.0,<1.6.1", "critical",
         "Buffer overflow in insert_many", "", "1.6.1", 9.8),
    _adv(28, "gem",  "nokogiri",   "<1.13.6", "high", "Bundled libxml2 vulnerabilities", "", "1.13.6", 7.5),
    _adv(29, "gem",  "rails",      ">=7.0.0,<7.0.4.1", "medium", "ReDoS in Accept header parsing",
         "", "7.0.4.1", 5.3),
    _adv(30, "gem",  "rack",       "<2.2.6.3", "high", "Multipart parsing DoS", "", "2.2.6.3", 7.5),
    _adv(31, "composer", "guzzlehttp/guzzle", "<7.4.5", "high", "Cookie leak on cross-domain redirect",
         "CVE-2022-31090", "7.4.5", 7.5),
    _adv(32, "composer", "monolog/monolog", ">=1.4.1,<1.6.0 || >=2.0.0,<2.0.0", "low",
         "Demo row — unreachable second clause for range-parser testing", "", "1.6.0", 3.1),
    _adv(33, "generic", "log4j-core", ">=2.0,<2.15.0", "critical", "JNDI lookup remote code execution",
         "CVE-2021-44228", "2.15.0", 10.0),
    _adv(34, "generic", "log4j-core", ">=2.0,<2.16.0", "high", "Incomplete Log4Shell fix — DoS",
         "CVE-2021-45046", "2.16.0", 9.0),
    _adv(35, "pypi", "demo-vulnerable-pkg", "*", "info", "Always matches — pipeline smoke-test row"),
]

def _first(d: Dict[str, Any], *keys: str, default: Any = "") -> Any:
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return default

def normalize_advisory(raw: Dict[str, Any], origin: str) -> Optional[Dict[str, Any]]:
    """Accept OSbom rows and a light subset of OSV. Returns None if unusable."""
    if not isinstance(raw, dict):
        return None
    # OSV-lite: {"id":..., "affected":[{"package":{"name","ecosystem"},"ranges":[{"events":[...]}],"versions":[...]}]}
    if isinstance(raw.get("affected"), list):
        rows: List[Dict[str, Any]] = []
        for aff in raw["affected"]:
            if not isinstance(aff, dict):
                continue
            pk = aff.get("package") or {}
            clauses: List[str] = []
            fixed = ""
            for rng in aff.get("ranges") or []:
                intro, fix, last = "", "", ""
                for ev in (rng or {}).get("events") or []:
                    intro = ev.get("introduced", intro)
                    fix = ev.get("fixed", fix)
                    last = ev.get("last_affected", last)
                parts = []
                if intro and intro != "0":
                    parts.append(f">={intro}")
                if fix:
                    parts.append(f"<{fix}"); fixed = fix
                elif last:
                    parts.append(f"<={last}")
                clauses.append(",".join(parts) if parts else "*")
            for v in aff.get("versions") or []:
                clauses.append(f"={v}")
            sev = raw.get("severity")
            sev_s = ""
            if isinstance(sev, list) and sev:
                sev_s = sev_from_cvss(re.sub(r"[^0-9.]", "", str(sev[0].get("score", "")))[:4] or 0) \
                    if not str(sev[0].get("score", "")).startswith("CVSS:") else "high"
            dbs = raw.get("database_specific") or {}
            rows.append({
                "id": str(raw.get("id", "")), "aliases": raw.get("aliases") or [],
                "ecosystem": norm_eco(pk.get("ecosystem", "")), "package": pk.get("name", ""),
                "affected": " || ".join(clauses), "fixed": fixed,
                "severity": norm_sev(dbs.get("severity") or sev_s or "medium"),
                "cvss": 0.0, "title": raw.get("summary") or raw.get("details", "")[:120],
            })
        rows = [r for r in rows if r["package"] and r["affected"]]
        if not rows:
            return None
        rows[0]["_more"] = rows[1:]
        rows[0]["origin"] = origin
        return rows[0]
    name = _first(raw, "package", "name", "pkg", "module")
    rng = _first(raw, "affected", "range", "versions", "vulnerable", "version")
    if isinstance(rng, list):
        rng = " || ".join(f"={v}" if is_version_like(str(v)) and not re.match(r"[<>=!~^]", str(v))
                          else str(v) for v in rng)
    rng = str(rng)
    if rng and is_version_like(rng) and not re.match(r"[<>=!~^]", rng):
        rng = f"={rng}"
    fixed = str(_first(raw, "fixed", "patched", "fixed_in"))
    if not rng and fixed:
        rng = f"<{fixed}"
    if not name or not rng:
        return None
    cvss = _first(raw, "cvss", "score", default=0.0)
    try:
        cvss = float(cvss)
    except (TypeError, ValueError):
        cvss = 0.0
    sev = raw.get("severity")
    sev = norm_sev(sev) if sev else sev_from_cvss(cvss)
    aliases = raw.get("aliases") or ([raw["cve"]] if raw.get("cve") else [])
    return {
        "id": str(_first(raw, "id", "cve", "ghsa", default=f"EXT-{abs(hash((name, rng))) % 10**6:06d}")),
        "aliases": aliases if isinstance(aliases, list) else [str(aliases)],
        "ecosystem": norm_eco(raw.get("ecosystem", "")) if raw.get("ecosystem") else "",
        "package": str(name), "affected": rng, "fixed": fixed, "severity": sev,
        "cvss": cvss, "title": str(_first(raw, "title", "summary", "description"))[:200],
        "origin": origin,
    }

def parse_advisory_doc(data: Any, origin: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    rows: List[Dict[str, Any]] = []
    problems: List[str] = []
    if isinstance(data, dict):
        items = data.get("advisories") or data.get("vulnerabilities") or data.get("vulns")
        if items is None:
            items = [data] if ("package" in data or "affected" in data or "name" in data) else []
            if not items:
                # {"pkgname": [{"affected":..}], ...}
                for k, v in data.items():
                    if isinstance(v, list):
                        for r in v:
                            if isinstance(r, dict):
                                r = dict(r); r.setdefault("package", k); items.append(r)
    elif isinstance(data, list):
        items = data
    else:
        return [], ["advisory document must be a JSON object or array"]
    for i, raw in enumerate(items or []):
        adv = normalize_advisory(raw, origin)
        if not adv:
            problems.append(f"row {i}: missing package or affected range")
            continue
        extra = adv.pop("_more", [])
        for a in [adv] + extra:
            a.setdefault("origin", origin)
            e = validate_range(a["affected"])
            if e:
                problems.append(f"{a['id']}: {e}")
                continue
            rows.append(a)
    return rows, problems

def load_advisory_file(path: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    p = Path(path).expanduser()
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [], [f"cannot read {p}: {e}"]
    try:
        data = json.loads(text)
    except ValueError:
        # JSON-lines fallback
        data = []
        for ln in text.splitlines():
            ln = ln.strip()
            if ln:
                try:
                    data.append(json.loads(ln))
                except ValueError:
                    return [], [f"{p.name}: not valid JSON or JSON-lines"]
    return parse_advisory_doc(data, p.name)

def fetch_advisories(url: str, timeout: Optional[float] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Explicit, opt-in network fetch of a JSON advisory feed."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return [], ["only http(s) URLs are supported"]
    to = float(CONFIG.get("fetch_timeout", 15.0) if timeout is None else timeout)
    req = urllib.request.Request(url, headers={"User-Agent": f"OSbom/{__version__} (+https://{__website__})",
                                               "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=to) as r:
            body = r.read(32 * 1024 * 1024 + 1)
        if len(body) > 32 * 1024 * 1024:
            return [], ["feed larger than 32 MB — refused"]
        data = json.loads(body.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        return [], [f"HTTP {e.code} from {parsed.netloc}"]
    except (urllib.error.URLError, OSError) as e:
        return [], [f"fetch failed: {getattr(e, 'reason', e)}"]
    except ValueError as e:
        return [], [f"feed is not valid JSON: {e}"]
    return parse_advisory_doc(data, parsed.netloc or url)

class AdvisoryDB:
    def __init__(self) -> None:
        self.rows: List[Dict[str, Any]] = []
        self.sources: List[Tuple[str, int]] = []
        self.problems: List[str] = []
        self._index: Dict[str, List[Dict[str, Any]]] = {}

    def add(self, rows: List[Dict[str, Any]], label: str, problems: Optional[List[str]] = None) -> None:
        seen = {(r["id"], r["package"].lower(), r["affected"]) for r in self.rows}
        n = 0
        for r in rows:
            k = (r["id"], r["package"].lower(), r["affected"])
            if k in seen:
                continue
            seen.add(k)
            self.rows.append(r)
            n += 1
        self.sources.append((label, n))
        self.problems.extend(problems or [])
        self._index = {}

    def _build(self) -> None:
        idx: Dict[str, List[Dict[str, Any]]] = {}
        for r in self.rows:
            idx.setdefault(norm_name(r["package"], r.get("ecosystem") or ""), []).append(r)
            idx.setdefault(r["package"].lower(), []).append(r)
        for k in idx:
            uniq, ids = [], set()
            for r in idx[k]:
                if id(r) not in ids:
                    ids.add(id(r)); uniq.append(r)
            idx[k] = uniq
        self._index = idx

    def candidates(self, pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
        if not self._index:
            self._build()
        eco = pkg.get("ecosystem", "")
        names = {norm_name(pkg["name"], eco), pkg["name"].lower()}
        # Maven-like coordinates: "org.apache.logging.log4j:log4j-core" → "log4j-core"
        if ":" in pkg["name"]:
            names.add(pkg["name"].rsplit(":", 1)[-1].lower())
        out = []
        for n in names:
            for r in self._index.get(n, []):
                if r not in out:
                    out.append(r)
        return [r for r in out if not r.get("ecosystem") or r["ecosystem"] in (eco, "generic")
                or eco == "generic"]

    def __len__(self) -> int:
        return len(self.rows)

def build_db(advisory_files: Optional[List[str]] = None, fetch_urls: Optional[List[str]] = None,
             use_builtin: Optional[bool] = None, quiet: bool = False) -> AdvisoryDB:
    db = AdvisoryDB()
    if CONFIG.get("builtin_db", True) if use_builtin is None else use_builtin:
        db.add([dict(r) for r in BUILTIN_ADVISORIES], "built-in demo DB")
    files = list(advisory_files or [])
    cfg_file = str(CONFIG.get("advisories_file", "")).strip()
    if cfg_file and cfg_file not in files:
        files.append(cfg_file)
    for f in files:
        rows, probs = load_advisory_file(f)
        db.add(rows, Path(f).name, probs)
    for u in fetch_urls or []:
        if not quiet:
            info(f"Fetching advisory feed: {u}")
        rows, probs = fetch_advisories(u)
        db.add(rows, u, probs)
    return db
